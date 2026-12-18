"""Small key-value store with expiry: mailcow's Redis, or memory for development."""

from __future__ import annotations

import json
import time
from typing import Any, Protocol

PREFIX = "MCP_"

_DECR_IF_EXISTS = "if redis.call('EXISTS', KEYS[1]) == 1 then return redis.call('DECR', KEYS[1]) end return 0"


class Store(Protocol):
    async def get(self, key: str) -> dict[str, Any] | None: ...
    async def put(self, key: str, value: dict[str, Any], ttl: int | None) -> None: ...
    async def take(self, key: str) -> dict[str, Any] | None:
        """Get and delete in one step: of two concurrent callers, only one gets the value."""
        ...

    async def delete(self, *keys: str) -> None: ...
    async def incr(self, key: str, ttl: int) -> int: ...
    async def decr(self, key: str) -> None:
        """Undo one ``incr``; a key that has expired meanwhile stays gone."""
        ...

    async def add_member(self, key: str, member: str, ttl: int | None) -> None: ...
    async def members(self, key: str) -> set[str]: ...
    async def close(self) -> None: ...


class MemoryStore:
    """Process-local store. Tokens are lost on restart; use Redis in production."""

    def __init__(self) -> None:
        self._data: dict[str, tuple[float | None, Any]] = {}

    def _live(self, key: str) -> Any:
        entry = self._data.get(key)
        if entry is None:
            return None
        expires, value = entry
        if expires is not None and expires <= time.monotonic():
            del self._data[key]
            return None
        return value

    @staticmethod
    def _expiry(ttl: int | None) -> float | None:
        return None if not ttl else time.monotonic() + ttl

    async def get(self, key: str) -> dict[str, Any] | None:
        value = self._live(key)
        return json.loads(value) if isinstance(value, str) else None

    async def put(self, key: str, value: dict[str, Any], ttl: int | None) -> None:
        self._data[key] = (self._expiry(ttl), json.dumps(value))

    async def take(self, key: str) -> dict[str, Any] | None:
        value = self._live(key)
        self._data.pop(key, None)
        return json.loads(value) if isinstance(value, str) else None

    async def delete(self, *keys: str) -> None:
        for key in keys:
            self._data.pop(key, None)

    async def incr(self, key: str, ttl: int) -> int:
        current = self._live(key)
        if isinstance(current, int):
            expires = self._data[key][0]
            self._data[key] = (expires, current + 1)
            return current + 1
        self._data[key] = (self._expiry(ttl), 1)
        return 1

    async def decr(self, key: str) -> None:
        current = self._live(key)
        if isinstance(current, int):
            self._data[key] = (self._data[key][0], current - 1)

    async def add_member(self, key: str, member: str, ttl: int | None) -> None:
        current = self._live(key)
        members = set(current) if isinstance(current, set) else set()
        members.add(member)
        self._data[key] = (self._expiry(ttl), members)

    async def members(self, key: str) -> set[str]:
        current = self._live(key)
        return set(current) if isinstance(current, set) else set()

    async def close(self) -> None:
        self._data.clear()


class RedisStore:
    """mailcow's Redis. Keys are prefixed with ``MCP_`` to stay apart from mailcow's own."""

    def __init__(self, host: str, port: int, password: str) -> None:
        from redis import asyncio as aioredis

        self._redis = aioredis.Redis(
            host=host, port=port, password=password or None, decode_responses=True, socket_timeout=10
        )

    async def get(self, key: str) -> dict[str, Any] | None:
        raw = await self._redis.get(PREFIX + key)
        return json.loads(raw) if raw else None

    async def put(self, key: str, value: dict[str, Any], ttl: int | None) -> None:
        await self._redis.set(PREFIX + key, json.dumps(value), ex=ttl or None)

    async def take(self, key: str) -> dict[str, Any] | None:
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.get(PREFIX + key)
            pipe.delete(PREFIX + key)
            raw, _ = await pipe.execute()
        return json.loads(raw) if raw else None

    async def delete(self, *keys: str) -> None:
        if keys:
            await self._redis.delete(*(PREFIX + k for k in keys))

    async def incr(self, key: str, ttl: int) -> int:
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.incr(PREFIX + key)
            pipe.expire(PREFIX + key, ttl, nx=True)
            count, _ = await pipe.execute()
        return int(count)

    async def decr(self, key: str) -> None:
        # DECR on a missing key would create one without an expiry
        await self._redis.eval(_DECR_IF_EXISTS, 1, PREFIX + key)

    async def add_member(self, key: str, member: str, ttl: int | None) -> None:
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.sadd(PREFIX + key, member)
            if ttl:
                pipe.expire(PREFIX + key, ttl)
            await pipe.execute()

    async def members(self, key: str) -> set[str]:
        return set(await self._redis.smembers(PREFIX + key))

    async def close(self) -> None:
        await self._redis.aclose()


def make_store(kind: str, host: str = "", port: int = 6379, password: str = "") -> Store:
    if kind == "redis":
        return RedisStore(host, port, password)
    return MemoryStore()
