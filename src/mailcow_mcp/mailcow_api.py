"""Client for the mailcow REST API (``/api/v1``).

The API is admin-level: whoever holds the key can act on every mailbox. The
tools that use it on behalf of a user must check ownership themselves.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import quote

import httpx

from .imap import MailError, Unavailable

log = logging.getLogger(__name__)


class ApiError(MailError):
    pass


def _seg(value: str) -> str:
    """One URL path segment; mailcow routes on slashes, so they must not pass through."""
    return quote(value, safe="@")


class MailcowApi:
    def __init__(self, base_url: str, key: str, read_key: str, verify: bool) -> None:
        self._key = key
        self._read_key = read_key or key
        self._client = httpx.AsyncClient(
            base_url=base_url + "/api/v1/",
            verify=verify,
            timeout=httpx.Timeout(30.0),
            headers={"Accept": "application/json", "User-Agent": "mailcow-mcp"},
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def _request(self, method: str, path: str, key: str, body: Any = None) -> Any:
        if not key:
            raise ApiError("this action needs a read-write mailcow API key, which is not configured")
        try:
            response = await self._client.request(method, path, json=body, headers={"X-API-Key": key})
        except httpx.HTTPError as exc:
            raise Unavailable(f"mailcow API unreachable: {exc}") from exc
        if response.status_code in (401, 403):
            raise ApiError(
                "the mailcow API refused the key; check the key and that API_ALLOW_FROM includes this container"
            )
        if response.status_code >= 400:
            raise ApiError(f"mailcow API error {response.status_code}")
        try:
            data = response.json()
        except ValueError as exc:
            raise ApiError("mailcow API returned invalid JSON") from exc
        if isinstance(data, dict) and data.get("type") == "error":
            raise ApiError(f"mailcow API error: {data.get('msg')}")
        return data

    async def get(self, *segments: str) -> Any:
        return await self._request("GET", "/".join(_seg(s) for s in segments), self._read_key)

    async def post(self, path: str, body: Any) -> list[dict[str, Any]]:
        data = await self._request("POST", path, self._key, body)
        results = data if isinstance(data, list) else [data]
        errors = [r for r in results if isinstance(r, dict) and r.get("type") in ("danger", "error")]
        if errors:
            raise ApiError("mailcow refused the change: " + "; ".join(str(e.get("msg")) for e in errors))
        return results

    # convenience wrappers

    async def mailbox(self, username: str) -> dict[str, Any]:
        data = await self.get("get", "mailbox", username)
        if not isinstance(data, dict) or not data:
            raise ApiError("mailbox not found in mailcow")
        return data

    async def list_all(self, *segments: str) -> list[dict[str, Any]]:
        data = await self.get(*segments)
        if isinstance(data, dict):
            return [data] if data else []
        return [d for d in data or [] if isinstance(d, dict)]
