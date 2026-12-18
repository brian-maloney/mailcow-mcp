"""HTTP transport with OAuth, logins checked by real Dovecot, tokens in real Redis."""

import asyncio
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from mailcow_mcp.crypto import Credentials
from mailcow_mcp.store import make_store
from tests.test_oauth_http import (
    PUBLIC,
    REDIRECT,
    mcp,
    open_client,
    open_session,
    pkce,
    register,
    rpc_body,
    start_login,
)

from .conftest import ALICE, append, requires_dovecot

pytestmark = requires_dovecot

REDIS_PORT = "16379"


@pytest.fixture
def http_env(mail_env, monkeypatch):
    monkeypatch.setenv("MCP_PUBLIC_URL", PUBLIC)
    monkeypatch.setenv("MCP_SECRET", "i" * 40)
    monkeypatch.setenv("MCP_STORE", "redis")
    monkeypatch.setenv("MCP_REDIS_HOST", "127.0.0.1")
    monkeypatch.setenv("MCP_REDIS_PORT", REDIS_PORT)
    monkeypatch.setenv("REDISPASS", "it-redis-password")
    monkeypatch.setenv("MCP_TRUSTED_PROXIES", "10.0.0.0/8")
    monkeypatch.delenv("MAILCOW_USERNAME")
    monkeypatch.delenv("MAILCOW_PASSWORD")


async def login(client, password: str, scopes=("mail.modify",)):
    client_id = await register(client)
    verifier, challenge = pkce()
    request_id = await start_login(client, client_id, challenge)
    form = {
        "request": request_id,
        "username": ALICE.username,
        "password": password,
        "action": "allow",
        **{f"scope_{s}": "on" for s in scopes},
    }
    r = await client.post("/mcp/login", data=form, headers={"X-Real-IP": "198.51.100.23"})
    return client_id, verifier, r


async def test_login_checked_by_dovecot_and_tools_over_http(http_env):
    append(b"From: bob@example.com\r\nSubject: over http\r\n\r\nhi\r\n")
    async with open_client(store=None) as client:
        _, _, bad = await login(client, "wrong-password")
        assert bad.status_code == 401

        client_id, verifier, r = await login(client, ALICE.password)
        assert r.status_code == 302, r.text
        code = parse_qs(urlsplit(r.headers["location"]).query)["code"][0]
        tokens = (
            await client.post(
                "/mcp/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": REDIRECT,
                    "client_id": client_id,
                    "code_verifier": verifier,
                },
            )
        ).json()
        session = await open_session(client, tokens["access_token"])
        result = rpc_body(
            await mcp(
                client,
                tokens["access_token"],
                "tools/call",
                {"name": "search_messages", "arguments": {}},
                session=session,
                rid=5,
            )
        )
        assert result["result"]["structuredContent"]["messages"][0]["subject"] == "over http"


async def test_stale_password_revokes_the_grant(http_env):
    """When Dovecot stops accepting the stored password, the token stops working (401)."""
    async with open_client(store=None) as client:
        # obtain the provider to issue a token for credentials Dovecot will refuse,
        # as if the app password had been deleted in mailcow after login
        app_routes = client._transport.app.app.router.routes  # type: ignore[attr-defined]
        provider = next(
            r.endpoint.__self__
            for r in app_routes
            if getattr(r, "path", "") == "/login" and hasattr(r.endpoint, "__self__")
        )
        client_id = await register(client)
        issued = await provider._issue(
            client_id=client_id,
            scopes=["mail.read"],
            resource=None,
            creds=Credentials(ALICE.username, "deleted-app-password"),
            grant=f"it-{time.time_ns()}",
        )
        token = issued.access_token
        session = await open_session(client, token)
        result = rpc_body(
            await mcp(client, token, "tools/call", {"name": "list_folders", "arguments": {}}, session=session, rid=2)
        )
        assert result["result"]["isError"] is True
        assert "Reconnect the app" in result["result"]["content"][0]["text"]
        assert (await mcp(client, token, "tools/list", session=session, rid=3)).status_code == 401
        refreshed = await client.post(
            "/mcp/token",
            data={"grant_type": "refresh_token", "refresh_token": issued.refresh_token, "client_id": client_id},
        )
        assert refreshed.status_code == 400


async def test_refresh_is_refused_once_dovecot_refuses_the_password(http_env):
    """Security review finding 1: a refresh re-checks the password with Dovecot."""
    async with open_client(store=None) as client:
        app_routes = client._transport.app.app.router.routes  # type: ignore[attr-defined]
        provider = next(
            r.endpoint.__self__
            for r in app_routes
            if getattr(r, "path", "") == "/login" and hasattr(r.endpoint, "__self__")
        )
        client_id = await register(client)
        stale = await provider._issue(
            client_id=client_id,
            scopes=["mail.read"],
            resource=None,
            creds=Credentials(ALICE.username, "deleted-app-password"),
            grant=f"it-{time.time_ns()}",
        )
        r = await client.post(
            "/mcp/token",
            data={"grant_type": "refresh_token", "refresh_token": stale.refresh_token, "client_id": client_id},
        )
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
        assert (await mcp(client, stale.access_token, "tools/list")).status_code == 401

        good = await provider._issue(
            client_id=client_id,
            scopes=["mail.read"],
            resource=None,
            creds=ALICE,
            grant=f"it-{time.time_ns()}",
        )
        r = await client.post(
            "/mcp/token",
            data={"grant_type": "refresh_token", "refresh_token": good.refresh_token, "client_id": client_id},
        )
        assert r.status_code == 200, r.text


async def test_redis_take_and_decr(http_env):
    """The atomic redemption and rate-limit undo against real Redis."""
    store = make_store("redis", "127.0.0.1", int(REDIS_PORT), "it-redis-password")
    key = f"it-take-{time.time_ns()}"
    try:
        await store.put(key, {"a": 1}, 60)
        results = await asyncio.gather(store.take(key), store.take(key))
        assert sorted(results, key=bool) == [None, {"a": 1}]
        assert await store.incr(key, 60) == 1
        await store.decr(key)
        assert await store.incr(key, 60) == 1
        await store.delete(key)
        await store.decr(key)  # a missing key is not created
        assert await store.incr(key, 60) == 1
        assert 0 < await store._redis.ttl("MCP_" + key) <= 60
    finally:
        await store.delete(key)
        await store.close()
