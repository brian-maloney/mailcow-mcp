"""The OAuth flow and the HTTP transport, end to end through the ASGI app.

IMAP is replaced by a fake verifier here; tests/integration covers real Dovecot.
"""

import base64
import hashlib
import json
import re
import secrets
from contextlib import asynccontextmanager
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from mailcow_mcp.config import load_settings
from mailcow_mcp.crypto import Credentials
from mailcow_mcp.imap import AuthenticationFailed, ImapPool
from mailcow_mcp.server import http_app
from mailcow_mcp.store import MemoryStore

BASE = "https://mail.example.com"
PUBLIC = BASE + "/mcp"
REDIRECT = "http://127.0.0.1:33418/callback"
GOOD = Credentials("alice@example.com", "app-password")


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("MCP_PUBLIC_URL", PUBLIC)
    monkeypatch.setenv("MCP_SECRET", "t" * 40)
    monkeypatch.setenv("MCP_LOGIN_RATE_LIMIT", "3")

    async def verify(self, creds, client_ip=None):
        if creds != GOOD:
            raise AuthenticationFailed("rejected")

    monkeypatch.setattr(ImapPool, "verify", verify)


@asynccontextmanager
async def open_client(store="memory"):
    """Run the app's lifespan in the test's own task (the SDK's task group requires it).

    ``store="memory"`` uses a fresh MemoryStore, ``None`` the store the settings choose."""
    app = http_app(load_settings("http"), store=MemoryStore() if store == "memory" else store)
    inner = app.app
    async with inner.router.lifespan_context(inner):
        transport = httpx.ASGITransport(app=app, client=("10.0.0.5", 50000))
        async with httpx.AsyncClient(transport=transport, base_url=BASE) as c:
            yield c


def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


async def register(client):
    r = await client.post(
        "/mcp/register",
        json={
            "redirect_uris": [REDIRECT],
            "client_name": "Test <Client>",
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        },
    )
    assert r.status_code == 201, r.text
    return r.json()["client_id"]


async def start_login(client, client_id, challenge, scope=None, pages=None):
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": REDIRECT,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "st4te",
        "resource": PUBLIC,
    }
    if scope:
        params["scope"] = scope
    r = await client.get("/mcp/authorize", params=params)
    assert r.status_code == 302, r.text
    login_url = r.headers["location"]
    assert login_url.startswith(PUBLIC + "/login?request=")
    page = await client.get(login_url)
    assert page.status_code == 200
    assert "Test &lt;Client&gt;" in page.text  # escaped
    assert "127.0.0.1:33418" in page.text
    assert page.headers["x-frame-options"] == "DENY"
    if pages is not None:
        pages.append(page.text)
    request_id = parse_qs(urlsplit(login_url).query)["request"][0]
    return request_id


async def submit(client, request_id, password, **extra):
    form = {"request": request_id, "username": GOOD.username, "password": password, "action": "allow", **extra}
    return await client.post("/mcp/login", data=form)


async def full_login(client, scopes=("mail.modify", "mail.send"), pages=None):
    client_id = await register(client)
    verifier, challenge = pkce()
    request_id = await start_login(client, client_id, challenge, pages=pages)
    r = await submit(client, request_id, GOOD.password, **{f"scope_{s}": "on" for s in scopes})
    assert r.status_code == 302, r.text
    query = parse_qs(urlsplit(r.headers["location"]).query)
    assert query["state"] == ["st4te"]
    tokens = await client.post(
        "/mcp/token",
        data={
            "grant_type": "authorization_code",
            "code": query["code"][0],
            "redirect_uri": REDIRECT,
            "client_id": client_id,
            "code_verifier": verifier,
            "resource": PUBLIC,
        },
    )
    assert tokens.status_code == 200, tokens.text
    return client_id, tokens.json(), query["code"][0], verifier


def rpc_body(response):
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        for line in response.text.splitlines():
            if line.startswith("data:"):
                return json.loads(line[5:])
    return response.json()


async def mcp(client, token, method, params=None, session=None, rid=1):
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2025-11-25",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if session:
        headers["Mcp-Session-Id"] = session
    body = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
    return await client.post("/mcp", headers=headers, json=body)


async def open_session(client, token):
    r = await mcp(
        client,
        token,
        "initialize",
        {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"},
        },
    )
    assert r.status_code == 200, r.text
    session = r.headers.get("mcp-session-id")
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
        "MCP-Protocol-Version": "2025-11-25",
    }
    if session:
        headers["Mcp-Session-Id"] = session
    await client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    return session


async def test_discovery(env):
    async with open_client() as client:
        prm = (await client.get("/.well-known/oauth-protected-resource/mcp")).json()
        assert prm["resource"] == PUBLIC
        assert prm["authorization_servers"] == [PUBLIC]
        meta = (await client.get("/.well-known/oauth-authorization-server/mcp")).json()
        assert meta["issuer"] == PUBLIC
        assert meta["authorization_endpoint"] == PUBLIC + "/authorize"
        assert meta["token_endpoint"] == PUBLIC + "/token"
        assert meta["registration_endpoint"] == PUBLIC + "/register"
        assert set(meta["scopes_supported"]) == {"mail.read", "mail.modify", "mail.delete", "mail.send"}
        assert "S256" in meta["code_challenge_methods_supported"]
        # also reachable when the proxy strips the prefix
        assert (await client.get("/.well-known/oauth-authorization-server")).status_code == 200
        assert (await client.get("/healthz")).json()["status"] == "ok"


async def test_unauthenticated_mcp_is_challenged(env):
    async with open_client() as client:
        r = await mcp(client, None, "initialize", {})
        assert r.status_code == 401
        assert "resource_metadata" in r.headers["www-authenticate"]
        assert "/.well-known/oauth-protected-resource/mcp" in r.headers["www-authenticate"]


async def test_full_flow_scopes_refresh_and_revoke(env):
    async with open_client() as client:
        client_id, tokens, code, verifier = await full_login(client, scopes=("mail.modify",))
        assert tokens["token_type"].lower() == "bearer"
        assert tokens["scope"].split() == ["mail.read", "mail.modify"]
        access, refresh = tokens["access_token"], tokens["refresh_token"]

        # codes are single use
        again = await client.post(
            "/mcp/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT,
                "client_id": client_id,
                "code_verifier": verifier,
            },
        )
        assert again.status_code == 400

        session = await open_session(client, access)
        listed = rpc_body(await mcp(client, access, "tools/list", session=session, rid=2))
        names = {t["name"] for t in listed["result"]["tools"]}
        assert {"list_folders", "move_messages", "delete_messages"} <= names
        assert "send_message" not in names  # scope not granted
        assert "get_account" not in names  # no mailcow API configured
        assert "delete_messages_permanently" not in names  # not offered by default
        delete = next(t for t in listed["result"]["tools"] if t["name"] == "delete_messages")
        assert delete["annotations"]["destructiveHint"] is False  # only moves to Trash

        called = rpc_body(
            await mcp(
                client,
                access,
                "tools/call",
                {"name": "send_message", "arguments": {"to": ["x@example.org"], "subject": "s"}},
                session=session,
                rid=3,
            )
        )
        assert called["result"]["isError"] is True
        assert "mail.send" in called["result"]["content"][0]["text"]

        # refresh rotates both tokens
        r = await client.post(
            "/mcp/token", data={"grant_type": "refresh_token", "refresh_token": refresh, "client_id": client_id}
        )
        assert r.status_code == 200, r.text
        new = r.json()
        assert new["access_token"] != access and new["refresh_token"] != refresh
        assert (await mcp(client, access, "tools/list", session=session)).status_code == 401
        old_refresh = await client.post(
            "/mcp/token", data={"grant_type": "refresh_token", "refresh_token": refresh, "client_id": client_id}
        )
        assert old_refresh.status_code == 400

        # revoking the access token revokes the whole grant
        # (mcp 2.3's revocation model requires a client_secret field even for public clients)
        r = await client.post(
            "/mcp/revoke", data={"token": new["access_token"], "client_id": client_id, "client_secret": ""}
        )
        assert r.status_code == 200
        r = await client.post(
            "/mcp/token",
            data={"grant_type": "refresh_token", "refresh_token": new["refresh_token"], "client_id": client_id},
        )
        assert r.status_code == 400


async def test_wrong_password_and_rate_limit(env):
    async with open_client() as client:
        client_id = await register(client)
        _, challenge = pkce()
        request_id = await start_login(client, client_id, challenge)
        for _ in range(3):
            r = await submit(client, request_id, "wrong")
            assert r.status_code == 401
            assert "Sign-in failed" in r.text
        r = await submit(client, request_id, GOOD.password)
        assert r.status_code == 429


async def test_login_requires_csrf_cookie(env):
    async with open_client() as client:
        client_id = await register(client)
        _, challenge = pkce()
        request_id = await start_login(client, client_id, challenge)
        client.cookies.clear()
        r = await submit(client, request_id, GOOD.password)
        assert r.status_code == 400
        assert "cookie" in r.text


async def test_deny_redirects_with_error(env):
    async with open_client() as client:
        client_id = await register(client)
        _, challenge = pkce()
        request_id = await start_login(client, client_id, challenge)
        r = await client.post("/mcp/login", data={"request": request_id, "action": "deny"})
        assert r.status_code == 302
        query = parse_qs(urlsplit(r.headers["location"]).query)
        assert query["error"] == ["access_denied"] and query["state"] == ["st4te"]


async def test_redirect_allowlist(env, monkeypatch):
    monkeypatch.setenv("MCP_REDIRECT_URI_ALLOWLIST", "https://claude.ai/api/mcp/auth_callback")
    app = http_app(load_settings("http"), store=MemoryStore())
    async with app.app.router.lifespan_context(app.app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as c:
            r = await c.post("/mcp/register", json={"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none"})
            assert r.status_code == 400
            assert re.search("not allowed", r.text)
            r = await c.post(
                "/mcp/register",
                json={
                    "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert r.status_code == 201


async def test_redirect_uri_with_user_info_is_refused(env, monkeypatch):
    evil = "http://localhost:1@attacker.example/cb"
    async with open_client() as c:  # no allowlist
        r = await c.post("/mcp/register", json={"redirect_uris": [evil], "token_endpoint_auth_method": "none"})
        assert r.status_code == 400
    monkeypatch.setenv("MCP_REDIRECT_URI_ALLOWLIST", "http://127.0.0.1:*,http://localhost:*")
    async with open_client() as c:
        r = await c.post("/mcp/register", json={"redirect_uris": [evil], "token_endpoint_auth_method": "none"})
        assert r.status_code == 400
        assert (await register(c)) is not None  # http://127.0.0.1:33418/callback still fine
    monkeypatch.setenv("MCP_REDIRECT_URI_ALLOWLIST", "http://user@localhost:*")
    with pytest.raises(ValueError, match="user info"):
        load_settings("http")


async def test_clients_are_rechecked_when_the_allowlist_tightens(env, monkeypatch):
    store = PersistentStore()
    async with open_client(store) as c:
        client_id = await register(c)  # registered while any redirect URI was allowed
    monkeypatch.setenv("MCP_REDIRECT_URI_ALLOWLIST", "https://claude.ai/api/mcp/auth_callback")
    async with open_client(store) as c:
        verifier, challenge = pkce()
        r = await c.get(
            "/mcp/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": REDIRECT,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "s",
            },
        )
        assert r.status_code == 400  # unknown client, and no redirect to its URI
        assert "location" not in r.headers


async def test_store_holds_no_tokens_or_passwords(env):
    store = MemoryStore()
    async with open_client(store) as c:
        _, tokens, _, _ = await full_login(c)
    dump = repr(store._data)
    assert GOOD.password not in dump
    assert tokens["access_token"] not in dump
    assert tokens["refresh_token"] not in dump


class PersistentStore(MemoryStore):
    async def close(self) -> None:
        pass


def tool_names(response):
    return {t["name"] for t in rpc_body(response)["result"]["tools"]}


async def test_delete_permission_is_opt_in(env, monkeypatch):
    # Not offered by default: even a user who ticks it does not get it.
    async with open_client() as client:
        pages = []
        _, tokens, _, _ = await full_login(client, scopes=("mail.modify", "mail.delete"), pages=pages)
        assert "scope_mail.delete" not in pages[0]
        assert tokens["scope"].split() == ["mail.read", "mail.modify"]

    monkeypatch.setenv("MCP_PERMISSIONS", "read,modify,delete,send")
    store = PersistentStore()  # like Redis, keeps tokens across the restart below
    async with open_client(store) as client:
        # Offered, but unticked on the sign-in page; the defaults the user leaves alone do not include it.
        pages = []
        _, tokens, _, _ = await full_login(client, pages=pages)
        assert re.search(r'name="scope_mail\.delete">', pages[0])
        assert re.search(r'name="scope_mail\.modify" checked>', pages[0])
        assert "mail.delete" not in tokens["scope"].split()

        _, tokens, _, _ = await full_login(client, scopes=("mail.modify", "mail.delete"))
        assert tokens["scope"].split() == ["mail.read", "mail.modify", "mail.delete"]
        access = tokens["access_token"]
        session = await open_session(client, access)
        assert "delete_messages_permanently" in tool_names(
            await mcp(client, access, "tools/list", session=session, rid=2)
        )

    # Narrowing MCP_PERMISSIONS applies to tokens issued before.
    monkeypatch.setenv("MCP_PERMISSIONS", "read,modify")
    async with open_client(store) as client:
        session = await open_session(client, access)
        names = tool_names(await mcp(client, access, "tools/list", session=session, rid=2))
        assert "move_messages" in names and "delete_messages_permanently" not in names
        called = rpc_body(
            await mcp(
                client,
                access,
                "tools/call",
                {"name": "delete_messages_permanently", "arguments": {"folder": "INBOX", "uids": [1]}},
                session=session,
                rid=3,
            )
        )
        assert called["result"]["isError"] is True
        assert "not available" in called["result"]["content"][0]["text"]
