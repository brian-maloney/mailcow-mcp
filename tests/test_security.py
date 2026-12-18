"""Regression tests for the findings of the security review (FINDINGS.md, December 2026)."""

import asyncio
import json
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from mailcow_mcp import imap as imap_module
from mailcow_mcp.config import ConfigError, Endpoint, load_settings
from mailcow_mcp.crypto import Credentials
from mailcow_mcp.imap import AuthenticationFailed, ImapConnection, ImapPool, MailError, Unavailable, flag_arg
from mailcow_mcp.oauth import CLIENT_PENDING_TTL, CLIENT_TTL, _hash, ip_bucket
from mailcow_mcp.store import MemoryStore

from .test_oauth_http import (
    GOOD,
    REDIRECT,
    PersistentStore,
    full_login,
    mcp,
    open_client,
    open_session,
    pkce,
    register,
    rpc_body,
    start_login,
    submit,
    tool_names,
)

REFRESH = {"grant_type": "refresh_token"}


async def refresh(client, client_id, token):
    return await client.post("/mcp/token", data={**REFRESH, "refresh_token": token, "client_id": client_id})


async def works(client, access) -> bool:
    """Whether the access token is still accepted."""
    init = {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}
    r = await mcp(client, access, "initialize", init)
    assert r.status_code in (200, 401), r.text
    return r.status_code == 200


# --- 1. revocation: a deleted app password must cut off active clients --------------------


class FakeConnection:
    logins: list[Credentials] = []

    def __init__(self, *_args, **_kwargs):
        self.conn = object()
        self.last_used = self.logged_in_at = 0.0

    def login(self, creds, client_ip=None):
        if creds.password == "deleted":
            raise AuthenticationFailed("rejected")
        FakeConnection.logins.append(creds)
        self.last_used = self.logged_in_at = time.monotonic()

    def alive(self):
        return True

    def close(self):
        self.conn = None


async def test_pooled_session_logs_in_again_after_max_age(monkeypatch):
    FakeConnection.logins = []
    pool = ImapPool(Endpoint("imap.invalid", 143, "starttls"), False)
    monkeypatch.setattr(pool, "new_connection", FakeConnection)
    creds = Credentials("alice@example.com", "app-password")
    first = await pool.run(creds, lambda c: c)
    assert await pool.run(creds, lambda c: c) is first  # reused while young
    assert len(FakeConnection.logins) == 1

    first.logged_in_at -= imap_module.MAX_SESSION_AGE + 1
    first.last_used = time.monotonic()  # in constant use: idleness alone would never close it
    second = await pool.run(creds, lambda c: c)
    assert second is not first and first.conn is None
    assert len(FakeConnection.logins) == 2
    await pool.close()


async def test_pooled_session_stops_working_when_the_password_is_deleted(monkeypatch):
    """As in the finding: the session was opened while the password worked; it must not
    outlive the next re-login once Dovecot refuses that password."""
    pool = ImapPool(Endpoint("imap.invalid", 143, "starttls"), False)
    monkeypatch.setattr(pool, "new_connection", FakeConnection)
    stale = Credentials("alice@example.com", "deleted")
    conn = FakeConnection()
    conn.logged_in_at = conn.last_used = time.monotonic()
    pool._slots[stale.fingerprint] = imap_module._Slot(conn=conn)
    assert await pool.run(stale, lambda c: "still in") == "still in"
    conn.logged_in_at -= imap_module.MAX_SESSION_AGE + 1
    with pytest.raises(AuthenticationFailed):
        await pool.run(stale, lambda c: "still in")
    await pool.close()


@pytest.fixture
def password(env, monkeypatch):
    """Lets a test delete the app password, or take the mail server down, after sign-in."""
    state = {"deleted": False, "down": False}

    async def verify(self, creds, client_ip=None):
        if state["down"]:
            raise Unavailable("down")
        if creds != GOOD or state["deleted"]:
            raise AuthenticationFailed("rejected")

    monkeypatch.setattr(ImapPool, "verify", verify)
    return state


async def test_refresh_checks_the_password_again(password):
    async with open_client() as client:
        client_id, tokens, _, _ = await full_login(client)
        password["deleted"] = True
        r = await refresh(client, client_id, tokens["refresh_token"])
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
        assert not await works(client, tokens["access_token"])  # the whole grant is revoked


async def test_refresh_while_the_mail_server_is_down_can_be_retried(password):
    async with open_client() as client:
        client_id, tokens, _, _ = await full_login(client)
        password["down"] = True
        r = await refresh(client, client_id, tokens["refresh_token"])
        assert r.status_code == 503
        password["down"] = False
        r = await refresh(client, client_id, tokens["refresh_token"])
        assert r.status_code == 200, r.text


async def test_api_tools_check_the_login_too(password, monkeypatch):
    """get_account uses only the mailcow API; it must stop working with the app password."""
    monkeypatch.setenv("MAILCOW_API_URL", "https://mail.example.com")
    monkeypatch.setenv("MAILCOW_API_KEY_READ_ONLY", "RO")
    calls = []

    async def run(self, creds, fn, client_ip=None):
        calls.append(creds)
        raise AuthenticationFailed("rejected")

    monkeypatch.setattr(ImapPool, "run", run)
    async with open_client() as client:
        _, tokens, _, _ = await full_login(client)
        access = tokens["access_token"]
        session = await open_session(client, access)
        called = rpc_body(
            await mcp(client, access, "tools/call", {"name": "get_account", "arguments": {}}, session=session, rid=2)
        )
        assert called["result"]["isError"] is True
        assert "no longer accepts this login" in called["result"]["content"][0]["text"]
        assert calls == [GOOD]
        assert (await mcp(client, access, "tools/list", session=session, rid=3)).status_code == 401


# --- 2. client registration is bounded --------------------------------------------------


def client_body(**extra):
    return {"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none", **extra}


async def test_registration_rejects_oversized_metadata(env):
    async with open_client() as client:
        r = await client.post("/mcp/register", json=client_body(client_name="x" * 101))
        assert r.status_code == 400 and r.json()["error"] == "invalid_client_metadata"
        r = await client.post("/mcp/register", json=client_body(client_name="Claude‮gnp.exe"))
        assert r.status_code == 400  # bidi controls could disguise the name
        uris = [f"http://127.0.0.1:{4000 + i}/cb" for i in range(11)]
        r = await client.post("/mcp/register", json={**client_body(), "redirect_uris": uris})
        assert r.status_code == 400
        r = await client.post("/mcp/register", json=client_body(client_name="x" * 4 * 1024 * 1024))
        assert r.status_code == 413
        # without Content-Length (chunked), the body is still bounded
        chunks = [json.dumps(client_body(client_uri="https://e.example/" + "a" * 20000)).encode()]

        async def stream():
            for chunk in chunks:
                yield chunk

        r = await client.post("/mcp/register", content=stream(), headers={"Content-Type": "application/json"})
        assert r.status_code == 413
        r = await client.post("/mcp/register", json=client_body(client_name="Claude", client_uri="https://claude.ai"))
        assert r.status_code == 201, r.text


async def test_registration_is_rate_limited_per_address_and_overall(env, monkeypatch):
    monkeypatch.setenv("MCP_REGISTRATION_RATE_LIMIT", "3")
    monkeypatch.setenv("MCP_TRUSTED_PROXIES", "10.0.0.5/32")
    async with open_client() as client:
        for _ in range(3):
            assert (await client.post("/mcp/register", json=client_body())).status_code == 201
        r = await client.post("/mcp/register", json=client_body())
        assert r.status_code == 429 and r.headers["retry-after"] == "3600"
        # another address in the same IPv6 /64 shares the limit
        for i in range(3):
            r = await client.post("/mcp/register", json=client_body(), headers={"X-Real-IP": f"2001:db8:1:2::{i + 1}"})
            assert r.status_code == 201
        r = await client.post("/mcp/register", json=client_body(), headers={"X-Real-IP": "2001:db8:1:2:ffff::9"})
        assert r.status_code == 429
        # the server-wide ceiling is ten times the per-address limit
        accepted = 0
        for i in range(40):
            r = await client.post("/mcp/register", json=client_body(), headers={"X-Real-IP": f"198.51.100.{i}"})
            accepted += r.status_code == 201
        assert accepted == 30 - 6


async def test_unused_registrations_expire_soon(env):
    store = MemoryStore()
    async with open_client(store) as client:
        client_id = await register(client)
        key = f"client:{_hash(client_id)}"
        expires = store._data[key][0] - time.monotonic()
        assert CLIENT_PENDING_TTL - 60 < expires <= CLIENT_PENDING_TTL
        _, tokens, _, _ = await full_login(client)  # a sign-in extends the registration it used
        used = next(k for k in store._data if k.startswith("client:") and k != key)
        assert store._data[used][0] - time.monotonic() > CLIENT_TTL - 60


# --- 3. sign-in throttling ---------------------------------------------------------------


async def login_attempt(client, username, password, ip):
    client_id = await register(client)
    _, challenge = pkce()
    request_id = await start_login(client, client_id, challenge)
    form = {"request": request_id, "username": username, "password": password, "action": "allow"}
    return await client.post("/mcp/login", data=form, headers={"X-Real-IP": ip})


async def test_own_logins_do_not_reset_the_address_limit(env, monkeypatch):
    monkeypatch.setenv("MCP_TRUSTED_PROXIES", "10.0.0.5/32")
    monkeypatch.setenv("MCP_REGISTRATION_RATE_LIMIT", "100")
    async with open_client() as client:
        statuses = []
        for i in range(6):
            statuses.append((await login_attempt(client, f"victim{i}@example.com", "guess", "203.0.113.7")).status_code)
            assert (await login_attempt(client, GOOD.username, GOOD.password, "203.0.113.7")).status_code in (302, 429)
        assert statuses[:3] == [401, 401, 401]
        assert statuses[3:] == [429, 429, 429]


async def test_one_address_cannot_lock_a_mailbox_out(env, monkeypatch):
    monkeypatch.setenv("MCP_TRUSTED_PROXIES", "10.0.0.5/32")
    async with open_client() as client:
        for _ in range(3):
            assert (await login_attempt(client, GOOD.username, "wrong", "203.0.113.66")).status_code == 401
        assert (await login_attempt(client, GOOD.username, "wrong", "203.0.113.66")).status_code == 429
        # the owner, elsewhere, still gets in
        assert (await login_attempt(client, GOOD.username, GOOD.password, "192.0.2.10")).status_code == 302


async def test_many_addresses_hit_the_mailbox_ceiling(env, monkeypatch):
    monkeypatch.setenv("MCP_TRUSTED_PROXIES", "10.0.0.5/32")
    monkeypatch.setenv("MCP_REGISTRATION_RATE_LIMIT", "100")
    async with open_client() as client:
        for i in range(15):  # limit 3 per address, 5 x 3 per mailbox
            assert (await login_attempt(client, GOOD.username, "wrong", f"203.0.113.{i // 3}")).status_code == 401
        assert (await login_attempt(client, GOOD.username, GOOD.password, "192.0.2.10")).status_code == 429


async def test_refused_and_failed_server_attempts_do_not_count(password, monkeypatch):
    monkeypatch.setenv("MCP_TRUSTED_PROXIES", "10.0.0.5/32")
    monkeypatch.setenv("MCP_REGISTRATION_RATE_LIMIT", "100")
    async with open_client() as client:
        password["down"] = True
        for _ in range(5):
            assert (await login_attempt(client, GOOD.username, GOOD.password, "203.0.113.9")).status_code == 503
        password["down"] = False
        for _ in range(5):
            assert (await login_attempt(client, GOOD.username, GOOD.password, "203.0.113.9")).status_code == 302


def test_ip_bucket():
    assert ip_bucket("203.0.113.7") == "203.0.113.7"
    assert ip_bucket("2001:db8:1:2:3:4:5:6") == ip_bucket("2001:db8:1:2::1") == "2001:db8:1:2::/64"
    assert ip_bucket("2001:db8:1:3::1") != ip_bucket("2001:db8:1:2::1")
    assert ip_bucket("::ffff:203.0.113.7") == "203.0.113.7"
    assert ip_bucket("") == ""


async def test_usernames_with_line_breaks_are_refused(env, caplog):
    async with open_client() as client:
        client_id = await register(client)
        _, challenge = pkce()
        request_id = await start_login(client, client_id, challenge)
        for name in ("alice@example.com\nINFO forged", "alice@exa mple.com", "alice", "a@b@c", "x" * 250 + "@e.com"):
            form = {"request": request_id, "username": name, "password": "pw", "action": "allow"}
            r = await client.post("/mcp/login", data=form)
            assert r.status_code == 200 and "Enter your full email address" in r.text
    assert "forged" not in caplog.text


# --- 4. the admin tools need a scope the consent page names --------------------------------


@pytest.fixture
def admin_env(env, monkeypatch):
    monkeypatch.setenv("MAILCOW_API_URL", "https://mail.example.com")
    monkeypatch.setenv("MAILCOW_API_KEY_READ_ONLY", "RO")
    monkeypatch.setenv("MAILCOW_API_KEY", "RW")
    monkeypatch.setenv("MCP_ADMIN_USERS", GOOD.username)


async def test_admin_tools_need_the_admin_scope(admin_env):
    async with open_client() as client:
        pages = []
        _, tokens, _, _ = await full_login(client, scopes=(), pages=pages)
        page = pages[0]
        assert 'name="scope_mailcow.admin">' in page  # offered, unticked
        assert "every mailbox&#x27;s quarantine" in page
        assert "release messages from quarantine (including ones flagged as malware)" in page
        assert "account details and quarantine" in page
        assert tokens["scope"].split() == ["mail.read"]
        access = tokens["access_token"]
        names = tool_names(await mcp(client, access, "tools/list", session=await open_session(client, access), rid=2))
        assert "get_account" in names and not any(n.startswith("admin_") for n in names)

        _, tokens, _, _ = await full_login(client, scopes=("mailcow.admin",))
        assert tokens["scope"].split() == ["mail.read", "mailcow.admin"]
        access = tokens["access_token"]
        names = tool_names(await mcp(client, access, "tools/list", session=await open_session(client, access), rid=2))
        assert "admin_logs" in names


async def test_admin_scope_is_not_granted_to_other_mailboxes(admin_env, monkeypatch):
    monkeypatch.setenv("MCP_ADMIN_USERS", "bob@example.com")
    async with open_client() as client:
        _, tokens, _, _ = await full_login(client, scopes=("mail.modify", "mailcow.admin"))
        assert tokens["scope"].split() == ["mail.read", "mail.modify"]


async def test_admin_scope_is_not_offered_without_admins(env):
    async with open_client() as client:
        pages = []
        _, tokens, _, _ = await full_login(client, scopes=("mailcow.admin",), pages=pages)
        assert "mailcow.admin" not in pages[0]
        assert "mailcow.admin" not in tokens["scope"]
        assert "quarantine" not in pages[0]  # no API: the labels do not mention it


# --- 6. phishing surface ---------------------------------------------------------------------


async def test_plain_http_redirects_only_to_loopback(env, monkeypatch):
    async with open_client() as client:
        for uri in ("http://attacker.example/cb", "http://10.0.0.1/cb", "http://localhost.attacker.example/cb"):
            r = await client.post("/mcp/register", json=client_body(redirect_uris=[uri]))
            assert r.status_code == 400, uri
        for uri in ("http://localhost:1234/cb", "http://127.0.0.1/cb", "http://[::1]:8080/cb", "cursor://cb"):
            r = await client.post("/mcp/register", json=client_body(redirect_uris=[uri]))
            assert r.status_code == 201, uri
    monkeypatch.setenv("MCP_REDIRECT_URI_ALLOWLIST", "http://intranet.example/cb")
    with pytest.raises(ConfigError, match="only allowed for localhost"):
        load_settings("http")


async def test_consent_page_quotes_the_client_name(env):
    async with open_client() as client:
        pages = []
        await full_login(client, pages=pages)
        page = pages[0]
        assert "<q>Test &lt;Client&gt;</q>" in page and "not verified" in page
        assert 'autocomplete="off"' in page and "current-password" not in page


# --- 7. codes and refresh tokens are redeemed once, and reuse revokes the grant --------------


async def test_reused_code_revokes_the_tokens_it_produced(env):
    async with open_client() as client:
        client_id, tokens, code, verifier = await full_login(client)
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
        assert not await works(client, tokens["access_token"])
        assert (await refresh(client, client_id, tokens["refresh_token"])).status_code == 400


async def test_reused_refresh_token_revokes_the_grant(env):
    async with open_client() as client:
        client_id, tokens, _, _ = await full_login(client)
        rotated = await refresh(client, client_id, tokens["refresh_token"])
        assert rotated.status_code == 200
        # the old refresh token shows up again: someone else has it
        assert (await refresh(client, client_id, tokens["refresh_token"])).status_code == 400
        new = rotated.json()
        assert not await works(client, new["access_token"])
        assert (await refresh(client, client_id, new["refresh_token"])).status_code == 400


class SlowStore(PersistentStore):
    """Yields to other tasks on every call, as a networked Redis does."""

    def __getattribute__(self, name):
        attr = super().__getattribute__(name)
        if name in ("get", "put", "take", "delete", "incr", "decr", "add_member", "members"):

            async def slow(*args, **kwargs):
                await asyncio.sleep(0)
                result = await attr(*args, **kwargs)
                await asyncio.sleep(0)
                return result

            return slow
        return attr


async def test_concurrent_refreshes_cannot_both_win(env):
    async with open_client(SlowStore()) as client:
        client_id, tokens, _, _ = await full_login(client)
        results = await asyncio.gather(*(refresh(client, client_id, tokens["refresh_token"]) for _ in range(2)))
        statuses = sorted(r.status_code for r in results)
        assert statuses != [200, 200]
        # whatever was issued is revoked: one of the two parties was not supposed to have the token
        for r in results:
            if r.status_code == 200:
                assert not await works(client, r.json()["access_token"])


async def test_concurrent_code_redemption_cannot_both_win(env):
    async with open_client(SlowStore()) as client:
        client_id = await register(client)
        verifier, challenge = pkce()
        request_id = await start_login(client, client_id, challenge)
        r = await submit(client, request_id, GOOD.password)
        code = parse_qs(urlsplit(r.headers["location"]).query)["code"][0]
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "client_id": client_id,
            "code_verifier": verifier,
        }
        results = await asyncio.gather(*(client.post("/mcp/token", data=data) for _ in range(2)))
        assert sorted(r.status_code for r in results) != [200, 200]


# --- 8. no line breaks reach the IMAP server ----------------------------------------------------


def test_keyword_with_trailing_newline_is_refused():
    for bad in ("x\n", "x\r\n", "$x\n", "x\0"):
        with pytest.raises(MailError):
            flag_arg(bad)
    assert flag_arg("$Label1") == "$Label1"


def test_command_arguments_with_line_breaks_are_refused():
    conn = ImapConnection(Endpoint("imap.invalid", 143, "starttls"), False)
    conn.conn = SimpleNamespace(literal=None)  # type: ignore[assignment]
    sent = []

    def fn(*args):
        sent.append(args)
        return "OK", [b""]

    for arg in ("(a\n)", b"x\r\nA1 DELETE INBOX", "a\0"):
        with pytest.raises(MailError, match="not allowed"):
            conn._cmd("STORE", fn, "1", arg)
    assert sent == []
    assert conn._cmd("STORE", fn, "1", "+FLAGS.SILENT", "(\\Seen)") == [b""]


async def test_store_take_and_decr():
    store = MemoryStore()
    await store.put("k", {"a": 1}, 60)
    assert await store.take("k") == {"a": 1}
    assert await store.take("k") is None
    assert await store.incr("c", 60) == 1
    await store.decr("c")
    assert await store.incr("c", 60) == 1
    await store.decr("missing")
    assert await store.incr("missing", 60) == 1  # did not go negative
