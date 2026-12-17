"""mailcow API tools against a mock API: scoping to the signed-in mailbox, keys, admin gating."""

import json

import httpx
import pytest
from mcp import Client

from mailcow_mcp.config import load_settings
from mailcow_mcp.server import build

ME = "alice@example.com"


class FakeMailcow:
    def __init__(self) -> None:
        self.posts: list[tuple[str, object, str]] = []
        self.gets: list[tuple[str, str]] = []
        self.spam_aliases = [
            {
                "address": "old.one@example.com",
                "goto": ME,
                "description": "shop",
                "validity": 1800000000,
                "permanent": 0,
            }
        ]

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api/v1/")
        key = request.headers.get("x-api-key", "")
        if request.method == "POST":
            body = json.loads(request.content)
            self.posts.append((path, body, key))
            if path == "add/time_limited_alias":
                self.spam_aliases.append(
                    {
                        "address": "new.alias@example.com",
                        "goto": body["username"],
                        "description": body["description"],
                        "validity": 1900000000,
                        "permanent": 0,
                    }
                )
            return httpx.Response(200, json=[{"type": "success", "msg": "ok"}])
        self.gets.append((path, key))
        data: object = {
            f"get/mailbox/{ME}": {
                "username": ME,
                "name": "Alice",
                "domain": "example.com",
                "quota": 1000,
                "quota_used": 10,
                "messages": 3,
                "active": 1,
                "attributes": {"imap_access": "1", "smtp_access": "1", "sogo_access": "0"},
                "last_imap_login": 1797000000,
            },
            "get/alias/all": [
                {"address": "info@example.com", "goto": f"{ME},bob@example.com", "active": 1},
                {"address": "sales@example.com", "goto": "bob@example.com", "active": 1},
            ],
            "get/quarantine/all": [
                {
                    "id": 1,
                    "rcpt": ME,
                    "sender": "spam@bad.example",
                    "subject": "Win",
                    "score": 15.2,
                    "action": "reject",
                    "virus_flag": 0,
                    "created": 1797000000,
                },
                {
                    "id": 2,
                    "rcpt": "bob@example.com",
                    "sender": "x@y.example",
                    "subject": "Bob's",
                    "score": 9.0,
                    "action": "add header",
                    "virus_flag": 1,
                    "created": 1797000001,
                },
            ],
            f"get/time_limited_aliases/{ME}": self.spam_aliases,
            "get/domain/all": [{"domain_name": "example.com", "active": 1, "mboxes_in_domain": 2}],
            "get/status/containers": {"x": {"container": "postfix-mailcow", "state": "running", "image": "p"}},
            "get/status/version": {"version": "2026-12"},
            "get/status/vmail": {"used": "1G"},
            "get/logs/postfix/50": [{"message": "status=bounced to bob"}, {"message": "status=sent"}],
        }.get(path)
        if data is None:
            return httpx.Response(404)
        return httpx.Response(200, json=data)


@pytest.fixture
def fake():
    return FakeMailcow()


def make_server(monkeypatch, fake, *, rw=True, admins=""):
    monkeypatch.setenv("MCP_IMAP_HOST", "imap.invalid")
    monkeypatch.setenv("MAILCOW_USERNAME", ME)
    monkeypatch.setenv("MAILCOW_PASSWORD", "pw")
    monkeypatch.setenv("MAILCOW_API_URL", "https://mail.example.com")
    monkeypatch.setenv("MAILCOW_API_KEY_READ_ONLY", "RO-KEY")
    if rw:
        monkeypatch.setenv("MAILCOW_API_KEY", "RW-KEY")
    if admins:
        monkeypatch.setenv("MCP_ADMIN_USERS", admins)
    server, rt = build(load_settings("stdio"))
    assert rt.api is not None
    rt.api._client = httpx.AsyncClient(
        transport=httpx.MockTransport(fake.handler), base_url="https://mail.example.com/api/v1/"
    )
    return server


async def call(client, tool, /, **args):
    result = await client.call_tool(tool, args)
    if result.is_error:
        return result.content[0].text
    return result.structured_content


async def test_account_is_scoped_to_me(monkeypatch, fake):
    async with Client(make_server(monkeypatch, fake)) as client:
        account = await call(client, "get_account")
        assert account["username"] == ME
        assert account["aliases"] == [{"address": "info@example.com", "active": 1}]
        assert account["access"] == {"imap": True, "smtp": True, "sogo": False}
        assert account["last_logins"]["imap"].startswith("2026-")
        quarantine = await call(client, "list_quarantine")
        assert [q["id"] for q in quarantine["items"]] == [1]
    assert all(key == "RO-KEY" for _, key in fake.gets)


async def test_release_only_own_quarantine(monkeypatch, fake):
    async with Client(make_server(monkeypatch, fake)) as client:
        assert "no quarantined message" in await call(client, "release_quarantine", id=2)
        assert fake.posts == []
        result = await call(client, "release_quarantine", id=1)
        assert result["released"] is True
    assert fake.posts == [("edit/qitem", {"items": ["1"], "attr": {"action": "release"}}, "RW-KEY")]


async def test_spam_aliases(monkeypatch, fake):
    async with Client(make_server(monkeypatch, fake)) as client:
        created = await call(client, "create_spam_alias", validity_hours=48, description="newsletter")
        assert created["address"] == "new.alias@example.com"
        path, body, _ = fake.posts[-1]
        assert path == "add/time_limited_alias"
        assert body == {
            "username": ME,
            "validity": 48,
            "description": "newsletter",
            "domain": "example.com",
            "permanent": False,
        }
        assert "not one of this mailbox" in await call(client, "delete_spam_alias", address="someone@example.com")
        assert (await call(client, "delete_spam_alias", address="Old.One@example.com"))["deleted"] is True
        assert fake.posts[-1][:2] == ("delete/time_limited_alias", ["old.one@example.com"])


async def test_read_only_key_hides_write_tools(monkeypatch, fake):
    async with Client(make_server(monkeypatch, fake, rw=False)) as client:
        names = {t.name for t in (await client.list_tools()).tools}
        assert {"get_account", "list_quarantine", "list_spam_aliases"} <= names
        assert not names & {"release_quarantine", "create_spam_alias", "delete_spam_alias"}
        assert "not available" in await call(client, "release_quarantine", id=1)
        assert not any(n.startswith("admin_") for n in names)


async def test_admin_tools_only_for_admins(monkeypatch, fake):
    async with Client(make_server(monkeypatch, fake, admins="bob@example.com")) as client:
        names = {t.name for t in (await client.list_tools()).tools}
        assert not any(n.startswith("admin_") for n in names)
        assert "not available" in await call(client, "admin_list_domains")


async def test_admin_tools(monkeypatch, fake):
    async with Client(make_server(monkeypatch, fake, admins=f"BOB@example.com,{ME.upper()}")) as client:
        status = await call(client, "admin_status")
        assert status["version"] == "2026-12"
        assert status["containers"] == [{"container": "postfix-mailcow", "state": "running", "image": "p"}]
        domains = await call(client, "admin_list_domains")
        assert domains["domains"][0]["domain_name"] == "example.com"
        logs = await call(client, "admin_logs", service="postfix", count=50, query="bounced")
        assert logs["entries"] == [{"message": "status=bounced to bob"}]
        q = await call(client, "admin_quarantine")
        assert q["total"] == 2
        assert "Input should be" in await call(client, "admin_logs", service="../../etc")
    assert fake.posts == []  # admin tools never write
