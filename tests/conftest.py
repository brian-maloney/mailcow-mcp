import httpx
import pytest
from mcp import Client

from mailcow_mcp.config import load_settings
from mailcow_mcp.imap import AuthenticationFailed, ImapPool
from mailcow_mcp.server import build

from .fakes import FakeMailbox, FakeSmtp
from .test_api_tools import ME, FakeMailcow
from .test_oauth_http import GOOD, PUBLIC


@pytest.fixture
def env(monkeypatch):
    """HTTP mode with a fake Dovecot that accepts only GOOD."""
    monkeypatch.setenv("MCP_PUBLIC_URL", PUBLIC)
    monkeypatch.setenv("MCP_SECRET", "t" * 40)
    monkeypatch.setenv("MCP_LOGIN_RATE_LIMIT", "3")

    async def verify(self, creds, client_ip=None):
        if creds != GOOD:
            raise AuthenticationFailed("rejected")

    monkeypatch.setattr(ImapPool, "verify", verify)


# The mail tools on an in-memory mailbox (tests/fakes.py)


@pytest.fixture
def box():
    return FakeMailbox()


@pytest.fixture
def smtp():
    return FakeSmtp()


@pytest.fixture
def make_client(monkeypatch, box, smtp):
    def make(api: bool = True) -> Client:
        monkeypatch.setenv("MCP_IMAP_HOST", "imap.invalid")
        monkeypatch.setenv("MAILCOW_USERNAME", ME)
        monkeypatch.setenv("MAILCOW_PASSWORD", "pw")
        if api:
            monkeypatch.setenv("MAILCOW_API_URL", "https://mail.example.com")
            monkeypatch.setenv("MAILCOW_API_KEY_READ_ONLY", "RO-KEY")
        server, rt = build(load_settings("stdio"))
        rt.imap, rt.smtp = box, smtp
        if api:
            rt.api._client = httpx.AsyncClient(
                transport=httpx.MockTransport(FakeMailcow().handler), base_url="https://mail.example.com/api/v1/"
            )
        return Client(server)

    return make
