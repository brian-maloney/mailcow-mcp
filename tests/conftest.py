import pytest

from mailcow_mcp.imap import AuthenticationFailed, ImapPool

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
