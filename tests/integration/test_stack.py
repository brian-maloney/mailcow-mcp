"""End to end through nginx, with the MCP SDK's own OAuth client.

The browser step (the user signing in on the login page) is played by an
HTTP client that fills in the form.
"""

import os
import re
from urllib.parse import parse_qs, urlsplit

import httpx
import httpx2
import pytest
from mcp import Client
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientInformationFull, OAuthClientMetadata, OAuthToken

BASE = os.environ.get("MAILCOW_MCP_STACK", "")
if not BASE:
    pytest.skip(
        "set MAILCOW_MCP_STACK=http://localhost:18080 and start docker-compose.stack.yml", allow_module_level=True
    )

USER, PASSWORD = "bob@example.com", "bob-app-password"


class MemoryTokens:
    def __init__(self) -> None:
        self.tokens: OAuthToken | None = None
        self.client: OAuthClientInformationFull | None = None

    async def get_tokens(self) -> OAuthToken | None:
        return self.tokens

    async def set_tokens(self, tokens: OAuthToken) -> None:
        self.tokens = tokens

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        return self.client

    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
        self.client = client_info


class Browser:
    """Signs in on the login page like a user would, unticking 'send'."""

    def __init__(self, password: str) -> None:
        self.password = password
        self.result: AuthorizationCodeResult | None = None
        self.login_page = ""

    async def redirect(self, url: str) -> None:
        async with httpx.AsyncClient(follow_redirects=False) as web:
            r = await web.get(url)
            assert r.status_code == 302, r.text
            page = await web.get(r.headers["location"])
            self.login_page = page.text
            request_id = re.search(r'name="request" value="([^"]+)"', page.text).group(1)
            r = await web.post(
                BASE + "/mcp/login",
                data={
                    "request": request_id,
                    "username": USER,
                    "password": self.password,
                    "action": "allow",
                    "scope_mail.modify": "on",
                },
            )
            assert r.status_code == 302, r.text
            query = parse_qs(urlsplit(r.headers["location"]).query)
            self.result = AuthorizationCodeResult(code=query["code"][0], state=query["state"][0])

    async def callback(self) -> AuthorizationCodeResult:
        assert self.result is not None
        return self.result


async def test_sdk_client_oauth_through_nginx():
    browser = Browser(PASSWORD)
    storage = MemoryTokens()
    auth = OAuthClientProvider(
        server_url=BASE + "/mcp",
        client_metadata=OAuthClientMetadata(
            client_name="SDK stack test",
            redirect_uris=["http://127.0.0.1:47111/callback"],
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method="none",
        ),
        storage=storage,
        redirect_handler=browser.redirect,
        callback_handler=browser.callback,
    )
    async with httpx2.AsyncClient(auth=auth, timeout=30) as http:
        async with Client(streamable_http_client(BASE + "/mcp", http_client=http)) as client:
            names = {t.name for t in (await client.list_tools()).tools}
            assert "save_draft" in names and "list_folders" in names
            assert "send_message" not in names  # the user unticked sending

            folders = await client.call_tool("list_folders", {})
            assert not folders.is_error
            assert {f["name"] for f in folders.structured_content["folders"]} >= {"INBOX", "Drafts", "Sent"}

            draft = await client.call_tool(
                "save_draft",
                {"to": ["ann@example.org"], "subject": "Stack test Grüße", "body": "Written through nginx"},
            )
            assert not draft.is_error, draft.content
            found = await client.call_tool("search_messages", {"folder": "Drafts", "subject": "Grüße"})
            assert found.structured_content["total"] >= 1

    assert "SDK stack test" in browser.login_page
    assert storage.tokens is not None and set(storage.tokens.scope.split()) == {"mail.read", "mail.modify"}
