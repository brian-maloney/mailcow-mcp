"""Shared services for tools, and the rules for who may call which tool."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, TypeVar

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver.exceptions import ToolError

from .config import Settings
from .crypto import Credentials
from .imap import AuthenticationFailed, ImapConnection, ImapPool, MailError, Unavailable
from .mailcow_api import MailcowApi
from .oauth import ALL_SCOPES, SCOPE_READ, MailcowAccessToken, MailcowOAuthProvider
from .smtp import Submitter

log = logging.getLogger(__name__)

T = TypeVar("T")


@dataclass(frozen=True)
class User:
    creds: Credentials
    scopes: frozenset[str]
    grant: str | None = None

    @property
    def username(self) -> str:
        return self.creds.username.lower()


@dataclass(frozen=True)
class Requirement:
    """What a tool needs: an OAuth scope, and optionally the mailcow API or admin rights."""

    scope: str = SCOPE_READ
    api: bool = False
    api_write: bool = False
    admin: bool = False
    writes: bool = False


@dataclass
class Runtime:
    settings: Settings
    imap: ImapPool
    smtp: Submitter
    api: MailcowApi | None = None
    provider: MailcowOAuthProvider | None = None
    requirements: dict[str, Requirement] = field(default_factory=dict)

    # --- identity -------------------------------------------------------------

    def current_user(self) -> User | None:
        token = get_access_token()
        if isinstance(token, MailcowAccessToken):
            try:
                creds = token.credentials
            except AuthenticationFailed:
                return None
            return User(creds, frozenset(token.scopes), token.grant)
        if self.settings.transport == "stdio":
            scopes = {s for s in ALL_SCOPES}
            if self.settings.read_only:
                scopes = {SCOPE_READ}
            elif not self.settings.allow_send:
                scopes.discard("mail.send")
            return User(Credentials(self.settings.username, self.settings.password), frozenset(scopes))
        return None

    def user(self) -> User:
        user = self.current_user()
        if user is None:
            raise ToolError("not signed in")
        return user

    def allowed(self, name: str, user: User | None) -> bool:
        req = self.requirements.get(name)
        if req is None:
            return True
        if user is None or req.scope not in user.scopes:
            return False
        if req.writes and self.settings.read_only:
            return False
        if req.api and self.api is None:
            return False
        if req.api_write and not self.settings.api_writable:
            return False
        return not (req.admin and not self.settings.is_admin(user.username))

    def check(self, name: str) -> None:
        user = self.current_user()
        if user is None:
            raise ToolError("not signed in")
        if not self.allowed(name, user):
            req = self.requirements.get(name, Requirement())
            if req.scope not in user.scopes:
                raise ToolError(
                    f"this app was not given the {req.scope!r} permission; reconnect it and allow that permission"
                )
            raise ToolError(f"{name} is not available for this mailbox on this server")

    # --- services with error mapping --------------------------------------------

    async def _on_auth_failure(self, user: User) -> None:
        if user.grant and self.provider is not None:
            await self.provider.revoke_grant(user.grant)

    async def mail(self, user: User, fn: Callable[[ImapConnection], T]) -> T:
        try:
            return await self.imap.run(user.creds, fn)
        except AuthenticationFailed as exc:
            await self._on_auth_failure(user)
            raise ToolError(
                "the mail server no longer accepts this login (the app password was changed or deleted, "
                "or IMAP access was disabled). Reconnect the app to sign in again."
            ) from exc
        except Unavailable as exc:
            raise ToolError(f"mail server unavailable: {exc}") from exc
        except MailError as exc:
            raise ToolError(str(exc)) from exc

    async def call(self, user: User, coro: Awaitable[T]) -> T:
        try:
            return await coro
        except AuthenticationFailed as exc:
            await self._on_auth_failure(user)
            raise ToolError("the mail server no longer accepts this login. Reconnect the app.") from exc
        except MailError as exc:
            raise ToolError(str(exc)) from exc

    def require_api(self) -> MailcowApi:
        if self.api is None:
            raise ToolError("the mailcow API is not configured on this server")
        return self.api

    async def display_name(self, user: User) -> str:
        if self.api is None:
            return ""
        try:
            info: dict[str, Any] = await self.api.mailbox(user.username)
        except MailError:
            return ""
        return str(info.get("name") or "")
