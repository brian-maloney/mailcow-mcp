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
from .oauth import SCOPE_READ, MailcowAccessToken, MailcowOAuthProvider
from .smtp import Submitter

log = logging.getLogger(__name__)

T = TypeVar("T")


@dataclass(frozen=True)
class User:
    creds: Credentials
    scopes: frozenset[str]
    grant: str | None = None
    client: str | None = None

    @property
    def username(self) -> str:
        return self.creds.username.lower()


@dataclass(frozen=True)
class Identities:
    """The mailbox's own addresses, in lower case."""

    main: str
    sendable: frozenset[str]  # the main address and the aliases it may send as
    receive_only: frozenset[str] = frozenset()  # deliver here, but Postfix refuses them as sender
    complete: bool = False  # False without the mailcow API: there may be aliases we do not know

    @property
    def all(self) -> frozenset[str]:
        return self.sendable | self.receive_only


@dataclass(frozen=True)
class Requirement:
    """What a tool needs: an OAuth scope, and optionally the mailcow API or admin rights."""

    scope: str = SCOPE_READ
    api: bool = False
    api_write: bool = False
    admin: bool = False


def alias_targets(alias: dict[str, Any]) -> list[str]:
    """The mailboxes a mailcow alias delivers to, in lower case."""
    return [g.strip().lower() for g in str(alias.get("goto") or "").split(",") if g.strip()]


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
            return User(creds, frozenset(token.scopes), token.grant, token.client_id)
        if self.settings.transport == "stdio":
            return User(
                Credentials(self.settings.username, self.settings.password), self.settings.scopes, client="stdio"
            )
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
        if user is None or not self.has_scope(user, req.scope):
            return False
        if req.api and self.api is None:
            return False
        if req.api_write and not self.settings.api_writable:
            return False
        return not (req.admin and not self.settings.is_admin(user.username))

    def has_scope(self, user: User, scope: str) -> bool:
        """Granted to this app, and still enabled on the server (it may have been turned off since)."""
        return scope in user.scopes and scope in self.settings.scopes

    def check(self, name: str) -> User:
        user = self.current_user()
        if user is None:
            raise ToolError("not signed in")
        if not self.allowed(name, user):
            req = self.requirements.get(name, Requirement())
            if req.scope in self.settings.scopes and req.scope not in user.scopes:
                raise ToolError(
                    f"this app was not given the {req.scope!r} permission; reconnect it and allow that permission"
                )
            raise ToolError(f"{name} is not available for this mailbox on this server")
        return user

    async def ensure_login(self, user: User) -> None:
        """For tools that do not use IMAP: check that the mailbox login still works, as the
        mail tools do on every call. The pooled session makes this free most of the time, and
        it is re-checked with a fresh login every few minutes, so a deleted app password also
        cuts off the mailcow API tools."""
        if user.grant is None:  # stdio: credentials from the local configuration
            return
        await self.mail(user, lambda _conn: None)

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

    async def identities(self, user: User) -> Identities:
        """Which addresses are this mailbox's. Aliases are only known through the mailcow API."""
        main = user.username
        only_main = Identities(main, frozenset({main}))
        if self.api is None:
            return only_main
        try:
            aliases = await self.api.list_all("get", "alias", "all")
            temporary = await self.api.list_all("get", "time_limited_aliases", main)
        except MailError as exc:
            log.warning("could not read the aliases of %s: %s", main, exc)
            return only_main
        sendable = {main}
        receive_only = {str(t.get("address", "")).lower() for t in temporary}
        for alias in aliases:
            address = str(alias.get("address") or "").strip().lower()
            if main not in alias_targets(alias) or address.startswith("@"):
                continue
            # older mailcow versions have no sender_allowed and let every alias send
            can_send = str(alias.get("active")) == "1" and str(alias.get("sender_allowed", "1")) == "1"
            (sendable if can_send else receive_only).add(address)
        return Identities(main, frozenset(sendable), frozenset(receive_only - sendable - {""}), complete=True)

    async def display_name(self, user: User) -> str:
        if self.api is None:
            return ""
        try:
            info: dict[str, Any] = await self.api.mailbox(user.username)
        except MailError:
            return ""
        return str(info.get("name") or "")
