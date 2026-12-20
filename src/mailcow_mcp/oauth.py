"""OAuth 2.1 authorization server backed by mailcow mailbox logins.

The MCP SDK provides the protocol endpoints (metadata, registration,
authorize, token, revoke). This module stores clients, codes and tokens, and
serves the login page where the user proves who they are with a mailcow
(app) password, checked by Dovecot.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
import logging
import secrets
import time
from typing import Any
from urllib.parse import urlsplit

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import PrivateAttr
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .config import ADMIN_SCOPE, Settings
from .crypto import Credentials, SealError, lookup_key, new_token, seal, unseal
from .imap import AuthenticationFailed, ImapPool, MailError, Unavailable
from .redirects import parse_redirect_uri
from .store import Store

log = logging.getLogger(__name__)

SCOPE_READ = "mail.read"
SCOPE_MODIFY = "mail.modify"
SCOPE_DELETE = "mail.delete"
SCOPE_SEND = "mail.send"
SCOPE_ADMIN = ADMIN_SCOPE
ALL_SCOPES = [SCOPE_READ, SCOPE_MODIFY, SCOPE_DELETE, SCOPE_SEND, SCOPE_ADMIN]
SCOPE_LABELS = {
    SCOPE_READ: "Read your folders and messages",
    SCOPE_MODIFY: "Move and flag messages, move them to Trash, create folders and save drafts",
    SCOPE_DELETE: "Delete messages for good, including from Trash (cannot be undone)",
    SCOPE_SEND: "Send email as you",
    SCOPE_ADMIN: (
        "Administrators only: read server status, all domains, mailboxes and aliases, the mail queue, "
        "logs, every mailbox's quarantine and netfilter bans"
    ),
}
# Ticked on the sign-in page unless the user unticks them; the others must be ticked to be granted.
SCOPES_CHECKED_BY_DEFAULT = {SCOPE_MODIFY, SCOPE_SEND}

REQUEST_TTL = 600
CODE_TTL = 300
CLIENT_TTL = 180 * 24 * 3600
# A registration nobody has signed in with yet expires after a day; the first sign-in extends it.
CLIENT_PENDING_TTL = 24 * 3600
RATE_WINDOW = 900
REGISTRATION_WINDOW = 3600
# Failed sign-ins are limited per address (MCP_LOGIN_RATE_LIMIT) and, at this many times that,
# per mailbox from all addresses: high enough that one attacker cannot lock a user out.
MAILBOX_LIMIT_FACTOR = 5
# Registrations are limited per address (MCP_REGISTRATION_RATE_LIMIT) and, at this many times
# that, for the whole server.
REGISTRATION_GLOBAL_FACTOR = 10

# Bounds on what an anonymous client can make the server store
MAX_REGISTRATION_BODY = 16 * 1024
MAX_CLIENT_BYTES = 8 * 1024
MAX_CLIENT_NAME = 100
MAX_REDIRECT_URIS = 10
MAX_REDIRECT_URI_LENGTH = 1024
MAX_USERNAME = 254


class MailcowAccessToken(AccessToken):
    grant: str
    _credentials: Credentials | None = PrivateAttr(default=None)

    @property
    def credentials(self) -> Credentials:
        if self._credentials is None:
            raise AuthenticationFailed("no mailbox credentials for this token")
        return self._credentials


class MailcowAuthorizationCode(AuthorizationCode):
    grant: str
    sealed: str


class MailcowRefreshToken(RefreshToken):
    grant: str
    sealed: str
    access_key: str | None = None


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def ip_bucket(ip: str) -> str:
    """The unit rate limits count by: the address, or for IPv6 its /64, which one host often has."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return str(addr)


def _plausible_username(username: str) -> bool:
    local, _, domain = username.partition("@")
    return (
        len(username) <= MAX_USERNAME
        and bool(local and domain)
        and "@" not in domain
        and username.isprintable()
        and not any(ch.isspace() for ch in username)
    )


class MailcowOAuthProvider:
    def __init__(self, settings: Settings, store: Store, imap: ImapPool) -> None:
        self.settings = settings
        self.store = store
        self.imap = imap
        self.secret = settings.secret

    def _k(self, token: str) -> str:
        return lookup_key(self.secret, token)

    # --- clients --------------------------------------------------------------

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        data = await self.store.get(f"client:{_hash(client_id)}")
        if not data:
            return None
        client = OAuthClientInformationFull.model_validate(data)
        # re-checked on every use: the allowlist may have been tightened since registration
        if not all(self.redirect_allowed(str(uri)) for uri in client.redirect_uris or []):
            log.warning("client %s has a redirect URI that is no longer allowed", client_id[:8])
            return None
        return client

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        # Registration is anonymous: bound what it can make the server keep.
        name = client_info.client_name or ""
        if len(name) > MAX_CLIENT_NAME or not name.isprintable():
            raise RegistrationError(
                "invalid_client_metadata", f"client_name must be printable and at most {MAX_CLIENT_NAME} characters"
            )
        uris = client_info.redirect_uris or []
        if len(uris) > MAX_REDIRECT_URIS:
            raise RegistrationError("invalid_redirect_uri", f"at most {MAX_REDIRECT_URIS} redirect URIs are allowed")
        for uri in uris:
            if len(str(uri)) > MAX_REDIRECT_URI_LENGTH:
                raise RegistrationError("invalid_redirect_uri", "redirect URI is too long")
            if not self.redirect_allowed(str(uri)):
                raise RegistrationError("invalid_redirect_uri", f"redirect URI not allowed here: {uri}")
        if client_info.client_id is None:
            raise RegistrationError("invalid_client_metadata", "missing client_id")
        data = client_info.model_dump(mode="json")
        if len(json.dumps(data)) > MAX_CLIENT_BYTES:
            raise RegistrationError("invalid_client_metadata", "client metadata is too large")
        await self.store.put(f"client:{_hash(client_info.client_id)}", data, CLIENT_PENDING_TTL)

    def redirect_allowed(self, uri: str) -> bool:
        target = parse_redirect_uri(uri)
        if target is None:
            return False
        # OAuth 2.1: plain http only to the user's own machine (native apps' loopback redirects)
        if target.scheme == "http" and not target.is_loopback:
            return False
        allow = self.settings.redirect_uri_allowlist
        return not allow or any(pattern.matches(target) for pattern in allow)

    async def registration_allowed(self, ip: str) -> bool:
        """Count a registration attempt; False when this address or the server is over its limit."""
        limit = self.settings.registration_rate_limit
        counted = await self._count(
            [(f"rl:reg:{ip_bucket(ip)}", limit), ("rl:reg:all", limit * REGISTRATION_GLOBAL_FACTOR)],
            REGISTRATION_WINDOW,
        )
        if counted is None:
            log.warning("client registration rate limit hit from %s", ip)
        return counted is not None

    # --- authorization ----------------------------------------------------------

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        scopes = params.scopes or list(ALL_SCOPES)
        unknown = [s for s in scopes if s not in ALL_SCOPES]
        if unknown:
            raise AuthorizeError("invalid_scope", f"unknown scope: {' '.join(unknown)}")
        scopes = [s for s in ALL_SCOPES if s in scopes and s in self.settings.scopes]
        if not scopes:
            raise AuthorizeError("invalid_scope", "none of the requested scopes is enabled on this server")
        request_id = secrets.token_urlsafe(24)
        await self.store.put(
            f"authreq:{request_id}",
            {
                "client_id": client.client_id,
                "client_name": client.client_name or "",
                "state": params.state,
                "scopes": scopes,
                "code_challenge": params.code_challenge,
                "redirect_uri": str(params.redirect_uri),
                "redirect_uri_provided_explicitly": params.redirect_uri_provided_explicitly,
                "resource": params.resource,
                "csrf": None,
            },
            REQUEST_TTL,
        )
        return f"{self.settings.public_url}/login?request={request_id}"

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> MailcowAuthorizationCode | None:
        key = self._k(authorization_code)
        data = await self.store.get(f"code:{key}")
        if not data:
            await self._detect_reuse(f"codeused:{key}", "authorization code")
            return None
        if data.get("client_id") != client.client_id:
            return None
        return MailcowAuthorizationCode(code=authorization_code, **data)

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: MailcowAuthorizationCode
    ) -> OAuthToken:
        key = self._k(authorization_code.code)
        try:
            creds = unseal(self.secret, authorization_code.code, authorization_code.sealed)
        except SealError as exc:
            raise TokenError("invalid_grant", "authorization code is not valid") from exc
        await self._redeem(f"code:{key}", f"codeused:{key}", CODE_TTL, authorization_code.grant, "authorization code")
        return await self._issue(
            client_id=client.client_id or "",
            scopes=authorization_code.scopes,
            resource=authorization_code.resource,
            creds=creds,
            grant=authorization_code.grant,
        )

    # --- tokens -----------------------------------------------------------------

    async def _issue(
        self, *, client_id: str, scopes: list[str], resource: str | None, creds: Credentials, grant: str
    ) -> OAuthToken:
        settings = self.settings
        now = int(time.time())
        access = new_token("mca")
        access_key = f"at:{self._k(access)}"
        await self.store.put(
            access_key,
            {
                "client_id": client_id,
                "scopes": scopes,
                "expires_at": now + settings.access_token_ttl,
                "resource": resource,
                "subject": creds.username,
                "grant": grant,
                "sealed": seal(self.secret, access, creds),
            },
            settings.access_token_ttl,
        )
        members = [access_key]
        refresh = None
        if settings.refresh_token_ttl:
            refresh = new_token("mcr")
            refresh_key = f"rt:{self._k(refresh)}"
            await self.store.put(
                refresh_key,
                {
                    "client_id": client_id,
                    "scopes": scopes,
                    "expires_at": now + settings.refresh_token_ttl,
                    "resource": resource,
                    "subject": creds.username,
                    "grant": grant,
                    "sealed": seal(self.secret, refresh, creds),
                    "access_key": access_key,
                },
                settings.refresh_token_ttl,
            )
            members.append(refresh_key)
        for member in members:
            await self.store.add_member(f"grant:{grant}", member, self._grant_ttl)
        # revoke_grant marks the grant before it reads its members, and this reads the mark after
        # adding them, so tokens issued while a revocation runs cannot escape it
        if await self.store.get(f"revoked:{grant}"):
            await self.store.delete(*members)
            raise TokenError("invalid_grant", "this authorization has been revoked")
        # keep the client registration alive while it is in use
        client = await self.get_client(client_id)
        if client is not None:
            await self.store.put(f"client:{_hash(client_id)}", client.model_dump(mode="json"), CLIENT_TTL)
        return OAuthToken(
            access_token=access,
            token_type="Bearer",  # noqa: S106 - not a password
            expires_in=settings.access_token_ttl,
            refresh_token=refresh,
            scope=" ".join(scopes),
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> MailcowRefreshToken | None:
        key = self._k(refresh_token)
        data = await self.store.get(f"rt:{key}")
        if not data:
            await self._detect_reuse(f"rtused:{key}", "refresh token")
            return None
        if data.get("client_id") != client.client_id:
            return None
        return MailcowRefreshToken(token=refresh_token, **data)

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: MailcowRefreshToken, scopes: list[str]
    ) -> OAuthToken:
        key = self._k(refresh_token.token)
        try:
            creds = unseal(self.secret, refresh_token.token, refresh_token.sealed)
        except SealError as exc:
            raise TokenError("invalid_grant", "refresh token is not valid") from exc
        granted = [s for s in (scopes or refresh_token.scopes) if s in refresh_token.scopes]
        if not granted:
            raise TokenError("invalid_scope", "requested scopes exceed the original grant")
        # Dovecot decides whether the password still works: an app password deleted since the
        # last sign-in must not keep the client connected through refreshes.
        try:
            await self.imap.verify(creds)
        except AuthenticationFailed as exc:
            log.info("refresh refused for %s: the mail server no longer accepts the login", creds.username)
            await self.revoke_grant(refresh_token.grant)
            raise TokenError("invalid_grant", "the mail server no longer accepts this login; sign in again") from exc
        except MailError as exc:
            # not the client's fault, and the refresh token is still unused: let it retry
            log.error("refresh for %s could not check the login: %s", creds.username, exc)
            raise HTTPException(503, "The mail server is not available. Try again later.") from exc
        remaining = int(refresh_token.expires_at - time.time()) if refresh_token.expires_at else 0
        await self._redeem(f"rt:{key}", f"rtused:{key}", max(remaining, 60), refresh_token.grant, "refresh token")
        if refresh_token.access_key:
            await self.store.delete(refresh_token.access_key)
        return await self._issue(
            client_id=client.client_id or "",
            scopes=granted,
            resource=refresh_token.resource,
            creds=creds,
            grant=refresh_token.grant,
        )

    async def load_access_token(self, token: str) -> MailcowAccessToken | None:
        data = await self.store.get(f"at:{self._k(token)}")
        if not data or data.get("expires_at", 0) < time.time():
            return None
        try:
            creds = unseal(self.secret, token, data.pop("sealed"))
        except (SealError, KeyError):
            return None
        access = MailcowAccessToken(token=token, **data)
        access._credentials = creds
        return access

    async def revoke_token(self, token: MailcowAccessToken | MailcowRefreshToken) -> None:
        await self.revoke_grant(token.grant)

    async def revoke_grant(self, grant: str) -> None:
        await self.store.put(f"revoked:{grant}", {"at": int(time.time())}, self._grant_ttl)
        members = await self.store.members(f"grant:{grant}")
        await self.store.delete(*members, f"grant:{grant}")
        log.info("revoked grant %s", grant[:8])

    @property
    def _grant_ttl(self) -> int:
        return max(self.settings.access_token_ttl, self.settings.refresh_token_ttl, CODE_TTL)

    async def _redeem(self, key: str, used_key: str, used_ttl: int, grant: str, what: str) -> None:
        """Use up a code or refresh token, exactly once.

        The tombstone is written first, so that from now on presenting the value again revokes
        the grant (RFC 9700 4.14.2): one of the two parties using a leaked token is an attacker.
        The atomic take means two concurrent requests cannot both succeed.
        """
        await self.store.put(used_key, {"grant": grant}, used_ttl)
        if await self.store.take(key) is None:
            log.warning("%s for grant %s was used twice at once; revoking the grant", what, grant[:8])
            await self.revoke_grant(grant)
            raise TokenError("invalid_grant", f"{what} was already used")

    async def _detect_reuse(self, used_key: str, what: str) -> None:
        used = await self.store.get(used_key)
        if used and used.get("grant"):
            log.warning("a used %s was presented again; revoking grant %s", what, str(used["grant"])[:8])
            await self.revoke_grant(str(used["grant"]))

    # --- login page -------------------------------------------------------------

    def client_ip(self, request: Request) -> str:
        peer = request.client.host if request.client else ""
        try:
            peer_ip = ipaddress.ip_address(peer)
        except ValueError:
            return peer
        if any(peer_ip in net for net in self.settings.trusted_proxies):
            forwarded = request.headers.get("x-real-ip") or request.headers.get("x-forwarded-for", "")
            candidate = forwarded.split(",")[-1].strip()
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                pass
        return peer

    async def _count(self, limits: list[tuple[str, int]], window: int) -> list[str] | None:
        """Count one attempt against each (key, limit). If one is over its limit, undo the
        counts and return None: refused attempts do not count, so they cannot extend a block."""
        counted: list[str] = []
        for key, limit in limits:
            counted.append(key)
            if await self.store.incr(key, window) > limit:
                await self._uncount(counted)
                return None
        return counted

    async def _uncount(self, keys: list[str]) -> None:
        for key in keys:
            await self.store.decr(key)

    async def _count_login(self, ip: str, username: str) -> list[str] | None:
        """Count a sign-in attempt, per client address and per mailbox. Only failures stay
        counted: the caller undoes the count when the password is right."""
        limit = self.settings.login_rate_limit
        return await self._count(
            [
                (f"rl:ip:{ip_bucket(ip)}", limit),
                (f"rl:user:{_hash(username.lower())}", limit * MAILBOX_LIMIT_FACTOR),
            ],
            RATE_WINDOW,
        )

    async def login_page(self, request: Request) -> Response:
        request_id = request.query_params.get("request", "")
        pending = await self.store.get(f"authreq:{request_id}") if request_id else None
        if not pending:
            return _error_page("This sign-in link has expired. Start again from your MCP client.", 400)
        csrf = secrets.token_urlsafe(24)
        pending["csrf"] = _hash(csrf)
        await self.store.put(f"authreq:{request_id}", pending, REQUEST_TTL)
        response = self._render_login(request_id, pending)
        self._set_csrf_cookie(response, csrf)
        return response

    async def login_submit(self, request: Request) -> Response:
        form = await request.form()
        request_id = str(form.get("request", ""))
        pending = await self.store.get(f"authreq:{request_id}") if request_id else None
        if not pending:
            return _error_page("This sign-in link has expired. Start again from your MCP client.", 400)
        cookie = request.cookies.get(_CSRF_COOKIE, "")
        if not pending.get("csrf") or not hmac.compare_digest(_hash(cookie), pending["csrf"]):
            return _error_page("Your browser did not send the sign-in cookie. Start again from your MCP client.", 400)

        if form.get("action") == "deny":
            await self.store.delete(f"authreq:{request_id}")
            return RedirectResponse(
                construct_redirect_uri(pending["redirect_uri"], error="access_denied", state=pending["state"]),
                status_code=302,
            )

        username = str(form.get("username", "")).strip().lower()
        password = str(form.get("password", ""))
        ip = self.client_ip(request)
        if not password or not _plausible_username(username):
            return self._render_login(request_id, pending, "Enter your full email address and password.")
        counted = await self._count_login(ip, username)
        if counted is None:
            log.warning("login rate limit hit for %s from %s", username, ip)
            return self._render_login(
                request_id, pending, "Too many attempts. Wait a few minutes and try again.", status=429
            )
        creds = Credentials(username, password)
        try:
            await self.imap.verify(creds, client_ip=ip)
        except AuthenticationFailed:
            # stays counted
            log.info("login failed for %s from %s", username, ip)
            return self._render_login(
                request_id,
                pending,
                "Sign-in failed. Check the address and app password, and that the app password allows IMAP"
                + (" and SMTP." if SCOPE_SEND in pending["scopes"] else "."),
                status=401,
            )
        except (Unavailable, MailError) as exc:
            await self._uncount(counted)
            log.error("login check failed for %s: %s", username, exc)
            return self._render_login(
                request_id, pending, "The mail server is not available. Try again later.", status=503
            )
        # A successful sign-in does not count, but it does not reset the counters either:
        # that would let anyone with one working mailbox reset their own address's limit.
        await self._uncount(counted)

        scopes = [s for s in pending["scopes"] if s == SCOPE_READ or form.get(f"scope_{s}") == "on"]
        if SCOPE_READ not in scopes:
            scopes.insert(0, SCOPE_READ)
        if SCOPE_ADMIN in scopes and not self.settings.is_admin(username):
            scopes.remove(SCOPE_ADMIN)

        await self.store.delete(f"authreq:{request_id}")
        code = new_token("mcc")
        grant = secrets.token_urlsafe(16)
        await self.store.put(
            f"code:{self._k(code)}",
            {
                "scopes": scopes,
                "expires_at": time.time() + CODE_TTL,
                "client_id": pending["client_id"],
                "code_challenge": pending["code_challenge"],
                "redirect_uri": pending["redirect_uri"],
                "redirect_uri_provided_explicitly": pending["redirect_uri_provided_explicitly"],
                "resource": pending["resource"],
                "subject": username,
                "grant": grant,
                "sealed": seal(self.secret, code, creds),
            },
            CODE_TTL,
        )
        log.info(
            "authorized client %s %r for %s (%s)",
            pending["client_id"],
            pending["client_name"],  # chosen by the client; repr keeps it on one line
            username,
            " ".join(scopes),
        )
        response = RedirectResponse(
            construct_redirect_uri(pending["redirect_uri"], code=code, state=pending["state"]),
            status_code=302,
        )
        response.delete_cookie(_CSRF_COOKIE, path=self._cookie_path)
        return response

    def scope_label(self, scope: str) -> str:
        """What the scope allows on this server, including the mailcow API tools it unlocks."""
        label = SCOPE_LABELS[scope]
        if scope == SCOPE_READ and self.settings.api_enabled:
            label += ", and see your account details and quarantine"
        if scope == SCOPE_MODIFY and self.settings.api_writable:
            label += (
                "; release messages from quarantine (including ones flagged as malware) and create and "
                "delete temporary aliases"
            )
        return label

    @property
    def _cookie_path(self) -> str:
        return (self.settings.public_path or "") + "/login"

    def _set_csrf_cookie(self, response: Response, value: str) -> None:
        response.set_cookie(
            _CSRF_COOKIE,
            value,
            max_age=REQUEST_TTL,
            path=self._cookie_path,
            httponly=True,
            secure=self.settings.public_url.startswith("https://"),
            samesite="lax",
        )

    def _render_login(
        self, request_id: str, pending: dict[str, Any], error: str = "", status: int = 200
    ) -> HTMLResponse:
        target = parse_redirect_uri(pending["redirect_uri"])
        redirect_host = target.display if target else pending["redirect_uri"]
        name = pending["client_name"]
        # the name is whatever the app registered with: quote it and say so
        client = (
            f"An app that calls itself <q>{html.escape(name)}</q> (a name the app chose; it is not verified)"
            if name
            else "An app that gave no name"
        )
        mailcow = urlsplit(self.settings.public_url)
        user_ui = f"{mailcow.scheme}://{mailcow.netloc}/user"
        scope_rows = []
        for scope in ALL_SCOPES:
            if scope not in pending["scopes"]:
                continue
            label = html.escape(self.scope_label(scope))
            if scope == SCOPE_READ:
                scope_rows.append(f'<li><input type="checkbox" checked disabled> {label}</li>')
            else:
                checked = " checked" if scope in SCOPES_CHECKED_BY_DEFAULT else ""
                scope_rows.append(
                    f'<li><label><input type="checkbox" name="scope_{scope}"{checked}> {label}</label></li>'
                )
        body = _LOGIN_HTML.format(
            client=client,
            redirect_host=html.escape(redirect_host),
            request=html.escape(request_id),
            scopes="\n".join(scope_rows),
            error=f'<p class="error" role="alert">{html.escape(error)}</p>' if error else "",
            user_ui=html.escape(user_ui),
            action=html.escape(self.settings.public_url + "/login"),
        )
        return HTMLResponse(body, status_code=status, headers=_PAGE_HEADERS)


_CSRF_COOKIE = "mailcow_mcp_login"
_PAGE_HEADERS = {
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
    "Referrer-Policy": "no-referrer",
}

_STYLE = """
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#f4f5f7;color:#222;margin:0}
main{max-width:420px;margin:8vh auto;background:#fff;border-radius:8px;padding:28px 32px;
box-shadow:0 1px 4px rgba(0,0,0,.12)}
h1{font-size:1.25rem;margin:0 0 .25rem}
.sub{color:#555;margin:0 0 1rem;font-size:.95rem}
label.f{display:block;margin:.8rem 0 .25rem;font-weight:600;font-size:.9rem}
input[type=email],input[type=password]{width:100%;box-sizing:border-box;padding:.55rem .6rem;
border:1px solid #bbb;border-radius:4px;font-size:1rem}
ul{padding-left:0;list-style:none;margin:.5rem 0 0;font-size:.9rem}
li{margin:.3rem 0}
.row{display:flex;gap:.6rem;margin-top:1.3rem}
button{flex:1;padding:.6rem;border-radius:4px;border:1px solid #0b5ed7;font-size:1rem;cursor:pointer}
button.go{background:#0b5ed7;color:#fff}
button.no{background:#fff;color:#0b5ed7}
.error{background:#fdecea;color:#8a1c12;padding:.6rem .7rem;border-radius:4px;font-size:.9rem}
.note{color:#666;font-size:.82rem;margin-top:1.2rem}
code{background:#f1f1f1;padding:0 .2rem;border-radius:3px}
"""

_LOGIN_HTML = (
    """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Connect to mailcow</title><style>"""
    + _STYLE.replace("{", "{{").replace("}", "}}")
    + """</style></head>
<body><main>
<h1>Connect an app to your mailbox</h1>
<p class="sub">{client} asks for access to your mailbox.
After you sign in you will be sent back to <strong>{redirect_host}</strong>.
Only continue if you started this from an app you trust.</p>
{error}
<form method="post" action="{action}">
<input type="hidden" name="request" value="{request}">
<label class="f" for="u">Email address</label>
<input id="u" type="email" name="username" autocomplete="username" required autofocus>
<label class="f" for="p">App password (not your mailbox password)</label>
<input id="p" type="password" name="password" autocomplete="off" required>
<p class="sub" style="margin-top:1rem;margin-bottom:0">This app will be able to:</p>
<ul>
{scopes}
</ul>
<div class="row">
<button class="no" type="submit" name="action" value="deny" formnovalidate>Cancel</button>
<button class="go" type="submit" name="action" value="allow">Allow</button>
</div>
</form>
<p class="note">Use an <a href="{user_ui}">app password</a> created for this app with IMAP
(and SMTP, to send) access. Deleting the app password in mailcow disconnects the app
within a few minutes.</p>
</main></body></html>
"""
)


class RegistrationGuard:
    """Rate limits and size limits for anonymous client registration (``POST /register``).

    The SDK's handler reads bodies of up to several MiB and has no rate limit; this sits in
    front of it, counts the attempt per client address and for the server, and reads the
    body itself to refuse anything larger than a real client's metadata.
    """

    def __init__(self, app: ASGIApp, provider: MailcowOAuthProvider, path: str = "/register") -> None:
        self.app = app
        self.provider = provider
        self.path = path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST" or scope["path"] != self.path:
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        if not await self.provider.registration_allowed(self.provider.client_ip(request)):
            response = _registration_error(429, "too many client registrations; try again later")
            response.headers["Retry-After"] = str(REGISTRATION_WINDOW)
            await response(scope, receive, send)
            return
        declared = request.headers.get("content-length", "")
        if declared and (not declared.isdigit() or int(declared) > MAX_REGISTRATION_BODY):
            await _registration_error(413, "client metadata is too large")(scope, receive, send)
            return
        body = b""
        while True:
            message = await receive()
            if message["type"] != "http.request":
                return  # client went away
            body += message.get("body", b"")
            if len(body) > MAX_REGISTRATION_BODY:
                await _registration_error(413, "client metadata is too large")(scope, receive, send)
                return
            if not message.get("more_body", False):
                break
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)


def _registration_error(status: int, description: str) -> JSONResponse:
    return JSONResponse(
        {"error": "invalid_client_metadata", "error_description": description},
        status_code=status,
        headers={"Cache-Control": "no-store"},
    )


def _error_page(message: str, status: int) -> HTMLResponse:
    body = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>mailcow MCP</title>'
        f"<style>{_STYLE}</style></head><body><main><h1>Cannot continue</h1>"
        f'<p class="sub">{html.escape(message)}</p></main></body></html>'
    )
    return HTMLResponse(body, status_code=status, headers=_PAGE_HEADERS)
