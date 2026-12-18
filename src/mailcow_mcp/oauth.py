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
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from .config import Settings
from .crypto import Credentials, SealError, lookup_key, new_token, seal, unseal
from .imap import AuthenticationFailed, ImapPool, MailError, Unavailable
from .redirects import parse_redirect_uri
from .store import Store

log = logging.getLogger(__name__)

SCOPE_READ = "mail.read"
SCOPE_MODIFY = "mail.modify"
SCOPE_DELETE = "mail.delete"
SCOPE_SEND = "mail.send"
ALL_SCOPES = [SCOPE_READ, SCOPE_MODIFY, SCOPE_DELETE, SCOPE_SEND]
SCOPE_LABELS = {
    SCOPE_READ: "Read your folders and messages",
    SCOPE_MODIFY: "Move and flag messages, move them to Trash, create folders and save drafts",
    SCOPE_DELETE: "Delete messages for good, including from Trash (cannot be undone)",
    SCOPE_SEND: "Send email as you",
}
# Ticked on the sign-in page unless the user unticks them; the others must be ticked to be granted.
SCOPES_CHECKED_BY_DEFAULT = {SCOPE_MODIFY, SCOPE_SEND}

REQUEST_TTL = 600
CODE_TTL = 300
CLIENT_TTL = 180 * 24 * 3600
RATE_WINDOW = 900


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
        for uri in client_info.redirect_uris or []:
            if not self.redirect_allowed(str(uri)):
                raise RegistrationError("invalid_redirect_uri", f"redirect URI not allowed here: {uri}")
        if client_info.client_id is None:
            raise RegistrationError("invalid_client_metadata", "missing client_id")
        await self.store.put(f"client:{_hash(client_info.client_id)}", client_info.model_dump(mode="json"), CLIENT_TTL)

    def redirect_allowed(self, uri: str) -> bool:
        target = parse_redirect_uri(uri)
        if target is None:
            return False
        allow = self.settings.redirect_uri_allowlist
        return not allow or any(pattern.matches(target) for pattern in allow)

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
        data = await self.store.get(f"code:{self._k(authorization_code)}")
        if not data or data.get("client_id") != client.client_id:
            return None
        return MailcowAuthorizationCode(code=authorization_code, **data)

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: MailcowAuthorizationCode
    ) -> OAuthToken:
        # single use: delete before anything else
        await self.store.delete(f"code:{self._k(authorization_code.code)}")
        try:
            creds = unseal(self.secret, authorization_code.code, authorization_code.sealed)
        except SealError as exc:
            raise TokenError("invalid_grant", "authorization code is not valid") from exc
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
        grant_ttl = max(settings.access_token_ttl, settings.refresh_token_ttl)
        for member in members:
            await self.store.add_member(f"grant:{grant}", member, grant_ttl)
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
        data = await self.store.get(f"rt:{self._k(refresh_token)}")
        if not data or data.get("client_id") != client.client_id:
            return None
        return MailcowRefreshToken(token=refresh_token, **data)

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: MailcowRefreshToken, scopes: list[str]
    ) -> OAuthToken:
        old_keys = [f"rt:{self._k(refresh_token.token)}"]
        if refresh_token.access_key:
            old_keys.append(refresh_token.access_key)
        await self.store.delete(*old_keys)
        try:
            creds = unseal(self.secret, refresh_token.token, refresh_token.sealed)
        except SealError as exc:
            raise TokenError("invalid_grant", "refresh token is not valid") from exc
        granted = [s for s in (scopes or refresh_token.scopes) if s in refresh_token.scopes]
        if not granted:
            raise TokenError("invalid_scope", "requested scopes exceed the original grant")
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
        members = await self.store.members(f"grant:{grant}")
        await self.store.delete(*members, f"grant:{grant}")
        log.info("revoked grant %s", grant[:8])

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

    async def _rate_limited(self, ip: str, username: str | None = None) -> bool:
        limit = self.settings.login_rate_limit
        ip_count = await self.store.incr(f"rl:ip:{ip}", RATE_WINDOW)
        if ip_count > limit:
            return True
        if username:
            user_count = await self.store.incr(f"rl:user:{_hash(username.lower())}", RATE_WINDOW)
            if user_count > limit:
                return True
        return False

    async def _clear_rate(self, ip: str, username: str) -> None:
        await self.store.delete(f"rl:ip:{ip}", f"rl:user:{_hash(username.lower())}")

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
        if not username or not password or "@" not in username:
            return self._render_login(request_id, pending, "Enter your full email address and password.")
        if await self._rate_limited(ip, username):
            log.warning("login rate limit hit for %s from %s", username, ip)
            return self._render_login(
                request_id, pending, "Too many attempts. Wait a few minutes and try again.", status=429
            )
        creds = Credentials(username, password)
        try:
            await self.imap.verify(creds, client_ip=ip)
        except AuthenticationFailed:
            log.info("login failed for %s from %s", username, ip)
            return self._render_login(
                request_id,
                pending,
                "Sign-in failed. Check the address and app password, and that the app password allows IMAP"
                + (" and SMTP." if SCOPE_SEND in pending["scopes"] else "."),
                status=401,
            )
        except (Unavailable, MailError) as exc:
            log.error("login check failed for %s: %s", username, exc)
            return self._render_login(
                request_id, pending, "The mail server is not available. Try again later.", status=503
            )
        await self._clear_rate(ip, username)

        scopes = [s for s in pending["scopes"] if s == SCOPE_READ or form.get(f"scope_{s}") == "on"]
        if SCOPE_READ not in scopes:
            scopes.insert(0, SCOPE_READ)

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
        log.info("authorized client %s for %s (%s)", pending["client_id"], username, " ".join(scopes))
        response = RedirectResponse(
            construct_redirect_uri(pending["redirect_uri"], code=code, state=pending["state"]),
            status_code=302,
        )
        response.delete_cookie(_CSRF_COOKIE, path=self._cookie_path)
        return response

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
        client = pending["client_name"] or "An MCP client"
        mailcow = urlsplit(self.settings.public_url)
        user_ui = f"{mailcow.scheme}://{mailcow.netloc}/user"
        scope_rows = []
        for scope in ALL_SCOPES:
            if scope not in pending["scopes"]:
                continue
            label = html.escape(SCOPE_LABELS[scope])
            if scope == SCOPE_READ:
                scope_rows.append(f'<li><input type="checkbox" checked disabled> {label}</li>')
            else:
                checked = " checked" if scope in SCOPES_CHECKED_BY_DEFAULT else ""
                scope_rows.append(
                    f'<li><label><input type="checkbox" name="scope_{scope}"{checked}> {label}</label></li>'
                )
        body = _LOGIN_HTML.format(
            client=html.escape(client),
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
<h1>Connect {client} to your mailbox</h1>
<p class="sub">After you sign in you will be sent back to <strong>{redirect_host}</strong>.
Only continue if you started this from an app you trust.</p>
{error}
<form method="post" action="{action}">
<input type="hidden" name="request" value="{request}">
<label class="f" for="u">Email address</label>
<input id="u" type="email" name="username" autocomplete="username" required autofocus>
<label class="f" for="p">App password</label>
<input id="p" type="password" name="password" autocomplete="current-password" required>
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
(and SMTP, to send) access. Deleting the app password in mailcow disconnects the app.</p>
</main></body></html>
"""
)


def _error_page(message: str, status: int) -> HTMLResponse:
    body = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>mailcow MCP</title>'
        f"<style>{_STYLE}</style></head><body><main><h1>Cannot continue</h1>"
        f'<p class="sub">{html.escape(message)}</p></main></body></html>'
    )
    return HTMLResponse(body, status_code=status, headers=_PAGE_HEADERS)
