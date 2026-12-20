"""Configuration, read from the environment.

Variable names follow mailcow conventions: ``y``/``n`` booleans and ``*_FILE``
variants for secrets so they can come from Docker secrets.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .redirects import RedirectPattern

# What MCP clients can be allowed to do. Each permission is an OAuth scope "mail.<name>";
# users choose among the ones the server offers on the sign-in page.
PERMISSIONS = ("read", "modify", "delete", "send")
DEFAULT_PERMISSIONS = ("read", "modify", "send")
# The admin tools have a scope of their own, offered when MCP_ADMIN_USERS is set and granted
# only to those mailboxes, so that connecting an admin mailbox does not silently include them.
ADMIN_SCOPE = "mailcow.admin"


class ConfigError(ValueError):
    """Raised when the configuration is incomplete or inconsistent."""


LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _secret(name: str) -> str:
    """Read ``NAME`` or the file named by ``NAME_FILE``."""
    path = _env(f"{name}_FILE")
    if path:
        try:
            return Path(path).read_text().strip()
        except OSError as exc:
            raise ConfigError(f"{name}_FILE: cannot read {path}: {exc}") from exc
    return _env(name)


def _bool(name: str, default: bool) -> bool:
    raw = _env(name).lower()
    if not raw:
        return default
    if raw in ("y", "yes", "1", "true", "on"):
        return True
    if raw in ("n", "no", "0", "false", "off"):
        return False
    raise ConfigError(f"{name} must be y or n, got {raw!r}")


def _int(name: str, default: int, minimum: int = 0) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc
    if value < minimum:
        raise ConfigError(f"{name} must be at least {minimum}")
    return value


def _permissions() -> frozenset[str]:
    for old in ("MCP_READ_ONLY", "MCP_ALLOW_SEND"):
        if _env(old):
            # Refuse rather than ignore: an ignored MCP_READ_ONLY=y would silently allow writes.
            raise ConfigError(f"{old} was replaced by MCP_PERMISSIONS (e.g. MCP_PERMISSIONS=read,modify,send)")
    raw = [p.lower() for p in _list("MCP_PERMISSIONS")] or list(DEFAULT_PERMISSIONS)
    unknown = sorted(set(raw) - set(PERMISSIONS))
    if unknown:
        raise ConfigError(f"MCP_PERMISSIONS: unknown {', '.join(unknown)}; choose from {', '.join(PERMISSIONS)}")
    return frozenset(raw) | {"read"}


def _redirect_patterns() -> tuple[RedirectPattern, ...]:
    try:
        return tuple(RedirectPattern.parse(p) for p in _list("MCP_REDIRECT_URI_ALLOWLIST"))
    except ValueError as exc:
        raise ConfigError(f"MCP_REDIRECT_URI_ALLOWLIST: {exc}") from exc


def _list(name: str) -> list[str]:
    return [item.strip() for item in _env(name).split(",") if item.strip()]


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    # "starttls", "tls" or "none"
    security: str

    def __post_init__(self) -> None:
        if self.security not in ("starttls", "tls", "none"):
            raise ConfigError(f"security must be starttls, tls or none, got {self.security!r}")


@dataclass(frozen=True)
class Settings:
    transport: str = "http"
    public_url: str = ""
    listen_host: str = "0.0.0.0"  # noqa: S104 - container default, published only through nginx
    listen_port: int = 8000
    secret: bytes = b""
    log_level: str = "INFO"

    imap: Endpoint = field(default_factory=lambda: Endpoint("dovecot", 143, "starttls"))
    smtp: Endpoint = field(default_factory=lambda: Endpoint("postfix", 587, "starttls"))
    tls_verify: bool = False
    tls_server_name: str = ""

    store: str = "memory"
    redis_host: str = "redis-mailcow"
    redis_port: int = 6379
    redis_password: str = ""

    api_url: str = ""
    api_key: str = ""
    api_key_read_only: str = ""
    api_tls_verify: bool = False
    admin_users: frozenset[str] = frozenset()

    permissions: frozenset[str] = frozenset(DEFAULT_PERMISSIONS)
    access_token_ttl: int = 3600
    refresh_token_ttl: int = 30 * 24 * 3600
    redirect_uri_allowlist: tuple[RedirectPattern, ...] = ()
    trusted_proxies: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    login_rate_limit: int = 10
    registration_rate_limit: int = 20
    max_message_bytes: int = 50 * 1024 * 1024
    max_attachment_bytes: int = 10 * 1024 * 1024

    # stdio mode only
    username: str = ""
    password: str = ""

    @property
    def api_enabled(self) -> bool:
        return bool(self.api_url and (self.api_key or self.api_key_read_only))

    @property
    def scopes(self) -> frozenset[str]:
        """OAuth scopes this server grants at most."""
        admin = {ADMIN_SCOPE} if self.admin_users and self.api_enabled else set()
        return frozenset(f"mail.{p}" for p in self.permissions) | admin

    @property
    def api_writable(self) -> bool:
        return bool(self.api_url and self.api_key) and "modify" in self.permissions

    @property
    def read_key(self) -> str:
        return self.api_key_read_only or self.api_key

    @property
    def public_path(self) -> str:
        return urlsplit(self.public_url).path.rstrip("/")

    def is_admin(self, username: str) -> bool:
        return bool(self.api_enabled and username.lower() in self.admin_users)


def _load_secret(state_dir: str) -> bytes:
    """MCP_SECRET, MCP_SECRET_FILE, or a key generated once in MCP_STATE_DIR."""
    raw = _secret("MCP_SECRET")
    if raw:
        if len(raw) < 32:
            raise ConfigError("MCP_SECRET must be at least 32 characters")
        return raw.encode()
    if not state_dir:
        return b""
    path = Path(state_dir) / "secret"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_urlsafe(48))
    return path.read_text().strip().encode()


def load_settings(transport: str | None = None) -> Settings:
    transport = transport or _env("MCP_TRANSPORT", "http")
    if transport not in ("http", "stdio"):
        raise ConfigError(f"MCP_TRANSPORT must be http or stdio, got {transport!r}")

    stdio = transport == "stdio"
    # In the stack the server talks to the internal services; a local stdio
    # install talks to the public mail server and verifies its certificate.
    imap = Endpoint(
        _env("MCP_IMAP_HOST", "" if stdio else "dovecot"),
        _int("MCP_IMAP_PORT", 993 if stdio else 143, 1),
        _env("MCP_IMAP_SECURITY", "tls" if stdio else "starttls").lower(),
    )
    smtp = Endpoint(
        _env("MCP_SMTP_HOST", imap.host if stdio else "postfix"),
        _int("MCP_SMTP_PORT", 465 if stdio else 587, 1),
        _env("MCP_SMTP_SECURITY", "tls" if stdio else "starttls").lower(),
    )
    if not imap.host:
        raise ConfigError("MCP_IMAP_HOST is required in stdio mode (your mailcow hostname)")

    proxies = []
    for entry in _list("MCP_TRUSTED_PROXIES") or ["127.0.0.1/32", "::1/128"]:
        try:
            proxies.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as exc:
            raise ConfigError(f"MCP_TRUSTED_PROXIES: {exc}") from exc

    log_level = _env("MCP_LOG_LEVEL").upper() or "INFO"
    if log_level not in LOG_LEVELS:
        raise ConfigError(f"MCP_LOG_LEVEL must be one of {', '.join(LOG_LEVELS)}, got {log_level!r}")

    api_url = _env("MAILCOW_API_URL").rstrip("/")
    settings = Settings(
        transport=transport,
        public_url=_env("MCP_PUBLIC_URL").rstrip("/"),
        listen_host=_env("MCP_LISTEN_HOST", "0.0.0.0"),  # noqa: S104
        listen_port=_int("MCP_LISTEN_PORT", 8000, 1),
        secret=b"" if stdio else _load_secret(_env("MCP_STATE_DIR")),
        log_level=log_level,
        imap=imap,
        smtp=smtp,
        tls_verify=_bool("MCP_TLS_VERIFY", stdio),
        tls_server_name=_env("MCP_TLS_SERVER_NAME"),
        store=_env("MCP_STORE", "memory").lower(),
        redis_host=_env("MCP_REDIS_HOST", "redis-mailcow"),
        redis_port=_int("MCP_REDIS_PORT", 6379, 1),
        redis_password=_secret("REDISPASS"),
        api_url=api_url,
        api_key=_secret("MAILCOW_API_KEY"),
        api_key_read_only=_secret("MAILCOW_API_KEY_READ_ONLY"),
        api_tls_verify=_bool("MAILCOW_API_TLS_VERIFY", stdio),
        admin_users=frozenset(u.lower() for u in _list("MCP_ADMIN_USERS")),
        permissions=_permissions(),
        access_token_ttl=_int("MCP_ACCESS_TOKEN_TTL", 3600, 60),
        refresh_token_ttl=_int("MCP_REFRESH_TOKEN_TTL", 30 * 24 * 3600, 0),
        redirect_uri_allowlist=_redirect_patterns(),
        trusted_proxies=tuple(proxies),
        login_rate_limit=_int("MCP_LOGIN_RATE_LIMIT", 10, 1),
        registration_rate_limit=_int("MCP_REGISTRATION_RATE_LIMIT", 20, 1),
        max_message_bytes=_int("MCP_MAX_MESSAGE_BYTES", 50 * 1024 * 1024, 1024),
        max_attachment_bytes=_int("MCP_MAX_ATTACHMENT_BYTES", 10 * 1024 * 1024, 1024),
        username=_env("MAILCOW_USERNAME"),
        password=_secret("MAILCOW_PASSWORD"),
    )

    if settings.store not in ("memory", "redis"):
        raise ConfigError(f"MCP_STORE must be memory or redis, got {settings.store!r}")
    if stdio:
        if not settings.username or not settings.password:
            raise ConfigError("stdio mode needs MAILCOW_USERNAME and MAILCOW_PASSWORD (an app password)")
    else:
        if not settings.public_url:
            raise ConfigError("MCP_PUBLIC_URL is required, e.g. https://mail.example.com/mcp")
        parts = urlsplit(settings.public_url)
        local = parts.hostname in ("localhost", "127.0.0.1", "::1")
        if parts.scheme != "https" and not (parts.scheme == "http" and local):
            raise ConfigError("MCP_PUBLIC_URL must use https (http is allowed for localhost only)")
        if parts.query or parts.fragment:
            raise ConfigError("MCP_PUBLIC_URL must not have a query or fragment")
        if not settings.secret:
            raise ConfigError("Set MCP_SECRET (32+ characters), MCP_SECRET_FILE or MCP_STATE_DIR")
    if settings.admin_users and not settings.api_enabled:
        raise ConfigError("MCP_ADMIN_USERS needs MAILCOW_API_URL and an API key")
    return settings
