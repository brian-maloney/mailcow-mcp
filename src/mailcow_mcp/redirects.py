"""OAuth redirect URI checks.

A redirect URI decides where the authorization code goes, so it is parsed strictly and
compared part by part. Anything a browser might read differently from Python's URL parser
(user info, backslashes, spaces, control characters, unusual host characters) is refused
outright rather than interpreted.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_BLOCKED_SCHEMES = {"javascript", "data", "file", "vbscript", "about", "blob"}
_DEFAULT_PORTS = {"http": 80, "https": 443}
_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*")
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?"
_HOST = re.compile(rf"(?:{_LABEL}\.)*{_LABEL}\.?|\[[0-9a-f:.]+\]")
_UNSAFE = re.compile(r"[\x00-\x20\x7f\\]")
_PATTERN_NETLOC = re.compile(r"(?P<host>\[[0-9a-f:.]+\]|[^:\[\]]+)(?::(?P<port>[0-9]+|\*))?")


def is_loopback_host(host: str) -> bool:
    """localhost, 127.0.0.0/8 or [::1]: the user's own machine (RFC 8252 7.3)."""
    if host in ("localhost", "localhost."):
        return True
    try:
        return ipaddress.ip_address(host.removeprefix("[").removesuffix("]")).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class RedirectURI:
    scheme: str
    host: str  # lowercase; "" for app schemes without one (com.example.app:/callback)
    port: int | None  # effective port: explicit, or the scheme's default
    path: str  # path plus "?query" if there is one

    @property
    def is_loopback(self) -> bool:
        return is_loopback_host(self.host)

    @property
    def display(self) -> str:
        """Where the code goes, for the consent page."""
        if not self.host:
            return f"{self.scheme}:"
        default = _DEFAULT_PORTS.get(self.scheme)
        return self.host if self.port in (None, default) else f"{self.host}:{self.port}"


def parse_redirect_uri(uri: str) -> RedirectURI | None:
    """The URI's parts, or None if it is not acceptable as a redirect URI at all."""
    if _UNSAFE.search(uri):
        return None
    parts = urlsplit(uri)
    scheme = parts.scheme.lower()
    if not _SCHEME.fullmatch(scheme) or scheme in _BLOCKED_SCHEMES or parts.fragment or "#" in uri:
        return None
    if "@" in parts.netloc:
        return None
    if not parts.netloc:
        if scheme in _DEFAULT_PORTS:
            return None
        return RedirectURI(scheme, "", None, _path(parts.path, parts.query))
    host = (parts.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"  # IPv6, as written in URIs
    if not _HOST.fullmatch(host):
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    return RedirectURI(scheme, host, port or _DEFAULT_PORTS.get(scheme), _path(parts.path, parts.query))


def _path(path: str, query: str) -> str:
    return path + ("?" + query if query else "")


@dataclass(frozen=True)
class RedirectPattern:
    """One MCP_REDIRECT_URI_ALLOWLIST entry.

    ``scheme://host[:port][/path]``: the scheme and host must match exactly, except that a host
    of ``*.example.com`` matches any subdomain of example.com. The port may be ``*`` (any port);
    without one, only the scheme's default port matches. The path may use ``*`` wildcards;
    without a path, any path matches.
    """

    source: str
    scheme: str
    host: str
    port: str  # "", "*" or digits
    path: str

    @classmethod
    def parse(cls, pattern: str) -> RedirectPattern:
        if _UNSAFE.search(pattern) or "#" in pattern:
            raise ValueError(f"invalid redirect URI pattern {pattern!r}")
        parts = urlsplit(pattern)
        scheme = parts.scheme.lower()
        if not _SCHEME.fullmatch(scheme) or scheme in _BLOCKED_SCHEMES:
            raise ValueError(f"invalid scheme in redirect URI pattern {pattern!r}")
        netloc = parts.netloc.lower()
        if not netloc:
            if scheme in _DEFAULT_PORTS:
                raise ValueError(f"redirect URI pattern {pattern!r} needs a host")
            return cls(pattern, scheme, "", "", _path(parts.path, parts.query))
        m = _PATTERN_NETLOC.fullmatch(netloc)
        host = m.group("host") if m else ""
        if not m or not _HOST.fullmatch(host.removeprefix("*.")):
            raise ValueError(f"invalid host in redirect URI pattern {pattern!r} (user info is not allowed)")
        if scheme == "http" and not is_loopback_host(host):
            raise ValueError(f"redirect URI pattern {pattern!r}: plain http is only allowed for localhost")
        return cls(pattern, scheme, host, m.group("port") or "", _path(parts.path, parts.query))

    def matches(self, uri: RedirectURI) -> bool:
        if uri.scheme != self.scheme:
            return False
        if self.host.startswith("*."):
            if not uri.host.endswith(self.host[1:]):
                return False
        elif uri.host != self.host:
            return False
        if self.port == "":
            if uri.port != _DEFAULT_PORTS.get(self.scheme):
                return False
        elif self.port != "*" and uri.port != int(self.port):
            return False
        return not self.path or fnmatch.fnmatchcase(uri.path, self.path)
