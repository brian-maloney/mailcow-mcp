"""Token handling and credential sealing.

Tokens are random and opaque. The store never sees a token: records are
keyed by an HMAC of it, and the mailbox password inside a record is
encrypted under a key derived from the token. A dump of the store, even with
the server secret, does not yield usable credentials.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_INFO = b"mailcow-mcp credentials v1"


@dataclass(frozen=True)
class Credentials:
    username: str
    password: str

    def __repr__(self) -> str:  # never log the password
        return f"Credentials(username={self.username!r}, password=***)"

    @property
    def fingerprint(self) -> str:
        """Stable identifier for this username/password pair (for pooling)."""
        digest = hashlib.sha256(f"{self.username}\0{self.password}".encode()).hexdigest()
        return digest[:32]


class SealError(Exception):
    """The sealed blob could not be opened with the presented token."""


def new_token(prefix: str) -> str:
    """A 256-bit random token with a readable type prefix."""
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def lookup_key(secret: bytes, token: str) -> str:
    """Store key for a token: an HMAC so the store cannot be used to recover tokens."""
    return hmac.new(secret, token.encode(), hashlib.sha256).hexdigest()


def _derive(secret: bytes, token: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=secret, info=_INFO).derive(token.encode())


def seal(secret: bytes, token: str, creds: Credentials) -> str:
    nonce = secrets.token_bytes(12)
    payload = json.dumps({"u": creds.username, "p": creds.password}).encode()
    blob = AESGCM(_derive(secret, token)).encrypt(nonce, payload, lookup_key(secret, token).encode())
    return base64.urlsafe_b64encode(nonce + blob).decode()


def unseal(secret: bytes, token: str, sealed: str) -> Credentials:
    try:
        raw = base64.urlsafe_b64decode(sealed.encode())
        payload = AESGCM(_derive(secret, token)).decrypt(raw[:12], raw[12:], lookup_key(secret, token).encode())
        data = json.loads(payload)
        return Credentials(username=data["u"], password=data["p"])
    except (InvalidTag, ValueError, KeyError, TypeError) as exc:
        raise SealError("credentials cannot be opened with this token") from exc
