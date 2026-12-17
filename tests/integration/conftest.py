"""Integration tests against a real Dovecot (mailcow's build) and a local SMTP server.

docker compose -f tests/integration/docker-compose.yml -p mailcow-mcp-it up -d
MAILCOW_MCP_IT=1 pytest tests/integration
"""

import datetime
import os
import socket
import ssl
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult, LoginPassword
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from mailcow_mcp.config import Endpoint
from mailcow_mcp.crypto import Credentials
from mailcow_mcp.imap import ImapConnection, folder_arg

requires_dovecot = pytest.mark.skipif(
    not os.environ.get("MAILCOW_MCP_IT"), reason="set MAILCOW_MCP_IT=1 and start tests/integration/docker-compose.yml"
)

IMAP_PORT = int(os.environ.get("MCP_IT_IMAP_PORT", "11143"))
ALICE = Credentials("alice@example.com", "alice-app-password")
BOB = Credentials("bob@example.com", "bob-app-password")
DEFAULT_FOLDERS = {"INBOX", "Sent", "Drafts", "Trash", "Junk", "Archive"}


def imap(creds: Credentials = ALICE) -> ImapConnection:
    conn = ImapConnection(Endpoint("127.0.0.1", IMAP_PORT, "starttls"), tls_verify=False)
    conn.login(creds)
    return conn


def reset_mailbox(creds: Credentials = ALICE) -> None:
    """Empty every folder and remove the ones tests created."""
    conn = imap(creds)
    try:
        folders = conn.list_folders()
        for f in folders:
            if not f.selectable:
                continue
            conn.select(f.name, readonly=False)
            uids = conn.search([b"ALL"])
            if uids:
                conn.store(uids, "+", ["\\Deleted"])
                conn.expunge(",".join(map(str, uids)))
        assert conn.conn is not None
        conn.conn.unselect()
        for f in sorted(folders, key=lambda f: -len(f.name)):
            if f.name not in DEFAULT_FOLDERS:
                conn.conn.delete(folder_arg(f.name))
    finally:
        conn.close()


def append(raw: bytes, folder: str = "INBOX", flags: list[str] | None = None, creds: Credentials = ALICE) -> int:
    conn = imap(creds)
    try:
        uid = conn.append(folder, raw, flags or [])
        assert uid is not None
        return uid
    finally:
        conn.close()


# --- SMTP --------------------------------------------------------------------------


@dataclass
class Received:
    mail_from: str
    rcpt_tos: list[str]
    data: bytes


@dataclass
class SmtpSink:
    port: int
    messages: list[Received] = field(default_factory=list)


class _Handler:
    def __init__(self, sink: SmtpSink) -> None:
        self.sink = sink

    async def handle_DATA(self, server, session, envelope):  # noqa: N802 - aiosmtpd hook name
        if not session.authenticated:
            return "530 5.7.0 Authentication required"
        self.sink.messages.append(Received(envelope.mail_from, list(envelope.rcpt_tos), envelope.content))
        return "250 OK"

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):  # noqa: N802
        if address.endswith("@refused.example"):
            return "550 5.1.1 no such user"
        envelope.rcpt_tos.append(address)
        return "250 OK"


def _authenticator(server, session, envelope, mechanism, auth_data):
    if isinstance(auth_data, LoginPassword):
        user, pw = auth_data.login.decode(), auth_data.password.decode()
        if (user, pw) in ((ALICE.username, ALICE.password), (BOB.username, BOB.password)):
            return AuthResult(success=True)
    return AuthResult(success=False, handled=False)


def _self_signed(tmp: Path) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mail.example.com")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    (tmp / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp / "key.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(tmp / "cert.pem", tmp / "key.pem")
    return ctx


@pytest.fixture(scope="session")
def smtp_sink(tmp_path_factory):
    tls = _self_signed(tmp_path_factory.mktemp("tls"))
    with socket.socket() as probe:  # aiosmtpd needs a concrete port
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    sink = SmtpSink(port=port)
    controller = Controller(
        _Handler(sink),
        hostname="127.0.0.1",
        port=port,
        tls_context=tls,
        require_starttls=True,
        authenticator=_authenticator,
        auth_require_tls=True,
    )
    controller.start()
    yield sink
    controller.stop()


@pytest.fixture
def mail_env(monkeypatch, smtp_sink):
    reset_mailbox()
    smtp_sink.messages.clear()
    for key in list(os.environ):
        if key.startswith(("MCP_", "MAILCOW_API")):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("MCP_IMAP_HOST", "127.0.0.1")
    monkeypatch.setenv("MCP_IMAP_PORT", str(IMAP_PORT))
    monkeypatch.setenv("MCP_IMAP_SECURITY", "starttls")
    monkeypatch.setenv("MCP_SMTP_HOST", "127.0.0.1")
    monkeypatch.setenv("MCP_SMTP_PORT", str(smtp_sink.port))
    monkeypatch.setenv("MCP_SMTP_SECURITY", "starttls")
    monkeypatch.setenv("MCP_TLS_VERIFY", "n")
    monkeypatch.setenv("MAILCOW_USERNAME", ALICE.username)
    monkeypatch.setenv("MAILCOW_PASSWORD", ALICE.password)
    return smtp_sink
