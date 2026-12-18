"""IMAP access to Dovecot, as the authenticated user.

``imaplib`` is synchronous, so every operation runs in a worker thread. Each
user gets one pooled connection, used by one call at a time.
"""

from __future__ import annotations

import asyncio
import base64
import imaplib
import logging
import re
import ssl
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import TypeVar

import anyio

from .config import Endpoint
from .crypto import Credentials

log = logging.getLogger(__name__)

T = TypeVar("T")

TIMEOUT = 60
IDLE_CLOSE = 300
# Dovecot never re-checks the password of a logged-in session, so a pooled session is replaced
# by a fresh login after this many seconds. This bounds how long a deleted app password keeps
# working for a client that stays busy.
MAX_SESSION_AGE = 120
CLIENT_NAME = "mailcow-mcp"


class MailError(Exception):
    """An error to show to the user: a bad folder, a missing message, a server refusal."""


class AuthenticationFailed(MailError):
    """Dovecot rejected the credentials (wrong, revoked app password, or IMAP access disabled)."""


class Unavailable(MailError):
    """The mail server could not be reached."""


# --- modified UTF-7 (RFC 3501 5.1.3) ---------------------------------------


def encode_folder(name: str) -> str:
    out: list[str] = []
    buf: list[str] = []

    def flush() -> None:
        if buf:
            raw = "".join(buf).encode("utf-16-be")
            out.append("&" + base64.b64encode(raw).decode().rstrip("=").replace("/", ",") + "-")
            buf.clear()

    for ch in name:
        if 0x20 <= ord(ch) <= 0x7E:
            flush()
            out.append("&-" if ch == "&" else ch)
        else:
            buf.append(ch)
    flush()
    return "".join(out)


def decode_folder(name: str) -> str:
    def repl(match: re.Match[str]) -> str:
        body = match.group(1)
        if not body:
            return "&"
        body = body.replace(",", "/")
        body += "=" * (-len(body) % 4)
        return base64.b64decode(body).decode("utf-16-be")

    return re.sub(r"&([A-Za-z0-9+,]*)-", repl, name)


# --- command arguments ------------------------------------------------------


def quote(value: str) -> str:
    """An IMAP quoted string. Only for ASCII without CR/LF."""
    if any(ch in value for ch in "\r\n\0"):
        raise MailError("text must not contain line breaks")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


# mailcow's own names (dovecot.folders.conf auto-creates these; SOGo uses them too)
STANDARD_FOLDERS = {"sent": "Sent", "trash": "Trash", "drafts": "Drafts", "junk": "Junk", "archive": "Archive"}


def pick_special_folders(folders: Iterable[Folder]) -> dict[str, str]:
    """One folder per special use. mailcow marks many names (Trash, Papierkorb, Deleted Items, ...)
    with the same special use; prefer mailcow's standard name, else the first name alphabetically,
    so the choice never depends on LIST order."""
    candidates: dict[str, list[str]] = {}
    for f in folders:
        if f.special_use and f.selectable:
            candidates.setdefault(f.special_use, []).append(f.name)
    chosen = {}
    for role, names in candidates.items():
        standard = STANDARD_FOLDERS.get(role, "")
        chosen[role] = next((n for n in names if n.lower() == standard.lower()), min(names))
    return chosen


class Literal(bytes):
    """A command argument sent as an IMAP literal (``{n}`` CRLF, then the bytes)."""


def astring(value: str) -> bytes:
    """A search/command string: quoted if ASCII, a literal otherwise (quoted strings are 7-bit)."""
    if value.isascii():
        return quote(value).encode()
    if any(ch in value for ch in "\r\n\0"):
        raise MailError("text must not contain line breaks")
    return Literal(value.encode("utf-8"))


_UNSAFE = re.compile(rb"[\r\n\0]")


class _LiteralFeeder:
    """Sends a command with literals through imaplib's continuation mechanism.

    imaplib refuses CR/LF inside arguments, so the command is split at each literal: the
    first line ends in ``{n}``, and after each continuation request (``+``) the next piece
    (the literal's bytes, then the arguments up to the next ``{n}``) is sent. imaplib uses
    the same mechanism for AUTHENTICATE; it needs a bound method, hence this class.
    """

    def __init__(self, args: tuple[object, ...]) -> None:
        first = next(i for i, a in enumerate(args) if isinstance(a, Literal))
        segments: list[list[bytes]] = [[]]
        literals: list[bytes] = []
        for arg in args[first:]:
            if isinstance(arg, Literal):
                literals.append(bytes(arg))
                segments.append([])
            elif arg is not None:  # imaplib skips None arguments too
                segments[-1].append(arg.encode("ascii") if isinstance(arg, str) else bytes(arg))
        # imaplib checks what it sends on the first line; the pieces sent later we check here
        for piece in [*literals, *(b for seg in segments for b in seg)]:
            if _UNSAFE.search(piece):
                raise MailError("NUL, CR and LF are not allowed in IMAP commands")
        # arguments before the first literal stay as they are (imaplib.uid() wants str command names)
        self.head: list[object] = [*args[:first], b"{%d}" % len(literals[0])]
        self._chunks: list[bytes] = []
        for i, literal in enumerate(literals):
            following = [b"{%d}" % len(literals[i + 1])] if i + 1 < len(literals) else []
            self._chunks.append(b" ".join([literal, *segments[i + 1], *following]))
        self._chunks.reverse()

    def next_chunk(self, _continuation: bytes) -> bytes:
        if not self._chunks:
            raise imaplib.IMAP4.error("unexpected continuation request")
        return self._chunks.pop()


def folder_arg(name: str) -> str:
    return quote(encode_folder(name))


def uid_set(uids: Iterable[int]) -> str:
    values = sorted({int(u) for u in uids})
    if not values or values[0] <= 0:
        raise MailError("message UIDs must be positive integers")
    return ",".join(str(u) for u in values)


_FLAG_NAMES = {
    "seen": r"\Seen",
    "flagged": r"\Flagged",
    "answered": r"\Answered",
    "draft": r"\Draft",
    "deleted": r"\Deleted",
}
_KEYWORD = re.compile(r"\$?[A-Za-z0-9_.\-]{1,64}")


def flag_arg(name: str) -> str:
    """Map a friendly flag name or a keyword (tag) to its IMAP form."""
    lowered = name.lower().lstrip("\\")
    if lowered in _FLAG_NAMES:
        return _FLAG_NAMES[lowered]
    if not _KEYWORD.fullmatch(name):
        raise MailError(f"invalid flag or keyword: {name!r}")
    return name


def friendly_flags(flags: Iterable[str]) -> list[str]:
    """System flags by friendly name in a fixed order, then keywords sorted."""
    reverse = {v.lower(): k for k, v in _FLAG_NAMES.items()}
    present = {f.lower() for f in flags}
    system = [name for name, flag in _FLAG_NAMES.items() if flag.lower() in present]
    keywords = sorted(f for f in flags if f.lower() not in reverse and f.lower() != r"\recent")
    return system + keywords


# --- response parsing -------------------------------------------------------

_LIST_RE = re.compile(rb'^\((?P<flags>[^)]*)\) (?P<delim>"[^"]*"|NIL) (?P<name>.+)$')
_STATUS_RE = re.compile(rb"^(?P<name>.+?) \((?P<items>[^)]*)\)$")


def _unquote(raw: bytes) -> str:
    text = raw.decode("utf-8", "replace").strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = re.sub(r"\\(.)", r"\1", text[1:-1])
    return text


@dataclass
class Folder:
    name: str
    delimiter: str
    flags: list[str]
    special_use: str | None = None
    messages: int | None = None
    unseen: int | None = None

    @property
    def selectable(self) -> bool:
        return not any(f.lower() in (r"\noselect", r"\nonexistent") for f in self.flags)


_SPECIAL = {
    r"\sent": "sent",
    r"\trash": "trash",
    r"\drafts": "drafts",
    r"\junk": "junk",
    r"\archive": "archive",
    r"\all": "all",
    r"\flagged": "flagged",
}


def parse_list(lines: list[bytes | tuple[bytes, bytes] | None]) -> list[Folder]:
    folders: list[Folder] = []
    for line in lines:
        if line is None:
            continue
        if isinstance(line, tuple):  # name sent as a literal
            line = line[0].rsplit(b" ", 1)[0] + b' "' + line[1].replace(b'"', b'\\"') + b'"'
        match = _LIST_RE.match(line)
        if not match:
            log.debug("unparsed LIST line: %r", line)
            continue
        flags = match.group("flags").decode().split()
        delim = match.group("delim")
        special = next((_SPECIAL[f.lower()] for f in flags if f.lower() in _SPECIAL), None)
        folders.append(
            Folder(
                name=decode_folder(_unquote(match.group("name"))),
                delimiter="" if delim == b"NIL" else _unquote(delim),
                flags=flags,
                special_use=special,
            )
        )
    return folders


_FETCH_UID = re.compile(rb"UID (\d+)")
_FETCH_FLAGS = re.compile(rb"FLAGS \(([^)]*)\)")
_FETCH_SIZE = re.compile(rb"RFC822\.SIZE (\d+)")
_FETCH_DATE = re.compile(rb'INTERNALDATE "([^"]+)"')


@dataclass
class Fetched:
    uid: int
    flags: list[str] = field(default_factory=list)
    size: int | None = None
    internaldate: str | None = None
    body: bytes = b""


def parse_fetch(data: list[bytes | tuple[bytes, bytes] | None]) -> list[Fetched]:
    """Parse ``UID FETCH`` output that requests at most one literal item."""
    results: list[Fetched] = []
    meta = b""
    body = b""

    def finish() -> None:
        nonlocal meta, body
        if meta:
            uid = _FETCH_UID.search(meta)
            if uid:
                item = Fetched(uid=int(uid.group(1)), body=body)
                if flags := _FETCH_FLAGS.search(meta):
                    item.flags = flags.group(1).decode().split()
                if size := _FETCH_SIZE.search(meta):
                    item.size = int(size.group(1))
                if date := _FETCH_DATE.search(meta):
                    item.internaldate = date.group(1).decode()
                results.append(item)
        meta, body = b"", b""

    for part in data:
        if part is None:
            continue
        if isinstance(part, tuple):
            if re.match(rb"^\d+ \(", part[0]):
                finish()
            meta += part[0]
            body = part[1]
        elif re.match(rb"^\d+ \(", part):
            finish()
            meta = part
        else:  # trailing items after a literal, e.g. b" FLAGS (\\Seen))"
            meta += part
    finish()
    return results


# --- connection -------------------------------------------------------------


def tls_context(verify: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        # Inside the mailcow network the services present the public
        # certificate on an internal name, as for SOGo (tlsVerifyMode=none).
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class ImapConnection:
    """One logged-in IMAP session. Not thread-safe; the pool serialises access."""

    def __init__(self, endpoint: Endpoint, tls_verify: bool, server_name: str = "") -> None:
        self.endpoint = endpoint
        self.tls_verify = tls_verify
        self.server_name = server_name
        self.conn: imaplib.IMAP4 | None = None
        self.capabilities: set[str] = set()
        self.selected: tuple[str, bool] | None = None
        self.last_used = time.monotonic()
        self.logged_in_at = 0.0
        self._special: dict[str, str] | None = None

    # connection lifecycle

    def connect(self) -> None:
        ep = self.endpoint
        ctx = tls_context(self.tls_verify)
        try:
            if ep.security == "tls":
                conn: imaplib.IMAP4 = imaplib.IMAP4_SSL(ep.host, ep.port, ssl_context=ctx, timeout=TIMEOUT)
            else:
                conn = imaplib.IMAP4(ep.host, ep.port, timeout=TIMEOUT)
                if ep.security == "starttls":
                    if self.server_name:
                        conn.host = self.server_name  # used for SNI and hostname checks
                    conn.starttls(ssl_context=ctx)
        except (OSError, imaplib.IMAP4.error, ssl.SSLError) as exc:
            raise Unavailable(f"cannot reach the IMAP server: {exc}") from exc
        self.conn = conn

    def login(self, creds: Credentials, client_ip: str | None = None) -> None:
        if self.conn is None:
            self.connect()
        conn = self.conn
        assert conn is not None
        if "LOGINDISABLED" in {c.upper() for c in conn.capabilities}:
            self.close()
            raise MailError("the IMAP server refuses plaintext logins; use starttls or tls")
        self._send_id(client_ip)
        try:
            conn.login(creds.username, creds.password)
        except imaplib.IMAP4.abort as exc:
            self.close()
            raise Unavailable(f"IMAP connection lost during login: {exc}") from exc
        except imaplib.IMAP4.error as exc:
            self.close()
            if "UNAVAILABLE" in str(exc):
                # Dovecot could not ask mailcow (e.g. PHP or the identity provider is down)
                raise Unavailable("the mail server cannot check logins right now") from exc
            raise AuthenticationFailed("the mail server rejected the login") from exc
        except OSError as exc:
            self.close()
            raise Unavailable(f"IMAP connection lost during login: {exc}") from exc
        self.capabilities = {c.upper() for c in conn.capabilities}
        try:
            typ, data = conn.capability()
            if typ == "OK" and data and data[0]:
                self.capabilities = {c.upper() for c in data[0].decode().split()}
        except imaplib.IMAP4.error:
            pass
        self.last_used = self.logged_in_at = time.monotonic()

    def _send_id(self, client_ip: str | None) -> None:
        """RFC 2971 ID. Dovecot uses x-originating-ip from login_trusted_networks only."""
        conn = self.conn
        if conn is None or "ID" not in {c.upper() for c in conn.capabilities}:
            return
        fields = ['"name"', quote(CLIENT_NAME)]
        if client_ip:
            fields += ['"x-originating-ip"', quote(client_ip)]
        try:
            conn.xatom("ID", "(" + " ".join(fields) + ")")
        except (imaplib.IMAP4.error, OSError, MailError):
            log.debug("IMAP ID failed", exc_info=True)

    def close(self) -> None:
        conn, self.conn = self.conn, None
        self.selected = None
        if conn is None:
            return
        try:
            conn.logout()
        except Exception:  # noqa: BLE001 - best effort on a possibly dead socket
            try:
                conn.shutdown()
            except Exception:  # noqa: BLE001,S110
                pass

    def alive(self) -> bool:
        if self.conn is None:
            return False
        try:
            return self.conn.noop()[0] == "OK"
        except (imaplib.IMAP4.error, OSError):
            return False

    # helpers

    def _c(self) -> imaplib.IMAP4:
        if self.conn is None:
            raise Unavailable("IMAP connection is closed")
        self.last_used = time.monotonic()
        return self.conn

    def _check(self, typ: str, data: list, what: str) -> list:
        if typ != "OK":
            detail = b" ".join(d for d in data if isinstance(d, bytes)).decode("utf-8", "replace")
            raise MailError(f"{what} failed: {detail or typ}")
        return data

    def _cmd(self, what: str, fn: Callable[..., tuple[str, list]], *args: object) -> list:
        # A line break would end the command and start another one. Some Python versions'
        # imaplib refuses them and others do not, so check here for all of them.
        for arg in args:
            if isinstance(arg, (str, bytes)) and not isinstance(arg, Literal):
                if _UNSAFE.search(arg.encode() if isinstance(arg, str) else arg):
                    raise MailError("NUL, CR and LF are not allowed in IMAP commands")
        if any(isinstance(a, Literal) for a in args):
            feeder = _LiteralFeeder(args)
            args = tuple(feeder.head)
            self._c().literal = feeder.next_chunk
        try:
            typ, data = fn(*args)
        except imaplib.IMAP4.abort as exc:
            self.close()
            raise Unavailable(f"IMAP connection lost: {exc}") from exc
        except imaplib.IMAP4.error as exc:
            raise MailError(f"{what} failed: {exc}") from exc
        except OSError as exc:
            self.close()
            raise Unavailable(f"IMAP connection lost: {exc}") from exc
        finally:
            # never let a literal meant for this command attach itself to the next one
            if self.conn is not None:
                self.conn.literal = None
        return self._check(typ, data, what)

    def has(self, capability: str) -> bool:
        return capability.upper() in self.capabilities

    # folders

    def list_folders(self, with_counts: bool = False) -> list[Folder]:
        conn = self._c()
        folders = parse_list(self._cmd("LIST", conn.list, '""', '"*"'))
        if with_counts:
            for folder in folders:
                if not folder.selectable:
                    continue
                try:
                    data = self._cmd("STATUS", conn.status, folder_arg(folder.name), "(MESSAGES UNSEEN)")
                except MailError:
                    continue
                raw = data[0] if data and isinstance(data[0], bytes) else b""
                if m := re.search(rb"MESSAGES (\d+)", raw):
                    folder.messages = int(m.group(1))
                if m := re.search(rb"UNSEEN (\d+)", raw):
                    folder.unseen = int(m.group(1))
        self._special = pick_special_folders(folders)
        return folders

    def special_folder(self, role: str) -> str | None:
        if self._special is None:
            self.list_folders()
        assert self._special is not None
        found = self._special.get(role)
        if found:
            return found
        # Fall back to mailcow's default names when SPECIAL-USE is missing.
        name = STANDARD_FOLDERS.get(role)
        if name and any(f.lower() == name.lower() for f in self._special.values()):
            return name
        return name if name and self.folder_exists(name) else None

    def folder_exists(self, name: str) -> bool:
        conn = self._c()
        data = self._cmd("LIST", conn.list, '""', folder_arg(name))
        return any(d for d in data if d)

    def select(self, folder: str, readonly: bool = True) -> int:
        conn = self._c()
        try:
            typ, data = conn.select(folder_arg(folder), readonly=readonly)
        except imaplib.IMAP4.abort as exc:
            self.close()
            raise Unavailable(f"IMAP connection lost: {exc}") from exc
        except imaplib.IMAP4.error as exc:
            raise MailError(f"cannot open folder {folder!r}: {exc}") from exc
        if typ != "OK":
            raise MailError(f"cannot open folder {folder!r}: it does not exist or is not accessible")
        self.selected = (folder, readonly)
        try:
            return int(data[0]) if data and data[0] else 0
        except ValueError:
            return 0

    def create_folder(self, name: str) -> None:
        conn = self._c()
        self._cmd("CREATE", conn.create, folder_arg(name))
        self._special = None
        try:
            conn.subscribe(folder_arg(name))
        except imaplib.IMAP4.error:
            pass

    # messages

    def search(self, criteria: list[bytes], newest_first: bool = True) -> list[int]:
        """UID SEARCH (or UID SORT when available). Criteria are pre-encoded atoms."""
        conn = self._c()
        crit = criteria or [b"ALL"]
        charset = ["UTF-8"] if any(isinstance(c, Literal) for c in crit) else []
        if self.has("SORT"):
            # Sort ascending and reverse here: with REVERSE ARRIVAL, messages that arrived in
            # the same second keep ascending order (ties break by sequence number).
            data = self._cmd("SORT", conn.uid, "SORT", "(ARRIVAL)", charset[0] if charset else "US-ASCII", *crit)
            uids = [int(x) for x in (data[0] or b"").split()]
            return list(reversed(uids)) if newest_first else uids
        args = (["CHARSET", "UTF-8"] if charset else []) + list(crit)
        data = self._cmd("SEARCH", conn.uid, "SEARCH", *args)
        uids = sorted(int(x) for x in (data[0] or b"").split())
        return list(reversed(uids)) if newest_first else uids

    def fetch(self, uids: Iterable[int], items: str) -> list[Fetched]:
        conn = self._c()
        # imaplib accumulates unsolicited FETCH responses (flag changes by other
        # clients) and would hand them back with ours.
        conn.untagged_responses.pop("FETCH", None)
        data = self._cmd("FETCH", conn.uid, "FETCH", uid_set(uids), items)
        merged: dict[int, Fetched] = {}
        for item in parse_fetch(data):
            seen = merged.get(item.uid)
            if seen is None or (item.body and not seen.body):
                merged[item.uid] = item
        return list(merged.values())

    def fetch_one(self, uid: int, items: str) -> Fetched:
        found = [f for f in self.fetch([uid], items) if f.uid == uid]
        if not found:
            raise MailError(f"message UID {uid} not found in the selected folder")
        return found[0]

    def store(self, uids: Iterable[int], op: str, flags: list[str]) -> None:
        """``op`` is ``+`` or ``-``; responses are silenced."""
        if not flags:
            return
        if op not in ("+", "-"):
            raise ValueError(op)
        conn = self._c()
        self._cmd("STORE", conn.uid, "STORE", uid_set(uids), f"{op}FLAGS.SILENT", "(" + " ".join(flags) + ")")

    def move(self, uids: Iterable[int], destination: str) -> None:
        conn = self._c()
        uset = uid_set(uids)
        if self.has("MOVE"):
            self._cmd("MOVE", conn.uid, "MOVE", uset, folder_arg(destination))
            return
        self._require_uidplus("move messages")
        self._cmd("COPY", conn.uid, "COPY", uset, folder_arg(destination))
        self.expunge_uids([int(u) for u in uset.split(",")])

    def expunge_uids(self, uids: Iterable[int]) -> None:
        """Delete exactly these messages for good (flag \\Deleted, then UID EXPUNGE)."""
        uids = list(uids)
        self._require_uidplus("delete messages")
        self.store(uids, "+", [r"\Deleted"])
        self._cmd("EXPUNGE", self._c().uid, "EXPUNGE", uid_set(uids))

    def _require_uidplus(self, what: str) -> None:
        # A plain EXPUNGE would also remove messages other clients flagged \Deleted.
        if not self.has("UIDPLUS"):
            raise MailError(f"cannot {what}: the IMAP server lacks UIDPLUS, needed to expunge only the chosen messages")

    def append(self, folder: str, message: bytes, flags: list[str]) -> int | None:
        conn = self._c()

        def append(mailbox: str, flag_list: str) -> tuple[str, list]:
            # the message goes out as a literal, so it may (and does) contain CRLF
            return conn.append(mailbox, flag_list, None, message)

        data = self._cmd("APPEND", append, folder_arg(folder), "(" + " ".join(flags) + ")")
        # UIDPLUS: [APPENDUID <validity> <uid>]
        text = b" ".join(d for d in data if isinstance(d, bytes))
        match = re.search(rb"APPENDUID \d+ (\d+)", text)
        if not match and conn.untagged_responses.get("APPENDUID"):
            match = re.search(rb"\d+ (\d+)", conn.untagged_responses["APPENDUID"][-1] or b"")
        return int(match.group(1)) if match else None


# --- pool -------------------------------------------------------------------


@dataclass
class _Slot:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    conn: ImapConnection | None = None


class ImapPool:
    """One connection per user and password, closed after ``IDLE_CLOSE`` seconds of disuse and
    logged in again after ``MAX_SESSION_AGE`` seconds, so that a revoked password stops working."""

    def __init__(self, endpoint: Endpoint, tls_verify: bool, server_name: str = "") -> None:
        self.endpoint = endpoint
        self.tls_verify = tls_verify
        self.server_name = server_name
        self._slots: dict[str, _Slot] = {}
        self._reaper: asyncio.Task[None] | None = None

    def new_connection(self) -> ImapConnection:
        return ImapConnection(self.endpoint, self.tls_verify, self.server_name)

    async def verify(self, creds: Credentials, client_ip: str | None = None) -> None:
        """Check credentials with a fresh login, then log out."""

        def run() -> None:
            conn = self.new_connection()
            try:
                conn.login(creds, client_ip)
            finally:
                conn.close()

        await anyio.to_thread.run_sync(run)

    async def run(self, creds: Credentials, fn: Callable[[ImapConnection], T], client_ip: str | None = None) -> T:
        self._ensure_reaper()
        key = creds.fingerprint
        slot = self._slots.setdefault(key, _Slot())
        async with slot.lock:

            def work() -> T:
                conn = slot.conn
                now = time.monotonic()
                if conn is not None and (
                    now - conn.logged_in_at > MAX_SESSION_AGE or (now - conn.last_used > 30 and not conn.alive())
                ):
                    conn.close()
                    conn = None
                    slot.conn = None
                if conn is None or conn.conn is None:
                    conn = self.new_connection()
                    conn.login(creds, client_ip)
                    slot.conn = conn
                try:
                    return fn(conn)
                except Unavailable:
                    conn.close()
                    slot.conn = None
                    raise

            return await anyio.to_thread.run_sync(work)

    def _ensure_reaper(self) -> None:
        if self._reaper is None or self._reaper.done():
            try:
                self._reaper = asyncio.get_running_loop().create_task(self._reap())
            except RuntimeError:
                self._reaper = None

    async def _reap(self) -> None:
        while self._slots:
            await asyncio.sleep(30)
            now = time.monotonic()
            for key, slot in list(self._slots.items()):
                if slot.lock.locked():
                    continue
                conn = slot.conn
                if conn is None or now - conn.last_used > IDLE_CLOSE:
                    self._slots.pop(key, None)
                    if conn is not None:
                        await anyio.to_thread.run_sync(conn.close)

    async def close(self) -> None:
        if self._reaper is not None:
            self._reaper.cancel()
        for slot in self._slots.values():
            if slot.conn is not None:
                await anyio.to_thread.run_sync(slot.conn.close)
        self._slots.clear()
