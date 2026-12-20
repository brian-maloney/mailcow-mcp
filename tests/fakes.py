"""An in-memory mailbox and SMTP submission, so the tools can be tested without Dovecot.

Only the ImapConnection methods the tools call are implemented; tests/integration runs the same
tools against mailcow's real Dovecot."""

import re
from email import message_from_bytes
from email.message import EmailMessage
from email.policy import default as default_policy
from typing import Any

from mailcow_mcp.imap import Fetched, Folder, MailError

ROLES = {"Sent": "sent", "Drafts": "drafts", "Trash": "trash", "Junk": "junk", "Archive": "archive"}


class FakeMailbox:
    """Stands in for both the pool (``run``) and the connection handed to the tools."""

    def __init__(self) -> None:
        self.folders: dict[str, dict[int, tuple[bytes, list[str]]]] = {n: {} for n in ("INBOX", *ROLES)}
        self.next_uid = 1
        self.current = ""

    # test helpers

    def add(self, raw: bytes, folder: str = "INBOX", flags: list[str] | None = None) -> int:
        uid = self.next_uid
        self.next_uid += 1
        self.folders[folder][uid] = (raw, list(flags or []))
        return uid

    def only(self, folder: str) -> EmailMessage:
        ((raw, _flags),) = self.folders[folder].values()
        return read(raw)

    # ImapPool

    async def run(self, creds: Any, fn: Any, client_ip: str | None = None) -> Any:
        return fn(self)

    async def close(self) -> None:
        pass

    # ImapConnection

    def list_folders(self, with_counts: bool = False) -> list[Folder]:
        return [Folder(name=n, delimiter="/", flags=[], special_use=ROLES.get(n)) for n in self.folders]

    def special_folder(self, role: str) -> str | None:
        return next((n for n, r in ROLES.items() if r == role and n in self.folders), None)

    def folder_exists(self, name: str) -> bool:
        return name in self.folders

    def select(self, folder: str, readonly: bool = True) -> int:
        if folder not in self.folders:
            raise MailError(f"cannot open folder {folder!r}: it does not exist or is not accessible")
        self.current = folder
        return len(self.folders[folder])

    def search(self, criteria: list[bytes], newest_first: bool = True) -> list[int]:
        box = self.folders[self.current]
        if criteria[0] == b"UID":
            uids = [int(u) for u in criteria[1].split(b",") if int(u) in box]
        elif criteria[:2] == [b"HEADER", b"Message-ID"]:
            wanted = bytes(criteria[2]).strip(b'"').decode()
            uids = [u for u, (raw, _) in box.items() if read(raw)["Message-ID"] == wanted]
        else:
            uids = list(box)
        return sorted(uids, reverse=newest_first)

    def fetch(self, uids: Any, items: str) -> list[Fetched]:
        box = self.folders[self.current]
        return [
            Fetched(uid=u, flags=list(box[u][1]), size=len(box[u][0]), internaldate=None, body=box[u][0])
            for u in uids
            if u in box
        ]

    def fetch_one(self, uid: int, items: str) -> Fetched:
        found = self.fetch([uid], items)
        if not found:
            raise MailError(f"message UID {uid} not found in the selected folder")
        return found[0]

    def append(self, folder: str, message: bytes, flags: list[str]) -> int:
        return self.add(message, folder, flags)

    def store(self, uids: Any, op: str, flags: list[str]) -> None:
        for u in uids:
            have = self.folders[self.current][u][1]
            for f in flags:
                if op == "+" and f not in have:
                    have.append(f)
                if op == "-" and f in have:
                    have.remove(f)

    def move(self, uids: Any, destination: str) -> None:
        for u in list(uids):
            raw, flags = self.folders[self.current].pop(u)
            self.add(raw, destination, flags)


class FakeSmtp:
    def __init__(self) -> None:
        self.sent: list[tuple[EmailMessage, list[str]]] = []
        self.error: Exception | None = None

    async def send(self, creds: Any, msg: EmailMessage, recipients: list[str]) -> dict[str, tuple[int, bytes]]:
        if self.error:
            raise self.error
        self.sent.append((read(bytes(msg)), recipients))
        return {r: (550, b"no such user") for r in recipients if r.endswith("@refused.example")}


def read(raw: bytes) -> EmailMessage:
    msg = message_from_bytes(re.sub(rb"(?<!\r)\n", b"\r\n", raw), policy=default_policy)
    assert isinstance(msg, EmailMessage)
    return msg
