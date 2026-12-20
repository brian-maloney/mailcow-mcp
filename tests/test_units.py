import base64

import pytest

from mailcow_mcp import message as m
from mailcow_mcp.config import ConfigError, load_settings
from mailcow_mcp.crypto import Credentials, SealError, lookup_key, new_token, seal, unseal
from mailcow_mcp.imap import (
    Folder,
    Literal,
    MailError,
    _LiteralFeeder,
    astring,
    decode_folder,
    encode_folder,
    flag_arg,
    friendly_flags,
    parse_fetch,
    parse_list,
    pick_special_folders,
    quote,
    uid_set,
)
from mailcow_mcp.store import MemoryStore

SECRET = b"s" * 40


# --- IMAP encoding -------------------------------------------------------------


@pytest.mark.parametrize(
    "name,wire",
    [
        ("INBOX", "INBOX"),
        ("Entwürfe", "Entw&APw-rfe"),
        ("Tom & Jerry", "Tom &- Jerry"),
        ("Gelöschte Elemente", "Gel&APY-schte Elemente"),
        ("Корзина", "&BBoEPgRABDcEOAQ9BDA-"),
        ("台北", "&U,BTFw-"),
    ],
)
def test_modified_utf7_roundtrip(name, wire):
    assert encode_folder(name) == wire
    assert decode_folder(wire) == name


def test_literals_are_split_at_continuations():
    feeder = _LiteralFeeder(("SORT", "(ARRIVAL)", "UTF-8", b"TEXT", astring("ä"), b"OR", b"TO", astring("ö"), b"ALL"))
    assert feeder.head == ["SORT", "(ARRIVAL)", "UTF-8", b"TEXT", b"{2}"]
    assert feeder.next_chunk(b"") == "ä".encode() + b" OR TO {2}"
    assert feeder.next_chunk(b"") == "ö".encode() + b" ALL"
    with pytest.raises(Exception, match="unexpected continuation"):
        feeder.next_chunk(b"")
    with pytest.raises(MailError):
        _LiteralFeeder((astring("ä"), b"X\r\nY"))  # sent after a continuation, past imaplib's own check


def test_quote_and_astring():
    assert quote('a "b" \\c') == '"a \\"b\\" \\\\c"'
    assert astring("plain") == b'"plain"'
    lit = astring("Grüße")
    assert isinstance(lit, Literal) and lit == "Grüße".encode()
    with pytest.raises(MailError):
        quote("a\r\nb")
    with pytest.raises(MailError):
        astring("ä\r\nINJECT")


def test_uid_set_and_flags():
    assert uid_set([5, 3, 3, 9]) == "3,5,9"
    with pytest.raises(MailError):
        uid_set([])
    with pytest.raises(MailError):
        uid_set([0])
    assert flag_arg("seen") == "\\Seen"
    assert flag_arg("\\Flagged") == "\\Flagged"
    assert flag_arg("$Label1") == "$Label1"
    with pytest.raises(MailError):
        flag_arg("bad) (flag")
    assert friendly_flags(["\\Seen", "\\Recent", "$Work"]) == ["seen", "$Work"]


def test_parse_list_dovecot_lines():
    lines = [
        b'(\\HasNoChildren \\Trash) "/" Trash',
        b'(\\HasChildren) "/" "Projekte"',
        b'(\\HasNoChildren \\UnMarked) "/" "Projekte/Entw&APw-rfe"',
        b'(\\Noselect \\HasChildren) "/" "Shared"',
        (b'(\\HasNoChildren) "/" {11}', b'with "quote'),
    ]
    folders = parse_list(lines)
    assert [f.name for f in folders] == ["Trash", "Projekte", "Projekte/Entwürfe", "Shared", 'with "quote']
    assert folders[0].special_use == "trash"
    assert not folders[3].selectable


def test_parse_fetch_with_trailing_items():
    data = [
        (b"1 (UID 7 RFC822.SIZE 300 BODY[HEADER.FIELDS (SUBJECT)] {13}", b"Subject: a\r\n\r\n"),
        b" FLAGS (\\Seen $Work))",
        (b'2 (UID 9 FLAGS () INTERNALDATE "17-Dec-2026 14:15:24 +0000" BODY[] {5}', b"hello"),
        b")",
        b"3 (UID 11 FLAGS (\\Flagged))",
    ]
    items = parse_fetch(data)
    assert [(i.uid, i.flags, i.size) for i in items] == [
        (7, ["\\Seen", "$Work"], 300),
        (9, [], None),
        (11, ["\\Flagged"], None),
    ]
    assert items[1].body == b"hello"
    assert items[1].internaldate == "17-Dec-2026 14:15:24 +0000"


# --- messages --------------------------------------------------------------------


def test_html_to_text():
    html = (
        "<html><head><style>p{}</style><title>x</title></head><body><p>Hello&nbsp;<b>Ann</b></p>"
        "<script>alert(1)</script><ul><li>one</li><li>two</li></ul>"
        '<a href="https://example.com/x">link</a><a href="javascript:x()">bad</a></body></html>'
    )
    text = m.html_to_text(html)
    assert "Hello\xa0Ann" in text or "Hello Ann" in text
    assert "alert" not in text and "p{}" not in text
    assert "- one" in text and "- two" in text
    assert "link <https://example.com/x>" in text
    assert "javascript" not in text


MIXED = (
    b"From: Ann <ann@example.com>\r\nTo: bob@example.org, Carl <carl@example.org>\r\nSubject: Report\r\n"
    b"Message-ID: <m1@example.com>\r\nReferences: <r0@example.com>\r\nDate: Wed, 16 Dec 2026 10:00:00 +0100\r\n"
    b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="B"\r\n\r\n'
    b'--B\r\nContent-Type: multipart/alternative; boundary="A"\r\n\r\n'
    b"--A\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlain body\r\n"
    b"--A\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>HTML body</p>\r\n--A--\r\n"
    b'--B\r\nContent-Type: text/csv; name="data.csv"\r\nContent-Disposition: attachment; filename="data.csv"\r\n\r\n'
    b"a,b\r\n1,2\r\n"
    b'--B\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename="r.pdf"\r\n'
    b"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--B--\r\n"
)


def test_parse_body_and_attachments():
    msg = m.parse(MIXED)
    body, fmt = m.body_text(msg)
    assert (body, fmt) == ("Plain body", "text/plain")
    atts = m.attachments(msg)
    assert [(a.index, a.filename, a.content_type) for a in atts] == [
        (1, "data.csv", "text/csv"),
        (2, "r.pdf", "application/pdf"),
    ]
    assert atts[1].payload() == b"%PDF-1.4\n"
    env = m.envelope(msg)
    assert env["to"] == ["bob@example.org", "Carl <carl@example.org>"]
    assert env["date"] == "2026-12-16T10:00:00+01:00"
    assert m.reference_chain(msg) == ("<m1@example.com>", "<r0@example.com> <m1@example.com>")
    assert m.has_attachments("multipart/mixed; boundary=x")


def test_compose_reply_and_header_injection():
    sender = m.parse_recipients(["Alice <alice@example.com>"], "from")[0]
    msg = m.compose(
        sender=sender,
        to=m.parse_recipients(["bob@example.org"], "to"),
        bcc=m.parse_recipients(["hidden@example.net"], "bcc"),
        subject="Re: Hi",
        text="Thanks",
        in_reply_to="<m1@example.com>",
        references="<r0@example.com> <m1@example.com>",
        attachments=[m.Attachment("a.txt", "text/plain", b"x")],
    )
    raw = bytes(msg)
    assert b"In-Reply-To: <m1@example.com>" in raw
    assert b"Message-ID: <" in raw and b"@example.com>" in raw
    assert b"\r\n" in raw
    with pytest.raises(MailError):
        m.parse_recipients(["bob@example.org\r\nBcc: evil@example.com"], "to")
    with pytest.raises(MailError):
        m.parse_recipients(["not-an-address"], "to")
    with pytest.raises(MailError):
        m.compose(sender=sender, to=[], subject="x\nBcc: evil@example.com", text="")
    assert m.reply_subject("Re: x") == "Re: x"
    assert m.reply_subject("x") == "Re: x"
    assert m.forward_subject("WG: x") == "WG: x"


# --- crypto and store ---------------------------------------------------------------


def test_seal_roundtrip_and_isolation():
    token = new_token("mca")
    creds = Credentials("a@example.com", "a-long-app-password")  # too long to turn up by chance
    sealed = seal(SECRET, token, creds)
    blob = base64.urlsafe_b64decode(sealed)
    assert creds.password.encode() not in blob and creds.username.encode() not in blob
    assert unseal(SECRET, token, sealed) == creds
    with pytest.raises(SealError):
        unseal(SECRET, new_token("mca"), sealed)
    with pytest.raises(SealError):
        unseal(b"o" * 40, token, sealed)
    assert lookup_key(SECRET, token) != lookup_key(b"o" * 40, token)
    assert "pw" not in repr(Credentials("a", "pw"))


async def test_memory_store():
    store = MemoryStore()
    await store.put("k", {"a": 1}, 60)
    assert await store.get("k") == {"a": 1}
    assert await store.incr("c", 60) == 1
    assert await store.incr("c", 60) == 2
    await store.add_member("g", "x", 60)
    await store.add_member("g", "y", 60)
    assert await store.members("g") == {"x", "y"}
    await store.delete("k", "g")
    assert await store.get("k") is None
    assert await store.members("g") == set()
    await store.put("expired", {"a": 1}, 1)
    store._data["expired"] = (0.0, store._data["expired"][1])
    assert await store.get("expired") is None


def test_permissions_setting(monkeypatch):
    monkeypatch.setenv("MCP_IMAP_HOST", "mail.example.com")
    monkeypatch.setenv("MAILCOW_USERNAME", "a@example.com")
    monkeypatch.setenv("MAILCOW_PASSWORD", "pw")
    assert load_settings("stdio").scopes == {"mail.read", "mail.modify", "mail.send"}
    monkeypatch.setenv("MCP_PERMISSIONS", "Send, delete")
    assert load_settings("stdio").permissions == {"read", "send", "delete"}
    assert not load_settings("stdio").api_writable
    monkeypatch.setenv("MCP_PERMISSIONS", "read,erase")
    with pytest.raises(ConfigError, match="unknown erase"):
        load_settings("stdio")
    monkeypatch.setenv("MCP_PERMISSIONS", "read")
    monkeypatch.setenv("MCP_READ_ONLY", "y")  # replaced setting must not be silently ignored
    with pytest.raises(ConfigError, match="replaced by MCP_PERMISSIONS"):
        load_settings("stdio")


def test_special_folders_do_not_depend_on_list_order():
    def folders(*names):
        return [Folder(n, "/", [], special_use="trash") for n in names] + [Folder("Archiv", "/", [], "archive")]

    for order in (("Papierkorb", "Trash", "Deleted Items"), ("Trash", "Deleted Items", "Papierkorb")):
        assert pick_special_folders(folders(*order)) == {"trash": "Trash", "archive": "Archiv"}
    assert pick_special_folders(folders("Papierkorb", "Deleted Items"))["trash"] == "Deleted Items"
    assert pick_special_folders([Folder("Trash", "/", ["\\Noselect"], "trash")]) == {}
