"""Every mail tool through the MCP protocol, against real Dovecot and an SMTP server."""

import base64
from email import message_from_bytes
from email.policy import default as default_policy
from typing import Any

import pytest
from mcp import Client

from mailcow_mcp.config import Endpoint, load_settings
from mailcow_mcp.crypto import Credentials
from mailcow_mcp.imap import MAX_SESSION_AGE, AuthenticationFailed, ImapPool, _Slot
from mailcow_mcp.server import build, close_runtime

from .conftest import ALICE, IMAP_PORT, append, imap, requires_dovecot

pytestmark = requires_dovecot

PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


def simple(
    subject: str,
    body: str = "Hello",
    sender: str = "Bob <bob@example.com>",
    msgid: str | None = None,
    extra: str = "",
    date: str = "Wed, 16 Dec 2026 10:00:00 +0100",
) -> bytes:
    headers = (
        f"From: {sender}\r\nTo: Alice <alice@example.com>\r\nSubject: {subject}\r\nDate: {date}\r\n"
        f"Message-ID: {msgid or '<' + subject.replace(' ', '.') + '@example.com>'}\r\n{extra}"
        "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
    )
    return headers.encode() + body.encode() + b"\r\n"


def with_attachments() -> bytes:
    png = base64.b64encode(PNG).decode()
    return (
        "From: Carol <carol@example.org>\r\nTo: alice@example.com\r\nSubject: Quarterly report\r\n"
        "Date: Tue, 15 Dec 2026 09:00:00 +0000\r\nMessage-ID: <report@example.org>\r\nMIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="XX"\r\n\r\n'
        "--XX\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
        "<html><body><h1>Report</h1><p>Numbers attached.</p><script>evil()</script></body></html>\r\n"
        '--XX\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename="q4.csv"\r\n\r\n'
        "region,total\r\neu,42\r\n"
        '--XX\r\nContent-Type: image/png\r\nContent-Disposition: attachment; filename="chart.png"\r\n'
        f"Content-Transfer-Encoding: base64\r\n\r\n{png}\r\n"
        '--XX\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename="full.pdf"\r\n'
        "Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--XX--\r\n"
    ).encode()


async def call(client: Client, tool: str, /, **args: Any) -> Any:
    result = await client.call_tool(tool, args)
    if result.is_error:
        raise AssertionError(result.content[0].text)
    return result.structured_content or result.content


async def call_error(client: Client, tool: str, /, **args: Any) -> str:
    result = await client.call_tool(tool, args)
    assert result.is_error, result
    return result.content[0].text


@pytest.fixture
async def make_server(mail_env):
    """Builds servers from the current environment and closes their IMAP connections afterwards.

    Each server keeps a logged-in connection in its pool; left open, they pile up until Dovecot's
    mail_max_userip_connections (10) refuses further logins."""
    runtimes = []

    def make():
        srv, rt = build(load_settings("stdio"))
        runtimes.append(rt)
        return srv

    yield make
    for rt in runtimes:
        await close_runtime(rt)


@pytest.fixture
def server(make_server):
    return make_server()


async def test_list_folders(server):
    append(simple("one"))
    async with Client(server) as client:
        result = await call(client, "list_folders")
    by_name = {f["name"]: f for f in result["folders"]}
    assert by_name["INBOX"]["special_use"] == "inbox"
    assert by_name["INBOX"]["messages"] == 1 and by_name["INBOX"]["unread"] == 1
    assert {by_name[n]["special_use"] for n in ("Sent", "Drafts", "Trash", "Junk", "Archive")} == {
        "sent",
        "drafts",
        "trash",
        "junk",
        "archive",
    }


async def test_search(server):
    append(
        simple(
            "Grüße aus Köln",
            body="Schöne Grüße",
            date="Mon, 14 Dec 2026 10:00:00 +0100",
            extra="Cc: =?utf-8?q?J=C3=BCrgen_Gro=C3=9F?= <jg@example.com>\r\n",
        )
    )
    append(
        simple("Invoice 2026-17", sender="Billing <billing@shop.example>", date="Tue, 15 Dec 2026 10:00:00 +0100"),
        flags=["\\Seen", "\\Flagged"],
    )
    append(simple("Lunch?", date="Wed, 16 Dec 2026 10:00:00 +0100"), folder="Archive", flags=["\\Seen"])
    async with Client(server) as client:
        r = await call(client, "search_messages")
        assert r["total"] == 2
        assert [m["subject"] for m in r["messages"]] == ["Invoice 2026-17", "Grüße aus Köln"]  # newest first
        assert (await call(client, "search_messages", text="Grüße"))["total"] == 1
        assert (await call(client, "search_messages", subject="köln"))["total"] == 1
        # several literals in one command: the recipient goes to TO, CC and BCC
        r = await call(client, "search_messages", recipient="Jürgen", subject="Köln", text="Schöne")
        assert [m["subject"] for m in r["messages"]] == ["Grüße aus Köln"]
        assert (await call(client, "search_messages", recipient="Jürgen", subject="Lunch"))["total"] == 0
        r = await call(client, "search_messages", sender="billing@shop")
        assert r["messages"][0]["flags"] == ["seen", "flagged"]
        assert (await call(client, "search_messages", unread_only=True))["messages"][0]["subject"] == "Grüße aus Köln"
        assert (await call(client, "search_messages", flagged_only=True))["total"] == 1
        r = await call(client, "search_messages", folder="*")
        assert r["total"] == 3
        assert r["messages"][0]["folder"] == "Archive"  # arrived last
        r = await call(client, "search_messages", limit=1, offset=1)
        assert r["total"] == 2 and len(r["messages"]) == 1
        assert "date like" in await call_error(client, "search_messages", since="yesterday")
        assert "cannot open folder" in await call_error(client, "search_messages", folder="Nope")


async def test_get_message_and_attachments(server):
    uid = append(with_attachments())
    async with Client(server) as client:
        msg = await call(client, "get_message", folder="INBOX", uid=uid)
        assert msg["body_format"] == "text/html"
        assert "Numbers attached." in msg["body"] and "evil" not in msg["body"]
        assert [(a["index"], a["filename"]) for a in msg["attachments"]] == [
            (1, "q4.csv"),
            (2, "chart.png"),
            (3, "full.pdf"),
        ]
        assert msg["flags"] == []  # peek: still unread
        full = await call(client, "get_message", folder="INBOX", uid=uid, include_headers=True, include_html=True)
        assert any(h[0] == "Message-ID" for h in full["headers"])
        assert "<script>" in full["html"]

        csv = await call(client, "get_attachment", folder="INBOX", uid=uid, index=1)
        assert csv[1].text.startswith("region,total")
        png = await call(client, "get_attachment", folder="INBOX", uid=uid, index=2)
        assert png[1].type == "image" and base64.b64decode(png[1].data) == PNG
        pdf = await call(client, "get_attachment", folder="INBOX", uid=uid, index=3)
        assert pdf[1].type == "resource" and pdf[1].resource.mime_type == "application/pdf"
        assert "no index 9" in await call_error(client, "get_attachment", folder="INBOX", uid=uid, index=9)

        await call(client, "get_message", folder="INBOX", uid=uid, mark_read=True)
        assert (await call(client, "search_messages", unread_only=True))["total"] == 0
        assert "not found" in await call_error(client, "get_message", folder="INBOX", uid=9999)


async def test_organise(server):
    uids = [append(simple(f"msg {i}")) for i in range(3)]
    async with Client(server) as client:
        r = await call(client, "create_folder", name="Projekte/Entwürfe")
        assert r["created"] is True
        assert (await call(client, "create_folder", name="Projekte/Entwürfe"))["created"] is False
        r = await call(client, "move_messages", folder="INBOX", uids=[uids[0], 4242], destination="Projekte/Entwürfe")
        assert r == {"moved": 1, "not_found": [4242], "destination": "Projekte/Entwürfe"}
        moved = await call(client, "search_messages", folder="Projekte/Entwürfe")
        assert moved["messages"][0]["subject"] == "msg 0"
        assert "does not exist" in await call_error(
            client, "move_messages", folder="INBOX", uids=[uids[1]], destination="Missing"
        )

        await call(client, "set_flags", folder="INBOX", uids=[uids[1]], add=["seen", "flagged", "$Work"])
        r = await call(client, "search_messages", keyword="$Work")
        assert r["messages"][0]["flags"] == ["seen", "flagged", "$Work"]
        await call(client, "set_flags", folder="INBOX", uids=[uids[1]], remove=["flagged"])
        assert (await call(client, "search_messages", flagged_only=True))["total"] == 0
        assert "delete_messages" in await call_error(
            client, "set_flags", folder="INBOX", uids=[uids[1]], add=["deleted"]
        )

        # With the default permissions deleting only ever moves to Trash.
        r = await call(client, "delete_messages", folder="INBOX", uids=[uids[1], 4242])
        assert r == {"moved_to_trash": 1, "trash_folder": "Trash", "not_found": [4242]}
        trash = await call(client, "search_messages", folder="Trash")
        assert [m["subject"] for m in trash["messages"]] == ["msg 1"]
        assert "already in Trash" in await call_error(
            client, "delete_messages", folder="Trash", uids=[trash["messages"][0]["uid"]]
        )
        assert (await call(client, "search_messages", folder="Trash"))["total"] == 1
        assert "delete_messages_permanently" not in {t.name for t in (await client.list_tools()).tools}
        assert "not available" in await call_error(
            client, "delete_messages_permanently", folder="INBOX", uids=[uids[2]]
        )
        assert [m["subject"] for m in (await call(client, "search_messages"))["messages"]] == ["msg 2"]


async def test_trash_is_mailcows_standard_folder_when_there_are_several(server):
    uid = append(simple("old"))
    async with Client(server) as client:
        # mailcow gives these the \\Trash special use as well (as a German or Outlook client creates them)
        for name in ("Papierkorb", "Deleted Items"):
            await call(client, "create_folder", name=name)
        r = await call(client, "delete_messages", folder="INBOX", uids=[uid])
        assert r["trash_folder"] == "Trash"


async def test_permanent_delete(make_server, monkeypatch):
    monkeypatch.setenv("MCP_PERMISSIONS", "read,modify,delete")
    keep = append(simple("keep"))
    gone = append(simple("gone"))
    # flagged \Deleted by another mail client but not expunged: must survive our expunge
    other = append(simple("flagged elsewhere"), flags=["\\Deleted"])
    srv = make_server()
    async with Client(srv) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
        assert tools["delete_messages_permanently"].annotations.destructive_hint is True
        assert tools["delete_messages"].annotations.destructive_hint is False

        r = await call(client, "delete_messages_permanently", folder="INBOX", uids=[gone, 4242])
        assert r == {"deleted_permanently": 1, "not_found": [4242]}
        inbox = await call(client, "search_messages", folder="INBOX")
        assert {m["uid"] for m in inbox["messages"]} == {keep, other}

        await call(client, "delete_messages", folder="INBOX", uids=[keep])
        trash = await call(client, "search_messages", folder="Trash")
        r = await call(client, "delete_messages_permanently", folder="Trash", uids=[trash["messages"][0]["uid"]])
        assert r["deleted_permanently"] == 1
        assert (await call(client, "search_messages", folder="Trash"))["total"] == 0


async def test_thread(server):
    append(simple("Plan", msgid="<root@example.com>"))
    append(
        simple(
            "Re: Plan",
            sender="Alice <alice@example.com>",
            msgid="<r1@example.com>",
            extra="In-Reply-To: <root@example.com>\r\nReferences: <root@example.com>\r\n",
            date="Wed, 16 Dec 2026 11:00:00 +0100",
        ),
        folder="Sent",
        flags=["\\Seen"],
    )
    last = append(
        simple(
            "Re: Plan",
            msgid="<r2@example.com>",
            extra="In-Reply-To: <r1@example.com>\r\nReferences: <root@example.com> <r1@example.com>\r\n",
            date="Wed, 16 Dec 2026 12:00:00 +0100",
        )
    )
    append(simple("Unrelated"))
    async with Client(server) as client:
        r = await call(client, "get_thread", folder="INBOX", uid=last)
    assert [(m["folder"], m["subject"]) for m in r["messages"]] == [
        ("INBOX", "Plan"),
        ("Sent", "Re: Plan"),
        ("INBOX", "Re: Plan"),
    ]


async def test_send_reply_forward(server, mail_env):
    sink = mail_env
    async with Client(server) as client:
        r = await call(
            client,
            "send_message",
            to=["Bob <bob@example.com>", "nobody@refused.example"],
            bcc=["hidden@example.net"],
            subject="Hello Bob",
            body="Hi there",
        )
        assert r["accepted"] == ["bob@example.com", "hidden@example.net"]
        assert "nobody@refused.example" in r["refused"]
        assert r["saved_to"] == "Sent"
        received = sink.messages[-1]
        assert received.mail_from == ALICE.username
        assert sorted(received.rcpt_tos) == ["bob@example.com", "hidden@example.net"]
        assert b"hidden@example.net" not in received.data  # Bcc stripped from the transmitted copy
        sent = await call(client, "search_messages", folder="Sent")
        assert sent["messages"][0]["subject"] == "Hello Bob"

        original = append(
            simple(
                "Question",
                body="Can you send the file?",
                msgid="<q@example.com>",
                extra="Cc: Dan <dan@example.org>, alice@example.com\r\n",
            )
        )
        r = await call(
            client,
            "send_message",
            reply_to_folder="INBOX",
            reply_to_uid=original,
            reply_all=True,
            body="Sure, here it is.",
        )
        reply = message_from_bytes(sink.messages[-1].data, policy=default_policy)
        assert reply["Subject"] == "Re: Question"
        assert reply["In-Reply-To"] == "<q@example.com>"
        assert reply["To"] == "Bob <bob@example.com>"
        assert reply["Cc"] == "Dan <dan@example.org>"  # reply-all without ourselves
        assert "> Can you send the file?" in reply.get_body(("plain",)).get_content()
        flags = (await call(client, "search_messages", subject="Question"))["messages"][0]["flags"]
        assert "answered" in flags

        report = append(with_attachments())
        await call(client, "forward_message", folder="INBOX", uid=report, to=["eve@example.org"], comment="FYI")
        fwd = message_from_bytes(sink.messages[-1].data, policy=default_policy)
        assert fwd["Subject"] == "Fwd: Quarterly report"
        assert [p.get_filename() for p in fwd.iter_attachments()] == ["q4.csv", "chart.png", "full.pdf"]
        assert "FYI" in fwd.get_body(("plain",)).get_content()

        assert "invalid address" in await call_error(client, "send_message", to=["not an address"], subject="x")
        assert "line breaks" in await call_error(
            client, "send_message", to=["a@example.org"], subject="x\r\nBcc: evil@example.com"
        )


async def test_drafts(server):
    async with Client(server) as client:
        first = await call(client, "save_draft", to=["bob@example.com"], subject="Draft", body="v1")
        assert first["folder"] == "Drafts" and first["uid"]
        second = await call(
            client, "save_draft", to=["bob@example.com"], subject="Draft", body="v2", replace_draft_uid=first["uid"]
        )
        assert second["replaced_old_draft"] is True and second["old_draft_moved_to"] == "Trash"
        drafts = await call(client, "search_messages", folder="Drafts")
        assert drafts["total"] == 1 and "draft" in drafts["messages"][0]["flags"]
        # the old draft can still be recovered
        assert (await call(client, "search_messages", folder="Trash"))["total"] == 1
        body = await call(client, "get_message", folder="Drafts", uid=second["uid"])
        assert body["body"] == "v2"


async def test_send_reply_draft_with_attachments(server, mail_env):
    sink = mail_env
    original = append(simple("Question", msgid="<q@example.com>"))
    report = append(with_attachments())
    async with Client(server) as client:
        draft = await call(
            client,
            "save_draft",
            reply_to_folder="INBOX",
            reply_to_uid=original,
            body="Here you go: Größe",
            html_body="<p>Here you go</p>",
            attach_from_messages=[{"folder": "INBOX", "uid": report, "index": 3}],
            attach_text_files=[{"filename": "notes.txt", "content": "Köln"}],
        )
        assert draft["to"] == ["Bob <bob@example.com>"] and draft["subject"] == "Re: Question"
        sent = await call(client, "send_draft", draft_uid=draft["uid"])
        assert sent["saved_to"] == "Sent" and sent["draft_moved_to"] == "Trash" and "warnings" not in sent
        received = message_from_bytes(sink.messages[-1].data, policy=default_policy)
        assert sink.messages[-1].rcpt_tos == ["bob@example.com"]
        assert received["In-Reply-To"] == "<q@example.com>"
        assert "Größe" in received.get_body(("plain",)).get_content()
        assert "Hello" in received.get_body(("html",)).get_content()  # the quote
        pdf, notes = received.iter_attachments()
        assert pdf.get_content().startswith(b"%PDF") and notes.get_content() == "Köln"
        assert (await call(client, "search_messages", folder="Drafts"))["total"] == 0
        flags = (await call(client, "search_messages", subject="Question"))["messages"][0]["flags"]
        assert "answered" in flags
        assert "no draft with UID" in await call_error(client, "send_draft", draft_uid=draft["uid"])
    assert len(sink.messages) == 1


async def test_follow_up_on_a_sent_message(server, mail_env):
    uid = append(
        simple("Offer", sender="Alice <alice@example.com>").replace(
            b"To: Alice <alice@example.com>", b'To: "Doe, Jane" <jane@example.org>'
        ),
        folder="Sent",
    )
    async with Client(server) as client:
        await call(client, "send_message", reply_to_folder="Sent", reply_to_uid=uid, body="Any news?")
    assert mail_env.messages[-1].rcpt_tos == ["jane@example.org"]


async def test_read_only_permissions_hide_write_tools(make_server, monkeypatch):
    monkeypatch.setenv("MCP_PERMISSIONS", "read")
    uid = append(simple("stays"))
    srv = make_server()
    async with Client(srv) as client:
        names = {t.name for t in (await client.list_tools()).tools}
        assert names == {"list_folders", "search_messages", "get_message", "get_thread", "get_attachment"}
        assert "not available" in await call_error(client, "delete_messages", folder="INBOX", uids=[uid])
        assert "mail.modify" in await call_error(client, "get_message", folder="INBOX", uid=uid, mark_read=True)
        assert (await call(client, "search_messages"))["total"] == 1


async def test_wrong_password(make_server, monkeypatch):
    monkeypatch.setenv("MAILCOW_PASSWORD", "wrong")
    srv = make_server()
    async with Client(srv) as client:
        assert "no longer accepts this login" in await call_error(client, "list_folders")


def test_imap_connection_survives_server_side_logout(mail_env):
    conn = imap()
    assert conn.alive()
    conn.close()
    assert not conn.alive()


async def test_pooled_session_is_cut_off_once_dovecot_refuses_the_password(mail_env):
    """Security review finding 1: Dovecot never re-checks a logged-in session, so the pool must
    log in again from time to time. Simulated: a session opened while the password still worked,
    stored under credentials Dovecot now refuses, as after the app password was deleted."""
    pool = ImapPool(Endpoint("127.0.0.1", IMAP_PORT, "starttls"), tls_verify=False)
    deleted = Credentials(ALICE.username, "deleted-app-password")
    session = pool.new_connection()
    session.login(ALICE)
    pool._slots[deleted.fingerprint] = _Slot(conn=session)
    try:
        assert await pool.run(deleted, lambda c: c.select("INBOX")) >= 0  # the session still works
        session.logged_in_at -= MAX_SESSION_AGE + 1
        with pytest.raises(AuthenticationFailed):
            await pool.run(deleted, lambda c: c.select("INBOX"))
        assert session.conn is None  # logged out
        # with a working password the pool simply logs in again
        await pool.run(ALICE, lambda c: c.select("INBOX"))
        fresh = pool._slots[ALICE.fingerprint].conn
        assert fresh is not None
        fresh.logged_in_at -= MAX_SESSION_AGE + 1
        await pool.run(ALICE, lambda c: c.select("INBOX"))
        assert pool._slots[ALICE.fingerprint].conn is not fresh
    finally:
        await pool.close()
