"""Drafts (saving, sending) and outgoing attachments."""

import anyio

from mailcow_mcp.imap import MailError

from .fakes import read
from .test_api_tools import ME
from .test_replies import ALIAS, call, mail

REPORT = (
    b"From: Carol <carol@example.org>\r\nTo: alice@example.com\r\nSubject: Report\r\nMessage-ID: <r@example.org>\r\n"
    b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="XX"\r\n\r\n'
    b"--XX\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n"
    b'--XX\r\nContent-Type: text/csv; charset=iso-8859-1\r\nContent-Disposition: attachment; filename="q4.csv"\r\n'
    b"Content-Transfer-Encoding: 8bit\r\n\r\ncity\r\nK\xf6ln\r\n"
    b'--XX\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename="full.pdf"\r\n'
    b"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--XX--\r\n"
)


async def error(client, tool, /, **args) -> str:
    result = await client.call_tool(tool, args)
    assert result.is_error, result.structured_content
    return result.content[0].text


async def test_reply_draft_has_the_defaults_of_a_reply_and_can_be_sent(make_client, box, smtp):
    original = box.add(mail(to=ALIAS, cc="dan@example.org"))
    async with make_client() as client:
        draft = await call(
            client, "save_draft", reply_to_folder="INBOX", reply_to_uid=original, reply_all=True, body="Sure."
        )
        assert draft["from"] == [f"Alice <{ALIAS}>"]
        assert draft["to"] == ["Bob <bob@example.org>"] and draft["cc"] == ["dan@example.org"]
        assert draft["subject"] == "Re: Question"
        assert smtp.sent == []
        saved = box.only("Drafts")
        assert "> Can you help?" in saved.get_content()

        result = await call(client, "send_draft", draft_uid=draft["uid"])
        assert result["accepted"] == ["bob@example.org", "dan@example.org"]
        assert result["saved_to"] == "Sent" and result["draft_moved_to"] == "Trash"
        assert "warnings" not in result
        sent = smtp.sent[0][0]
        assert sent.get_content() == saved.get_content()
        assert sent["In-Reply-To"] == "<q@example.org>" and sent["Message-ID"] == saved["Message-ID"]
        assert box.folders["Drafts"] == {}
        assert r"\Answered" in box.folders["INBOX"][original][1]

        # a retry must not send it twice
        assert "no draft with UID" in await error(client, "send_draft", draft_uid=draft["uid"])
    assert len(smtp.sent) == 1


async def test_draft_from_another_client(make_client, box, smtp):
    uid = box.add(
        b"From: alice@example.com\r\nTo: bob@example.org\r\nBcc: hidden@example.net\r\nSubject: Hi\r\n"
        b"Date: Wed, 16 Dec 2020 10:00:00 +0100\r\nX-Mozilla-Draft-Info: internal/draft; vcard=0\r\n"
        b"Sender: ceo@example.com\r\nFCC: imap://alice/Sent\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nGr\xc3\xbc\xc3\x9fe\r\n",
        "Drafts",
    )
    async with make_client() as client:
        await call(client, "send_draft", draft_uid=uid)
    sent, rcpts = smtp.sent[0]
    assert rcpts == ["bob@example.org", "hidden@example.net"]
    assert sent.get_content().strip() == "Grüße"
    assert not {"X-Mozilla-Draft-Info", "FCC", "Sender"} & set(sent.keys())
    assert sent["Date"].datetime.year > 2020 and sent["Message-ID"]


async def test_failed_send_keeps_the_draft(make_client, box, smtp):
    uid = box.add(mail(sender=ME, to="bob@example.org"), "Drafts")
    smtp.error = MailError("the message was rejected")
    async with make_client() as client:
        assert "rejected" in await error(client, "send_draft", draft_uid=uid)
        assert uid in box.folders["Drafts"] and box.folders["Sent"] == {}
        smtp.error = None
        await call(client, "send_draft", draft_uid=uid)  # and it can be tried again


async def test_draft_is_not_sent_twice_at_once(make_client, box, smtp, monkeypatch):
    uid = box.add(mail(sender=ME, to="bob@example.org"), "Drafts")
    send = type(smtp).send

    async def slow(self, *args):
        await anyio.sleep(0.05)
        return await send(self, *args)

    monkeypatch.setattr(type(smtp), "send", slow)
    results = []
    async with make_client() as client, anyio.create_task_group() as tg:

        async def one():
            results.append(await client.call_tool("send_draft", {"draft_uid": uid}))

        tg.start_soon(one)
        tg.start_soon(one)
    assert sorted(r.is_error for r in results) == [False, True]
    assert len(smtp.sent) == 1


async def test_unsendable_drafts_are_refused(make_client, box, smtp):
    received = box.add(mail(extra="Received: from mx.example.org by mail.example.com\r\n"), "Drafts")
    nobody = box.add(b"From: alice@example.com\r\nSubject: x\r\n\r\nhi\r\n", "Drafts")
    unfinished = box.add(b"From: alice@example.com\r\nTo: Bob\r\nSubject: x\r\n\r\nhi\r\n", "Drafts")
    inbox = box.add(mail())
    async with make_client() as client:
        assert "not a draft" in await error(client, "send_draft", draft_uid=received)
        assert "no recipients" in await error(client, "send_draft", draft_uid=nobody)
        assert "invalid address" in await error(client, "send_draft", draft_uid=unfinished)
        assert "no draft with UID" in await error(client, "send_draft", draft_uid=inbox)
    assert smtp.sent == []


async def test_drafts_need_no_send_permission_but_sending_them_does(make_client, box, smtp, monkeypatch):
    monkeypatch.setenv("MCP_PERMISSIONS", "read,modify")
    uid = box.add(mail(sender=ME, to="bob@example.org"), "Drafts")
    async with make_client() as client:
        names = {t.name for t in (await client.list_tools()).tools}
        assert "save_draft" in names and "send_draft" not in names
        assert "not available" in await error(client, "send_draft", draft_uid=uid)
    assert smtp.sent == []


async def test_attachments(make_client, box, smtp):
    uid = box.add(REPORT)
    args = {
        "to": ["bob@example.org"],
        "subject": "Files",
        "body": "Here",
        "attach_from_messages": [
            {"folder": "INBOX", "uid": uid, "index": 2},
            {"folder": "INBOX", "uid": uid, "index": 1},
        ],
        "attach_text_files": [{"filename": "notes.md", "content": "# Größe"}, {"filename": "x.exe", "content": "MZ"}],
    }
    async with make_client() as client:
        result = await call(client, "send_message", **args)
        assert result["attachments"] == ["full.pdf", "q4.csv", "notes.md", "x.exe"]
        draft = await call(client, "save_draft", **args)
        assert [a["filename"] for a in draft["attachments"]] == result["attachments"]
        await call(client, "send_draft", draft_uid=draft["uid"])
    for msg in (smtp.sent[0][0], smtp.sent[1][0], read(next(iter(box.folders["Sent"].values()))[0])):
        pdf, csv, notes, exe = msg.iter_attachments()
        assert pdf.get_content_type() == "application/pdf" and pdf.get_content() == b"%PDF-1.4\n"
        assert csv.get_content().split() == ["city", "Köln"]  # the original's charset is kept
        assert notes.get_content() == "# Größe"
        assert exe.get_content_type() == "text/plain"


async def test_attachment_errors(make_client, box, smtp, monkeypatch):
    monkeypatch.setenv("MCP_MAX_ATTACHMENT_BYTES", "1024")
    uid = box.add(REPORT)
    base = {"to": ["bob@example.org"], "subject": "Files"}

    def ref(index, u=uid):
        return [{"folder": "INBOX", "uid": u, "index": index}]

    async with make_client() as client:
        assert "there is no index 3" in await error(client, "send_message", **base, attach_from_messages=ref(3))
        assert "not found" in await error(client, "send_message", **base, attach_from_messages=ref(1, 99))
        await call(client, "send_message", **base, attach_from_messages=ref(2))
        for name in ("../x", "a\r\nb", " "):
            text = [{"filename": name, "content": "x"}]
            assert "filename" in await error(client, "send_message", **base, attach_text_files=text)
    async with make_client() as client:
        big = box.add(REPORT.replace(b"JVBERi0xLjQK", b"JVBERi0xLjQK" * 120))
        assert "larger than" in await error(client, "send_message", **base, attach_from_messages=ref(2, big))
    assert len(smtp.sent) == 1
