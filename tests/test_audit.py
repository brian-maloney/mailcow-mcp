"""The audit log records every tool call, and nothing private."""

import json
import logging

import pytest

from .test_api_tools import ME
from .test_drafts_attachments import REPORT
from .test_replies import call, mail


@pytest.fixture
def entries(caplog):
    caplog.set_level(logging.INFO, logger="mailcow_mcp.audit")
    return lambda: [json.loads(r.getMessage()) for r in caplog.records if r.name == "mailcow_mcp.audit"]


async def test_calls_are_recorded_without_content(make_client, box, smtp, entries):
    box.add(mail())
    report = box.add(REPORT)
    async with make_client() as client:
        await call(client, "search_messages", text="secret-term", sender="bob@example.org")
        await call(
            client,
            "send_message",
            to=["bob@example.org", "x@refused.example"],
            subject="secret-subject",
            body="secret-body",
            attach_from_messages=[{"folder": "INBOX", "uid": report, "index": 1}],
            attach_text_files=[{"filename": "secret-name.txt", "content": "secret-file"}],
        )
        await call(client, "delete_messages", folder="INBOX", uids=[report, 99])
        await client.call_tool("get_message", {"folder": "INBOX", "uid": 12345})
    search, send, delete, missing = entries()
    assert {k: search[k] for k in ("user", "client", "tool", "result")} == {
        "user": ME,
        "client": "stdio",
        "tool": "search_messages",
        "result": "ok",
    }
    assert search["done"]["messages"] == 2
    assert send["done"]["message_id"] == smtp.sent[0][0]["Message-ID"]
    assert (send["done"]["accepted"], send["done"]["refused"], send["done"]["attachments"]) == (1, 1, 2)
    assert send["target"]["attach_from_messages"] == [{"folder": "INBOX", "uid": report, "index": 1}]
    assert delete["target"] == {"folder": "INBOX", "uids": [report, 99]}
    assert delete["done"] == {"moved_to_trash": 1, "not_found": 1}
    assert missing["result"] == "error" and missing["target"]["uid"] == 12345
    everything = json.dumps(entries())
    for private in ("secret", "bob@", "refused.example", "q4.csv", "Report", "Question"):
        assert private not in everything


async def test_denied_and_quarantine_calls(make_client, monkeypatch, box, entries):
    monkeypatch.setenv("MAILCOW_API_KEY", "RW-KEY")
    async with make_client() as client:
        await client.call_tool("delete_messages_permanently", {"folder": "INBOX", "uids": [1]})
        await client.call_tool("release_quarantine", {"id": 1})
        await client.call_tool("release_quarantine", {"id": 2})  # Bob's
        await client.call_tool("no_such_tool", {})
    assert [(e["tool"], e["result"]) for e in entries()] == [
        ("delete_messages_permanently", "denied"),
        ("release_quarantine", "ok"),
        ("release_quarantine", "error"),
        ("no_such_tool", "error"),
    ]
    assert entries()[1]["target"] == {"id": 1}


async def test_hostile_arguments_stay_on_one_bounded_line(make_client, box, entries, caplog):
    async with make_client() as client:
        await client.call_tool("get_message", {"folder": "x\n{}" + "y" * 10_000, "uid": {"subject": "private"}})
        await client.call_tool(
            "move_messages", {"folder": "INBOX", "uids": list(range(1, 401)), "destination": "Trash"}
        )
        await client.call_tool("move_messages", {"folder": "INBOX", "uids": ["private"], "destination": "Trash"})
    lines = [r.getMessage() for r in caplog.records if r.name == "mailcow_mcp.audit"]
    assert len(lines) == 3
    assert all("\n" not in line and len(line) < 1000 and "private" not in line for line in lines)
    assert entries()[1]["target"]["uids_total"] == 400
