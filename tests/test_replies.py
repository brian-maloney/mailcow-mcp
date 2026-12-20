"""Replies: who they come from, who they go to, and the quote."""

from .test_api_tools import ME

ALIAS = "info@example.com"  # delivers to ME (see FakeMailcow)


def mail(
    sender="Bob <bob@example.org>", to=ME, cc="", body="Can you help?", msgid="<q@example.org>", extra=""
) -> bytes:
    cc_line = f"Cc: {cc}\r\n" if cc else ""
    return (
        f"From: {sender}\r\nTo: {to}\r\n{cc_line}Subject: Question\r\nMessage-ID: {msgid}\r\n"
        f"Date: Wed, 16 Dec 2026 10:00:00 +0100\r\n{extra}"
        f"Content-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
    ).encode()


async def call(client, tool, /, **args):
    result = await client.call_tool(tool, args)
    assert not result.is_error, result.content[0].text
    return result.structured_content


async def reply(client, uid, folder="INBOX", **args):
    return await call(client, "send_message", reply_to_folder=folder, reply_to_uid=uid, body="Sure.", **args)


async def test_reply_comes_from_the_alias_the_mail_was_sent_to(make_client, box, smtp):
    uid = box.add(mail(to=f"Info <{ALIAS}>"))
    async with make_client() as client:
        await reply(client, uid)
    assert smtp.sent[0][0]["From"].addresses[0].addr_spec == ALIAS


async def test_reply_all_does_not_copy_my_own_alias(make_client, box, smtp):
    uid = box.add(mail(to=f"{ME}, {ALIAS}", cc="Dan <dan@example.org>"))
    async with make_client() as client:
        await reply(client, uid, reply_all=True)
    assert smtp.sent[0][1] == ["bob@example.org", "dan@example.org"]


async def test_reply_to_my_own_sent_mail_goes_to_its_recipients(make_client, box, smtp):
    uid = box.add(mail(sender=ME, to="Bob <bob@example.org>"), "Sent")
    async with make_client() as client:
        await reply(client, uid, folder="Sent")
    assert smtp.sent[0][1] == ["bob@example.org"]


async def test_html_reply_quotes_the_original_in_the_html_part(make_client, box, smtp):
    uid = box.add(mail(body="Can you help?"))
    async with make_client() as client:
        await reply(client, uid, html_body="<p>Sure.</p>")
    msg = smtp.sent[0][0]
    assert "Can you help?" in msg.get_body(("plain",)).get_content()
    assert "Can you help?" in msg.get_body(("html",)).get_content()


async def test_reply_to_a_name_with_a_comma(make_client, box, smtp):
    uid = box.add(mail(sender='"Doe, Jane" <jane@example.org>', cc='"Roe, \\"R\\"" <roe@example.org>'))
    async with make_client() as client:
        await reply(client, uid, reply_all=True)
    assert smtp.sent[0][1] == ["jane@example.org", "roe@example.org"]
    assert smtp.sent[0][0]["To"].addresses[0].display_name == "Doe, Jane"


async def test_main_address_wins_over_an_alias(make_client, box, smtp):
    uid = box.add(mail(to=f"{ALIAS}, {ME}"))
    async with make_client() as client:
        await reply(client, uid)
    assert smtp.sent[0][0]["From"].addresses[0].addr_spec == ME


async def test_from_address_is_respected_and_not_copied(make_client, box, smtp):
    uid = box.add(mail(to=f"{ME}, other@example.net"))
    async with make_client(api=False) as client:
        await reply(client, uid, reply_all=True, from_address="other@example.net")
    msg, rcpts = smtp.sent[0]
    assert msg["From"].addresses[0].addr_spec == "other@example.net"
    assert rcpts == ["bob@example.org"]


async def test_reply_that_would_reveal_the_main_address_needs_a_decision(make_client, box, smtp):
    """A temporary alias receives mail, but Postfix does not let the mailbox send from it."""
    uid = box.add(mail(to="old.one@example.com"))
    args = {"reply_to_folder": "INBOX", "reply_to_uid": uid, "body": "Hi"}
    async with make_client() as client:
        result = await client.call_tool("send_message", args)
        assert result.is_error and "reveal" in result.content[0].text
        assert smtp.sent == []
        # a draft can still be corrected, so it is saved with a warning
        assert "reveal" in (await call(client, "save_draft", **args))["warning"]
        await call(client, "send_message", **args, from_address=ME)
    assert smtp.sent[0][0]["From"].addresses[0].addr_spec == ME


async def test_without_the_api_a_possible_alias_needs_a_decision(make_client, box, smtp):
    alias = box.add(mail(to=ALIAS))
    mailing_list = box.add(mail(to="announce@lists.example.net"))
    async with make_client(api=False) as client:
        result = await client.call_tool(
            "send_message", {"reply_to_folder": "INBOX", "reply_to_uid": alias, "body": "Hi"}
        )
        assert result.is_error and ALIAS in result.content[0].text
        assert smtp.sent == []
        await reply(client, mailing_list)
    assert smtp.sent[0][0]["From"].addresses[0].addr_spec == ME


async def test_contact_form_from_my_own_address_is_answered_to_its_reply_to(make_client, box, smtp):
    uid = box.add(mail(sender=ME, extra="Reply-To: customer@example.net\r\n"))
    async with make_client() as client:
        await reply(client, uid)
    assert smtp.sent[0][1] == ["customer@example.net"]


async def test_following_up_keeps_the_alias_and_cc(make_client, box, smtp):
    uid = box.add(mail(sender=ALIAS, to="Bob <bob@example.org>", cc=f"dan@example.org, {ME}"), "Sent")
    async with make_client() as client:
        await reply(client, uid, folder="Sent", reply_all=True)
    msg, rcpts = smtp.sent[0]
    assert msg["From"].addresses[0].addr_spec == ALIAS
    assert rcpts == ["bob@example.org", "dan@example.org"]


async def test_html_quote_is_escaped_and_inside_the_body(make_client, box, smtp):
    uid = box.add(mail(sender='"<b>Bob</b>" <bob@example.org>', body="</blockquote><script>x</script>"))
    async with make_client() as client:
        await reply(client, uid, html_body="<html><body><p>Sure.</p></body></html>")
        await reply(client, uid, html_body="<p>Sure.</p>", quote_original=False)
    html = smtp.sent[0][0].get_body(("html",)).get_content()
    assert "<script>" not in html and "&lt;script&gt;" in html and "<b>" not in html
    assert html.rstrip().endswith("</body></html>")
    assert "blockquote" not in smtp.sent[1][0].get_body(("html",)).get_content()
