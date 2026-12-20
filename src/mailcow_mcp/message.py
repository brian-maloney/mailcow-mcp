"""Parsing messages for tools, and composing new ones."""

from __future__ import annotations

import html as htmllib
import mimetypes
import re
from collections.abc import Iterable
from dataclasses import dataclass
from email import policy
from email.headerregistry import Address
from email.message import EmailMessage, Message
from email.parser import BytesParser
from email.utils import format_datetime, formatdate, getaddresses, make_msgid, parsedate_to_datetime
from html.parser import HTMLParser

from .imap import MailError

_parser = BytesParser(policy=policy.default)


def parse(raw: bytes) -> EmailMessage:
    msg = _parser.parsebytes(raw)
    assert isinstance(msg, EmailMessage)
    return msg


def header(msg: Message, name: str) -> str:
    try:
        value = msg.get(name)
    except (ValueError, IndexError, TypeError):  # malformed header the registry cannot parse
        value = msg.get_all(name, [None])[0] if hasattr(msg, "get_all") else None
    if value is None:
        return ""
    return re.sub(r"\s+", " ", str(value)).strip()


def addresses(msg: Message, name: str) -> list[str]:
    raw = header(msg, name)
    if not raw:
        return []
    return [_fmt(n, a) for n, a in getaddresses([raw]) if a]


def _fmt(name: str, addr: str) -> str:
    if re.search(r'[()<>@,:;.\\"\[\]]', name):  # "Doe, Jane" needs its quotes to be read back as one address
        name = '"' + re.sub(r'(["\\])', r"\\\1", name) + '"'
    return f"{name} <{addr}>" if name else addr


def iso_date(value: str) -> str | None:
    if not value:
        return None
    try:
        return parsedate_to_datetime(value).isoformat()
    except (TypeError, ValueError, IndexError):
        return None


# --- HTML to text -------------------------------------------------------------

_BLOCK = {
    "p",
    "div",
    "br",
    "tr",
    "li",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "blockquote",
    "pre",
    "table",
    "section",
    "article",
    "header",
    "footer",
    "ul",
    "ol",
    "hr",
}
_SKIP = {"script", "style", "head", "title", "noscript", "template"}


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skip = 0
        self.href: list[str | None] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _SKIP:
            self.skip += 1
        elif tag in _BLOCK:
            self.parts.append("\n")
            if tag == "li":
                self.parts.append("- ")
        elif tag == "a":
            self.href.append(dict(attrs).get("href"))
        elif tag == "img":
            alt = dict(attrs).get("alt")
            if alt and not self.skip:
                self.parts.append(f"[image: {alt}]")

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP:
            self.skip = max(0, self.skip - 1)
        elif tag in _BLOCK:
            self.parts.append("\n")
        elif tag == "a" and self.href:
            href = self.href.pop()
            if href and href.startswith(("http://", "https://", "mailto:")) and not self.skip:
                self.parts.append(f" <{href}>")

    def handle_data(self, data: str) -> None:
        if not self.skip:
            self.parts.append(re.sub(r"\s+", " ", data))


def html_to_text(html: str) -> str:
    extractor = _TextExtractor()
    try:
        extractor.feed(html)
        extractor.close()
    except Exception:  # noqa: BLE001 - HTMLParser is lenient, but never fail a read over markup
        return re.sub(r"<[^>]+>", " ", html)
    text = "".join(extractor.parts)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n[ \t]+", "\n", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


# --- reading ------------------------------------------------------------------


@dataclass
class AttachmentPart:
    index: int
    part: EmailMessage

    @property
    def filename(self) -> str:
        return self.part.get_filename() or f"attachment-{self.index}"

    @property
    def content_type(self) -> str:
        return self.part.get_content_type()

    def payload(self) -> bytes:
        if self.part.get_content_type() == "message/rfc822":
            inner = self.part.get_payload()
            if isinstance(inner, list) and inner:
                return inner[0].as_bytes(policy=policy.SMTP)
        data = self.part.get_payload(decode=True)
        return data if isinstance(data, bytes) else b""

    def copy(self) -> Attachment:
        """For attaching to another message."""
        charset = self.part.get_content_charset() if self.part.get_content_maintype() == "text" else None
        return Attachment(_CONTROL.sub("_", self.filename), self.content_type, self.payload(), charset)

    def describe(self) -> dict[str, object]:
        return {
            "index": self.index,
            "filename": self.filename,
            "content_type": self.content_type,
            "size": len(self.payload()),
            "inline": self.part.get_content_disposition() == "inline",
        }


def body_part(msg: EmailMessage) -> EmailMessage | None:
    try:
        part = msg.get_body(preferencelist=("plain", "html"))
    except (KeyError, ValueError):
        return None
    return part if isinstance(part, EmailMessage) else None


def attachments(msg: EmailMessage) -> list[AttachmentPart]:
    """Non-body leaf parts, numbered in a stable order (1-based)."""
    body = body_part(msg)
    html_body = None
    try:
        html_body = msg.get_body(preferencelist=("html",))
    except (KeyError, ValueError):
        pass
    found: list[AttachmentPart] = []
    stack: list[EmailMessage] = [msg]
    while stack:
        part = stack.pop(0)
        if part.get_content_type() == "message/rfc822" and part is not msg:
            found.append(AttachmentPart(len(found) + 1, part))
            continue
        if part.is_multipart():
            stack[0:0] = [p for p in part.iter_parts() if isinstance(p, EmailMessage)]
            continue
        if part is body or part is html_body:
            continue
        disposition = part.get_content_disposition()
        if part.get_content_maintype() == "text" and disposition != "attachment" and not part.get_filename():
            continue  # alternative bodies and stray text parts
        found.append(AttachmentPart(len(found) + 1, part))
    return found


def text_content(part: EmailMessage) -> str:
    try:
        content = part.get_content()
    except (LookupError, ValueError, AssertionError):
        raw = part.get_payload(decode=True) or b""
        content = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    if isinstance(content, bytes):
        content = content.decode("utf-8", "replace")
    return str(content)


def body_text(msg: EmailMessage) -> tuple[str, str]:
    """The readable body and its source type (``text/plain``, ``text/html`` or ``none``)."""
    part = body_part(msg)
    if part is None:
        return "", "none"
    content = text_content(part)
    if part.get_content_subtype() == "html":
        return html_to_text(content), "text/html"
    return content.strip(), "text/plain"


def html_body(msg: EmailMessage) -> str | None:
    try:
        part = msg.get_body(preferencelist=("html",))
    except (KeyError, ValueError):
        return None
    return text_content(part) if isinstance(part, EmailMessage) else None


def truncate(text: str, limit: int) -> tuple[str, bool]:
    if limit <= 0 or len(text) <= limit:
        return text, False
    return text[:limit], True


def envelope(msg: Message) -> dict[str, object]:
    return {
        "from": addresses(msg, "From"),
        "to": addresses(msg, "To"),
        "cc": addresses(msg, "Cc"),
        "reply_to": addresses(msg, "Reply-To"),
        "subject": header(msg, "Subject"),
        "date": iso_date(header(msg, "Date")),
        "message_id": header(msg, "Message-ID") or None,
    }


def has_attachments(content_type: str) -> bool:
    """A cheap guess from the top-level Content-Type, for listings."""
    ctype = content_type.lower()
    return ctype.startswith("multipart/mixed") or ctype.startswith("application/")


# --- composing ----------------------------------------------------------------

_HEADER_UNSAFE = re.compile(r"[\r\n\0]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def clean_header(value: str, what: str) -> str:
    if _HEADER_UNSAFE.search(value):
        raise MailError(f"{what} must not contain line breaks")
    return value.strip()


def parse_recipients(values: Iterable[str] | None, what: str) -> list[Address]:
    result: list[Address] = []
    for value in values or []:
        clean_header(value, what)
        for name, addr in getaddresses([value]):
            if not addr or "@" not in addr or addr.count("@") != 1:
                raise MailError(f"invalid address in {what}: {value!r}")
            local, domain = addr.split("@")
            try:
                result.append(Address(display_name=name, username=local, domain=domain))
            except (ValueError, IndexError) as exc:
                raise MailError(f"invalid address in {what}: {value!r}") from exc
    return result


@dataclass
class Attachment:
    filename: str
    content_type: str
    data: bytes
    charset: str | None = None  # of text attachments


def compose(
    *,
    sender: Address,
    to: list[Address],
    cc: list[Address] | None = None,
    bcc: list[Address] | None = None,
    subject: str,
    text: str,
    html: str | None = None,
    in_reply_to: str | None = None,
    references: str | None = None,
    attachments: list[Attachment] | None = None,
) -> EmailMessage:
    msg = EmailMessage(policy=policy.SMTP)
    msg["From"] = sender
    if to:
        msg["To"] = to
    if cc:
        msg["Cc"] = cc
    if bcc:
        msg["Bcc"] = bcc
    msg["Subject"] = clean_header(subject, "subject")
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender.domain or None)
    if in_reply_to:
        msg["In-Reply-To"] = clean_header(in_reply_to, "In-Reply-To")
    if references:
        msg["References"] = clean_header(references, "References")
    msg["User-Agent"] = "mailcow-mcp"
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    for att in attachments or []:
        maintype, _, subtype = att.content_type.partition("/")
        if maintype == "message" and subtype == "rfc822":
            # forwarded messages: attach as a message part
            msg.add_attachment(parse(att.data), filename=att.filename)
            continue
        msg.add_attachment(
            att.data,
            maintype=maintype or "application",
            subtype=subtype or "octet-stream",
            filename=att.filename,
            params={"charset": att.charset} if att.charset else None,
        )
    return msg


def text_attachment(filename: str, content: str) -> Attachment:
    name = clean_header(filename, "filename")
    if not name or _CONTROL.search(name) or "/" in name or "\\" in name:
        raise MailError(f"invalid filename {filename!r}")
    guessed, _ = mimetypes.guess_type(name)
    if not guessed or not (guessed.startswith("text/") or guessed in ("application/json", "application/xml")):
        guessed = "text/plain"
    return Attachment(name, guessed, content.encode(), "utf-8")


def recipients(msg: EmailMessage) -> list[str]:
    """Everyone in To, Cc and Bcc, without duplicates. Refuses addresses mail cannot be sent to."""
    found: list[str] = []
    for name in ("To", "Cc", "Bcc"):
        try:
            parsed = [a for value in msg.get_all(name, []) for a in value.addresses]
        except (AttributeError, ValueError, IndexError, TypeError) as exc:
            raise MailError(f"cannot read the addresses in {name}") from exc
        for address in parsed:
            if not address.username or not address.domain:
                raise MailError(f"invalid address in {name}: {str(address)!r}")
            found.append(address.addr_spec)
    return list(dict.fromkeys(found))


# Bookkeeping of mail clients. Sender and Resent-* would override the From address that Postfix checks.
_DRAFT_ONLY = re.compile(r"(x-mozilla-.*|x-identity-key|x-account-key|fcc|bcc-self|sender|resent-.*)", re.I)


def finish_draft(raw: bytes) -> EmailMessage:
    """A saved draft as it goes out: unchanged except for the date and the headers only drafts have."""
    msg = parse(raw)
    if msg["Received"] is not None:
        raise MailError("this is a message someone sent, not a draft; use forward_message")
    for name in {k for k in msg.keys() if _DRAFT_ONLY.fullmatch(k)}:
        del msg[name]
    del msg["Date"]
    msg["Date"] = formatdate(localtime=True)
    if not header(msg, "Message-ID"):
        del msg["Message-ID"]
        senders = getaddresses([header(msg, "From")])
        msg["Message-ID"] = make_msgid(domain=senders[0][1].rpartition("@")[2] or None if senders else None)
    return msg


def reply_subject(subject: str) -> str:
    return subject if re.match(r"^\s*re\s*:", subject, re.I) else f"Re: {subject}".strip()


def forward_subject(subject: str) -> str:
    return subject if re.match(r"^\s*(fwd?|wg)\s*:", subject, re.I) else f"Fwd: {subject}".strip()


def _attribution(original: EmailMessage) -> str:
    sender = ", ".join(addresses(original, "From")) or "unknown sender"
    when = header(original, "Date")
    try:
        when = format_datetime(parsedate_to_datetime(when))
    except (TypeError, ValueError, IndexError):
        pass
    return f"On {when}, {sender} wrote:"


def quote_text(original: EmailMessage, text: str) -> str:
    quoted = "\n".join("> " + line if line else ">" for line in text.splitlines())
    return f"{_attribution(original)}\n{quoted}"


def quote_html(original: EmailMessage, text: str, reply: str) -> str:
    """``reply`` (HTML) with the original quoted below it. The quote is the original's text, not its
    HTML: markup written by a third party could break or disguise the reply."""
    quoted = "<br>\n".join(htmllib.escape(line) for line in text.splitlines())
    block = (
        f"<p>{htmllib.escape(_attribution(original))}</p>\n"
        f'<blockquote type="cite" style="margin:0 0 0 .8ex;border-left:1px solid #ccc;padding-left:1ex">'
        f"{quoted}</blockquote>\n"
    )
    ends = [match.start() for match in re.finditer(r"</body\s*>", reply, re.I)]
    return f"{reply[: ends[-1]]}{block}{reply[ends[-1] :]}" if ends else f"{reply}\n{block}"


def forward_block(original: EmailMessage, text: str) -> str:
    lines = ["---------- Forwarded message ----------"]
    for name in ("From", "Date", "Subject", "To", "Cc"):
        value = header(original, name)
        if value:
            lines.append(f"{name}: {value}")
    return "\n".join(lines) + "\n\n" + text


def reference_chain(original: EmailMessage) -> tuple[str | None, str | None]:
    """In-Reply-To and References values for a reply to ``original``."""
    message_id = header(original, "Message-ID") or None
    refs = header(original, "References").split()
    if not refs and (irt := header(original, "In-Reply-To")):
        refs = irt.split()[:1]
    if message_id:
        refs.append(message_id)
    # keep the chain bounded (RFC 5322 suggests trimming long chains)
    if len(refs) > 20:
        refs = refs[:1] + refs[-19:]
    return message_id, " ".join(refs) or None
