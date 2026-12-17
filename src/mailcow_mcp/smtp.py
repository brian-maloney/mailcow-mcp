"""Submission through Postfix with the user's own SASL login."""

from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

import anyio

from .config import Endpoint
from .crypto import Credentials
from .imap import AuthenticationFailed, MailError, Unavailable, tls_context

TIMEOUT = 60


def _send(
    endpoint: Endpoint, tls_verify: bool, server_name: str, creds: Credentials, msg: EmailMessage, recipients: list[str]
) -> dict[str, tuple[int, bytes]]:
    ctx = tls_context(tls_verify)
    client: smtplib.SMTP
    try:
        if endpoint.security == "tls":
            client = smtplib.SMTP_SSL(endpoint.host, endpoint.port, timeout=TIMEOUT, context=ctx)
        else:
            client = smtplib.SMTP(endpoint.host, endpoint.port, timeout=TIMEOUT)
    except (OSError, smtplib.SMTPException) as exc:
        raise Unavailable(f"cannot reach the SMTP server: {exc}") from exc
    try:
        client.ehlo()
        if endpoint.security == "starttls":
            if server_name:
                client._host = server_name  # type: ignore[attr-defined]  # SNI and hostname check
            client.starttls(context=ctx)
            client.ehlo()
        try:
            client.login(creds.username, creds.password)
        except smtplib.SMTPAuthenticationError as exc:
            raise AuthenticationFailed("the SMTP server rejected the login") from exc
        refused = client.send_message(msg, to_addrs=recipients)
        return {k: (v[0], v[1]) for k, v in refused.items()}
    except smtplib.SMTPRecipientsRefused as exc:
        details = "; ".join(
            f"{rcpt}: {code} {text.decode(errors='replace')}" for rcpt, (code, text) in exc.recipients.items()
        )
        raise MailError(f"all recipients were refused: {details}") from exc
    except smtplib.SMTPSenderRefused as exc:
        raise MailError(
            f"the sender address was refused ({exc.smtp_code} {exc.smtp_error.decode(errors='replace')}). "
            "You can only send from your mailbox address or an alias you are allowed to send as."
        ) from exc
    except smtplib.SMTPDataError as exc:
        raise MailError(f"the message was rejected: {exc.smtp_code} {exc.smtp_error.decode(errors='replace')}") from exc
    except (smtplib.SMTPServerDisconnected, OSError, ssl.SSLError) as exc:
        raise Unavailable(f"SMTP connection failed: {exc}") from exc
    except smtplib.SMTPException as exc:
        raise MailError(f"sending failed: {exc}") from exc
    finally:
        try:
            client.quit()
        except (smtplib.SMTPException, OSError):
            client.close()


class Submitter:
    def __init__(self, endpoint: Endpoint, tls_verify: bool, server_name: str = "") -> None:
        self.endpoint = endpoint
        self.tls_verify = tls_verify
        self.server_name = server_name

    async def send(self, creds: Credentials, msg: EmailMessage, recipients: list[str]) -> dict[str, tuple[int, bytes]]:
        """Send ``msg``; returns recipients that were refused while others were accepted."""
        return await anyio.to_thread.run_sync(
            _send, self.endpoint, self.tls_verify, self.server_name, creds, msg, recipients
        )
