"""Read-only administration tools for the mailboxes listed in MCP_ADMIN_USERS."""

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import MCPServer
from pydantic import Field

from ..oauth import SCOPE_ADMIN
from ..runtime import Requirement, Runtime
from . import add
from .account import iso, pick

LogService = Literal[
    "postfix",
    "dovecot",
    "rspamd-history",
    "ratelimited",
    "netfilter",
    "sogo",
    "autodiscover",
    "watchdog",
    "acme",
    "api",
    "cron",
]


def _filter(rows: list[dict[str, Any]], query: str | None, *fields: str) -> list[dict[str, Any]]:
    if not query:
        return rows
    q = query.lower()
    return [r for r in rows if any(q in str(r.get(f, "")).lower() for f in fields)]


def register(server: MCPServer, rt: Runtime) -> None:
    req = Requirement(scope=SCOPE_ADMIN, api=True, admin=True)

    async def admin_status() -> dict[str, Any]:
        """mailcow version, container states and mail storage usage."""
        user = rt.user()
        api = rt.require_api()
        containers = await rt.call(user, api.get("get", "status", "containers"))
        version = await rt.call(user, api.get("get", "status", "version"))
        vmail = await rt.call(user, api.get("get", "status", "vmail"))
        rows = []
        if isinstance(containers, dict):
            for info in containers.values():
                if isinstance(info, dict):
                    rows.append(pick(info, "container", "state", "started_at", "image"))
        rows.sort(key=lambda r: str(r.get("container")))
        return {
            "version": version.get("version") if isinstance(version, dict) else version,
            "containers": rows,
            "storage": vmail,
        }

    async def admin_list_domains(
        query: Annotated[str | None, Field(description="Only domains containing this text")] = None,
    ) -> dict[str, Any]:
        """List mail domains with mailbox and alias counts and quota use."""
        user = rt.user()
        rows = await rt.call(user, rt.require_api().list_all("get", "domain", "all"))
        rows = _filter(rows, query, "domain_name", "description")
        return {
            "domains": [
                pick(
                    d,
                    "domain_name",
                    "description",
                    "active",
                    "mboxes_in_domain",
                    "max_num_mboxes_for_domain",
                    "aliases_in_domain",
                    "max_num_aliases_for_domain",
                    "bytes_total",
                    "msgs_total",
                    "max_quota_for_domain",
                    "relayhost",
                    "backupmx",
                    "gal",
                )
                for d in rows
            ]
        }

    async def admin_list_mailboxes(
        domain: Annotated[str | None, Field(description="Only mailboxes in this domain")] = None,
        query: Annotated[
            str | None, Field(description="Only mailboxes whose address or name contains this text")
        ] = None,
        limit: Annotated[int, Field(ge=1, le=1000)] = 200,
    ) -> dict[str, Any]:
        """List mailboxes with quota use, message counts and last logins."""
        user = rt.user()
        segments = ("get", "mailbox", "all", domain) if domain else ("get", "mailbox", "all")
        rows = await rt.call(user, rt.require_api().list_all(*segments))
        rows = _filter(rows, query, "username", "name")
        return {
            "total": len(rows),
            "mailboxes": [
                {
                    **pick(b, "username", "name", "active", "quota", "quota_used", "percent_in_use", "messages"),
                    "last_imap_login": iso(b.get("last_imap_login")),
                    "last_smtp_login": iso(b.get("last_smtp_login")),
                }
                for b in rows[:limit]
            ],
        }

    async def admin_list_aliases(
        domain: Annotated[str | None, Field(description="Only aliases in this domain")] = None,
        query: Annotated[
            str | None, Field(description="Only aliases whose address or target contains this text")
        ] = None,
        limit: Annotated[int, Field(ge=1, le=1000)] = 200,
    ) -> dict[str, Any]:
        """List aliases and where they deliver."""
        user = rt.user()
        rows = await rt.call(user, rt.require_api().list_all("get", "alias", "all"))
        if domain:
            rows = [a for a in rows if str(a.get("domain", "")).lower() == domain.lower()]
        rows = _filter(rows, query, "address", "goto")
        return {
            "total": len(rows),
            "aliases": [
                pick(a, "address", "goto", "active", "domain", "private_comment", "public_comment")
                for a in rows[:limit]
            ],
        }

    async def admin_mail_queue() -> dict[str, Any]:
        """Show Postfix's queue: deferred and held messages, with the reason for each delay."""
        user = rt.user()
        rows = await rt.call(user, rt.require_api().list_all("get", "mailq", "all"))
        return {
            "total": len(rows),
            "messages": [
                {
                    **pick(q, "queue_name", "queue_id", "sender", "message_size"),
                    "arrival": iso(q.get("arrival_time")),
                    "recipients": q.get("recipients"),
                }
                for q in rows[:500]
            ],
        }

    async def admin_logs(
        service: Annotated[LogService, Field(description="Which log to read")],
        count: Annotated[int, Field(ge=1, le=1000, description="How many recent entries to fetch")] = 100,
        query: Annotated[str | None, Field(description="Only entries containing this text")] = None,
    ) -> dict[str, Any]:
        """Read recent mailcow logs, e.g. postfix for delivery problems, dovecot for login failures,
        rspamd-history for spam decisions, netfilter for bans."""
        user = rt.user()
        rows = await rt.call(user, rt.require_api().list_all("get", "logs", service, str(count)))
        if query:
            q = query.lower()
            rows = [r for r in rows if q in str(r).lower()]
        return {"service": service, "entries": rows}

    async def admin_quarantine(
        query: Annotated[
            str | None, Field(description="Only items whose sender, recipient or subject contains this")
        ] = None,
        limit: Annotated[int, Field(ge=1, le=1000)] = 100,
    ) -> dict[str, Any]:
        """List quarantined messages for all mailboxes."""
        user = rt.user()
        rows = await rt.call(user, rt.require_api().list_all("get", "quarantine", "all"))
        rows = _filter(rows, query, "sender", "rcpt", "subject")
        rows.sort(key=lambda q: int(q.get("created") or 0), reverse=True)
        return {
            "total": len(rows),
            "items": [
                {
                    **pick(q, "id", "rcpt", "sender", "subject", "score", "action"),
                    "virus": bool(int(q.get("virus_flag") or 0)),
                    "received": iso(q.get("created")),
                }
                for q in rows[:limit]
            ],
        }

    async def admin_netfilter_bans() -> dict[str, Any]:
        """Show netfilter (fail2ban-style) settings and currently banned addresses."""
        user = rt.user()
        data = await rt.call(user, rt.require_api().get("get", "fail2ban"))
        if isinstance(data, dict):
            return pick(
                data, "active_bans", "perm_bans", "ban_time", "max_attempts", "retry_window", "whitelist", "blacklist"
            )
        return {"data": data}

    for fn, title in (
        (admin_status, "Server status"),
        (admin_list_domains, "List domains"),
        (admin_list_mailboxes, "List mailboxes"),
        (admin_list_aliases, "List aliases"),
        (admin_mail_queue, "Mail queue"),
        (admin_logs, "Read logs"),
        (admin_quarantine, "Quarantine (all mailboxes)"),
        (admin_netfilter_bans, "Netfilter bans"),
    ):
        add(server, rt, fn, title=title, req=req, read_only=True, idempotent=True)
