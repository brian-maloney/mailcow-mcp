"""mailcow features for the signed-in mailbox, through the mailcow API.

The API key is admin-level, so every tool here works only on the mailbox from
the token, and checks that an item belongs to it before changing it (the same
rule mailcow applies to its own ``user`` role). mailcow's per-mailbox ACLs for
quarantine and temporary aliases cannot be read through the API and so are not
applied here; the README says so where the API keys are set up.
"""

from datetime import UTC, datetime
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from ..oauth import SCOPE_MODIFY, SCOPE_READ
from ..runtime import Requirement, Runtime, User
from . import add


def pick(row: dict[str, Any], *keys: str) -> dict[str, Any]:
    return {k: row.get(k) for k in keys if k in row}


def iso(ts: Any) -> str | None:
    try:
        value = int(ts)
    except (TypeError, ValueError):
        return str(ts) if ts else None
    if value <= 0:
        return None
    return datetime.fromtimestamp(value, tz=UTC).isoformat()


def _goto(row: dict[str, Any]) -> list[str]:
    return [g.strip().lower() for g in str(row.get("goto") or "").split(",") if g.strip()]


def register(server: MCPServer, rt: Runtime) -> None:
    read = Requirement(scope=SCOPE_READ, api=True)
    write = Requirement(scope=SCOPE_MODIFY, api=True, api_write=True)

    async def _quarantine(user: User) -> list[dict[str, Any]]:
        api = rt.require_api()
        items = await rt.call(user, api.list_all("get", "quarantine", "all"))
        return [q for q in items if str(q.get("rcpt", "")).lower() == user.username]

    async def _spam_aliases(user: User) -> list[dict[str, Any]]:
        api = rt.require_api()
        return await rt.call(user, api.list_all("get", "time_limited_aliases", user.username))

    async def get_account() -> dict[str, Any]:
        """Show the signed-in mailbox's mailcow account: name, quota and usage, protocol access,
        last logins, and the aliases that deliver to it."""
        user = rt.user()
        api = rt.require_api()
        box = await rt.call(user, api.mailbox(user.username))
        aliases = await rt.call(user, api.list_all("get", "alias", "all"))
        mine = [
            pick(a, "address", "active", "sogo_visible")
            for a in aliases
            if user.username in _goto(a) and str(a.get("address", "")).lower() != user.username
        ]
        attributes = box.get("attributes") or {}
        return {
            **pick(
                box,
                "username",
                "name",
                "domain",
                "active",
                "messages",
                "quota",
                "quota_used",
                "percent_in_use",
                "percent_class",
                "is_relayed",
            ),
            "access": {
                k.removesuffix("_access"): attributes.get(k) == "1"
                for k in (
                    "imap_access",
                    "pop3_access",
                    "smtp_access",
                    "sieve_access",
                    "sogo_access",
                    "eas_access",
                    "dav_access",
                )
                if k in attributes
            },
            "last_logins": {
                k.removeprefix("last_").removesuffix("_login"): iso(box.get(k))
                for k in ("last_imap_login", "last_smtp_login", "last_pop3_login", "last_sso_login")
                if box.get(k)
            },
            "aliases": mine,
            "mcp_admin": rt.settings.is_admin(user.username),
        }

    async def list_quarantine() -> dict[str, Any]:
        """List messages to this mailbox that mailcow held in quarantine (spam or malware),
        newest first. Use release_quarantine to deliver one."""
        user = rt.user()
        items = await _quarantine(user)
        items.sort(key=lambda q: int(q.get("created") or 0), reverse=True)
        return {
            "items": [
                {
                    **pick(q, "id", "subject", "sender", "score", "action"),
                    "virus": bool(int(q.get("virus_flag") or 0)),
                    "received": iso(q.get("created")),
                }
                for q in items
            ]
        }

    async def release_quarantine(
        id: Annotated[int, Field(description="Quarantine item id from list_quarantine", gt=0)],
    ) -> dict[str, Any]:
        """Release a quarantined message into the inbox. Releasing a message flagged as malware
        can put the user at risk: confirm with the user first."""
        user = rt.user()
        api = rt.require_api()
        item = next((q for q in await _quarantine(user) if str(q.get("id")) == str(id)), None)
        if item is None:
            raise ToolError("no quarantined message with that id for this mailbox")
        await rt.call(user, api.post("edit/qitem", {"items": [str(id)], "attr": {"action": "release"}}))
        return {"released": True, "id": id, "subject": item.get("subject")}

    async def list_spam_aliases() -> dict[str, Any]:
        """List this mailbox's temporary (spam) aliases: throwaway addresses that forward here
        until they expire."""
        user = rt.user()
        rows = await _spam_aliases(user)
        return {
            "aliases": [
                {
                    **pick(r, "address", "description"),
                    "expires": None if str(r.get("permanent")) == "1" else iso(r.get("validity")),
                    "permanent": str(r.get("permanent")) == "1",
                }
                for r in rows
            ]
        }

    async def create_spam_alias(
        validity_hours: Annotated[int, Field(ge=1, le=87600, description="Hours until the alias expires")] = 24 * 7,
        description: Annotated[str, Field(max_length=255, description="Where you will use it, e.g. a shop name")] = "",
        domain: Annotated[
            str | None, Field(description="Domain for the alias; defaults to the mailbox's domain")
        ] = None,
        permanent: Annotated[bool, Field(description="Never expire")] = False,
    ) -> dict[str, Any]:
        """Create a temporary alias with a random address that delivers to this mailbox."""
        user = rt.user()
        api = rt.require_api()
        before = {r.get("address") for r in await _spam_aliases(user)}
        body = {
            "username": user.username,
            "validity": validity_hours,
            "description": description,
            "domain": (domain or user.username.split("@", 1)[1]).lower(),
            "permanent": permanent,
        }
        await rt.call(user, api.post("add/time_limited_alias", body))
        created = [r for r in await _spam_aliases(user) if r.get("address") not in before]
        if not created:
            raise ToolError("mailcow reported success but no new alias was found")
        row = created[0]
        return {
            "address": row.get("address"),
            "description": row.get("description"),
            "expires": None if permanent else iso(row.get("validity")),
        }

    async def delete_spam_alias(
        address: Annotated[str, Field(description="Alias address from list_spam_aliases")],
    ) -> dict[str, Any]:
        """Delete one of this mailbox's temporary aliases; mail to it will bounce."""
        user = rt.user()
        api = rt.require_api()
        wanted = address.strip().lower()
        if wanted not in {str(r.get("address", "")).lower() for r in await _spam_aliases(user)}:
            raise ToolError("that is not one of this mailbox's temporary aliases")
        await rt.call(user, api.post("delete/time_limited_alias", [wanted]))
        return {"deleted": True, "address": wanted}

    add(server, rt, get_account, title="My mailcow account", req=read, read_only=True, idempotent=True)
    add(server, rt, list_quarantine, title="My quarantine", req=read, read_only=True, idempotent=True)
    add(server, rt, list_spam_aliases, title="My temporary aliases", req=read, read_only=True, idempotent=True)
    add(server, rt, release_quarantine, title="Release from quarantine", req=write, read_only=False)
    add(server, rt, create_spam_alias, title="Create temporary alias", req=write, read_only=False)
    add(server, rt, delete_spam_alias, title="Delete temporary alias", req=write, read_only=False, destructive=True)
