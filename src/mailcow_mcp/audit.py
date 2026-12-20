"""The audit log: one JSON line per tool call, on the ``mailcow_mcp.audit`` logger at INFO.

It says who did what, through which client, to which messages, and how it ended. It never contains
subjects, bodies, search terms, filenames, correspondents' addresses or error texts (which may quote
any of those): only the arguments and results named below are logged, and new ones have to be added
here deliberately.
"""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .runtime import User

log = logging.getLogger("mailcow_mcp.audit")

OK, ERROR, DENIED, CANCELLED = "ok", "error", "denied", "cancelled"

MAX_IDS = 100
MAX_TEXT = 200

# Which messages, folders and items a call was about
_ARGUMENTS = (
    "folder",
    "uid",
    "uids",
    "index",
    "destination",
    "draft_uid",
    "replace_draft_uid",
    "reply_to_folder",
    "reply_to_uid",
    "id",
)
# What came of it. ``uid`` is the new draft's, ``message_id`` the sent message's (as in Postfix's log).
_RESULTS = (
    "uid",
    "message_id",
    "moved",
    "moved_to_trash",
    "deleted_permanently",
    "updated",
    "created",
    "replaced_old_draft",
)
# Lists and maps of which only the length is logged
_COUNTS = ("messages", "folders", "items", "accepted", "refused", "not_found", "attachments", "warnings")


def _plain(value: Any) -> Any:
    """Arguments are logged before they are validated, so anything may be in them."""
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, str):
        return value[:MAX_TEXT]
    if isinstance(value, list):
        return [v for v in value[:MAX_IDS] if isinstance(v, int)]
    return None


def _refs(value: Any) -> list[dict[str, Any]]:
    refs = [r for r in value[:MAX_IDS] if isinstance(r, dict)] if isinstance(value, list) else []
    return [{k: _plain(r.get(k)) for k in ("folder", "uid", "index")} for r in refs]


def record(user: User | None, tool: str, outcome: str, seconds: float, arguments: Any, result: Any) -> None:
    if not log.isEnabledFor(logging.INFO):
        return
    entry: dict[str, Any] = {
        "user": user.username if user else None,
        "client": user.client if user else None,
        "grant": user.grant[:8] if user and user.grant else None,  # as in the other log lines
        "tool": tool[:MAX_TEXT],
        "result": outcome,
        "ms": round(seconds * 1000),
    }
    args = arguments if isinstance(arguments, dict) else {}
    target = {k: _plain(args[k]) for k in _ARGUMENTS if args.get(k) is not None}
    if isinstance(args.get("uids"), list) and len(args["uids"]) > MAX_IDS:
        target["uids_total"] = len(args["uids"])
    if refs := _refs(args.get("attach_from_messages")):
        target["attach_from_messages"] = refs
    if target:
        entry["target"] = target
    data = getattr(result, "structured_content", None)
    if isinstance(data, dict):
        done = {k: _plain(data[k]) for k in _RESULTS if data.get(k) is not None}
        done |= {k: len(data[k]) for k in _COUNTS if isinstance(data.get(k), (list, dict))}
        if done:
            entry["done"] = done
    log.info("%s", json.dumps({k: v for k, v in entry.items() if v is not None}))
