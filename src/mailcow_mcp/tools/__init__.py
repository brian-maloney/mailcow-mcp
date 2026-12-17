"""Tool registration shared by the tool modules."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations

from ..imap import MailError
from ..runtime import Requirement, Runtime


def _user_errors(fn: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
    """Turn our expected errors into ToolError, the only kind whose message reaches the client."""

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return await fn(*args, **kwargs)
        except MailError as exc:
            raise ToolError(str(exc)) from exc

    return wrapper


def add(
    server: MCPServer,
    rt: Runtime,
    fn: Callable[..., Awaitable[Any]],
    *,
    title: str,
    req: Requirement,
    read_only: bool,
    destructive: bool = False,
    idempotent: bool = False,
    open_world: bool = False,
    structured: bool | None = None,
) -> None:
    server.add_tool(
        _user_errors(fn),
        name=fn.__name__,
        title=title,
        description=inspect.getdoc(fn),
        annotations=ToolAnnotations(
            title=title,
            read_only_hint=read_only,
            destructive_hint=destructive,
            idempotent_hint=idempotent,
            open_world_hint=open_world,
        ),
        structured_output=structured,
    )
    rt.requirements[fn.__name__] = req
