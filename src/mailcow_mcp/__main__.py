"""Command line entry point: ``mailcow-mcp [http|stdio]``."""

from __future__ import annotations

import argparse
import logging
import sys

from .config import ConfigError, load_settings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mailcow-mcp", description="MCP server for mailcow")
    parser.add_argument(
        "transport",
        nargs="?",
        choices=["http", "stdio"],
        help="http: serve MCP over HTTP with OAuth (in the mailcow stack); "
        "stdio: run as a local MCP server with credentials from the environment. "
        "Default: MCP_TRANSPORT or http.",
    )
    args = parser.parse_args(argv)

    try:
        settings = load_settings(args.transport)
    except ConfigError as exc:
        print(f"mailcow-mcp: configuration error: {exc}", file=sys.stderr)
        return 2

    logging.basicConfig(
        level=settings.log_level,
        stream=sys.stderr,  # stdout carries the protocol in stdio mode
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if settings.transport == "stdio":
        from .server import build

        server, _ = build(settings)
        server.run("stdio")
        return 0

    import uvicorn

    from .server import http_app

    uvicorn.run(
        http_app(settings),
        host=settings.listen_host,
        port=settings.listen_port,
        log_level=settings.log_level.lower(),
        proxy_headers=False,  # the client address is taken from X-Real-IP of trusted proxies only
        server_header=False,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
