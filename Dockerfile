FROM alpine:3.25

LABEL org.opencontainers.image.title="mailcow MCP server" \
      org.opencontainers.image.description="Model Context Protocol server for mailcow mailboxes" \
      org.opencontainers.image.licenses="GPL-3.0-only"

ARG PIP_BREAK_SYSTEM_PACKAGES=1
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apk add --no-cache python3 py3-pip tzdata tini \
  && addgroup -S -g 5050 mcp \
  && adduser -S -D -H -u 5050 -G mcp -s /sbin/nologin mcp \
  && mkdir -p /var/lib/mcp \
  && chown mcp:mcp /var/lib/mcp

COPY pyproject.toml README.md LICENSE /app/
COPY src /app/src
RUN pip3 install --no-cache-dir /app && rm -rf /root/.cache

COPY docker-entrypoint.sh /docker-entrypoint.sh

USER mcp
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python3 -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)" || exit 1

ENTRYPOINT ["/sbin/tini", "--", "/bin/sh", "/docker-entrypoint.sh"]
CMD ["mailcow-mcp", "http"]
