#!/bin/sh
set -e

if [ "$(echo "${SKIP_MCP:-n}" | tr '[:upper:]' '[:lower:]')" = "y" ]; then
  echo "SKIP_MCP=y, the MCP server is disabled"
  # stay up so that "docker compose up" and the healthcheck do not flap
  exec sleep infinity
fi

# Default the public URL from the mailcow hostname when run inside the stack.
if [ -z "${MCP_PUBLIC_URL}" ] && [ -n "${MAILCOW_HOSTNAME}" ]; then
  if [ -n "${HTTPS_PORT}" ] && [ "${HTTPS_PORT}" != "443" ]; then
    export MCP_PUBLIC_URL="https://${MAILCOW_HOSTNAME}:${HTTPS_PORT}/mcp"
  else
    export MCP_PUBLIC_URL="https://${MAILCOW_HOSTNAME}/mcp"
  fi
fi

# With an API key but no URL, use mailcow's nginx on the internal network.
if [ -z "${MAILCOW_API_URL}" ] && { [ -n "${MAILCOW_API_KEY}" ] || [ -n "${MAILCOW_API_KEY_READ_ONLY}" ]; }; then
  export MAILCOW_API_URL="https://nginx-mailcow:${HTTPS_PORT:-443}"
fi

exec "$@"
