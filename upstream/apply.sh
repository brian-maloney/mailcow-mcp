#!/usr/bin/env bash
# Add mcp-mailcow to a mailcow-dockerized checkout (staging branch), for a pull request.
#
#   upstream/apply.sh /path/to/mailcow-dockerized
#
# Applies mailcow-integration.patch (compose service, nginx template, Dovecot
# trusted network, mailcow.conf options, CI build matrix) and copies this
# project's sources to data/Dockerfiles/mcp.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "${here}/.." && pwd)"
target="${1:?usage: $0 /path/to/mailcow-dockerized}"

if [[ ! -f "${target}/docker-compose.yml" || ! -d "${target}/data/Dockerfiles" ]]; then
  echo "${target} does not look like a mailcow-dockerized checkout" >&2
  exit 1
fi

git -C "${target}" apply --check "${here}/mailcow-integration.patch"
git -C "${target}" apply "${here}/mailcow-integration.patch"

dest="${target}/data/Dockerfiles/mcp"
rm -rf "${dest}"
mkdir -p "${dest}"
cp "${root}"/{Dockerfile,docker-entrypoint.sh,pyproject.toml,README.md,LICENSE,.dockerignore} "${dest}/"
cp -R "${root}/src" "${dest}/src"
find "${dest}" -name __pycache__ -type d -prune -exec rm -rf {} +

echo "Done. Review with: git -C ${target} status"
