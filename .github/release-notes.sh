#!/bin/sh
# Print the changelog entry for a version: .github/release-notes.sh 0.2.0-rc.1
# A pre-release without an entry of its own uses the one of the version it leads to (0.2.0).
set -eu

version="${1:?usage: $0 VERSION}"
changelog="$(dirname "$0")/../CHANGELOG.md"

entry() {
  # from "## <version>" to the next "## "; compared as text, not as a pattern
  awk -v heading="## $1" '
    /^## / { found = ($0 == heading); next }
    found { print }
  ' "${changelog}" | sed -e '/./,$!d'
}

notes=$(entry "${version}")
if [ -z "${notes}" ]; then
  notes=$(entry "${version%%-*}")
fi
if [ -z "${notes}" ]; then
  echo "CHANGELOG.md has no entry \"## ${version%%-*}\"" >&2
  exit 1
fi
printf '%s\n' "${notes}"
