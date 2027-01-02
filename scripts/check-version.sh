#!/usr/bin/env bash
# Print the version in the top-level VERSION file. The Ansible collection
# manifest needs its own copy, so fail when that copy differs.
# With a tag argument, fail unless the tag is v<VERSION>.
#
# Usage: scripts/check-version.sh [<tag>]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(cat "$ROOT/VERSION")"
if [[ ! $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "error: VERSION must be MAJOR.MINOR.PATCH, found '$VERSION'" >&2
  exit 1
fi
GALAXY="$(sed -n 's/^version: *//p' "$ROOT/integrations/ansible/galaxy.yml")"
if [ "$GALAXY" != "$VERSION" ]; then
  echo "error: integrations/ansible/galaxy.yml has version '$GALAXY' but VERSION is '$VERSION'; set both to the same version." >&2
  exit 1
fi
if [ $# -gt 0 ] && [ "$1" != "v$VERSION" ]; then
  echo "error: tag '$1' does not match VERSION '$VERSION'; expected tag 'v$VERSION'. Update the VERSION file and CHANGELOG.md in the tagged commit." >&2
  exit 1
fi
echo "$VERSION"
