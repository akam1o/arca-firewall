#!/usr/bin/env bash
# Print the commit that the binaries are built from, for -X main.commit: the
# first 12 digits of HEAD, with -modified when tracked files differ from it.
# Prints nothing outside a git work tree; show version then reports the commit
# as unknown.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
commit="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null)" || exit 0
if [ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no 2>/dev/null)" ]; then
  commit="$commit-modified"
fi
printf '%s\n' "$commit"
