#!/usr/bin/env bash
# Print the license texts of the Go runtime and of every Go module that is
# linked into the packaged linux/amd64 binaries.
#
# Usage: scripts/third-party-notices.sh > THIRD-PARTY-NOTICES
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO="${GO:-go}"
cd "$ROOT"

# notices <title> <directory>
notices() {
  local found=0 file
  printf '%s\n%s\n\n' "================================================================================" "$1"
  while IFS= read -r file; do
    found=1
    printf -- '--- %s ---\n\n' "$(basename "$file")"
    cat "$file"
    printf '\n'
  done < <(find "$2" -maxdepth 1 -type f \( -iname 'LICEN[CS]E*' -o -iname 'COPYING*' -o -iname 'NOTICE*' -o -iname 'PATENTS*' \) | LC_ALL=C sort)
  if [ "$found" = 0 ]; then
    echo "error: no license file found for $1 in $2" >&2
    return 1
  fi
}

echo "arca-firewalld, arcafwctl and arcafw-witness are statically linked Go programs."
echo "They contain the Go runtime and the modules listed below under these licenses."
echo
notices "Go standard library and runtime ($("$GO" env GOVERSION))" "$("$GO" env GOROOT)"
modules="$(GOOS=linux GOARCH=amd64 CGO_ENABLED=0 "$GO" list -buildvcs=false -deps \
  -f '{{with .Module}}{{if not .Main}}{{.Path}}|{{.Version}}|{{.Dir}}{{end}}{{end}}' \
  ./cmd/arca-firewalld ./cmd/arcafwctl ./cmd/arcafw-witness | LC_ALL=C sort -u)"
while IFS='|' read -r path version dir; do
  [ -n "$path" ] || continue
  notices "$path $version" "$dir"
done <<<"$modules"
