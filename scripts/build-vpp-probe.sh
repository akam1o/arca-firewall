#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
GO="${GO:-go}"
json="${ARCA_VPP_API_JSON:-build/vpp-plugin/arca_fw.api.json}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/schema"
cp "$json" "$tmp/schema/arca_fw.api.json"
cp scripts/vpp-probe.go.in "$tmp/main.go"
mkdir -p build
out="$PWD/build/vpp-probe"
cd "$tmp"
export GOWORK=off
"$GO" mod init probe
"$GO" mod edit -require=go.fd.io/govpp@v0.13.0
env -u GOOS -u GOARCH "$GO" run -mod=mod go.fd.io/govpp/cmd/binapi-generator --gen= \
  --input schema --import-prefix probe/binapi arca_fw
"$GO" build -mod=mod -o "$out" .
