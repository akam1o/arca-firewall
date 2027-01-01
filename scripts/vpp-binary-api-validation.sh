#!/usr/bin/env bash
# Read-only VPP binary API validation helper for v0.48.16.
#
# Verifies that the GoVPP module is available and, when a VPP API socket is
# reachable, runs the binary/CLI comparison tests. Prints SKIP on hosts without
# GoVPP or VPP; host-independent validation covers the adapter/monitor tests.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO="${GO:-go}"
VPP_SOCKET="${ARCA_VPP_API_SOCKET:-/run/vpp/api.sock}"
cd "$ROOT"
if ! command -v "$GO" >/dev/null 2>&1; then
  echo "SKIP: Go command not found"
  exit 0
fi
if ! "$GO" list -m github.com/FDio/govpp >/dev/null 2>&1; then
  echo "SKIP: GoVPP module not present in this module (inject a GoVPP-backed dataplane.VPPBinaryReader adapter on a lab host)"
  exit 0
fi
if [ ! -S "$VPP_SOCKET" ]; then
  echo "SKIP: VPP API socket not found at $VPP_SOCKET (set ARCA_VPP_API_SOCKET on a VPP lab host)"
  exit 0
fi
"$GO" test ./internal/dataplane -run 'TestVPPBinaryAPIComparisonBulkReadsAndReconnect' -count=1
echo "PASS: vpp-binary-api-validation"
