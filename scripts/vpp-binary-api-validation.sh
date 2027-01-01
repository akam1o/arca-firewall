#!/usr/bin/env bash
# Read-only VPP binary API live validation helper (v0.48.25).
#
# On a Debian/VPP 26.10 lab host this checks the loaded arca_fw plugin, its
# registered API messages and the GoVPP module, then runs the binary/CLI
# comparison tests. On hosts without VPP/GoVPP it prints SKIP with the reason;
# host-independent validation covers the adapter/monitor/handler source tests.
#
# Environment:
#   GO                    Go command (default: go)
#   VPPCTL                vppctl command (default: vppctl)
#   ARCA_VPP_API_SOCKET   VPP API socket (default: /run/vpp/api.sock)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO="${GO:-go}"
VPPCTL="${VPPCTL:-vppctl}"
VPP_SOCKET="${ARCA_VPP_API_SOCKET:-/run/vpp/api.sock}"
cd "$ROOT"
if ! command -v "$GO" >/dev/null 2>&1; then
  echo "SKIP: Go command not found"
  exit 0
fi
if ! command -v "$VPPCTL" >/dev/null 2>&1; then
  echo "SKIP: vppctl not found; run on a Debian host with VPP 26.10 and the arca_fw plugin"
  exit 0
fi
if [ ! -S "$VPP_SOCKET" ]; then
  echo "SKIP: VPP API socket not found at $VPP_SOCKET (set ARCA_VPP_API_SOCKET on a VPP lab host)"
  exit 0
fi
plugins="$("$VPPCTL" show plugins 2>/dev/null || true)"
if ! printf '%s\n' "$plugins" | grep -q 'arca_fw'; then
  echo "FAIL: arca_fw plugin is not loaded in VPP"
  exit 1
fi
messages="$("$VPPCTL" show api message-table 2>/dev/null || true)"
for msg in arca_fw_stats arca_fw_sessions_dump arca_fw_qos_dump; do
  if ! printf '%s\n' "$messages" | grep -q "$msg"; then
    echo "FAIL: binary API message not registered: $msg"
    exit 1
  fi
done
if ! "$GO" list -m github.com/FDio/govpp >/dev/null 2>&1; then
  echo "SKIP: GoVPP module not present in this module; generate bindings with vppapigen/GoVPP on the lab host and run the live comparison"
  exit 0
fi
"$GO" test ./internal/dataplane -run 'TestVPPBinaryAPIComparisonBulkReadsAndReconnect|TestVPPBinaryQoSMonitorReconnectAndCLICompare' -count=1
echo "PASS: vpp-binary-api-validation"
