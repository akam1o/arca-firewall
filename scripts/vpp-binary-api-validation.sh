#!/usr/bin/env bash
# Read-only VPP binary API live validation helper (v0.48.25).
#
# On a Debian/VPP 26.10 lab host this checks the loaded arca_fw plugin, its
# registered API messages and actual GoVPP replies against a quiescent CLI snapshot.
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
  if ! grep -Eq "[[:space:]]${msg}[[:space:]]*$" <<<"$messages"; then
    echo "FAIL: binary API message not registered: $msg"
    exit 1
  fi
done
probe="${ARCA_VPP_PROBE:-build/vpp-probe}"
if [ -z "${ARCA_VPP_PROBE:-}" ]; then
  bash scripts/build-vpp-probe.sh
fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export LC_ALL=C
for cmd in datapath sessions qos; do
  "$VPPCTL" arca-fw show "$cmd" | tr -d '\r' >"$tmp/$cmd"
done
grep -qx END "$tmp/sessions"
grep -qx END "$tmp/qos"
awk '/^DATAPATH / {print $1,$2,$3,$4}
     /^SESSION / {n++; print $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11}
     /^QOS / {print}
     END {print "SESSIONS", n+0}' "$tmp/datapath" "$tmp/sessions" "$tmp/qos" | sort >"$tmp/cli"
"$probe" "$VPP_SOCKET" | sort >"$tmp/api"
cmp "$tmp/cli" "$tmp/api"
grep -E '^(DATAPATH|SESSIONS) ' "$tmp/api"
echo "PASS: vpp-binary-api-validation"
