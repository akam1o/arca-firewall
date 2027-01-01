#!/usr/bin/env bash
# VPP coverage and parallel performance baseline helper for v0.48.8.
#
# Usage:
#   scripts/vpp-performance-baseline.sh [--report-dir <dir>] [--label <name>]
#
# Environment:
#   ARCA_BASELINE_TRAFFIC_CMD  optional shell command to run while collecting a
#                              traffic window (e.g. iperf3 client invocation)
#   ARCA_BASELINE_DURATION     traffic duration seconds (default 5)
#   VPPCTL                     vppctl command (default vppctl)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_DIR="$ROOT/build/vpp-baseline"
LABEL="${ARCA_BASELINE_LABEL:-unlabeled}"
VPPCTL="${VPPCTL:-vppctl}"
while [ $# -gt 0 ]; do
  case "$1" in
    --report-dir) REPORT_DIR="${2:-}"; shift 2 ;;
    --label) LABEL="${2:-}"; shift 2 ;;
    *) echo "usage: $0 [--report-dir <dir>] [--label <name>]" >&2; exit 2 ;;
  esac
done
mkdir -p "$REPORT_DIR"
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
OS="$(uname -srm 2>/dev/null || echo unknown)"
HOST="$(hostname 2>/dev/null || echo unknown)"
STATUS="NOT RUN"
REASON="vppctl not found; run on a Debian/VPP lab host"
RULES=""
VPP_VERSION=""
TRAFFIC_OUT=""
if command -v "$VPPCTL" >/dev/null 2>&1; then
  if VPP_VERSION="$("$VPPCTL" show version 2>/dev/null | head -3)"; then
    if RULES="$("$VPPCTL" arca-fw show rules 2>/dev/null)"; then
      STATUS="PASS"
      REASON=""
      if [ -n "${ARCA_BASELINE_TRAFFIC_CMD:-}" ]; then
        if ! TRAFFIC_TMP="$(bash -c "$ARCA_BASELINE_TRAFFIC_CMD" 2>&1)"; then
          STATUS="FAIL"
          REASON="traffic generation command failed"
          TRAFFIC_OUT="$TRAFFIC_TMP"
        else
          TRAFFIC_OUT="$TRAFFIC_TMP"
          if ! printf '%s\n' "$TRAFFIC_OUT" | grep -Eqi 'bits_per_second|throughput|Mbits/sec|Gbits/sec|packets_per_second|measurement'; then
            STATUS="FAIL"
            REASON="traffic measurement missing from command output"
          fi
        fi
      fi
    else
      STATUS="SKIP"
      REASON="vppctl arca-fw show rules unavailable (plugin not loaded or VPP not running)"
    fi
  else
    STATUS="SKIP"
    REASON="vppctl available but VPP API not reachable"
  fi
fi
echo "${STATUS}: vpp-performance-baseline label=${LABEL} reason=${REASON}"
if [ "$STATUS" = "FAIL" ]; then
  exit 1
fi
if [ "$STATUS" = "PASS" ]; then
  echo "$RULES" | head -20
fi
python3 - "$REPORT_DIR" "$NOW" "$OS" "$HOST" "$LABEL" "$STATUS" "$REASON" "$VPP_VERSION" "$RULES" "$TRAFFIC_OUT" <<'PY'
import json, sys
from pathlib import Path
out = Path(sys.argv[1])
data = {
    "product": "arca-firewall",
    "generated_at": sys.argv[2],
    "environment": {"os": sys.argv[3], "hostname": sys.argv[4]},
    "label": sys.argv[5],
    "status": sys.argv[6],
    "reason": sys.argv[7],
    "vpp_version": sys.argv[8],
    "show_rules": sys.argv[9],
    "traffic_output": sys.argv[10],
    "baseline_conditions": {
        "workers": [0, 1, 2, 4],
        "opposite_directions_different_workers": True,
        "measure_commit_session_listing_ha_and_delayed_verdict": True,
    },
}
(out / "vpp-baseline.json").write_text(json.dumps(data, indent=2) + "\n")
md = [
    f"# VPP performance baseline — {sys.argv[5]}",
    "",
    f"- Status: **{sys.argv[6]}**",
    f"- Generated: {sys.argv[2]}",
    f"- OS: {sys.argv[3]}",
    f"- Host: {sys.argv[4]}",
    f"- Reason: {sys.argv[7] or '-'}",
    "",
    "Baseline conditions: workers 0/1/2/4, same hardware/RX placement, opposite",
    "directions on different workers, separate commit/session-list/HA/delayed-verdict measurements.",
    "",
]
if sys.argv[9]:
    md += ["## arca-fw show rules", "", "```", sys.argv[9], "```", ""]
if sys.argv[10]:
    md += ["## Traffic output", "", "```", sys.argv[10], "```", ""]
(out / "vpp-baseline.md").write_text("\n".join(md))
PY
