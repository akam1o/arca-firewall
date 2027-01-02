#!/usr/bin/env bash
# Live Suricata validation helper for v0.44 IPS evaluator checks.
#
# Usage:
#   scripts/suricata-live-validation.sh [--pcap <file>] [--adapter <verdict-command>]
#
# Environment:
#   ARCA_SURICATA_BIN             suricata binary (default: suricata)
#   ARCA_SURICATA_CONFIG          optional suricata.yaml (default: auto-detect /etc/suricata/suricata.yaml)
#   ARCA_SURICATA_PCAP            optional pcap to replay for EVE alert validation
#   ARCA_SURICATA_VERDICT_ADAPTER optional synchronous verdict-command adapter
#   ARCA_SURICATA_ADAPTER_EXPECT  expected adapter verdict prefix (allow or drop; default drop)
#
# This validates a live Suricata installation, EVE alert output and replay
# timing, plus an optional synchronous verdict-command adapter (allow/drop and
# response timing). Failure/timeout policy behavior is covered by daemon Go
# tests (see the Verification section of docs/suricata.md).
set -euo pipefail

BIN="${ARCA_SURICATA_BIN:-suricata}"
PCAP="${ARCA_SURICATA_PCAP:-}"
ADAPTER="${ARCA_SURICATA_VERDICT_ADAPTER:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --pcap) PCAP="${2:-}"; shift 2 ;;
    --adapter) ADAPTER="${2:-}"; shift 2 ;;
    *) echo "usage: $0 [--pcap <file>] [--adapter <verdict-command>]" >&2; exit 2 ;;
  esac
done
now_ms() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import time; print(int(time.time()*1000))'
  else
    echo $(( $(date +%s) * 1000 ))
  fi
}

if ! command -v "$BIN" >/dev/null 2>&1; then
  echo "SKIP: suricata binary not found ($BIN); install Suricata to run live validation"
  exit 0
fi
if ! command -v timeout >/dev/null 2>&1; then
  echo "error: timeout command is required" >&2
  exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
RULES="$TMP/arca-live.rules"
cat >"$RULES" <<'RULES'
alert tcp any any -> any 443 (msg:"ARCA LIVE TEST 443"; sid:4400001; rev:1;)
RULES

echo "suricata: $($BIN -V 2>&1 | head -1 || true)"
CONFIG_ARGS=()
if [ -n "${ARCA_SURICATA_CONFIG:-}" ]; then
  CONFIG_ARGS=(-c "$ARCA_SURICATA_CONFIG")
elif [ -f /etc/suricata/suricata.yaml ]; then
  CONFIG_ARGS=(-c /etc/suricata/suricata.yaml)
fi

echo "rule-test: validating rules with $BIN -T"
if timeout 60 "$BIN" "${CONFIG_ARGS[@]}" -T -S "$RULES" -l "$TMP"; then
  echo "PASS: suricata-rule-test"
else
  echo "FAIL: suricata-rule-test" >&2
  exit 1
fi

if [ -n "$PCAP" ]; then
  [ -f "$PCAP" ] || { echo "error: pcap not found: $PCAP" >&2; exit 1; }
  echo "pcap: replaying $PCAP for EVE alert validation"
  replay_start=$(now_ms)
  timeout 60 "$BIN" "${CONFIG_ARGS[@]}" -r "$PCAP" -S "$RULES" -l "$TMP" >/dev/null 2>&1 || {
    echo "FAIL: suricata-pcap-replay" >&2
    exit 1
  }
  replay_ms=$(( $(now_ms) - replay_start ))
  if [ -s "$TMP/eve.json" ] && grep -q "ARCA LIVE TEST 443" "$TMP/eve.json"; then
    echo "PASS: suricata-eve-alert (replay_ms=$replay_ms)"
    if command -v python3 >/dev/null 2>&1; then
      python3 - "$TMP/eve.json" <<'PYCHECK'
import json, sys
for line in open(sys.argv[1]):
    try:
        ev = json.loads(line)
    except Exception:
        continue
    if ev.get("event_type") in ("alert", "drop") and ev.get("alert", {}).get("signature") == "ARCA LIVE TEST 443":
        ts = ev.get("timestamp", "")
        if ts:
            print("PASS: suricata-eve-alert-timestamp " + ts)
            sys.exit(0)
sys.exit(1)
PYCHECK
    fi
  else
    echo "FAIL: suricata-eve-alert (expected ARCA LIVE TEST 443 in $TMP/eve.json)" >&2
    exit 1
  fi
else
  echo "SKIP: suricata-eve-alert (pass --pcap or ARCA_SURICATA_PCAP to replay traffic)"
fi
if [ -n "$ADAPTER" ]; then
  [ -x "$ADAPTER" ] || { echo "error: verdict adapter not executable: $ADAPTER" >&2; exit 1; }
  REQUEST='{"family":4,"proto":"tcp","src":"192.0.2.10","src_port":40000,"dst":"198.51.100.10","dst_port":443,"from_zone":"trust","to_zone":"untrust","rule":"trust|untrust|allow-web"}'
  adapter_start=$(now_ms)
  if ! printf '%s\n' "$REQUEST" | timeout 5 "$ADAPTER" >"$TMP/adapter.out" 2>"$TMP/adapter.err"; then
    echo "FAIL: suricata-verdict-adapter (command failed/timeout)" >&2
    cat "$TMP/adapter.err" >&2 || true
    exit 1
  fi
  adapter_ms=$(( $(now_ms) - adapter_start ))
  verdict=$(head -1 "$TMP/adapter.out" | tr '[:upper:]' '[:lower:]' | tr -d ' \r\n')
  expect="${ARCA_SURICATA_ADAPTER_EXPECT:-${ARCA_SURICATA_ADAPTER_EXPECT:-drop}}"
  case "$expect:$verdict" in
    allow:allow*|allow:pass*|drop:drop*|drop:deny*) ;;
    *) echo "FAIL: suricata-verdict-adapter unexpected verdict '$verdict' (expected $expect)" >&2; exit 1 ;;
  esac
  echo "PASS: suricata-verdict-adapter (verdict=$verdict latency_ms=$adapter_ms)"
else
  echo "SKIP: suricata-verdict-adapter (pass --adapter or ARCA_SURICATA_VERDICT_ADAPTER)"
fi
echo "suricata-live-validation: PASS"
