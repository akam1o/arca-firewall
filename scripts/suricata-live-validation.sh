#!/usr/bin/env bash
# Live Suricata validation helper for v0.44 IPS evaluator checks.
#
# Usage:
#   scripts/suricata-live-validation.sh [--pcap <file>]
#
# Environment:
#   ARCA_SURICATA_BIN    suricata binary (default: suricata)
#   ARCA_SURICATA_CONFIG optional suricata.yaml (default: auto-detect /etc/suricata/suricata.yaml)
#   ARCA_SURICATA_PCAP   optional pcap to replay for EVE alert validation
#
# This validates a live Suricata installation and EVE alert output. New-flow
# synchronous verdicts use arca-firewall's verdict-command adapter and are
# validated separately (see docs/suricata.md coverage matrix).
set -euo pipefail

BIN="${ARCA_SURICATA_BIN:-suricata}"
PCAP="${ARCA_SURICATA_PCAP:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --pcap) PCAP="${2:-}"; shift 2 ;;
    *) echo "usage: $0 [--pcap <file>]" >&2; exit 2 ;;
  esac
done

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
  timeout 60 "$BIN" "${CONFIG_ARGS[@]}" -r "$PCAP" -S "$RULES" -l "$TMP" >/dev/null 2>&1 || {
    echo "FAIL: suricata-pcap-replay" >&2
    exit 1
  }
  if [ -s "$TMP/eve.json" ] && grep -q "ARCA LIVE TEST 443" "$TMP/eve.json"; then
    echo "PASS: suricata-eve-alert"
  else
    echo "FAIL: suricata-eve-alert (expected ARCA LIVE TEST 443 in $TMP/eve.json)" >&2
    exit 1
  fi
else
  echo "SKIP: suricata-eve-alert (pass --pcap or ARCA_SURICATA_PCAP to replay traffic)"
fi
echo "suricata-live-validation: PASS"
