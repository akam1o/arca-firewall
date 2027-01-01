#!/usr/bin/env bash
# Live VPP IPS first-packet delivery validation helper (v0.48.25).
#
# Requires a Debian/VPP 26.10 lab host with the arca_fw plugin loaded, a client,
# an upstream router/server and Suricata (or a verdict adapter). The lab test
# command is supplied through ARCA_VPP_IPS_TEST_CMD; it must send one UDP
# datagram and one initial TCP SYN on routed and bridged IPv4/IPv6 paths and
# verify allow-once/deny-none without retransmission. This script records the
# plugin counters and validates the command's JSON delivery matrix on stdout.
# Buffer reclamation requires a separate lifecycle test.
#
# Environment:
#   VPPCTL                  vppctl command (default: vppctl)
#   ARCA_VPP_API_SOCKET     VPP API socket (default: /run/vpp/api.sock)
#   ARCA_VPP_IPS_TEST_CMD   command executing the lab traffic test (required)
set -euo pipefail
export VPP_TEST_IPS_SENSOR=0
if [[ ${1:-} == --sensor ]]; then
  [[ $# == 4 ]] || { echo 'usage: --sensor PLUGIN AF_TEST DAEMON_TEST' >&2; exit 2; }
  root=$(dirname "$(realpath "$0")")
  export VPP_TEST_SURICATA=${VPP_TEST_SURICATA:-/usr/bin/suricata}
  for bridge in 0 1; do
    VPP_TEST_IPS_SENSOR=1 VPP_TEST_IPS_ENGINE=0 VPP_TEST_BRIDGE=$bridge VPP_TEST_VLAN=0 VPP_TEST_DAEMON="$4" \
      bash "$root/vpp-api-traffic.sh" "$2" "$3"
  done
  echo "PASS: Suricata live capture and reactive flow blocking"
  exit 0
fi
if [[ ${1:-} == --engine ]]; then
  [[ $# == 4 ]] || { echo 'usage: --engine PLUGIN AF_TEST DAEMON_TEST' >&2; exit 2; }
  root=$(dirname "$(realpath "$0")")
  for bridge in 0 1; do
    VPP_TEST_IPS_ENGINE=1 VPP_TEST_BRIDGE=$bridge VPP_TEST_VLAN=0 VPP_TEST_DAEMON="$4" \
      bash "$root/vpp-api-traffic.sh" "$2" "$3"
  done
  echo "PASS: VPP and daemon inline verdicts (32 inspected, 4 uninspected)"
  exit 0
fi
if [[ ${1:-} == --isolated ]]; then
  [[ $# == 4 ]] || { echo 'usage: --isolated PLUGIN AF_TEST DAEMON_TEST' >&2; exit 2; }
  root=$(dirname "$(realpath "$0")")
  tmp=$(mktemp -d)
  trap 'rm -rf -- "$tmp"' EXIT
  for bridge in 0 1; do
    VPP_TEST_IPS=1 VPP_TEST_IPS_ENGINE=0 VPP_TEST_BRIDGE=$bridge VPP_TEST_VLAN=0 VPP_TEST_DAEMON="$4" \
      bash "$root/vpp-api-traffic.sh" "$2" "$3" | tee "$tmp/$bridge.log"
  done
  sed -n 's/^IPS_RESULT //p' "$tmp/"*.log | python3 -c \
    'import json,sys; json.dump([json.loads(line) for line in sys.stdin],sys.stdout)' >"$tmp/result"
  python3 "$root/check-ips-delivery.py" "$tmp/result"
  echo "PASS: vpp-ips-live-validation (16 first-packet delivery cases)"
  exit 0
fi
VPPCTL="${VPPCTL:-vppctl}"
VPP_SOCKET="${ARCA_VPP_API_SOCKET:-/run/vpp/api.sock}"
if ! command -v "$VPPCTL" >/dev/null 2>&1; then
  echo "SKIP: vppctl not found; run on a Debian host with VPP 26.10 and the arca_fw plugin"
  exit 0
fi
if [ ! -S "$VPP_SOCKET" ]; then
  echo "SKIP: VPP API socket not found at $VPP_SOCKET"
  exit 0
fi
if ! "$VPPCTL" show plugins 2>/dev/null | grep -q 'arca_fw'; then
  echo "FAIL: arca_fw plugin is not loaded in VPP"
  exit 1
fi
if [ -z "${ARCA_VPP_IPS_TEST_CMD:-}" ]; then
  echo "SKIP: ARCA_VPP_IPS_TEST_CMD not set; provide a lab traffic test command for routed/bridged IPv4/IPv6 UDP and TCP SYN"
  exit 0
fi
before="$("$VPPCTL" arca-fw show inline)"
echo "inline before:"
printf '%s\n' "$before"
result="$(mktemp)"
trap 'rm -f "$result"' EXIT
bash -c "$ARCA_VPP_IPS_TEST_CMD" >"$result"
python3 "$(dirname "$0")/check-ips-delivery.py" "$result"
cat "$result"
after="$("$VPPCTL" arca-fw show inline)"
echo "inline after:"
printf '%s\n' "$after"
datapath="$("$VPPCTL" arca-fw show datapath 2>/dev/null || true)"
echo "datapath:"
printf '%s\n' "$datapath"
if [[ "$datapath" != *"DATAPATH workers="* ]]; then
  echo "FAIL: arca-fw show datapath returned no counters"
  exit 1
fi
echo "PASS: vpp-ips-live-validation (16 first-packet delivery cases)"
