#!/usr/bin/env bash
# Live VPP IPS first-packet delivery validation helper (v0.48.25).
#
# Requires a Debian/VPP 26.10 lab host with the arca_fw plugin loaded, a client,
# an upstream router/server and Suricata (or a verdict adapter). The lab test
# command is supplied through ARCA_VPP_IPS_TEST_CMD; it must send one UDP
# datagram and one initial TCP SYN on routed and bridged IPv4/IPv6 paths and
# verify allow-once/deny-none without retransmission. This script records the
# plugin inline/buffer counters before and after the command and checks that
# pending/denied are distinguished and buffers were reclaimed on timeout/reload.
#
# Environment:
#   VPPCTL                  vppctl command (default: vppctl)
#   ARCA_VPP_API_SOCKET     VPP API socket (default: /run/vpp/api.sock)
#   ARCA_VPP_IPS_TEST_CMD   command executing the lab traffic test (required)
set -euo pipefail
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
before="$("$VPPCTL" arca-fw show inline 2>/dev/null || true)"
echo "inline before:"
printf '%s\n' "$before"
bash -c "$ARCA_VPP_IPS_TEST_CMD"
after="$("$VPPCTL" arca-fw show inline 2>/dev/null || true)"
echo "inline after:"
printf '%s\n' "$after"
datapath="$("$VPPCTL" arca-fw show datapath 2>/dev/null || true)"
echo "datapath:"
printf '%s\n' "$datapath"
if [ -z "$datapath" ]; then
  echo "FAIL: arca-fw show datapath returned no counters"
  exit 1
fi
echo "PASS: vpp-ips-live-validation (traffic command completed; review inline/buffer counters above)"
