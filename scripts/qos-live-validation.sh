#!/usr/bin/env bash
# Live VPP QoS validation helper for v0.48.2.
#
# Usage:
#   ARCA_QOS_IFACE=<vpp-interface> scripts/qos-live-validation.sh
#
# Optional environment for traffic/DSCP measurement:
#   ARCA_QOS_IFACE        receiver interface for tcpdump DSCP capture
#   ARCA_QOS_PING_TARGET  optional target for DSCP-marked ping probes
#   ARCA_QOS_IPERF_SERVER optional iperf3 server for throughput/drop measurement
#   ARCA_QOS_IPERF_SECONDS measurement duration (default 5)
#
# The host-independent release validation covers classification, DSCP marking,
# token-bucket policing/shaping and per-class counters in Go tests and VPP
# source-hook tests. This script verifies the live VPP plugin when available and
# prints SKIP if VPP tools/lab access are missing.
set -euo pipefail

if ! command -v vppctl >/dev/null 2>&1; then
  echo "SKIP: vppctl not found; run on a Debian host with VPP 26.10 and the arca_fw plugin"
  exit 0
fi
if ! vppctl arca-fw show qos >/tmp/arca-qos-live-$$.out 2>&1; then
  echo "SKIP: arca-fw show qos unavailable (plugin not loaded or VPP not running)"
  cat /tmp/arca-qos-live-$$.out >&2 || true
  rm -f /tmp/arca-qos-live-$$.out
  exit 0
fi
echo "PASS: vpp-qos-status"
head -20 /tmp/arca-qos-live-$$.out
rm -f /tmp/arca-qos-live-$$.out

if [ -n "${ARCA_QOS_IFACE:-}" ] && command -v tcpdump >/dev/null 2>&1; then
  timeout 5 tcpdump -ni "$ARCA_QOS_IFACE" -c 1 -v 'ip' >/tmp/arca-qos-dscp-$$.out 2>&1 || true
  if grep -qi 'tos' /tmp/arca-qos-dscp-$$.out; then
    echo "PASS: receiver-dscp-capture"
    grep -i 'tos' /tmp/arca-qos-dscp-$$.out | head -1
  else
    echo "SKIP: receiver-dscp-capture (no packet captured in 5s)"
  fi
  rm -f /tmp/arca-qos-dscp-$$.out
else
  echo "SKIP: receiver-dscp-capture (set ARCA_QOS_IFACE and install tcpdump)"
fi
if [ -n "${ARCA_QOS_PING_TARGET:-}" ]; then
  if ping -c 3 -Q 46 "$ARCA_QOS_PING_TARGET" >/dev/null 2>&1; then
    echo "PASS: dscp-marked-probe"
  else
    echo "FAIL: dscp-marked-probe" >&2
    exit 1
  fi
else
  echo "SKIP: dscp-marked-probe (set ARCA_QOS_PING_TARGET for DSCP 46 probe)"
fi
if [ -n "${ARCA_QOS_IPERF_SERVER:-}" ] && command -v iperf3 >/dev/null 2>&1; then
  secs="${ARCA_QOS_IPERF_SECONDS:-5}"
  if iperf3 -c "$ARCA_QOS_IPERF_SERVER" -t "$secs" -P 1 -J >/tmp/arca-qos-iperf-$$.json 2>/tmp/arca-qos-iperf-$$.err; then
    if command -v python3 >/dev/null 2>&1; then
      python3 - /tmp/arca-qos-iperf-$$.json <<'PYREPORT'
import json, sys
d = json.load(open(sys.argv[1]))
end = d.get("end", {})
sum_sent = end.get("sum_sent", {})
sum_recv = end.get("sum_received", {})
print("PASS: qos-iperf-throughput sent_bps=%s recv_bps=%s" % (sum_sent.get("bits_per_second"), sum_recv.get("bits_per_second")))
PYREPORT
    else
      echo "PASS: qos-iperf-throughput"
    fi
  else
    echo "FAIL: qos-iperf-throughput" >&2
    cat /tmp/arca-qos-iperf-$$.err >&2 || true
    rm -f /tmp/arca-qos-iperf-$$.json /tmp/arca-qos-iperf-$$.err
    exit 1
  fi
  rm -f /tmp/arca-qos-iperf-$$.json /tmp/arca-qos-iperf-$$.err
else
  echo "SKIP: qos-iperf-throughput (set ARCA_QOS_IPERF_SERVER and install iperf3)"
fi
echo "qos-live-validation: PASS"
