#!/bin/sh
# Create VPP host interfaces and assign addresses from
# /etc/arca-firewall/vpp-ifaces.conf.
#
# Format (one interface per line):
#   <linux-ifname> <vpp-ifname> [mac <mac>] [rx-queues <n>] <address/prefix> [<address/prefix> ...]
# Example:
#   ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
#   ens20 host-ens20 198.51.100.1/24 2001:db8:2::1/64
set -eu
CONF=${ARCA_FW_IFACES_CONF:-/etc/arca-firewall/vpp-ifaces.conf}
VPPCTL=${VPPCTL:-vppctl}

# In HA mode the daemon controls interface promotion/demotion via the witness
# lease. Create the host interfaces in the down state so the daemon can load
# policy, but do not bring them up or assign addresses here.
HA_MODE=0
if [ -r /etc/arca-firewall/ha.env ]; then
  . /etc/arca-firewall/ha.env
fi
if [ "${ARCA_HA_ENABLED:-0}" = "1" ]; then
  HA_MODE=1
fi

[ -r "$CONF" ] || exit 0
command -v "$VPPCTL" >/dev/null 2>&1 || exit 0

# Wait for the VPP CLI socket to become ready after vpp.service starts.
i=0
while [ "$i" -lt 60 ]; do
  if "$VPPCTL" show version >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 0.5
done

while IFS= read -r line; do
  case "$line" in
    ''|'#'*) continue ;;
  esac
  # shellcheck disable=SC2086
  set -- $line
  linux_if=$1
  vpp_if=$2
  shift 2
  mac=""
  rx_queues=""
  addrs=""
  while [ $# -gt 0 ]; do
    if [ "$1" = "mac" ] && [ $# -ge 2 ]; then
      mac=$2
      shift 2
    elif [ "$1" = "rx-queues" ] && [ $# -ge 2 ]; then
      rx_queues=$2
      shift 2
    else
      addrs="$addrs $1"
      shift
    fi
  done
  if [ "$HA_MODE" = "1" ]; then
    if [ -n "$rx_queues" ]; then
      "$VPPCTL" create host-interface name "$linux_if" num-rx-queues "$rx_queues" >/dev/null 2>&1 || true
    else
      "$VPPCTL" create host-interface name "$linux_if" >/dev/null 2>&1 || true
    fi
    if [ -n "$mac" ]; then
      "$VPPCTL" set interface mac address "$vpp_if" "$mac" >/dev/null 2>&1 || true
    fi
    "$VPPCTL" set interface state "$vpp_if" down >/dev/null 2>&1 || true
    continue
  fi
  ip link set "$linux_if" up 2>/dev/null || true
  if [ -n "$rx_queues" ]; then
    "$VPPCTL" create host-interface name "$linux_if" num-rx-queues "$rx_queues" >/dev/null 2>&1 || true
  else
    "$VPPCTL" create host-interface name "$linux_if" >/dev/null 2>&1 || true
  fi
  if [ -n "$mac" ]; then
    "$VPPCTL" set interface mac address "$vpp_if" "$mac" >/dev/null 2>&1 || true
  fi
  "$VPPCTL" set interface state "$vpp_if" up >/dev/null 2>&1 || true
  for addr in $addrs; do
    "$VPPCTL" set interface ip address "$vpp_if" "$addr" >/dev/null 2>&1 || true
  done
done < "$CONF"
exit 0
