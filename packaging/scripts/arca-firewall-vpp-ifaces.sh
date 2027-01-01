#!/bin/sh
# Create VPP host interfaces, VLAN subinterfaces and LACP bonds and assign
# addresses from /etc/arca-firewall/vpp-ifaces.conf.
#
# Format (one interface or bond per line):
#   <linux-if> <vpp-if> [mac <mac>] [virtual-mac <mac>] [rx-queues <n>] [vlan <id>] [bond <bond-if>] <address/prefix> [...]
#   bond <bond-if> [mode <active|passive|on>] [mac <mac>] [virtual-mac <mac>] <address/prefix> [...]
# Example:
#   ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
#   ens20 host-ens20 vlan 100 bond bond0 198.51.100.1/24
#   ens21 host-ens21 bond bond0
#   bond bond0 mode active 198.51.100.1/24
set -eu
CONF_DEFAULT=/etc/arca-firewall/vpp-ifaces.conf
CONF=${ARCA_FW_IFACES_CONF:-$CONF_DEFAULT}
VPPCTL=${VPPCTL:-vppctl}

# In HA mode the daemon controls interface promotion/demotion via the witness
# lease. Create the interfaces/bonds in the down state so the daemon can load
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

parse_line() {
  is_bond=0
  linux_if=""
  vpp_if=""
  mac=""
  virtual_mac=""
  rx_queues=""
  vlan=""
  bond=""
  mode="active"
  addrs=""
  # shellcheck disable=SC2086
  set -- $1
  if [ "$1" = "bond" ]; then
    is_bond=1
    vpp_if=$2
    shift 2
  else
    linux_if=$1
    vpp_if=$2
    shift 2
  fi
  while [ $# -gt 0 ]; do
    case "$1" in
      mac) mac=$2; shift 2 ;;
      virtual-mac) virtual_mac=$2; shift 2 ;;
      rx-queues) rx_queues=$2; shift 2 ;;
      vlan) vlan=$2; shift 2 ;;
      bond) bond=$2; shift 2 ;;
      mode) mode=$2; shift 2 ;;
      *) addrs="$addrs $1"; shift ;;
    esac
  done
}

# Pass 1: create host interfaces, VLAN subinterfaces and bonds.
while IFS= read -r line; do
  case "$line" in
    ''|'#'*) continue ;;
  esac
  parse_line "$line"
  if [ "$is_bond" = "1" ]; then
    "$VPPCTL" create bond mode "$mode" >/dev/null 2>&1 || true
    continue
  fi
  ip link set "$linux_if" up 2>/dev/null || true
  set -- name "$linux_if"
  if [ -n "$rx_queues" ]; then
    set -- "$@" num-rx-queues "$rx_queues"
  fi
  # Match dataplane.HostInterfaceArgs: only "default" delegates to VPP.
  if [ "${ARCA_VPP_AF_PACKET:-}" != default ]; then
    set -- v2 "$@"
  fi
  "$VPPCTL" create host-interface "$@" >/dev/null 2>&1 || true
  if [ -n "$vlan" ]; then
    "$VPPCTL" create sub-interfaces "$vpp_if" "$vlan" >/dev/null 2>&1 || true
  fi
done < "$CONF"

# Pass 2: apply MACs, bond membership, addresses and interface state.
while IFS= read -r line; do
  case "$line" in
    ''|'#'*) continue ;;
  esac
  parse_line "$line"
  if [ "$is_bond" = "1" ]; then
    use_mac=$mac
    if [ -n "$virtual_mac" ]; then
      use_mac=$virtual_mac
    elif [ -n "${ARCA_HA_VIRTUAL_MAC:-}" ]; then
      use_mac=$ARCA_HA_VIRTUAL_MAC
    fi
    if [ -n "$use_mac" ]; then
      "$VPPCTL" set interface mac address "$vpp_if" "$use_mac" >/dev/null 2>&1 || true
    fi
    if [ "$HA_MODE" = "1" ]; then
      "$VPPCTL" set interface state "$vpp_if" down >/dev/null 2>&1 || true
      continue
    fi
    "$VPPCTL" set interface state "$vpp_if" up >/dev/null 2>&1 || true
    for addr in $addrs; do
      "$VPPCTL" set interface ip address "$vpp_if" "$addr" >/dev/null 2>&1 || true
    done
    continue
  fi
  target=$vpp_if
  if [ -n "$vlan" ]; then
    target="$vpp_if.$vlan"
  fi
  use_mac=$mac
  if [ -n "$virtual_mac" ]; then
    use_mac=$virtual_mac
  elif [ -n "${ARCA_HA_VIRTUAL_MAC:-}" ]; then
    use_mac=$ARCA_HA_VIRTUAL_MAC
  fi
  if [ -n "$use_mac" ]; then
    "$VPPCTL" set interface mac address "$target" "$use_mac" >/dev/null 2>&1 || true
  fi
  if [ -n "$bond" ]; then
    "$VPPCTL" bond add "$bond" "$vpp_if" >/dev/null 2>&1 || true
  fi
  if [ "$HA_MODE" = "1" ]; then
    "$VPPCTL" set interface state "$vpp_if" down >/dev/null 2>&1 || true
    if [ "$target" != "$vpp_if" ]; then
      "$VPPCTL" set interface state "$target" down >/dev/null 2>&1 || true
    fi
    continue
  fi
  "$VPPCTL" set interface state "$vpp_if" up >/dev/null 2>&1 || true
  if [ "$target" != "$vpp_if" ]; then
    "$VPPCTL" set interface state "$target" up >/dev/null 2>&1 || true
  fi
  for addr in $addrs; do
    "$VPPCTL" set interface ip address "$target" "$addr" >/dev/null 2>&1 || true
  done
done < "$CONF"
exit 0
