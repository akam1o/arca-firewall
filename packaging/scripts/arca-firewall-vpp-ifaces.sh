#!/bin/sh
# Create VPP host interfaces, VLAN subinterfaces and LACP bonds and assign
# addresses from /etc/arca-firewall/vpp-ifaces.conf.
#
# Format (one interface or bond per line):
#   <linux-if> <vpp-if> [mac <mac>] [virtual-mac <mac>] [rx-queues <n>] [vlan <id>] [bond <bond-if>] <address/prefix> [...]
#   bond <bond-if> [mode <active|passive>] [mac <mac>] [virtual-mac <mac>] <address/prefix> [...]
# Example:
#   ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
#   ens20 host-ens20 vlan 100 198.51.100.1/24
#   ens21 host-ens21 bond bond0
#   ens22 host-ens22 bond bond0
#   bond bond0 mode active 203.0.113.1/24
#
# A bond is an LACP bond. Its VPP bond id is the number that ends its name, so
# two bonds need names that end in different numbers.
#
# Every failure is reported on stderr. The remaining lines are still applied
# and the script then exits non-zero.
set -eu
set -f
CONF=${ARCA_FW_IFACES_CONF:-/etc/arca-firewall/vpp-ifaces.conf}
HA_ENV=${ARCA_FW_HA_ENV:-/etc/arca-firewall/ha.env}
VPPCTL=${VPPCTL:-vppctl}
WAIT_SECONDS=${ARCA_FW_VPP_WAIT_SECONDS:-30}
WMEM_DEFAULT=${ARCA_FW_WMEM_DEFAULT:-/proc/sys/net/core/wmem_default}
WMEM_MIN=16777216
failed=0

fail() {
  echo "arca-firewall-vpp-ifaces: $*" >&2
  failed=1
}

die() {
  echo "arca-firewall-vpp-ifaces: $*" >&2
  exit 1
}

# check_send_buffer: a host interface takes net.core.wmem_default as its send
# buffer when VPP creates it. Below the packaged value VPP can leave frames in
# the TX ring and forwarded TCP stalls, so say so once; it is not a failure.
wmem_checked=0
check_send_buffer() {
  [ "$wmem_checked" = 0 ] || return 0
  wmem_checked=1
  [ -r "$WMEM_DEFAULT" ] && read -r wmem <"$WMEM_DEFAULT" || return 0
  case "$wmem" in
    '' | *[!0-9]*) return 0 ;;
  esac
  [ "$wmem" -ge "$WMEM_MIN" ] ||
    echo "arca-firewall-vpp-ifaces: warning: net.core.wmem_default is $wmem, below $WMEM_MIN (/usr/lib/sysctl.d/80-arca-firewall.conf); forwarded TCP can stall on host interfaces" >&2
}

# env_value <file> <name>: print the last value assigned to <name>. The file is
# read as data and never executed.
env_value() {
  grep -q "^[[:space:]]*$2=" "$1" || return 1
  sed -n "s/^[[:space:]]*$2=//p" "$1" | tail -n 1 |
    sed -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

# In HA mode the daemon controls interface promotion/demotion via the witness
# lease. Create the interfaces/bonds in the down state so the daemon can load
# policy, but do not bring them up or assign addresses here.
ha_enabled=${ARCA_HA_ENABLED:-0}
ha_mac=${ARCA_HA_VIRTUAL_MAC:-}
if [ -r "$HA_ENV" ]; then
  ha_enabled=$(env_value "$HA_ENV" ARCA_HA_ENABLED) || ha_enabled=${ARCA_HA_ENABLED:-0}
  ha_mac=$(env_value "$HA_ENV" ARCA_HA_VIRTUAL_MAC) || ha_mac=${ARCA_HA_VIRTUAL_MAC:-}
fi

[ -r "$CONF" ] || exit 0

# is_entry <line>: false for blank lines and comments.
is_entry() {
  # shellcheck disable=SC2086
  set -- $1
  [ $# -gt 0 ] || return 1
  case "$1" in
    '#'*) return 1 ;;
  esac
}

parse_line() {
  line=$1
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
  [ $# -ge 2 ] || die "$CONF: incomplete line: $line"
  if [ "$1" = "bond" ]; then
    is_bond=1
  else
    linux_if=$1
  fi
  vpp_if=$2
  shift 2
  while [ $# -gt 0 ]; do
    case "$1" in
      mac|virtual-mac|rx-queues|vlan|bond|mode)
        [ $# -ge 2 ] || die "$CONF: '$1' needs a value: $line"
        case "$1" in
          mac) mac=$2 ;;
          virtual-mac) virtual_mac=$2 ;;
          rx-queues) rx_queues=$2 ;;
          vlan) vlan=$2 ;;
          bond) bond=$2 ;;
          mode) mode=$2 ;;
        esac
        shift 2
        ;;
      *) addrs="$addrs $1"; shift ;;
    esac
  done
  case "$rx_queues$vlan" in
    *[!0-9]*) die "$CONF: rx-queues and vlan take a number: $line" ;;
  esac
  target=$vpp_if
  if [ -n "$vlan" ]; then
    target="$vpp_if.$vlan"
  fi
  use_mac=$mac
  if [ -n "$virtual_mac" ]; then
    use_mac=$virtual_mac
  elif [ -n "$ha_mac" ]; then
    use_mac=$ha_mac
  fi
}

# bond_id <bond-if>: the number that ends the name, or 0.
bond_id() {
  id=$(printf '%s\n' "$1" | sed -n 's/.*[^0-9]\([0-9][0-9]*\)$/\1/p' | sed 's/^0*\([0-9]\)/\1/')
  echo "${id:-0}"
}

# has <list> <word>
has() {
  case " $1 " in
    *" $2 "*) return 0 ;;
  esac
  return 1
}

# Check the whole file before changing anything in VPP.
entries=0
bonds=""
bond_ids=""
passive_bonds=""
while IFS= read -r raw || [ -n "$raw" ]; do
  is_entry "$raw" || continue
  parse_line "$raw"
  entries=$((entries + 1))
  [ "$is_bond" = "1" ] || continue
  case "$mode" in
    active) ;;
    passive) passive_bonds="$passive_bonds $vpp_if" ;;
    *) die "$CONF: bond $vpp_if: mode '$mode' is not supported; use active or passive (LACP)" ;;
  esac
  id=$(bond_id "$vpp_if")
  if has "$bond_ids" "$id"; then
    die "$CONF: bond $vpp_if: VPP bond id $id is already used by another bond; end each bond name with a different number"
  fi
  bonds="$bonds $vpp_if"
  bond_ids="$bond_ids $id"
done < "$CONF"
[ "$entries" -gt 0 ] || exit 0
while IFS= read -r raw || [ -n "$raw" ]; do
  is_entry "$raw" || continue
  parse_line "$raw"
  if [ "$is_bond" = "0" ] && [ -n "$bond" ] && ! has "$bonds" "$bond"; then
    die "$CONF: $vpp_if is a member of $bond, which has no 'bond $bond' line"
  fi
done < "$CONF"

command -v "$VPPCTL" >/dev/null 2>&1 || die "$VPPCTL not found; $CONF was not applied"

# vpp <command...>: run a VPP CLI command and leave its reply in $reply.
# vppctl exits 0 even when VPP rejects a command, so callers judge the reply.
vpp() {
  if reply=$("$VPPCTL" "$@" 2>&1); then
    rc=0
  else
    rc=$?
  fi
  reply=$(printf '%s\n' "$reply" | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d')
  return "$rc"
}

# vpp_set <command...>: a command that prints nothing when it succeeds.
vpp_set() {
  if vpp "$@" && [ -z "$reply" ]; then
    return 0
  fi
  fail "vppctl $*: ${reply:-exit status $rc}"
  return 1
}

# list_interfaces: read the VPP interface names into $existing.
list_interfaces() {
  vpp show interface || return 1
  existing=$(printf '%s\n' "$reply" | awk '$3 == "up" || $3 == "down" {print $1}' | tr '\n' ' ')
}

# vpp_create <interface> <command...>: run a create command unless the
# interface exists, then confirm that VPP lists it.
vpp_create() {
  want=$1
  shift
  if has "$existing" "$want"; then
    return 0
  fi
  if ! vpp "$@"; then
    fail "vppctl $*: ${reply:-exit status $rc}"
    return 1
  fi
  created=$reply
  if list_interfaces && has "$existing" "$want"; then
    return 0
  fi
  fail "vppctl $*: $want was not created${created:+: $created}"
  return 1
}

# vpp_rename <from> <to>
vpp_rename() {
  if [ "$1" = "$2" ] || has "$existing" "$2"; then
    return 0
  fi
  vpp_set set interface name "$1" "$2" || return 1
  existing="$existing $2"
}

# vpp_bond_add <bond> <member> [passive]
vpp_bond_add() {
  if ! vpp bond add "$@"; then
    fail "vppctl bond add $*: ${reply:-exit status $rc}"
    return 1
  fi
  case "$reply" in
    ''|*'already added as member'*) return 0 ;;
  esac
  fail "vppctl bond add $*: $reply"
  return 1
}

# vpp_address <interface> <address/prefix>
vpp_address() {
  if ! vpp set interface ip address "$1" "$2"; then
    fail "vppctl set interface ip address $1 $2: ${reply:-exit status $rc}"
    return 1
  fi
  [ -n "$reply" ] || return 0
  # VPP reports an address that the interface already has as a conflict
  # between that prefix and itself on the same interface.
  same=$(printf '%s\n' "$reply" |
    sed -n 's/.*failed to add \([^ ]*\) .*which conflicts with \([^ ]*\) for interface \([^ ]*\)$/\1 \2 \3/p')
  case "$same" in
    *' '*' '"$1")
      if [ "${same%% *}" = "$(printf '%s\n' "$same" | cut -d' ' -f2)" ]; then
        return 0
      fi
      ;;
  esac
  fail "vppctl set interface ip address $1 $2: $reply"
  return 1
}

# Wait for the VPP CLI socket to become ready after vpp.service starts.
i=0
until vpp show version; do
  i=$((i + 1))
  [ "$i" -lt $((WAIT_SECONDS * 2)) ] ||
    die "VPP CLI did not answer within $WAIT_SECONDS s (${reply:-exit status $rc}); $CONF was not applied"
  sleep 0.5
done
list_interfaces || die "vppctl show interface: ${reply:-exit status $rc}"

# Pass 1: create host interfaces, VLAN subinterfaces and bonds.
broken=""
while IFS= read -r raw || [ -n "$raw" ]; do
  is_entry "$raw" || continue
  parse_line "$raw"
  if [ "$is_bond" = "1" ]; then
    if ! has "$existing" "$vpp_if"; then
      id=$(bond_id "$vpp_if")
      if ! vpp_create "BondEthernet$id" create bond mode lacp id "$id" ||
        ! vpp_rename "BondEthernet$id" "$vpp_if"; then
        broken="$broken $vpp_if"
      fi
    fi
    continue
  fi
  if ! has "$existing" "$vpp_if"; then
    if ! has "$existing" "host-$linux_if" && ! out=$(ip link set "$linux_if" up 2>&1); then
      fail "ip link set $linux_if up: $out"
      broken="$broken $vpp_if $target"
      continue
    fi
    check_send_buffer
    # Match dataplane.HostInterfaceArgs. Without the Linux qdisc a busy NIC
    # makes sendto() fail and VPP leaves the rest of the TX ring unsent.
    set -- name "$linux_if" qdisc-bypass-disable
    if [ -n "$rx_queues" ]; then
      set -- "$@" num-rx-queues "$rx_queues"
    fi
    # Only "default" leaves the AF_PACKET version to VPP.
    if [ "${ARCA_VPP_AF_PACKET:-}" != default ]; then
      set -- v2 "$@"
    fi
    if ! vpp_create "host-$linux_if" create host-interface "$@" ||
      ! vpp_rename "host-$linux_if" "$vpp_if"; then
      broken="$broken $vpp_if $target"
      continue
    fi
  fi
  if [ -n "$vlan" ]; then
    vpp_create "$target" create sub-interfaces "$vpp_if" "$vlan" || broken="$broken $target"
  fi
done < "$CONF"

# Pass 2: apply MACs, bond membership, addresses and interface state.
state=up
if [ "$ha_enabled" = "1" ]; then
  state=down
fi
while IFS= read -r raw || [ -n "$raw" ]; do
  is_entry "$raw" || continue
  parse_line "$raw"
  if has "$broken" "$target"; then
    continue
  fi
  if [ -n "$use_mac" ]; then
    vpp_set set interface mac address "$target" "$use_mac" || :
  fi
  if [ -n "$bond" ] && ! has "$broken" "$bond"; then
    if has "$passive_bonds" "$bond"; then
      vpp_bond_add "$bond" "$vpp_if" passive || :
    else
      vpp_bond_add "$bond" "$vpp_if" || :
    fi
  fi
  vpp_set set interface state "$vpp_if" "$state" || :
  if [ "$target" != "$vpp_if" ]; then
    vpp_set set interface state "$target" "$state" || :
  fi
  [ "$state" = up ] || continue
  for addr in $addrs; do
    vpp_address "$target" "$addr" || :
  done
done < "$CONF"
[ "$failed" = "0" ] || die "$CONF was applied with errors"
