#!/usr/bin/env bash
# Run packaging/scripts/arca-firewall-vpp-ifaces.sh against a stand-in vppctl
# that answers like the VPP 26.10 CLI: a rejected command is reply text with
# exit status 0, create commands print the new interface name and set commands
# print nothing.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/packaging/scripts/arca-firewall-vpp-ifaces.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir "$TMP/bin"

cat >"$TMP/bin/vppctl" <<'FAKE'
#!/bin/sh
d=$FAKE_VPP
echo "$*" >>"$d/calls"
if [ -e "$d/down" ]; then
  echo "connect: No such file or directory" >&2
  exit 1
fi
while IFS='|' read -r pattern text; do
  case "$*" in
    *"$pattern"*) echo "$text"; exit 0 ;;
  esac
done <"$d/reject"
exists() { grep -q "^$1 " "$d/ifaces"; }
add() { echo "$1 down" >>"$d/ifaces"; echo "$1"; }
unknown() { echo "unknown input \`$*'"; exit 0; }
case "$*" in
  "show version") echo "vpp v26.10-release" ;;
  "show interface")
    echo "              Name               Idx    State  MTU (L3/IP4/IP6/MPLS)     Counter          Count"
    n=0
    while read -r name state; do
      echo "$name                    $n     $state         9000/0/0/0     rx packets      7"
      echo "                                                     rx bytes      420"
      echo "                                                     drops      1"
      n=$((n + 1))
    done <"$d/ifaces"
    ;;
  "create host-interface "*)
    shift 2
    [ "$1" != v2 ] || shift
    if exists "host-$2"; then
      echo "create host-interface: Interface already exists"
    else
      add "host-$2"
    fi
    ;;
  "create bond mode lacp id "*)
    if exists "BondEthernet$6"; then
      echo "create bond: bond interface already exists"
    else
      add "BondEthernet$6"
    fi
    ;;
  "create bond mode "*) echo "create bond: Invalid mode" ;;
  "create sub-interfaces "*)
    exists "$3" || unknown "$3 $4"
    exists "$3.$4" || add "$3.$4"
    ;;
  "set interface name "*)
    exists "$4" || unknown "$4 $5"
    sed "s/^$4 /$5 /" "$d/ifaces" >"$d/ifaces.new"
    mv "$d/ifaces.new" "$d/ifaces"
    ;;
  "set interface state "*)
    exists "$4" || unknown "$4 $5"
    sed "s/^$4 .*/$4 $5/" "$d/ifaces" >"$d/ifaces.new"
    mv "$d/ifaces.new" "$d/ifaces"
    ;;
  "set interface mac address "*)
    exists "$5" || unknown "$5 $6"
    ;;
  "set interface ip address "*)
    exists "$5" || unknown "$5 $6"
    if grep -qx "$5 $6" "$d/addrs"; then
      case "$6" in
        *:*) echo "set interface ip address: failed to add $6 which conflicts with $6 for interface $5" ;;
        *) echo "set interface ip address: failed to add $6 on $5 which conflicts with $6 for interface $5" ;;
      esac
    else
      echo "$5 $6" >>"$d/addrs"
    fi
    ;;
  "bond add "*)
    if ! exists "$3"; then
      echo "bond add: bond interface not found"
    elif ! exists "$4"; then
      echo "bond add: please specify valid interface name"
    elif grep -q " $4\$" "$d/members"; then
      echo "bond add: interface was already added as member"
    else
      echo "$3 $4" >>"$d/members"
    fi
    ;;
  *) unknown "$*" ;;
esac
FAKE

cat >"$TMP/bin/ip" <<'FAKE'
#!/bin/sh
echo "ip $*" >>"$FAKE_VPP/calls"
if [ "$3" = missing0 ]; then
  echo 'Cannot find device "missing0"' >&2
  exit 1
fi
FAKE
chmod 755 "$TMP/bin/vppctl" "$TMP/bin/ip"

shells=(sh)
if command -v dash >/dev/null 2>&1; then
  shells+=(dash)
fi
fails=0
checks=0

# reset: a VPP with only local0.
reset() {
  FAKE_VPP="$TMP/vpp"
  rm -rf "$FAKE_VPP"
  mkdir "$FAKE_VPP"
  echo "local0 down" >"$FAKE_VPP/ifaces"
  : >"$FAKE_VPP/calls" >"$FAKE_VPP/reject" >"$FAKE_VPP/addrs" >"$FAKE_VPP/members"
  : >"$FAKE_VPP/ha.env"
  echo 16777216 >"$FAKE_VPP/wmem"
  export FAKE_VPP
}

# apply <shell> [VAR=value...]: run the script on $FAKE_VPP/conf.
apply() {
  local shell=$1
  shift
  : >"$FAKE_VPP/calls"
  set +e
  env PATH="$TMP/bin:$PATH" ARCA_FW_IFACES_CONF="$FAKE_VPP/conf" ARCA_FW_HA_ENV="$FAKE_VPP/ha.env" \
    ARCA_FW_WMEM_DEFAULT="$FAKE_VPP/wmem" ARCA_FW_VPP_WAIT_SECONDS=1 "$@" "$shell" "$SCRIPT" </dev/null >"$FAKE_VPP/stdout" 2>"$FAKE_VPP/stderr"
  rc=$?
  set -e
}

bad() {
  echo "FAIL [$shell] $name: $*" >&2
  sed 's/^/  stderr: /' "$FAKE_VPP/stderr" >&2
  sed 's/^/  call: /' "$FAKE_VPP/calls" >&2
  fails=$((fails + 1))
}
status() { checks=$((checks + 1)); [ "$rc" -eq "$1" ] || bad "exit status $rc, want $1"; }
called() { checks=$((checks + 1)); grep -Fxq -- "$1" "$FAKE_VPP/calls" || bad "missing call: $1"; }
not_called() { checks=$((checks + 1)); ! grep -Fq -- "$1" "$FAKE_VPP/calls" || bad "unexpected call: $1"; }
says() { checks=$((checks + 1)); grep -Fq -- "$1" "$FAKE_VPP/stderr" || bad "stderr lacks: $1"; }
quiet() { checks=$((checks + 1)); [ ! -s "$FAKE_VPP/stderr" ] || bad "unexpected stderr"; }
iface() { checks=$((checks + 1)); grep -Fxq -- "$1" "$FAKE_VPP/ifaces" || bad "VPP lacks interface: $1"; }
calls() { checks=$((checks + 1)); [ "$(cat "$FAKE_VPP/calls")" = "$1" ] || bad "calls differ from: $1"; }

for shell in "${shells[@]}"; do
  name="host interfaces, VLAN and bonds"
  reset
  cat >"$FAKE_VPP/conf" <<'CONF'
# comment
   # indented comment

ens19 lan0 mac 02:00:00:00:00:19 rx-queues 2 192.0.2.1/24 2001:db8:1::1/64
ens20 host-ens20 vlan 100 198.51.100.1/24
ens21 host-ens21 bond bond7
ens22 host-ens22 bond bond7
bond bond7 mode passive 203.0.113.1/24
ens23 host-ens23 bond uplink
bond uplink
CONF
  apply "$shell"
  status 0
  quiet
  called "ip link set ens19 up"
  called "create host-interface v2 name ens19 qdisc-bypass-disable num-rx-queues 2"
  called "set interface name host-ens19 lan0"
  called "set interface mac address lan0 02:00:00:00:00:19"
  called "set interface ip address lan0 192.0.2.1/24"
  called "set interface ip address lan0 2001:db8:1::1/64"
  called "create sub-interfaces host-ens20 100"
  called "set interface ip address host-ens20.100 198.51.100.1/24"
  called "create bond mode lacp id 7"
  called "set interface name BondEthernet7 bond7"
  called "bond add bond7 host-ens21 passive"
  called "bond add bond7 host-ens22 passive"
  called "set interface ip address bond7 203.0.113.1/24"
  called "create bond mode lacp id 0"
  called "set interface name BondEthernet0 uplink"
  called "bond add uplink host-ens23"
  for want in "lan0 up" "host-ens20 up" "host-ens20.100 up" "host-ens21 up" "bond7 up" "uplink up"; do
    iface "$want"
  done

  name="second run on configured VPP"
  apply "$shell"
  status 0
  quiet
  not_called "create "
  not_called "set interface name"
  not_called "ip link"
  called "set interface ip address lan0 192.0.2.1/24"

  name="VPP default af_packet version"
  reset
  echo "ens19 host-ens19" >"$FAKE_VPP/conf"
  apply "$shell" ARCA_VPP_AF_PACKET=default
  status 0
  called "create host-interface name ens19 qdisc-bypass-disable"

  name="send buffer below the packaged value"
  reset
  echo 212992 >"$FAKE_VPP/wmem"
  printf '%s\n' "ens19 host-ens19 192.0.2.1/24" "ens20 host-ens20" >"$FAKE_VPP/conf"
  apply "$shell"
  status 0
  says "warning: net.core.wmem_default is 212992, below 16777216"
  checks=$((checks + 1))
  [ "$(wc -l <"$FAKE_VPP/stderr")" -eq 1 ] || bad "warning was not printed exactly once"
  iface "host-ens19 up"
  apply "$shell"
  status 0
  quiet
  reset
  rm "$FAKE_VPP/wmem"
  echo "ens19 host-ens19 192.0.2.1/24" >"$FAKE_VPP/conf"
  apply "$shell"
  status 0
  quiet

  name="rejected command"
  reset
  cat >"$FAKE_VPP/conf" <<'CONF'
ens19 host-ens19 mac 02:00:00:00:00:19 192.0.2.1/24
ens20 host-ens20 198.51.100.1/24 198.51.100.300/24
missing0 host-missing0 203.0.113.1/24
ens21 host-ens21 vlan 4095
CONF
  echo "name ens19|create host-interface: Invalid interface name" >"$FAKE_VPP/reject"
  echo "198.51.100.300|unknown input \`198.51.100.300/24'" >>"$FAKE_VPP/reject"
  echo "host-ens21 4095|create sub-interfaces: vlan id out of range" >>"$FAKE_VPP/reject"
  apply "$shell"
  status 1
  says "vppctl create host-interface v2 name ens19 qdisc-bypass-disable: host-ens19 was not created: create host-interface: Invalid interface name"
  says "vppctl set interface ip address host-ens20 198.51.100.300/24: unknown input"
  says 'ip link set missing0 up: Cannot find device "missing0"'
  says "vppctl create sub-interfaces host-ens21 4095: host-ens21.4095 was not created: create sub-interfaces: vlan id out of range"
  says "was applied with errors"
  not_called "set interface mac address host-ens19"
  not_called "set interface state host-ens19"
  not_called "name missing0"
  not_called "host-missing0"
  not_called "set interface state host-ens21.4095"
  called "set interface ip address host-ens20 198.51.100.1/24"
  iface "host-ens20 up"

  name="HA settings are read, not executed"
  reset
  cat >"$FAKE_VPP/ha.env" <<ENV
# HA
ARCA_HA_ENABLED=0
ARCA_HA_ENABLED="1"
ARCA_HA_VIRTUAL_MAC='02:00:5e:00:01:01'
touch "$FAKE_VPP/executed"
ARCA_HA_PEER=\$(touch "$FAKE_VPP/executed")
ENV
  cat >"$FAKE_VPP/conf" <<'CONF'
ens19 host-ens19 192.0.2.1/24
ens20 host-ens20 virtual-mac 02:00:5e:00:01:02 vlan 100 198.51.100.1/24
bond bond0 203.0.113.1/24
CONF
  apply "$shell" ARCA_HA_ENABLED=0
  status 0
  quiet
  checks=$((checks + 1))
  [ ! -e "$FAKE_VPP/executed" ] || bad "ha.env was executed"
  called "set interface mac address host-ens19 02:00:5e:00:01:01"
  called "set interface mac address host-ens20.100 02:00:5e:00:01:02"
  called "set interface mac address bond0 02:00:5e:00:01:01"
  not_called "ip address"
  for want in "host-ens19 down" "host-ens20 down" "host-ens20.100 down" "bond0 down"; do
    iface "$want"
  done

  name="HA settings from the environment"
  reset
  rm "$FAKE_VPP/ha.env"
  echo "ens19 host-ens19 192.0.2.1/24" >"$FAKE_VPP/conf"
  apply "$shell" ARCA_HA_ENABLED=1
  status 0
  not_called "ip address"
  iface "host-ens19 down"

  name="VPP not answering"
  reset
  touch "$FAKE_VPP/down"
  echo "ens19 host-ens19" >"$FAKE_VPP/conf"
  apply "$shell"
  status 1
  says "VPP CLI did not answer within 1 s (connect: No such file or directory)"

  name="vppctl missing"
  reset
  echo "ens19 host-ens19" >"$FAKE_VPP/conf"
  apply "$shell" VPPCTL="$TMP/bin/absent"
  status 1
  says "$TMP/bin/absent not found"

  name="nothing to configure"
  reset
  printf '# only a comment\n\n' >"$FAKE_VPP/conf"
  apply "$shell" VPPCTL="$TMP/bin/absent"
  status 0
  quiet
  rm "$FAKE_VPP/conf"
  apply "$shell" VPPCTL="$TMP/bin/absent"
  status 0
  quiet

  while IFS='|' read -r name line message; do
    reset
    printf '%b\n' "$line" >"$FAKE_VPP/conf"
    apply "$shell"
    status 1
    says "$message"
    calls ""
  done <<'CASES'
unsupported bond mode|bond bond0 mode on|bond bond0: mode 'on' is not supported; use active or passive (LACP)
keyword without a value|ens19 host-ens19 vlan|'vlan' needs a value: ens19 host-ens19 vlan
incomplete line|ens19|incomplete line: ens19
non-numeric VLAN|ens19 host-ens19 vlan ten|rx-queues and vlan take a number
member of an undefined bond|ens19 host-ens19 bond bond0|host-ens19 is a member of bond0, which has no 'bond bond0' line
two bonds with one VPP bond id|bond bond1\nbond lag01|bond lag01: VPP bond id 1 is already used by another bond
CASES
done

if [ "$fails" -ne 0 ]; then
  echo "FAIL: vpp-ifaces: $fails of $checks checks failed" >&2
  exit 1
fi
echo "PASS: vpp-ifaces reports rejected commands and keeps bond names (${shells[*]}; $checks checks)"
