#!/usr/bin/env bash
# Dedicated lab NICs only. These MACs must be on two isolated, uplink-free bridges.
set -euo pipefail
[[ $EUID == 0 && $# == 2 ]] || exit 2
case $1 in
  dut) suffix=01 ;;
  generator) suffix=02 ;;
  *) exit 2 ;;
esac
if [[ $$ != 1 ]]; then
  exec 3<&0
  unshare --net --mount --pid --fork --kill-child --mount-proc --propagation private \
    bash "$0" "$@" <&3 &
  child=$!
  trap 'kill "$child" 2>/dev/null || true' EXIT
  for i in {1..100}; do
    pid=$(tr -d ' ' <"/proc/$child/task/$child/children")
    [[ -n $pid ]] && break
    sleep .02
  done
  [[ -n $pid ]] || exit 1
  for i in 1 2; do
    dev=ens$((20+i))
    [[ $(cat /sys/class/net/"$dev"/address) == 02:49:02:00:0$i:$suffix ]] || exit 2
    [[ -z $(ip -o addr show dev "$dev") ]] || exit 2
    ip link set "$dev" netns "$pid"
  done
  wait "$child"
  trap - EXIT
  exit
fi
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /dev/shm
ip link set lo up
for dev in ens21 ens22; do
  for i in {1..100}; do
    ip link show dev "$dev" >/dev/null 2>&1 && break
    sleep .05
  done
  sysctl -qw net.ipv6.conf."$dev".disable_ipv6=1
  ip link set "$dev" up
done
if [[ $1 == generator ]]; then
  mount -t hugetlbfs none /dev/hugepages
  exec bash "$2"
fi
args=()
case $2 in
  v2) args=(v2) ;;
  default) ;;
  *) exit 2 ;;
esac
mkdir /run/plugins
cp arca_fw_plugin.so "$(dpkg-query -L vpp-plugin-core | grep '/af_packet_plugin.so$')" /run/plugins/
cat >/run/startup <<EOF
unix { nodaemon runtime-dir /run/lab cli-listen /run/cli.sock }
api-segment { prefix trex-dut }
socksvr { socket-name /run/api.sock }
statseg { socket-name /run/stats.sock size 16M }
buffers { buffers-per-numa 8192 page-size 4K }
plugins { path /run/plugins }
cpu { workers 4 }
EOF
cat >/run/fw.conf <<EOF
IFACE host-ens21 trust
IFACE host-ens22 untrust
RULE trust untrust trust|untrust|probe permit udp 41000 any any
EOF
vpp -c /run/startup >/run/log 2>&1 </dev/null &
pid=$!
cleanup() {
  kill "$pid" 2>/dev/null || true
  wait "$pid" || true
  for i in 1 2; do
    if ip link show edge$i >/dev/null 2>&1; then
      ip link set edge$i down
      ip link set edge$i name ens$((20+i))
    fi
  done
  tail -4 /run/log
}
trap cleanup EXIT
for i in {1..100}; do
  [[ -S /run/cli.sock ]] && break
  sleep .05
done
ctl() { vppctl -s /run/cli.sock "$@"; }
ctl show version
for i in 1 2; do
  dev=ens$((20+i))
  if [[ ${TREX_COMMIT:-0} == 1 ]]; then
    ip link set "$dev" down
    ip link set "$dev" name edge$i
    dev=edge$i
    ip link set "$dev" up
  fi
  ctl create host-interface "${args[@]}" name "$dev" hw-addr 02:49:02:00:0$i:01
  ctl set interface state host-"$dev" up
  ctl set interface ip address host-"$dev" 192.0.$i.1/24
  ctl set ip neighbor host-"$dev" 192.0.$i.2 02:49:02:00:0$i:02 static
done
if [[ ${TREX_COMMIT:-0} == 1 ]]; then
  export ARCA_TEST_TRAFFIC_DIR=/run/arca-traffic VPP_TEST_COMMIT=1
  mkdir "$ARCA_TEST_TRAFFIC_DIR"
  ln -s /run/cli.sock "$ARCA_TEST_TRAFFIC_DIR/cli.sock"
  mkfifo /run/commit-in /run/commit-out
  ./daemon.test -test.timeout=60s -test.run='^TestCommitTrafficLive$' \
    </run/commit-in >/run/commit-out &
  engine_pid=$!
  exec 5>/run/commit-in 4</run/commit-out
  read -r -t 10 ready <&4
  [[ $ready == COMMIT_READY ]]
  echo READY
  packets() { ctl show interface host-edge1 | awk '/rx packets/ {n=$NF} END {print n+0}'; }
  for i in {1..400}; do
    start=$(packets)
    (( start > 8192 )) && break
    sleep .05
  done
  (( start > 8192 ))
  for i in {1..20}; do
    echo commit >&5
    read -r -t 3 marker ns <&4
    [[ $marker == COMMITTED && $ns =~ ^[0-9]+$ ]]
    echo "commit_ns=$ns"
    sleep .05
  done
  wait "$engine_pid"
  echo "commits=20 start=$start end=$(packets)"
  ./daemon.test -test.v -test.run='^TestCommitTrafficSavedLive$' | grep '^--- PASS: TestCommitTrafficSavedLive '
else
  ctl arca-fw load /run/fw.conf | grep '^OK'
  echo READY
fi
while read -r -t 180 op; do
  case $op in
    stats)
      ctl show interface
      ctl show errors
      ctl arca-fw show rules | grep -E '^(STATS|RULE .*\|(probe|filler1) )'
      ctl arca-fw show sessions | awk '/^SESSION / {n++; p+=$13} END {print "sessions="n,"packets="p}'
      echo DONE ;;
    stop) break ;;
    *) exit 2 ;;
  esac
done
