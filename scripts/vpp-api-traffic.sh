#!/usr/bin/env bash
# Run as root on a dedicated Linux test VM. Arguments: plugin .so, Go test binary
# (or the arca-firewalld executable with VPP_TEST_MANAGEMENT=1,
# VPP_TEST_JUNOS_CLI=1 or VPP_TEST_LSYS=1). VPP_TEST_APPID=1 takes the test
# binary of internal/dataplane and, routed, the executables in
# VPP_TEST_FIREWALLD and VPP_TEST_ARCAFWCTL.
set -euo pipefail
[[ $# == 2 && $EUID == 0 ]] || { echo "usage: sudo $0 PLUGIN TEST_BINARY" >&2; exit 2; }
if [[ ${ARCA_PRIVATE_PID:-} != 1 || $$ != 1 ]]; then
  exec unshare --net --mount --pid --fork --mount-proc --propagation private \
    env ARCA_PRIVATE_PID=1 bash "$0" "$@"
fi
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /dev/shm
dir=/run/arca-traffic
mkdir -p "$dir/plugins"
cp "$1" "$dir/plugins/arca_fw_plugin.so"
if [[ -n ${VPP_PLUGIN_DIR:-} ]]; then
  af_packet="$VPP_PLUGIN_DIR/af_packet_plugin.so"
else
  af_packet=$(dpkg-query -L vpp-plugin-core | grep '/af_packet_plugin\.so$')
fi
cp "$af_packet" "$dir/plugins/"
if [[ ${VPP_TEST_IPSEC:-0} == 1 ]]; then cp "$(dirname "$af_packet")/ipip_plugin.so" "$dir/plugins/"; fi
cat >"$dir/startup" <<EOF
unix { nodaemon runtime-dir $dir cli-listen $dir/cli.sock }
api-segment { prefix arca-traffic }
socksvr { socket-name $dir/api.sock }
statseg { socket-name $dir/stats.sock size 16M }
buffers { buffers-per-numa 4096 page-size 4K }
plugins { path $dir/plugins }
EOF
workers=${VPP_TEST_WORKERS:-0}
case "$workers" in
  0) ;;
  1|2|4) echo "cpu { workers $workers }" >>"$dir/startup" ;;
  *) echo 'VPP_TEST_WORKERS must be 0, 1, 2 or 4' >&2; exit 2 ;;
esac
export VPP_TEST_WORKERS="$workers"
export VPP_TEST_BRIDGE=${VPP_TEST_BRIDGE:-0}
export VPP_TEST_VLAN=${VPP_TEST_VLAN:-0}
packet_args=()
case "${VPP_TEST_AF_PACKET:-v2}" in
  default) ;;
  v2) packet_args=(v2) ;;
  *) echo "VPP_TEST_AF_PACKET must be default or v2" >&2; exit 2 ;;
esac
echo "af_packet=${VPP_TEST_AF_PACKET:-v2}"
if [[ $VPP_TEST_VLAN == 1 ]]; then export VPP_TEST_BRIDGE=1; fi
if [[ $VPP_TEST_BRIDGE == 1 && -z ${VPP_TEST_DAEMON:-} ]]; then
  echo 'bridge mode requires VPP_TEST_DAEMON' >&2
  exit 2
fi
cat >"$dir/fw.conf" <<EOF
IFACE host-edge1 trust
IFACE host-edge2 untrust
RULE trust untrust trust|untrust|probe permit udp 41000 any any
QOS_LINE 1000000000
QOS_DEFAULT gold
QOS_CLASS gold 0 0 -1 0 0 0 0 256
EOF
ctl() { vppctl -s "$dir/cli.sock" "$@"; }
start_vpp() {
  rm -f "$dir/cli.sock" "$dir/api.sock" "$dir/stats.sock"
  vpp -c "$dir/startup" >>"$dir/log" 2>&1 </dev/null &
  pid=$!
  for i in {1..100}; do
    [[ -S $dir/cli.sock && -S $dir/api.sock ]] && break
    kill -0 "$pid"
    sleep .05
  done
  ctl show version
}
cleanup() {
  if [[ $? != 0 ]]; then
    tail -30 "$dir/log"
    ctl show interface || true
    ctl show errors || true
  fi
  if [[ -n ${sensor_pid:-} ]]; then
    kill "$sensor_pid" 2>/dev/null || true
    wait "$sensor_pid" || true
  fi
  kill "$pid" 2>/dev/null || true
  wait "$pid" || true
}
trap cleanup EXIT
sensor_pid=
start_vpp
for i in 1 2; do
  ns=peer$i
  ip netns add "$ns"
  ip link add edge$i type veth peer name eth0 netns "$ns"
  if [[ $VPP_TEST_BRIDGE == 1 ]]; then
    # Only the peer owns IP addresses. Keep automatic DAD/MLD traffic out
    # of the measured unicast window without relaxing drop assertions.
    sysctl -qw "net.ipv6.conf.edge$i.disable_ipv6=1"
    ip netns exec "$ns" sysctl -qw net.ipv6.conf.eth0.addr_gen_mode=1
    ip netns exec "$ns" tc qdisc add dev eth0 clsact
    ip netns exec "$ns" tc filter add dev eth0 egress protocol ipv6 flower \
      dst_ip ff02::16/128 action drop
  fi
  ip link set edge$i up
  ip -n "$ns" link set eth0 address 02:00:00:00:0$i:02
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.eth0.router_solicitations=0
  ip netns exec "$ns" "${ETHTOOL:-ethtool}" -K eth0 tx off >/dev/null
  ip -n "$ns" link set eth0 up
  if [[ $VPP_TEST_VLAN == 1 ]]; then
    other=$((3-i))
    for vid in 100 200; do
      dev=eth0.$vid
      ip -n "$ns" link add link eth0 name "$dev" type vlan id "$vid"
      ip -n "$ns" link set "$dev" addrgenmode none
      ip netns exec "$ns" tc qdisc add dev "$dev" clsact
      ip netns exec "$ns" tc filter add dev "$dev" egress protocol ipv6 flower dst_ip ff02::16/128 action drop
      ip -n "$ns" link set "$dev" up
      ip -n "$ns" addr add "10.$vid.0.$i/24" dev "$dev"
      ip -n "$ns" addr add "2001:db8:$vid::$i/64" dev "$dev" nodad
      for remote in "10.$vid.0.$other" "2001:db8:$vid::$other"; do
        ip -n "$ns" neigh replace "$remote" lladdr 02:00:00:00:0$other:02 nud permanent dev "$dev"
      done
    done
    continue
  fi
  ip -n "$ns" addr add 192.0.$i.2/24 dev eth0
  ip -n "$ns" addr add 2001:db8:$i::2/64 dev eth0 nodad
  if [[ -n ${VPP_TEST_IFACES_SCRIPT:-} ]]; then
    [[ ${VPP_TEST_RELOAD:-0} == 1 ]] || exit 2
    printf '#!/bin/sh\nexec vppctl -s %s/cli.sock "$@"\n' "$dir" >"$dir/ctl"
    chmod 700 "$dir/ctl"
    echo "edge$i host-edge$i mac 02:00:00:00:0$i:01 rx-queues 1" >"$dir/ifaces"
    (
      unset ARCA_VPP_AF_PACKET
      if [[ -n ${VPP_TEST_AF_PACKET:-} ]]; then export ARCA_VPP_AF_PACKET=$VPP_TEST_AF_PACKET; fi
      ARCA_FW_IFACES_CONF="$dir/ifaces" VPPCTL="$dir/ctl" sh "$VPP_TEST_IFACES_SCRIPT"
    )
  else
    ctl create host-interface "${packet_args[@]}" name edge$i hw-addr 02:00:00:00:0$i:01
  fi
  ctl set interface state host-edge$i up
  if [[ $VPP_TEST_BRIDGE == 1 ]]; then
    other=$((3-i))
    for remote in "192.0.$other.2" "2001:db8:$other::2"; do
      ip -n "$ns" route add "$remote" dev eth0
      ip -n "$ns" neigh replace "$remote" lladdr 02:00:00:00:0$other:02 nud permanent dev eth0
    done
    continue
  fi
  for net in 192.0.$i. 2001:db8:$i::; do
    if [[ $net == *:* ]]; then
      bits=64 family=-6
    else
      bits=24 family=-4
    fi
    ctl set interface ip address host-edge$i "${net}1/$bits"
    ctl set ip neighbor host-edge$i "${net}2" 02:00:00:00:0$i:02 static
    ip -n "$ns" neigh replace "${net}1" lladdr 02:00:00:00:0$i:01 nud permanent dev eth0
    ip -n "$ns" "$family" route add default via "${net}1" dev eth0
  done
done
export ARCA_TEST_TRAFFIC_DIR="$dir" ARCA_TEST_VPP_DIR="$dir"
export ARCA_TEST_VPP_PID="$pid"
if [[ ${VPP_TEST_ALARMS:-0} == 1 ]]; then
  "$VPP_TEST_DAEMON" -test.v -test.run '^TestResourceAlarmsLive$' | tee "$dir/result"
  grep -q '^--- PASS: TestResourceAlarmsLive ' "$dir/result"
  exit
fi
if [[ ${VPP_TEST_DHCP:-0} == 1 ]]; then
  [[ $VPP_TEST_BRIDGE == 0 && $VPP_TEST_VLAN == 0 ]] || exit 2
  cat >"$dir/fw.conf" <<EOF
IFACE host-edge1 trust
IFACE host-edge2 untrust
RULE trust untrust trust|untrust|dhcp permit udp 4067 any any
RULE trust untrust trust|untrust|relay permit udp 5067 any any
EOF
  ctl arca-fw load "$dir/fw.conf" | grep -q '^OK'
  python3 "$(dirname "$(realpath "$0")")/vpp-dhcp.py"
  exit
fi
if [[ ${VPP_TEST_IPSEC:-0} == 1 ]]; then
  [[ $VPP_TEST_BRIDGE == 0 && $VPP_TEST_VLAN == 0 ]] || exit 2
  python3 "$(dirname "$(realpath "$0")")/vpp-ipsec-plaintext.py"
  exit
fi
if [[ ${VPP_TEST_MANAGEMENT:-0} == 1 || ${VPP_TEST_JUNOS_CLI:-0} == 1 || ${VPP_TEST_LSYS:-0} == 1 ]]; then
  [[ $VPP_TEST_BRIDGE == 0 && $VPP_TEST_VLAN == 0 ]] || exit 2
  ip link set lo up
  mkdir -p /run/vpp
  ln -s "$dir/api.sock" /run/vpp/api.sock
  ln -s "$dir/cli.sock" /run/vpp/cli.sock
  if [[ -d /etc/arca-firewall ]]; then mount -t tmpfs tmpfs /etc/arca-firewall; fi
  if [[ -d /var/lib/arca-firewall ]]; then mount -t tmpfs tmpfs /var/lib/arca-firewall; fi
  if [[ ${VPP_TEST_JUNOS_CLI:-0} == 1 ]]; then
    python3 "$(dirname "$(realpath "$0")")/junos-cli-live.py" "$2"
    exit
  fi
  if [[ ${VPP_TEST_LSYS:-0} == 1 ]]; then
    python3 "$(dirname "$(realpath "$0")")/logical-systems-live.py" "$2"
    exit
  fi
  if [[ ${VPP_TEST_FRR:-0} == 1 ]]; then
    mount -t tmpfs tmpfs /var/tmp
    mount -t tmpfs tmpfs /var/lib
    install -d -o frr -g frr /var/lib/frr /var/tmp/frr
    mount -t tmpfs tmpfs /etc/frr
    mount -t tmpfs tmpfs /var/log/frr
    echo 'service integrated-vtysh-config' >/etc/frr/vtysh.conf
    chown -R frr:frr /etc/frr /var/log/frr
  fi
  python3 "$(dirname "$(realpath "$0")")/management-live.py" "$2"
  exit
fi
if [[ -n ${VPP_TEST_SHARED_PAIR:-} ]]; then
  [[ $VPP_TEST_BRIDGE == 0 ]] || exit 2
  python3 "$(dirname "$(realpath "$0")")/vpp-shared-pair.py" "$VPP_TEST_SHARED_PAIR"
  exit
fi
if [[ -n ${VPP_TEST_REMOTE_PAIR:-} ]]; then
  [[ $VPP_TEST_BRIDGE == 0 && ${VPP_TEST_PAIR:-0} == 0 ]] || exit 2
  python3 "$(dirname "$(realpath "$0")")/vpp-pair.py" "$dir"
  exit
fi
if [[ ${VPP_TEST_PAIR:-0} == 1 ]]; then
  [[ $VPP_TEST_BRIDGE == 0 && $workers == 0 ]] || exit 2
  mkdir "$dir/b"
  sed -e "s|$dir/|$dir/b/|g" -e "s|runtime-dir $dir |runtime-dir $dir/b |" \
      -e "s|$dir/b/plugins|$dir/plugins|" -e 's/prefix arca-traffic/prefix arca-backup/' \
      "$dir/startup" >"$dir/b/startup"
  vpp -c "$dir/b/startup" >>"$dir/log" 2>&1 </dev/null &
  backup=$!
  for i in {1..100}; do
    [[ -S $dir/b/cli.sock ]] && break
    kill -0 "$backup"
    sleep .05
  done
  bctl() { vppctl -s "$dir/b/cli.sock" "$@"; }
  bctl show version
  for i in 1 2; do
    bctl create host-interface "${packet_args[@]}" name edge$i hw-addr 02:00:00:00:0$i:01
    bctl set interface state host-edge$i up
    bctl set interface ip address host-edge$i 192.0.$i.1/24
    bctl set ip neighbor host-edge$i 192.0.$i.2 02:00:00:00:0$i:02 static
  done
  if [[ ${VPP_TEST_LSYS_PAIR:-0} == 1 ]]; then
    python3 "$(dirname "$(realpath "$0")")/logical-systems-pair.py" "$dir" "$2"
  elif [[ ${VPP_TEST_APPID:-0} == 1 ]]; then
    python3 "$(dirname "$(realpath "$0")")/application-identification-live.py" "$2"
  else
    python3 "$(dirname "$(realpath "$0")")/vpp-pair.py" "$dir"
  fi
  kill "$backup"
  wait "$backup" || true
  exit
fi
if [[ ${VPP_TEST_RELOAD:-0} == 1 ]]; then
  [[ $VPP_TEST_BRIDGE == 0 ]] || exit 2
  if [[ ${VPP_TEST_COMMIT:-0} == 1 ]]; then
    [[ -n ${VPP_TEST_DAEMON:-} && ${VPP_TEST_RELOAD_IMPORT:-0} == 0 && ${VPP_TEST_LEGACY:-0} == 0 ]] || exit 2
    export VPP_TEST_RELOAD_NAT=1
  fi
  python3 "$(dirname "$(realpath "$0")")/vpp-reload.py" "$dir"
  if [[ ${VPP_TEST_COMMIT:-0} == 1 ]]; then
    "$VPP_TEST_DAEMON" -test.v -test.run '^TestCommitTrafficSavedLive$' | tee "$dir/result"
    grep -q '^--- PASS: TestCommitTrafficSavedLive ' "$dir/result"
  fi
  if [[ ${VPP_TEST_LEGACY:-0} != 1 ]]; then
    "$2" -test.v -test.timeout=20s -test.run '^TestVPPSocketLive$' | tee "$dir/result"
    grep -q '^--- PASS: TestVPPSocketLive ' "$dir/result"
  fi
  exit 0
fi
export ARCA_TEST_UDP_HELPER="$(dirname "$(realpath "$0")")/vpp-api-udp.py"
export ARCA_TEST_TCP_HELPER="$(dirname "$(realpath "$0")")/vpp-api-tcp.py"
export ARCA_TEST_VLAN_HELPER="$(dirname "$(realpath "$0")")/vpp-api-vlan.py"
if [[ ${VPP_TEST_IPS_ENGINE:-0} == 1 ]]; then
  [[ $VPP_TEST_VLAN == 0 && -n ${VPP_TEST_DAEMON:-} ]] || exit 2
  install -m 700 "$(dirname "$(realpath "$0")")/vpp-ips-command.py" "$dir/verdict"
fi
if [[ -n ${VPP_TEST_DAEMON:-} ]]; then
  "$VPP_TEST_DAEMON" -test.v -test.timeout=20s -test.run '^TestQoSConfigLive$' | tee "$dir/result"
  grep -q '^--- PASS: TestQoSConfigLive ' "$dir/result"
fi
if [[ $VPP_TEST_BRIDGE == 1 ]]; then
  "$2" -test.v -test.timeout=20s -test.run '^TestVPPBridgeSetupLive$' | tee "$dir/result"
  grep -q '^--- PASS: TestVPPBridgeSetupLive ' "$dir/result"
  ctl show bridge-domain 100 detail
  if [[ $VPP_TEST_VLAN == 1 ]]; then ctl show bridge-domain 200 detail; fi
fi
if [[ ${VPP_TEST_APPID:-0} == 1 ]]; then
  [[ $VPP_TEST_VLAN == 0 ]] || exit 2
  if [[ $VPP_TEST_BRIDGE == 0 ]]; then
    ip link set lo up
    if [[ -d /etc/arca-firewall ]]; then mount -t tmpfs tmpfs /etc/arca-firewall; fi
    if [[ -d /var/lib/arca-firewall ]]; then mount -t tmpfs tmpfs /var/lib/arca-firewall; fi
  fi
  python3 "$(dirname "$(realpath "$0")")/application-identification-live.py" "$2"
  exit
fi
if [[ ${VPP_TEST_IPS_SENSOR:-0} == 1 ]]; then
  ctl arca-fw load "$dir/fw.conf" | grep -q '^OK'
  echo 'alert udp any any -> any 41000 (msg:"ARCA live sensor"; content:"arca-live"; sid:9900002; rev:1;)' >"$dir/sensor.rules"
  touch "$dir/empty.config"
  cat >"$dir/sensor.yaml" <<EOF
%YAML 1.1
---
classification-file: $dir/empty.config
reference-config-file: $dir/empty.config
threshold-file: $dir/empty.config
stats:
  enabled: no
outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      types:
        - alert
EOF
  sensor=(ip netns exec peer2 env "LD_LIBRARY_PATH=${VPP_TEST_SURICATA_LIB:-}" "$VPP_TEST_SURICATA")
  "${sensor[@]}" -V
  "${sensor[@]}" -c "$dir/sensor.yaml" -S "$dir/sensor.rules" -l "$dir" --pcap=eth0 --runmode single -v >"$dir/sensor.log" 2>&1 &
  sensor_pid=$!
  for i in {1..150}; do
    grep -qi 'engine started' "$dir/sensor.log" && break
    kill -0 "$sensor_pid" 2>/dev/null || break
    sleep .05
  done
  grep -qi 'engine started' "$dir/sensor.log" || { cat "$dir/sensor.log"; exit 1; }
  mkdir -p /run/vpp
  ln -s "$dir/api.sock" /run/vpp/api.sock
  "$VPP_TEST_DAEMON" -test.v -test.timeout=30s -test.run '^TestIPSSensorLive$' | tee "$dir/result" || { cat "$dir/sensor.log"; cat "$dir/eve.json"; exit 1; }
  grep -q '^--- PASS: TestIPSSensorLive ' "$dir/result"
  kill -0 "$sensor_pid"
  "$2" -test.v -test.timeout=20s -test.run '^TestVPPSocketLive$' | tee "$dir/result"
  grep -q 'CLI matches: .* Sessions:4 .*NATFailures:0' "$dir/result"
  exit 0
fi
if [[ ${VPP_TEST_IPS_ENGINE:-0} == 1 ]]; then
  ctl arca-fw load "$dir/fw.conf" | grep -q '^OK'
  "$VPP_TEST_DAEMON" -test.v -test.timeout=30s -test.run '^TestIPSEngineLive$' | tee "$dir/result"
  grep -q '^--- PASS: TestIPSEngineLive ' "$dir/result"
  if [[ -n ${VPP_TEST_SURICATA:-} ]]; then
    "$VPP_TEST_DAEMON" -test.v -test.timeout=30s -test.run '^TestIPSEVELive$' | tee "$dir/result"
    grep -q '^--- PASS: TestIPSEVELive ' "$dir/result"
  fi
  ctl arca-fw show inline | tee "$dir/inline"
  grep -q '^INLINE_QUEUE pending=0 queue_drops=0' "$dir/inline"
  grep -q '^IPS_BUFFER held=0 bytes=0 resumed=4 denied=8 expired=4 cleared=0 drops=0' "$dir/inline"
  "$2" -test.v -test.timeout=20s -test.run '^TestVPPSocketLive$' | tee "$dir/result"
  grep -q 'CLI matches: .* Sessions:6 .*NATFailures:0' "$dir/result"
  exit 0
fi
if [[ ${VPP_TEST_IPS:-0} == 1 ]]; then
  [[ $VPP_TEST_VLAN == 0 && -n ${VPP_TEST_DAEMON:-} ]] || exit 2
  cat >>"$dir/fw.conf" <<EOF
INLINE_SOCKET $dir/verdict.sock
INLINE_FAILURE drop
INLINE_TIMEOUT_MS 500
RULE trust untrust trust|untrust|ips permit any 0 any any
INSPECT_RULE trust|untrust|ips
EOF
  if [[ $VPP_TEST_BRIDGE == 0 ]]; then
    for proto in udp tcp; do
      echo "INSPECT_RULE trust|untrust|dnat-$proto" >>"$dir/fw.conf"
    done
  fi
fi
ctl arca-fw load "$dir/fw.conf" | grep -q '^OK'
if [[ ${VPP_TEST_WRITES:-0} == 1 && $VPP_TEST_BRIDGE == 0 ]]; then
  # Registering a deeper VPP CLI path can mask siblings of "show rules".
  # Check each reply before traffic creates any sessions or block entries.
  for name in sessions blocks flow-blocks events; do
    ctl arca-fw show "$name" | grep -q '^END'
  done
  ctl arca-fw show rules | grep -q '^SHARDS 64'
  ctl arca-fw show qos | grep -q '^QOS_LINE '
  ctl arca-fw show datapath | grep -q "^DATAPATH workers=$workers "
  ctl arca-fw show inspection | grep -q '^INSPECTION pass'
  ctl arca-fw show inline | grep -q '^INLINE_QUEUE pending=0 '
  echo "PASS: all nine arca-fw show commands"
fi
if [[ ${VPP_TEST_IPS:-0} == 1 ]]; then
  if [[ ${VPP_TEST_IPS_ALARMS:-0} == 1 ]]; then
    python3 "$(dirname "$(realpath "$0")")/vpp-ips-probe.py" alarms
    exit
  fi
  python3 "$(dirname "$(realpath "$0")")/vpp-ips-probe.py"
  ctl arca-fw show inline | tee "$dir/inline"
  grep -q '^IPS_BUFFER held=0 bytes=0 resumed=4 denied=4 expired=0 cleared=0 drops=0' "$dir/inline"
  ctl arca-fw show datapath
  "$2" -test.v -test.timeout=20s -test.run '^TestVPPSocketLive$' | tee "$dir/result"
  grep -q '^--- PASS: TestVPPSocketLive ' "$dir/result"
  if [[ $VPP_TEST_BRIDGE == 0 ]]; then
    python3 "$(dirname "$(realpath "$0")")/vpp-ips-probe.py" dnat
    ARCA_TEST_IPS_DNAT=1 "$2" -test.v -test.timeout=20s -test.run '^TestVPPSocketLive$' | tee "$dir/result"
    grep -q '^--- PASS: TestVPPSocketLive ' "$dir/result"
  fi
  if [[ ${VPP_TEST_IPS_LIFECYCLE:-0} == 1 ]]; then
    python3 "$(dirname "$(realpath "$0")")/vpp-ips-probe.py" lifecycle
  fi
  if [[ ${VPP_TEST_IPS_FAILURE:-0} == 1 ]]; then
    python3 "$(dirname "$(realpath "$0")")/vpp-ips-probe.py" failure
    "$2" -test.v -test.timeout=20s -test.run '^TestVPPSocketLive$' | tee "$dir/result"
    grep -q '^--- PASS: TestVPPSocketLive ' "$dir/result"
  fi
  exit 0
fi
unset ARCA_TEST_VPP_RESTART
tests=(TestVPPAPITraffic TestVPPSocketLive)
if [[ $VPP_TEST_VLAN == 1 ]]; then tests=(TestVPPVLANLive TestVPPSocketLive); fi
# Exercise write RPCs only on the private instance. Run these after the
# snapshots so repeated lease and blocklist updates cannot affect their inputs.
if [[ ${VPP_TEST_WRITES:-0} == 1 ]]; then
  export ARCA_TEST_ISOLATED_LEASE_DIR="$dir" ARCA_TEST_ISOLATED_BLOCKS_DIR="$dir"
  tests+=(TestVPPLeaseLive TestVPPBlocksLive)
fi
for test in "${tests[@]}"; do
  "$2" -test.v -test.timeout=45s -test.run "^${test}$" | tee "$dir/result"
  grep -q "^--- PASS: $test " "$dir/result"
done

if [[ -n ${VPP_TEST_DAEMON:-} && $VPP_TEST_BRIDGE != 1 ]]; then
  # /run is a private tmpfs. Route the daemon's production socket path here.
  mkdir -p /run/vpp
  ln -s "$dir/api.sock" /run/vpp/api.sock
  "$VPP_TEST_DAEMON" -test.v -test.timeout=20s -test.run '^TestQoSCommandLive$' | tee "$dir/result"
  grep -q '^--- PASS: TestQoSCommandLive ' "$dir/result"
  unlink /run/vpp/api.sock
fi

if [[ ${VPP_TEST_WRITES:-0} == 1 && $VPP_TEST_BRIDGE != 1 ]]; then
  ARCA_TEST_ISOLATED_DELTA_DIR="$dir" "$2" -test.v -test.timeout=45s -test.run '^TestVPPSessionDeltaLive$' | tee "$dir/result"
  grep -q '^--- PASS: TestVPPSessionDeltaLive ' "$dir/result"
  if [[ -n ${VPP_TEST_DAEMON:-} ]]; then
    ARCA_TEST_ISOLATED_NAT_DIR="$dir" "$2" -test.v -test.timeout=30s -test.run '^TestVPPNATRulesLive$' | tee "$dir/result"
    grep -q '^--- PASS: TestVPPNATRulesLive ' "$dir/result"
  fi
fi

# Keep the same GoVPP client alive across replacement of both sockets.
if [[ ${VPP_TEST_RESTART:-0} == 1 ]]; then
  mkfifo "$dir/ready" "$dir/progress"
  exec 3<>"$dir/ready"
  ARCA_TEST_VPP_RESTART=1 "$2" -test.v -test.timeout=45s -test.run '^TestVPPSocketLive$' \
    <&3 >"$dir/progress" &
  probe_pid=$!
  restarted=0
  passed=0
  while IFS= read -r line; do
    echo "$line"
    case "$line" in
      *"Restart the isolated VPP, then enter ready"*)
        kill -TERM "$pid"
        wait "$pid" || true
        start_vpp
        echo ready >&3
        restarted=1 ;;
      "--- PASS: TestVPPSocketLive "*) passed=1 ;;
    esac
  done <"$dir/progress"
  wait "$probe_pid"
  [[ $restarted == 1 && $passed == 1 ]]
fi
