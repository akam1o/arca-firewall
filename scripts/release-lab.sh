#!/usr/bin/env bash
# Run as the lab user in a private staging directory on the matching Debian VM.
set -euo pipefail
[[ $# == 2 && $1 =~ ^[a-f0-9]{40}$ && $2 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
sha=$1 version=$2
os=$(. /etc/os-release; echo "$VERSION_ID")
[[ $os == 12 || $os == 13 ]] || exit 2
deb="arca-firewall_${version}-1.debian${os}_amd64.deb"
[[ $(dpkg-deb -f "$deb" Version) == "$version-1.debian$os" ]]
sha256sum -c SHA256SUMS
dpkg-deb -x "$deb" package
cp package/usr/lib/x86_64-linux-gnu/vpp_plugins/arca_fw_plugin.so .
cp package/usr/bin/arcafw-witness witness
./package/usr/bin/arca-firewalld --version | grep -F "$version"
mkdir -p logs
echo "LAB $sha $version debian$os $(sha256sum "$deb" | cut -d' ' -f1)" >logs/header
python3 - "$(hostname)" "$(. /etc/os-release; echo "$PRETTY_NAME")" "$(uname -r)" \
  "$(dpkg-query -W -f '${Version}' vpp)" >>logs/header <<'PY'
import json, sys
print("LAB HOST " + json.dumps(dict(zip(("hostname", "os", "kernel", "vpp"), sys.argv[1:]))))
PY
stamp() {
  echo "LAB $1 $2 $(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"logs/$2.log"
}
run() {
  local name=$1
  shift
  cp logs/header "logs/$name.log"
  stamp START "$name"
  "$@" >>"logs/$name.log" 2>&1 || { tail -30 "logs/$name.log"; exit 1; }
  stamp END "$name"
  echo "LAB PASS $name" | tee -a "logs/$name.log"
}
traffic() {
  sudo -n env ETHTOOL="$PWD/ethtool" VPP_TEST_WORKERS=2 VPP_TEST_DAEMON=./daemon.test "$@" \
    bash vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
}
ips() {
  traffic VPP_TEST_IPS=1 && traffic VPP_TEST_IPS=1 VPP_TEST_BRIDGE=1
}
run dhcp traffic VPP_TEST_DHCP=1
run ipsec traffic VPP_TEST_IPSEC=1
alarms() {
  traffic VPP_TEST_ALARMS=1 && traffic VPP_TEST_IPS=1 VPP_TEST_IPS_ALARMS=1
}
run alarms alarms
run routed traffic
run bridged traffic VPP_TEST_BRIDGE=1
run writes traffic VPP_TEST_WRITES=1
run ips ips
junos() {
  sudo -n env ETHTOOL="$PWD/ethtool" VPP_TEST_WORKERS=2 VPP_TEST_JUNOS_CLI=1 \
    bash vpp-api-traffic.sh ./arca_fw_plugin.so ./package/usr/bin/arca-firewalld
}
run junos-cli junos
lsys() {
  sudo -n env ETHTOOL="$PWD/ethtool" VPP_TEST_WORKERS=2 VPP_TEST_LSYS=1 \
    bash vpp-api-traffic.sh ./arca_fw_plugin.so ./package/usr/bin/arca-firewalld &&
    traffic VPP_TEST_PAIR=1 VPP_TEST_LSYS_PAIR=1 VPP_TEST_WORKERS=0 VPP_TEST_HA=./ha.test VPP_TEST_WITNESS=./witness
}
run logical-systems lsys
appid() {
  sudo -n env ETHTOOL="$PWD/ethtool" VPP_TEST_WORKERS=2 VPP_TEST_APPID=1 \
    VPP_TEST_FIREWALLD="$PWD/package/usr/bin/arca-firewalld" VPP_TEST_ARCAFWCTL="$PWD/package/usr/bin/arcafwctl" \
    bash vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test &&
    traffic VPP_TEST_APPID=1 VPP_TEST_BRIDGE=1 &&
    traffic VPP_TEST_PAIR=1 VPP_TEST_APPID=1 VPP_TEST_WORKERS=0 VPP_TEST_HA=./ha.test VPP_TEST_WITNESS=./witness
}
run application-identification appid
run ha traffic VPP_TEST_PAIR=1 VPP_TEST_WORKERS=0 VPP_TEST_HA=./ha.test VPP_TEST_WITNESS=./witness
