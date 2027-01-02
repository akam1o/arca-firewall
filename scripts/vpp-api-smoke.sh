#!/usr/bin/env bash
# Run only in a disposable container with the candidate plugin and probe.
set -euo pipefail
cd "$(dirname "$0")/.."
test ! -e /run/vpp/api.sock
test ! -e /run/vpp/cli.sock
tmp="$(mktemp -d)"
cp build/arca_fw_plugin.so "$tmp/"
vpp unix "{ nodaemon cli-listen /run/vpp/cli.sock }" \
  plugins "{ path $tmp plugin default { disable } plugin arca_fw_plugin.so { enable } }" &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true; rm -rf "$tmp"' EXIT
for i in {1..100}; do
  kill -0 "$pid"
  if [[ -S /run/vpp/cli.sock && -S /run/vpp/api.sock ]]; then break; fi
  sleep 0.1
done
vppctl show plugins | grep arca_fw_plugin.so
echo "QOS_CLASS demo 1 0 -1 0 0 0 0 0" >"$tmp/conf"
vppctl arca-fw load "$tmp/conf" | grep '^OK'
vppctl arca-fw show qos | grep '^QOS demo '
snapshot=$(vppctl arca-fw show consistency)
echo 'INVALID' >"$tmp/bad"
vppctl arca-fw update "$tmp/bad" | grep '^ERR '
test "$snapshot" = "$(vppctl arca-fw show consistency)"
export ARCA_VPP_PROBE="$PWD/build/vpp-probe"
for n in 0 1 64 65 1000; do
  vppctl arca-fw clear sessions
  if (( n )); then
    for ((i=1000; i<1000+n; i++)); do
      echo "SYNC udp 192.0.2.1 $i 192.0.2.2 53 192.0.2.3 $i 192.0.2.2 53 demo 300 0"
    done >"$tmp/in"
    vppctl arca-fw import sessions "$tmp/in" | grep '^OK'
  fi
  bash scripts/vpp-binary-api-validation.sh | tee "$tmp/result"
  grep -qx "SESSIONS $n" "$tmp/result"
  grep -qx 'PASS: vpp-binary-api-validation' "$tmp/result"
  vppctl arca-fw show consistency | tee "$tmp/health"
  grep -Eq "^CONSISTENCY 1 [0-9a-f]{64} 0 0 0 $n $n 100000 $n 65536 0 64 0 64" "$tmp/health"
done
vppctl arca-fw update "$tmp/conf" | grep '^OK'
vppctl arca-fw show consistency | grep '^CONSISTENCY 2 '
