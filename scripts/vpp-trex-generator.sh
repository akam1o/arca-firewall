#!/usr/bin/env bash
# Invoked by vpp-trex-lab.sh inside the generator's private namespaces.
set -euo pipefail
[[ $$ == 1 ]] || exit 2
cat >/run/trex.yaml <<'EOF'
- version: 2
  interfaces: ['ens21','ens22']
  port_info:
    - dest_mac: '02:49:02:00:01:01'
      src_mac: '02:49:02:00:01:02'
    - dest_mac: '02:49:02:00:02:01'
      src_mac: '02:49:02:00:02:02'
EOF
base=$PWD
cd "${TREX_DIR:-v3.08}"
./_t-rex-64 -i --cfg /run/trex.yaml --software --prefix aflab --no-scapy-server \
  -c 1 --mbuf-factor 0.2 >/run/trex.log 2>&1 </dev/null &
server=$!
trap 'kill "$server" 2>/dev/null || true; wait "$server" || true' EXIT
export PYTHONPATH=$PWD/automation/trex_control_plane/interactive
cd "$base"
"${TREX_PYTHON:-python3}" vpp-trex-stl.py || { tail -30 /run/trex.log; exit 1; }
