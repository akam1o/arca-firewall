#!/usr/bin/env bash
# Operational baseline checks for an installed arca-firewall host.
#
# Usage:
#   sudo scripts/operational-baseline.sh check
#   sudo scripts/operational-baseline.sh load
#   sudo scripts/operational-baseline.sh recovery
#   sudo scripts/operational-baseline.sh upgrade /path/to/arca-firewall_X.deb
#   sudo scripts/operational-baseline.sh downgrade /path/to/arca-firewall_Y.deb
#   sudo scripts/operational-baseline.sh candidate [upgrade.deb [downgrade.deb]]
#
# Environment:
#   ARCA_BASELINE_DURATION   load duration in seconds (default 10)
#   ARCA_BASELINE_WORKERS    concurrent CLI workers for load (default 4)
#   ARCA_BASELINE_TRAFFIC_CMD optional shell command run during load to generate traffic
#   ARCA_BASELINE_SKIP_VPP   set to 1 to skip VPP restart in recovery
#   ARCA_BASELINE_CANDIDATE_UPGRADE   optional .deb used by candidate mode
#   ARCA_BASELINE_CANDIDATE_DOWNGRADE optional .deb used by candidate mode
#   ARCA_BASELINE_OUTPUT     append results to this file
#   ARCA_METRICS_URL         Prometheus endpoint (default http://127.0.0.1:9101/metrics)
set -euo pipefail

MODE="${1:-check}"
ARG="${2:-}"
DURATION="${ARCA_BASELINE_DURATION:-10}"
WORKERS="${ARCA_BASELINE_WORKERS:-4}"
OUTPUT="${ARCA_BASELINE_OUTPUT:-}"
METRICS_URL="${ARCA_METRICS_URL:-http://127.0.0.1:9101/metrics}"
ARCAFWCTL="${ARCAFWCTL:-arcafwctl}"
TRAFFIC_CMD="${ARCA_BASELINE_TRAFFIC_CMD:-}"
SKIP_VPP="${ARCA_BASELINE_SKIP_VPP:-0}"

say() {
  local line="[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"
  echo "$line"
  if [ -n "$OUTPUT" ]; then echo "$line" >>"$OUTPUT"; fi
}

fail() {
  say "FAIL: $*" >&2
  exit 1
}

need_cmd() { command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"; }

wait_services() {
  local timeout="${1:-30}" i=0
  while [ "$i" -lt "$timeout" ]; do
    if systemctl is-active --quiet vpp &&
       systemctl is-active --quiet arca-firewall-vpp-ifaces &&
       systemctl is-active --quiet arca-firewalld; then
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  return 1
}

wait_status() {
  local timeout="${1:-30}" i=0
  while [ "$i" -lt "$timeout" ]; do
    if "$ARCAFWCTL" show system status >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  return 1
}

service_state() {
  local svc state
  for svc in vpp arca-firewall-vpp-ifaces arca-firewalld; do
    state=$(systemctl is-active "$svc" 2>/dev/null || true)
    printf '%s=%s ' "$svc" "${state:-unknown}"
  done
  echo
}

check_health() {
  need_cmd systemctl
  need_cmd "$ARCAFWCTL"
  say "host: $(hostname) os: $(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}" || echo unknown)"
  say "package: $(dpkg-query -W -f='${Package} ${Version}\n' arca-firewall 2>/dev/null || echo unknown)"
  say "version: $("$ARCAFWCTL" --version 2>/dev/null || echo unknown)"
  wait_services 15 || fail "services not active: $(service_state)"
  say "services: $(service_state)"
  wait_status 15 || fail "show system status failed"
  say "status: ok"
  if command -v curl >/dev/null 2>&1; then
    if curl -fsS --max-time 5 "$METRICS_URL" >/dev/null; then
      say "metrics: ok ($METRICS_URL)"
    else
      say "metrics: unavailable ($METRICS_URL)"
    fi
  fi
  local tmp
  tmp=$(mktemp)
  if "$ARCAFWCTL" backup "$tmp" >/dev/null && [ -s "$tmp" ]; then
    say "backup: ok ($(wc -c <"$tmp") bytes)"
    if "$ARCAFWCTL" restore "$tmp" >/dev/null; then
      say "restore: ok"
    else
      rm -f "$tmp"
      fail "backup restore failed"
    fi
  else
    rm -f "$tmp"
    fail "backup failed"
  fi
  rm -f "$tmp"
  local setout
  setout=$(mktemp)
  "$ARCAFWCTL" show configuration >"$setout" || { rm -f "$setout"; fail "show configuration failed"; }
  [ -s "$setout" ] || { rm -f "$setout"; fail "show configuration returned no output"; }
  say "configuration_render: ok ($(wc -c <"$setout") bytes)"
  rm -f "$setout"
  "$ARCAFWCTL" show system status >/dev/null || fail "post-check status failed"
  say "check: PASS"
}

rss_kb() {
  local pid
  pid=$(systemctl show -p MainPID --value "$1" 2>/dev/null || echo 0)
  if [ -z "$pid" ] || [ "$pid" = "0" ] || [ ! -r "/proc/$pid/status" ]; then
    echo 0
    return
  fi
  awk '/^VmRSS:/ {print $2}' "/proc/$pid/status" 2>/dev/null || echo 0
}

run_load() {
  check_health
  local start end successes=0 failures=0 rss_daemon_before rss_daemon_after rss_vpp_before rss_vpp_after
  rss_daemon_before=$(rss_kb arca-firewalld)
  rss_vpp_before=$(rss_kb vpp)
  local tmpdir
  tmpdir=$(mktemp -d)
  local traffic_pid="" traffic_rc=0
  if [ -n "$TRAFFIC_CMD" ]; then
    say "traffic command: $TRAFFIC_CMD"
    bash -c "$TRAFFIC_CMD" >"$tmpdir/traffic.log" 2>&1 &
    traffic_pid=$!
  fi
  say "load: duration=${DURATION}s workers=${WORKERS}"
  local deadline=$(( $(date +%s%3N) + DURATION * 1000 ))
  local pids=()
  for w in $(seq 1 "$WORKERS"); do
    (
      ok=0
      bad=0
      while [ "$(date +%s%3N)" -lt "$deadline" ]; do
        if "$ARCAFWCTL" show system status >/dev/null 2>&1 && "$ARCAFWCTL" show security flow session >/dev/null 2>&1; then
          ok=$((ok + 1))
        else
          bad=$((bad + 1))
        fi
      done
      echo "$ok $bad" >"$tmpdir/worker-$w"
    ) &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "$pid" || fail "CLI worker failed"; done
  for w in $(seq 1 "$WORKERS"); do
    if [ -f "$tmpdir/worker-$w" ]; then
      read -r ok bad <"$tmpdir/worker-$w"
      (( ok > 0 )) || fail "worker $w completed no pairs"
      successes=$((successes + ok))
      failures=$((failures + bad))
    else
      fail "missing result for worker $w"
    fi
  done
  if [ -n "$traffic_pid" ]; then
    if wait "$traffic_pid"; then traffic_rc=0; else traffic_rc=$?; fi
    say "traffic command exit=$traffic_rc"
    if [ -s "$tmpdir/traffic.log" ]; then
      tail -5 "$tmpdir/traffic.log" | sed 's/^/traffic: /' | while read -r l; do say "$l"; done
    fi
  fi
  rss_daemon_after=$(rss_kb arca-firewalld)
  rss_vpp_after=$(rss_kb vpp)
  rm -rf "$tmpdir"
  wait_services 10 || fail "services not active after load: $(service_state)"
  "$ARCAFWCTL" show system status >/dev/null || fail "status failed after load"
  say "load: cli_pairs_ok=${successes} cli_pairs_failed=${failures}"
  say "load: daemon_rss_kb=${rss_daemon_before}->${rss_daemon_after} vpp_rss_kb=${rss_vpp_before}->${rss_vpp_after}"
  say "load: services=$(service_state)"
  [ "$failures" -eq 0 ] || fail "load produced CLI failures"
  if [ -n "$traffic_pid" ] && [ "$traffic_rc" -ne 0 ]; then
    fail "traffic command failed with exit $traffic_rc"
  fi
  say "load: PASS"
}

run_recovery() {
  check_health
  local t0 t1 elapsed
  t0=$(date +%s%3N)
  say "recovery: restarting arca-firewalld"
  systemctl restart arca-firewalld
  wait_services 30 || fail "services not active after daemon restart: $(service_state)"
  wait_status 30 || fail "status failed after daemon restart"
  t1=$(date +%s%3N)
  elapsed=$((t1 - t0))
  say "recovery: daemon_restart_ms=${elapsed} services=$(service_state)"
  if [ "$SKIP_VPP" != "1" ]; then
    t0=$(date +%s%3N)
    say "recovery: restarting vpp"
    systemctl restart vpp
    wait_services 45 || fail "services not active after VPP restart: $(service_state)"
    wait_status 30 || fail "status failed after VPP restart"
    if command -v vppctl >/dev/null 2>&1; then
      vppctl arca-fw show rules >/dev/null || fail "vppctl arca-fw show rules failed after VPP restart"
    fi
    t1=$(date +%s%3N)
    elapsed=$((t1 - t0))
    say "recovery: vpp_restart_ms=${elapsed} services=$(service_state)"
  fi
  say "recovery: PASS"
}

run_package_change() {
  local action="$1" deb="$2"
  [ -f "$deb" ] || fail "package not found: $deb"
  check_health
  local before_cfg before_ver
  before_cfg=$(sha256sum /etc/arca-firewall/config.json 2>/dev/null | awk '{print $1}')
  before_ver=$(dpkg-query -W -f='${Version}' arca-firewall 2>/dev/null || true)
  say "${action}: installing $(basename "$deb") from=${before_ver}"
  DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold -i "$deb" >/dev/null || fail "dpkg -i $deb failed"
  if [ "$SKIP_VPP" != "1" ]; then
    systemctl restart vpp
  fi
  wait_services 45 || fail "services not active after ${action}: $(service_state)"
  local after_ver after_cfg
  after_ver=$(dpkg-query -W -f='${Version}' arca-firewall 2>/dev/null || true)
  [[ "$after_ver" == "$(dpkg-deb -f "$deb" Version)" ]] || fail "unexpected installed version"
  after_cfg=$(sha256sum /etc/arca-firewall/config.json 2>/dev/null | awk '{print $1}')
  wait_status 30 || fail "status failed after ${action}"
  if [ -n "$before_cfg" ] && [ "$before_cfg" != "$after_cfg" ]; then
    fail "configuration file changed during ${action}: $before_cfg -> $after_cfg"
  fi
  say "${action}: version=${before_ver}->${after_ver} config_preserved=true services=$(service_state)"
  say "${action}: PASS"
}

run_candidate() {
  local upgrade_deb="${1:-${ARCA_BASELINE_CANDIDATE_UPGRADE:-}}"
  local downgrade_deb="${2:-${ARCA_BASELINE_CANDIDATE_DOWNGRADE:-}}"
  say "candidate: starting v0.26 operational baseline sequence"
  check_health
  run_load
  run_recovery
  if [ -n "$upgrade_deb" ]; then
    run_package_change upgrade "$upgrade_deb"
    if [ -n "$downgrade_deb" ]; then
      run_package_change downgrade "$downgrade_deb"
    fi
  fi
  say "candidate: PASS"
}

case "$MODE" in
  check) check_health ;;
  load) run_load ;;
  recovery) run_recovery ;;
  upgrade) run_package_change upgrade "$ARG" ;;
  downgrade) run_package_change downgrade "$ARG" ;;
  candidate) run_candidate "${2:-}" "${3:-}" ;;
  *)
    echo "usage: $0 check|load|recovery|upgrade <deb>|downgrade <deb>|candidate [upgrade.deb [downgrade.deb]]" >&2
    exit 2
    ;;
esac
