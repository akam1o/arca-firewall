# VPP coverage and parallel performance baseline (v0.48.8, updated v0.48.10)

English | [日本語](vpp-coverage.ja.md)

This document maps packet-processing ownership, locks, synchronous I/O and
unsupported features separately for routed and bridged IPv4/IPv6 paths, and
defines the baseline measurement procedure for VPP worker counts 0, 1, 2 and 4.

## Processing coverage matrix

| Path | VPP node / feature | Owner & state | Locks / serialization | Synchronous I/O / blocking | Unsupported / caveats |
| --- | --- | --- | --- | --- | --- |
| Routed IPv4 | `arca-fw-prerouting` (`ip4-unicast`) | Packet worker; session owner shard (64 shards); per-shard rule/NAT/zone/screen counters | Shard spinlock per packet; short global `hash_lock` for session index lookup/add/delete; `nat_port_lock` only on new SNAT allocation/release | Inline IPS verdict (`inline_verdict_allow`) is called from packet path while shard lock is held (v0.48.9 targets async isolation); verdict socket connect/write/read is blocking up to `inspection-timeout` | QoS marking/policing runs in prerouting; queue-based shaping and bridged QoS not implemented; DHCP/RA sockets are not in VPP plugin |
| Routed IPv4 postrouting | `arca-fw-postrouting` (`ip4-output`) | Packet worker; owner shard | Shard spinlock; config lock/all-shard lock during reload | Same inline IPS verdict path on new inspected flows | NAT rewrite/DNAT; no queue-based QoS scheduling |
| Routed IPv6 | `arca-fw-prerouting-v6` / `postrouting-v6` | Packet worker; owner shard (family 6 sessions) | Shard spinlock; `hash_lock` for session index; NAT port lock not used (IPv4 NAT) | Same synchronous inline IPS verdict path | QoS DSCP rewrite/policing in prerouting; no IPv6 NAT (NAT64/NPTv6 are separate features) |
| Bridged IPv4 | `arca-fw-l2-ip4` (`l2-output-ip4`) | Packet worker; owner shard (family 4) | Shard spinlock; `hash_lock` for session index | Same synchronous inline IPS verdict path | QoS classification/marking/policing is not applied in L2 bridge path; no bridge-domain QoS |
| Bridged IPv6 | `arca-fw-l2-ip6` (`l2-output-ip6`) | Packet worker; owner shard (family 6) | Shard spinlock; `hash_lock` for session index | Same synchronous inline IPS verdict path | QoS is not applied in L2 bridge path; no bridge-domain QoS |
| Configuration/CLI | `arca-fw load/update/show/...` | Main thread/CLI | `fw_main.lock`; reload locks all 64 shards in fixed order; `show rules` snapshots one shard at a time; `show sessions`/export per-shard locks | CLI operations pause packet processing while holding locks; `show sessions` may allocate/copy session arrays | Statistics reads can contend with commits; no per-shard counter CLI breakdown |
| Shared state | `session_hash`, `nat_port_hash`, event log, dynamic blocks, QoS classes | Cross-worker shared plugin state | `hash_lock` (short), `nat_port_lock` (new SNAT), `event_lock`, `qos_lock`, `fw_main.lock` | Inline verdict socket I/O | QoS class token buckets are shared under `qos_lock`, preserving aggregate class rate across workers; disabled QoS currently still calls `qos_apply` (v0.48.10 optimizes) |
| External services | Suricata EVE tailer/verdict server, DHCP/IPv6/RA runtime, PKI reload, FRR/routing | Go daemon control plane (not VPP worker) | Engine mutex; daemon socket RPC | EVE polling 500 ms; verdict Unix socket handled in daemon goroutine; DHCP/PKI/routing use Go runtime | VPP plugin does not embed Suricata, DHCP, RA or certificate management |

## Parallel session, NAT and QoS processing (v0.48.10)

- Session index lookups/add/delete use 64 striped `hash_locks` keyed by a hash of
  the flow key instead of a single global `hash_lock`; different flows no longer
  serialize on one lock.
- NAT port ownership uses 64 striped `nat_port_locks` keyed by translated
  IP/protocol/VRF plus an atomic rotating start hint, reducing contention for
  different pools while preserving unique port allocation within a pool/VRF.
- QoS classification/locking is bypassed when no classes/classifiers are
  configured (`qos_enabled` flag checked before `qos_apply` and inside it). When
  enabled, class token buckets remain shared under `qos_lock`, preserving
  aggregate per-class rates across workers.
- Configuration reload still acquires all shard locks in fixed order for a
  consistent view; statistics reads use per-shard snapshots. Tests exercise
  concurrent config commits/rollbacks and session/Suricata/metrics reads.

## Lookup and incremental expiry (v0.48.13)

- Per-zone-pair rule candidate index narrows first-match scans; incremental
  per-shard cleanup cursor reclaims expired sessions in bounded batches during
  packet processing.

## Parallel QoS (v0.48.14)

- Classification runs lock-free on immutable config; per-class spinlocks protect
  token buckets/counters, preserving aggregate class rates across workers and
  isolating unrelated classes.

## Data-plane monitoring and benchmarks (v0.48.15)

- The plugin distinguishes VPP workers (`vlib_num_workers()`) from session
  shards (`ARCA_NUM_SHARDS=64`) and exposes packet counts, lock-wait counters
  (wait count and microseconds) and IPS verdict counters via
  `vppctl arca-fw show datapath` (single `DATAPATH` line).
- Go `dataplane.ParseVPPShowDatapath`/`VPPDataPlane.DatapathStats` parse the
  snapshot, and daemon Prometheus metrics expose
  `arca_firewall_vpp_workers`, `..._vpp_session_shards`,
  `..._vpp_packets_total`, `..._vpp_lock_waits_total`,
  `..._vpp_lock_wait_seconds_total` and inline verdict counters; daemon verdict
  latency metrics (`arca_firewall_suricata_verdict_latency_*`) are also
  exported.
- `scripts/vpp-performance-baseline.sh` rejects a benchmark run (`FAIL`,
  non-zero exit) when the configured traffic generation command fails or its
  output lacks a throughput/measurement value; missing VPP remains `SKIP`/
  not-run for host-independent validation.

## Read-only VPP Binary API (v0.48.16)

- Added `VPPBinaryReader`/`VPPBinaryMonitor`/`CompareVPPBinaryWithCLI` and
  `CLIStatsFromVPPOutput` for read-only binary API stats/session comparison
  with VPP CLI, including reconnect-on-restart handling; see
  [vpp-binary-api.md](vpp-binary-api.md).

## Data-plane counter accuracy (v0.48.19)

- `show datapath` now separates packet observations from lock acquisitions and
  contention: `packets` increments once per packet per forwarding node (routed
  IPv4/IPv6 prerouting/postrouting and bridged L2 IPv4/IPv6), while
  `lock_acquisitions` increments per shard-lock acquisition and `lock_waits`/
  `lock_wait_us` count only contended acquisitions. Packets crossing multiple
  nodes or switching owner shards therefore have reconcilable packet vs lock
  counts.
- Go `DatapathStats`/`ParseVPPShowDatapath` and Prometheus expose
  `lock_acquisitions`/`arca_firewall_vpp_lock_acquisitions_total` separately
  from `packets` and `lock_waits`; tests reconcile known packet/lock counts.

## Modular plugin split (v0.48.21)

- Documented module headers and lock/buffer ownership for sessions, NAT, QoS,
  IPS, statistics and read-only API in [vpp-modules.md](vpp-modules.md);
  `arca_fw.c` includes `arca_fw_modules.h` while remaining a single translation
  unit for ABI compatibility.

## VPP first-packet buffering integration (v0.48.23)

- Routed and bridged IPv4/IPv6 inspection paths use `ips_first_packet_gate` and
  bounded first-packet buffer accounting; Go pipeline tests cover allow/deny
  exactly-once behavior across all four path types.

## Data-plane diagnostics (v0.48.24)

- Added `show security flow drop-statistics`, bounded `security flow
  traceoptions` and per-worker packet counters (`WORKER` lines in `show
  datapath` and Prometheus); see [diagnostics.md](diagnostics.md).

## Baseline conditions

The proposed benchmark targets and measurement conditions are defined in
[ROADMAP.md](../ROADMAP.md) and [performance.md](performance.md):

- Compare VPP worker counts **0 (main thread only), 1, 2 and 4** on the same
  hardware with a consistent RX queue placement policy.
- Record per-worker packet counts, lock wait times, throughput, new connections
  per second, loss and p99 latency.
- Measure the effects of commits, session listings, HA synchronization and
  delayed IPS verdicts separately.
- Send opposite directions of a flow to different workers; verify unique
  sessions/NAT ports and that aggregate per-class rate limits do not multiply
  with worker count. Never resume forwarding on stale verdicts after config
  changes or timeout.

## Baseline collection

`scripts/vpp-performance-baseline.sh` collects the host-independent and live
VPP baseline data when run on a lab host:

```
scripts/vpp-performance-baseline.sh --report-dir build/vpp-baseline
```

- Without `vppctl`/VPP access it prints `SKIP` and writes a report marking the
  live baseline as not run (host-independent validation remains unaffected).
- On a lab host it records VPP version, interface/worker placement, `arca-fw
  show rules`, optional `ARCA_BASELINE_TRAFFIC_CMD` output, and writes JSON and
  Markdown reports. Repeat for each worker count (0/1/2/4) and retain the
  reports with the release candidate.

## Verification

- `internal/dataplane/vpp_coverage_test.go` checks that routed/bridged IPv4/IPv6
  plugin hooks, lock/IO hooks and QoS hooks exist in `vpp-plugin/arca_fw.c` and
  that this coverage document lists the required paths and worker conditions.
- The local v0.48.8 validation host has no VPP installation; live baseline
  measurements are therefore reported as `SKIP`/not run and must be collected
  on the Debian/VPP lab hosts using the procedure above.
