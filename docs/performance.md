# VPP multi-worker support and performance (v0.12, updated v0.29)

English | [日本語](performance.ja.md)

v0.12 makes the `arca_fw` VPP plugin safe when VPP runs with multiple worker
threads and publishes lab measurements by worker count. v0.29 replaces the
single global state lock described below with the sharded design in the
v0.29 section.

## Implementation

- A global spinlock (`fw_main.lock`) protects the plugin's mutable state:
  session table and bihash, NAT port allocation, rule/NAT counters, session
  events, dynamic source blocklist, IPsec local endpoint pairs, lease state and
  configuration reload. Packet parsing, buffer rewriting and graph enqueueing
  remain in the VPP worker context.
- CLI/control operations (`load`, `show rules`, `show sessions`, `export`/
  `import sessions`, `drain events`, `block`/`unblock`, `lease`) acquire the
  same lock, so control-plane queries and configuration reloads do not race
  with worker packet processing.
- Time is read from the current VPP thread (`vlib_time_now(vlib_get_main())`)
  rather than a shared main-thread clock.
- Forward and reverse packets for one session share the same session/NAT entry
  under the lock; concurrent new-flow allocation cannot assign the same SNAT
  port.
- `vpp-ifaces.conf` supports an optional `rx-queues <n>` field (also supported
  by the HA interface controller), allowing multiple host-interface RX queues
  to be distributed across VPP workers:

  ```
  ens19 host-ens19 mac 02:00:00:00:01:19 rx-queues 2 10.10.1.1/24
  ens20 host-ens20 mac 02:00:00:00:01:20 rx-queues 2 10.10.2.1/24
  ```

  VPP worker count is configured in `/etc/vpp/startup.conf`, for example:

  ```
  cpu { main-core 1 workers 2 }
  ```

## Per-worker sharded sessions, NAT and counters (v0.29)

v0.29 replaces the single global state lock with sharded plugin state while
preserving bidirectional session ownership and unique NAT port allocation:

- `ARCA_NUM_SHARDS` (64) shards each own a spinlock, a session slice with its
  own free list, active session count, rule/NAT hit counters, zone-protection
  token buckets/drop counters and screen token buckets/drop counters.
- A global session index (protected by a short-lived `hash_lock` only for the
  bihash lookup/add/delete) maps each flow key to `(owner shard, local index,
  generation)`. Forward and reverse packets for one session therefore always
  reach the same owner shard even when processed by different VPP workers; a
  stale alias is rejected by the generation check and lazily removed.
- Packet nodes parse outside the lock, compute a home shard from the packet
  tuple, lock that shard for configuration checks and lookup, and switch to the
  owner shard when the session belongs to another shard. Established packets
  update only per-shard state under the shard lock; packet rewriting and graph
  enqueueing stay in the worker context.
- SNAT port uniqueness uses a global NAT-port ownership hash
  (`nat_port_hash` + `nat_port_lock`). The lock is taken only for new SNAT
  allocations (and release on session teardown), not for established packets,
  so concurrent workers cannot allocate the same translated port/address/VRF.
- Configuration reloads and CLI operations acquire all shard locks in a fixed
  ascending order, so they see a consistent view and do not race with packet
  processing holding a single shard lock. Events use a separate event lock.
- `vppctl arca-fw show rules` aggregates per-shard rule/NAT hits, zone/screen
  drops and global active session counts; it also reports `SHARDS 64`.
  HA session export/import/sync iterate all shards and preserve NAT port claims.
- The global active-session and per-zone active-session limits use atomic
  counters so the configured global `session-limit` and per-zone limits remain
  enforced across shards.

Use the same v0.12 traffic procedure below to compare worker counts before and
after the change. The v0.12 measurements remain the recorded baseline; new lab
numbers should be recorded on the same reference VM before claiming a speedup.

## Incremental data plane updates and statistics collection (v0.42)

- The VPP plugin now supports `vppctl arca-fw update <file>` in addition to
  `load`. Both preserve unaffected sessions and NAT port claims; `update`
  additionally migrates rule/NAT counters for unchanged rules and prunes only
  sessions whose rule or NAT rule was removed or changed. Changed/removed NAT
  sessions release their port claims.
- `VPPDataPlane.Apply` uses the initial `load` for the first apply and
  incremental `update` for subsequent applies; `SyncPolicyRoutes` also uses
  incremental update.
- Statistics collection (`show rules`, `show sessions`, `export sessions`) no
  longer takes all 64 shard locks at once. `show rules` snapshots per-shard
  counters one shard at a time; session listing/export copies each shard's
  sessions under its own short lock and formats/outputs after unlocking.
  Configuration reload/statistics snapshots use the plugin config lock plus
  per-shard locks in a consistent order.
- Comparison procedure against v0.41 on the Debian 12/13 lab hosts:
  1. Apply the v0.41 and v0.42 candidate packages on identical firewall VMs
     with the same VPP worker count and traffic mix.
  2. Run the v0.12/v0.29 traffic procedure while issuing periodic policy/NAT
     commits and repeated `arcafwctl show security flow session` queries.
  3. Record packet loss, session-listing p99 latency and commit/reload p99
     latency (with `operational-baseline.sh load` and `ARCA_BASELINE_TRAFFIC_CMD`
     for the traffic window). Compare v0.42 against the v0.41 baseline under
     the same conditions; new host numbers are not claimed from the local
     development host.

## Parallel session, NAT and QoS processing (v0.48.10)

- Session index operations use striped hash locks (64) instead of a single
  global lock; NAT port ownership uses striped locks plus an atomic rotating
  allocation hint; QoS classification/locking is skipped when QoS is disabled
  and shared class token buckets preserve aggregate rates across workers when
  enabled. Configuration reload still takes all shard locks in fixed order.
- `internal/daemon/concurrency_test.go` exercises concurrent commits/rollbacks
  with session, Suricata and Prometheus metric reads. Lab worker-count
  measurements (0/1/2/4) are collected with `scripts/vpp-performance-baseline.sh`
  on Debian/VPP hosts.

## Policy/NAT lookup and incremental session expiry (v0.48.13)

- VPP rule lookup builds a per-zone-pair linked candidate index
  (`pair_rule_head`/`rule_next`) on configuration load, so packet processing
  scans only rules for the packet's zone pair while preserving first-match
  order.
- Expired session reclamation uses an incremental per-shard cleanup cursor
  (`cleanup_cursor`, `fw_sessions_cleanup_step`) scanning a bounded batch
  (32 entries) once per second per shard during packet processing, instead of
  only scanning the full shard on allocation pressure.
- Regression tests verify first-match policy decisions and NAT translation
  remain equivalent after adding many non-matching rules; source-hook tests
  verify the rule index and incremental expiry hooks.

## Parallel QoS (v0.48.14)

- VPP QoS classification is lock-free and rate control uses per-class locks
  (`qos_class_locks`), preserving shared aggregate class token buckets while
  avoiding global QoS lock contention across unrelated classes.

## Data-plane monitoring and benchmark validation (v0.48.15)

- Plugin `show datapath` reports workers vs shards, packets, lock waits,
  lock-wait microseconds and inline verdict counters; daemon Prometheus exposes
  these as `arca_firewall_vpp_*` metrics plus Suricata verdict latency metrics.
- `scripts/vpp-performance-baseline.sh` fails when traffic generation fails or
  measurements are missing.

## Data-plane counter accuracy (v0.48.19)

- Plugin counters separate per-node packet observations (`packets`) from shard
  lock acquisitions (`lock_acquisitions`) and contended waits (`lock_waits`),
  allowing reconciliation with known traffic counts across nodes/shards.

## Per-worker counters and diagnostics (v0.48.24)

- VPP plugin reports per-worker packet observations (`WORKER <i> packets=<n>`)
  and daemon exposes flow drop statistics and bounded traceoptions; Prometheus
  exports `arca_firewall_vpp_worker_packets_total{worker="i"}`.

## Lab measurements

Measured on Debian 13 amd64 with the v0.12.0 package and VPP 26.10:

- Firewall VM: 4 vCPU / 4 GB, VPP main core + 0/1/2 workers, 2 RX queues per
  host interface.
- Traffic endpoints: two single-vCPU Debian VMs (trust and untrust) running a
  small Go TCP load generator/server on port 5201.
- Throughput: one TCP stream sending for 5 seconds.
- Connections per second / latency: 8 client workers opening and closing TCP
  connections for 5 seconds; p99 is TCP connect latency.
- Concurrent sessions: 200 simultaneous open TCP connections held for 5
  seconds; the active session gauge includes residual sessions from the
  preceding connection test.

| VPP workers | Throughput | Connections/s | Connect p99 | Active sessions during hold |
| --- | --- | --- | --- | --- |
| 0 (main only) | 1145 Mbps | 541.2 | 16.36 ms | 248 (200 held + residual) |
| 1 | 1596 Mbps | 513.6 | 24.14 ms | 239 (200 held + residual) |
| 2 | 2214 Mbps | 449.2 | 16.28 ms | 250 (200 held + residual) |

NAT concurrency check with 2 workers: 20 simultaneous UDP/5000 flows from the
trust host using a SNAT range of 40000-40050 all succeeded (20/20), received
unique translated ports 40000-40019, and recorded 0 NAT translation failures.

These v0.12 numbers are lab observations, not performance guarantees: the
traffic endpoints are single-vCPU VMs, so throughput and latency depend heavily
on endpoint CPU and on firewall contention. They are retained as the baseline
for comparing the v0.29 sharded plugin.

## Verification

- `go test ./...` and `go vet ./...`
- Debian 13 firewall VM with VPP worker counts 0, 1 and 2: VPP/interface/daemon
  services active, trust-to-untrust TCP traffic and UDP SNAT tested, no crashes
  or session corruption observed.
- `vppctl show interface rx-placement` confirmed queues assigned to `vpp_wk_0`
  and `vpp_wk_1` with 2 workers.

## Release candidate validation (v0.41)

v0.41 repeats the operational baseline as a release-candidate validation pass
and publishes the host-independent results and lab procedures in
[release-candidate.md](release-candidate.md). The v0.12 and v0.29 lab numbers
above remain the recorded performance baseline; measure worker-count forwarding
during monitoring/configuration changes on the candidate Debian 12/13 hosts with
the same traffic procedure before replacing them.

## Known limitations

- A short-lived global hash lock still protects the session index lookup/add/
  delete, and a global NAT-port lock protects new SNAT port allocations and
  releases. Established packet processing does not take either lock unless the
  session is created/closed or NAT state changes.
- Per-shard counters are aggregated on `show rules`; there is no per-shard CLI
  counter breakdown. Session arrays are statically partitioned with a small
  per-shard headroom; the global session limit remains enforced atomically.
- Configuration reloads/CLI operations acquire all shard locks, so they pause
  packet processing briefly.
- Benchmark results depend on the lab VM CPU and single-vCPU traffic endpoints;
  no hardware performance thresholds are claimed. v0.29 numbers must be measured
  with the same procedure before claiming a performance improvement.
