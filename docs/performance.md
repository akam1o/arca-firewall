# VPP multi-worker support and performance (v0.12)

English | [日本語](performance.ja.md)

v0.12 makes the `arca_fw` VPP plugin safe when VPP runs with multiple worker
threads and publishes lab measurements by worker count.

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

These numbers are lab observations, not performance guarantees: the traffic
endpoints are single-vCPU VMs and the plugin currently uses a single shared
spinlock, so throughput and latency depend heavily on endpoint CPU and on
contention in the firewall. Per-worker sharded session tables are future work.

## Verification

- `go test ./...` and `go vet ./...`
- Debian 13 firewall VM with VPP worker counts 0, 1 and 2: VPP/interface/daemon
  services active, trust-to-untrust TCP traffic and UDP SNAT tested, no crashes
  or session corruption observed.
- `vppctl show interface rx-placement` confirmed queues assigned to `vpp_wk_0`
  and `vpp_wk_1` with 2 workers.

## Known limitations

- A single global spinlock serializes plugin state updates across workers;
  packet parsing and rewrite are inside the locked region in the current
  implementation, limiting scaling under high contention.
- Per-worker session tables, lock-free counters and NAT pools are not
  implemented yet.
- Benchmark results depend on the lab VM CPU and single-vCPU traffic endpoints;
  no hardware performance thresholds are claimed.
