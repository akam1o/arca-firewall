# Feature support matrix (v0.49.1)

English | [日本語](feature-matrix.ja.md)

This matrix records per-feature support status, tested environments, unit,
live traffic and HA results, and known limitations for `v0.49.1`. Current
candidate evidence is kept strictly separate from historical lab measurements
recorded on earlier versions.

## Support levels

- **Candidate (Live revalidation pending):** Implemented with L0/L1/L2 test
  coverage and historical Debian/VPP lab verification. Targeted for v1.0 stable
  support once the v0.49.2 Debian 12/13 candidate-package live traffic and HA
  tests pass. Not claimed as v1.0 Stable yet.
- **Experimental:** Shipped in v0.49.1, but excluded from stable support
  because required live L3/L4 traffic evidence on candidate packages is
  `NOT_RUN` or `SKIP` (or an implementation gap remains, such as C-side VPP
  buffer reinjection for IPS).
- **Planned / Unsupported:** Not implemented in v0.49.1 (planned for v1.1+ or
  explicitly out of scope).

## Evidence levels

| Level | Meaning |
| --- | --- |
| L0 | Source inspection, schema/hook presence, static syntax checks |
| L1 | Unit tests (`go test ./...`, `go vet`, Terraform unit tests, `py_compile`) |
| L2 | Model, fake data plane, mock RPC or simulated worker/HA tests |
| L3 | Live process integration (real VPP 26.10 daemon/socket, FRR, Suricata, witness process) |
| L4 | Live VPP packet forwarding traffic on Debian 12/13 candidate packages |
| L5 | Physical NIC hardware validation |
| L6 | 168-hour (7-day) sustained load soak (planned after v1.0; not a v1.0 release requirement) |

Minimum required evidence for key components:

- GoVPP Binary API connectivity: **L3** on VPP 26.10 (plugin load, message
  registration, live socket comparison with CLI, reconnect after restart).
- IPS inline first-packet delivery: **L4** on routed and bridged IPv4/IPv6
  (single UDP datagram and initial TCP SYN forwarded once without
  retransmission when allowed, never when denied; reclamation and stale-verdict
  rejection on saturation, timeout and reload).

## Current candidate feature matrix (v0.49.1)

Local validation host for `v0.49.1`: Go toolchain host without VPP 26.10,
`vppctl`, GoVPP module, Suricata, FRR or root namespaces. Debian 12/13 CI
workflows (`.github/workflows/validation.yml`, `release.yml`) are implemented
from v0.49.0; actual GitHub Actions execution and keyless signing remain
`NOT_RUN` locally.

| Feature | Support level | Tested version & environment | Unit / model / mock (L0–L2) | Live process / traffic (L3–L4) | HA results | Limitations & required evidence before v1.0 |
| --- | --- | --- | --- | --- | --- | --- |
| Zone stateful filtering, policies, address books, applications, schedules | Candidate (Live revalidation pending) | v0.49.1 local Go host (L0–L2); historical v0.26 Debian 12/13 VMs | PASS (`internal/config`, `internal/daemon`, `internal/dataplane`) | Current: L4 `NOT_RUN` locally. Historical: v0.26 Debian 12/13 ICMP short load | Unit/model sync PASS; candidate L4 HA failover `NOT_RUN` | Rerun L4 IPv4/IPv6 permit/deny on routed and bridged paths on Debian 12/13 candidate packages (v0.49.2). |
| IPv4 NAT (SNAT, DNAT, static, pools, twice, hairpin) | Candidate (Live revalidation pending) | v0.49.1 local Go host (L0–L2); historical v0.12/v0.26 lab | PASS (rule-sets, pools, exhaustion, multi-worker port ownership models) | Current: L4 `NOT_RUN` locally | Session NAT fields synced in L1/L2 tests; candidate L4 failover `NOT_RUN` | IPv4 only (no IPv6 NAT44). Rerun L4 translation, port exhaustion and opposite-direction multi-worker uniqueness on Debian 12/13 (v0.49.2). |
| NAT64, DNS64, NPTv6, CGNAT | **Experimental** | v0.49.1 local Go host (L0–L2) | PASS (`internal/config`, `internal/daemon`, `internal/dataplane`) | Current: L4 `NOT_RUN` | Not verified in live HA failover | Requires VPP NAT64/NPT66 plugins and L4 Debian 12/13 candidate traffic verification before stable support. |
| Interfaces, VLANs, LACP bonds (`ae`), VRFs, transparent bridge | Candidate (Live revalidation pending) | v0.49.1 local Go host (L0–L2); historical v0.26/v0.33 lab | PASS (`internal/config`, `internal/daemon`, `internal/dataplane`) | Current: L4 `NOT_RUN` locally | Interface promotion/demotion and VPP restart recovery tested in L1/L2; candidate L4 `NOT_RUN` | Bridged traffic is not NATed; bridge members run in L2 mode. Rerun L4 VLAN/LACP/VRF/bridge on Debian 12/13 (v0.49.2). |
| Routing (static/ECMP, FRR BGP/OSPF/BFD, Multi-WAN/PBR) | Candidate (Live revalidation pending) | v0.49.1 local Go host (L0–L2); historical v0.25/v0.28/v0.34 lab | PASS (`internal/routing`, `internal/daemon`) | Current: L3/L4 `NOT_RUN` locally (no FRR/VPP) | Path monitoring demotion tested in L1/L2; live route failover `NOT_RUN` | Requires optional `frr` package for dynamic routing. Rerun L3/L4 BGP/OSPF/Multi-WAN failover on Debian 12/13 (v0.49.2). |
| DoS protection and security screens | Candidate (Live revalidation pending) | v0.49.1 local Go host (L0–L2) | PASS (`internal/daemon`, `internal/dataplane`) | Current: L4 `NOT_RUN` locally | Config synced across HA pair; candidate L4 `NOT_RUN` | Verify per-zone drop counters and established-session bypass under live VPP traffic (v0.49.2). |
| Active/standby HA, redundant witnesses, incremental sync, virtual MAC | Candidate (Live revalidation pending) | v0.49.1 local Go host (L0–L2); historical v0.18/v0.30/v0.41 lab | PASS (`internal/ha` quorum, partition, sync, maintenance tests) | Current: L3/L4 `NOT_RUN` locally | L1/L2 split-brain prevention and witness quorum PASS; candidate L4 failover interruption timing `NOT_RUN` | Requires `tcp/9443` management rule and witness quorum. Rerun two-node + witness L4 failover on Debian 12/13 (v0.49.2). |
| Site-to-site IPsec and IKEv2 remote access | Candidate (Live revalidation pending) | v0.49.1 local Go host (L0–L2); historical v0.21/v0.28.1/v0.35 lab | PASS (`internal/daemon`, `internal/dataplane`) | Current: L4 `NOT_RUN` locally | Tunnel state/failover `NOT_RUN` on candidate | Requires `vpp-crypto-engines`. Rerun L4 tunnel traffic, rekey and no-cleartext-fallback on Debian 12/13 (v0.49.2). |
| WireGuard VPN | **Experimental** | v0.49.1 local Go host (L0–L2) | PASS (`internal/daemon`, `internal/dataplane` peer/revocation tests) | Current: L4 `NOT_RUN` | Live HA tunnel failover `NOT_RUN` | IPv4 tunnel endpoints only (IPv6 planned v1.7). Requires L4 Debian 12/13 live tunnel and revocation rerun. |
| DHCPv4 server/relay/client and IPv6 DHCPv6-PD / RA | **Experimental** | v0.49.1 local Go host (L0–L2) | PASS (`internal/dhcp` UDP responder, relay, persistence, RA tests) | Current: `scripts/dhcp-ipv6-live-validation.sh` `SKIP` (no root/namespaces) | Not verified in live HA failover | Requires L3/L4 namespace/VPP live lease and RA verification on Debian 12/13 (v0.49.2). |
| QoS classification, DSCP marking, token-bucket policing | **Experimental** | v0.49.1 local Go host (L0–L2) | PASS (`internal/qos`, `internal/daemon`, parallel QoS tests) | Current: `scripts/qos-live-validation.sh` `SKIP` (no VPP/iperf3) | Config synced; live HA QoS `NOT_RUN` | VPP plugin performs DSCP marking and token-bucket policing; queue-based VPP shaping and bridged L2 QoS are not enforced in VPP (Go simulation only). Requires L4 verification (v0.49.2). |
| Suricata EVE JSON reactive IDS/IPS and threat feeds | **Experimental** | v0.49.1 local Go host (L0–L2) | PASS (`internal/suricata`, `internal/threatfeed`) | Current: `scripts/suricata-live-validation.sh` `SKIP` (no Suricata) | Feed/config synced; live HA `NOT_RUN` | Requires optional `suricata` package. Requires L4 live EVE alert/replay verification (v0.49.2). |
| Suricata inline IPS verdicts and first-packet buffering | **Experimental** | v0.49.1 local Go host (L0–L2) | PASS (L0 source hooks, L1/L2 Go pipeline/buffer/verdict-queue models) | Current: `scripts/vpp-ips-live-validation.sh` `SKIP` / **L4 `NOT_RUN`** | Live HA `NOT_RUN` | C-side VPP node reinjection of retained packets back to the original worker is not yet implemented; Go model verifies intended semantics only. Excluded from stable support until L4 passes. |
| Read-only VPP Binary API (stats, sessions, QoS) | **Experimental** | v0.49.0 Debian 12 container (L3 smoke); v0.49.1 local host (L0–L2) | PASS (L0 handler markers, L1/L2 fake RPC/monitor/reconnect tests) | **v0.49.0 L3 smoke PASS** on Debian 12 / VPP 26.10 (0, 1, 64, 65, 1,000 imported sessions + stats + 1 QoS class vs CLI). Forwarding, restart recovery and load: `NOT_RUN` | N/A (read-only local API) | `go.mod` does not vendor GoVPP (bindings generated in probe/CI). Compare idle snapshots only; API cannot distinguish IPv6 addresses with 12 leading zero bytes from IPv4. Excluded from stable support until full L3 restart/load passes. |
| Data-plane diagnostics (drop stats, traceoptions, per-worker counters) | **Experimental** | v0.49.1 local Go host (L0–L2) | PASS (`internal/daemon`, parser/metrics/trace-limit tests) | Current: **L4 `NOT_RUN`** | N/A (node-local diagnostics) | Drop reasons, matched policies, NAT translations and per-worker counts must be reconciled against known live VPP traffic (v0.49.2). |
| PKI and certificate management | **Experimental** | v0.49.1 local Go host (L0–L2) | PASS (`internal/pki` CA/CRL/expiry/reload tests) | Current: L3/L4 live TLS/VPN renewal `NOT_RUN` | Live HA cert sync `NOT_RUN` | Requires L3/L4 live management TLS reload and IPsec reconnection verification on Debian 12/13. |
| Management interfaces (CLI, Web UI, NETCONF, REST, gRPC, gNMI, RBAC, rescue) | Candidate (Live revalidation pending) | v0.49.1 local Go host (L0–L2) | PASS (`cmd/arcafwctl`, `internal/cli`, `internal/auth`, `internal/webui`, `internal/netconf`, `internal/restapi`, `internal/grpcapi`, `internal/gnmi`) | Current: cross-interface live lab `NOT_RUN` | Shared locks and config sync tested in L1/L2; live HA `NOT_RUN` | Cross-interface consistency, RBAC, locks, pending conflicts and backup restore verification scheduled in v0.49.3. |
| Telemetry (Prometheus, IPFIX, Syslog, SNMPv3, PCAP, support bundle) | Candidate (Live revalidation pending) | v0.49.1 local Go host (L0–L2) | PASS (`internal/telemetry`, `internal/snmp`, `internal/capture`) | Current: L3/L4 live collector verification `NOT_RUN` | Node-local exporters | Verify live Prometheus/IPFIX/Syslog/SNMPv3 outputs against active VPP traffic in v0.49.2. |
| IaC automation (Terraform provider, Ansible modules) | **Experimental** | v0.49.1 local Go/Python host (L1) | PASS (Terraform provider Go tests, Ansible `py_compile`) | Current: live daemon endpoint apply `NOT_RUN` | Live HA apply `NOT_RUN` | Idempotent reapply against live candidate daemon scheduled for v0.49.2–v0.49.3. |
| Release validation, packaging, SBOM and CI signing | Candidate (CI execution pending) | v0.49.1 local host (L0–L1); CI workflows implemented in v0.49.0 | PASS (`make release-validation` development profile, selftest, license review, CycloneDX SBOM) | Current: GitHub Actions Debian 12/13 DEB build/install and keyless Sigstore signing `NOT_RUN` locally | N/A | `release_ready` remains `false` until the `release` profile (v0.49.6) and Debian 12/13 CI/lab runs pass. |

### Planned / unsupported features (out of v0.49.x scope)

| Feature | Status | Notes |
| --- | --- | --- |
| Virtual firewalls (Logical Systems) | Planned (v1.1) | Single-tenant configuration and session space in v0.49.x |
| Layer 7 application identification | Planned (v1.2) | Protocol/port matching only in v0.49.x |
| DNS proxy, DNS security, URL filtering | Planned (v1.3) | Planned with `arca-dns` integration |
| Kubernetes / OpenStack dynamic address groups | Planned (v1.4) | Static/DNS address books only in v0.49.x |
| EVPN/VXLAN security gateway | Planned (v1.6) | VLANs and L2 bridge domains only in v0.49.x |
| IPv6 WireGuard endpoints and roaming | Planned (v1.7) | IPv4 WireGuard endpoints in v0.49.x |
| VPP queue-based shaping and bridged L2 QoS | Planned (TBD) | VPP plugin enforces DSCP marking and token-bucket policing only |
| 168-hour (7-day) sustained load soak (L6) | Post-v1.0 | Explicitly scheduled after v1.0 release |

## Historical lab measurements (separate from current candidate)

The records below were collected on earlier versions in isolated lab VMs. They
provide reference baselines and are **not** counted as current `v0.49.1` L4
candidate evidence.

| Recorded version | Environment | Evidence level | Recorded outcome | Source & caveats |
| --- | --- | --- | --- | --- |
| v0.6 | Debian lab VM, VPP | L4 (historical) | Basic stateful forwarding and restart stability verified | [stability.md](stability.md); predates HA, NAT rule-sets, routing, 64-shard plugin |
| v0.12 | Debian lab VM, VPP (0/1/2 workers) | L4 (historical) | 0w: 1145 Mbps (541.2 cps, p99 16.36 ms); 1w: 1596 Mbps; 2w: 2214 Mbps | [performance.md](performance.md); predates 64-shard locks (v0.29) and striped hash locks (v0.48.10) |
| v0.26 | Debian 12 & 13 amd64, 4 vCPU / 4 GB VMs, VPP 26.10.0-58 | L3/L4 (historical) | 15s short load: ~2855–3039 CLI pairs (0 failures), 300/300 ICMP echo 0% loss on Debian 13; daemon/VPP restart ~1s; upgrade/downgrade preserved config | [operations.md](operations.md); short smoke load, not sustained throughput or full feature matrix |
| v0.41.0 | Local host + v0.26 lab reference | L1/L2 + historical ref | 8/8 automated checks PASS; security/compatibility/HA continuity documented | [release-candidate.md](release-candidate.md); no new VM forwarding numbers collected |
| v0.49.0 (from `8622620`) | Disposable Debian 12 container, VPP 26.10-release, GoVPP v0.13.0 probe | **L3** | `scripts/vpp-api-smoke.sh` PASS: stats (0w, 64 shards), 1 QoS class, and 0, 1, 64, 65, 1,000 imported UDP sessions matched CLI | [vpp-binary-api.md](vpp-binary-api.md); imported idle snapshots only; forwarding, restart recovery and load `NOT_RUN` |

## Platform and CI matrix

| Platform / target | Build & unit (L1) | Plugin & DEB build (L3) | Live VPP API smoke (L3) | Live VPP traffic & HA (L4) |
| --- | --- | --- | --- | --- |
| Local development host (macOS/Linux Go) | PASS (`make test`, `make vet`, `make release-validation`) | `NOT_RUN` (no VPP dev headers) | `SKIP` (no `vppctl`/VPP) | `NOT_RUN` |
| Debian 12 (bookworm) amd64 + VPP 26.10 | Configured in CI (`validation.yml`, `release.yml`) | Configured in CI (`NOT_RUN` locally) | Configured in CI; L3 smoke PASS manually on v0.49.0 | Pending v0.49.2 candidate lab |
| Debian 13 (trixie) amd64 + VPP 26.10 | Configured in CI (`validation.yml`, `release.yml`) | Configured in CI (`NOT_RUN` locally; uses bookworm FD.io repo workaround) | Configured in CI (`NOT_RUN` locally) | Pending v0.49.2 candidate lab |
| Physical NIC (L5) | N/A | N/A | N/A | `NOT_RUN` |
| 168-hour sustained load (L6) | N/A | N/A | N/A | Post-v1.0 |

See [feature-review.md](feature-review.md) for the v0.48.26 code-to-observation
trace and [release-validation.md](release-validation.md) for automated
readiness reporting.
