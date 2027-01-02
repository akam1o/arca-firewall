# arca-firewall roadmap

English | [日本語](ROADMAP.ja.md)

arca-firewall aims to provide zone-based stateful filtering on Linux. The first use case is an internal network where clients can initiate outbound HTTPS connections and receive replies, while new inbound connections are blocked.

## Status at v0.49.1

Beyond standalone deployments, arca-firewall now supports [HA](docs/ha.md), [site-to-site IPsec](docs/ipsec.md), [NETCONF](docs/netconf.md) and [Suricata integration](docs/suricata.md). Key limitations and planned follow-ups:

- Transit ESP is filtered by zone policy (`protocol esp`) while local IPsec ESP is preserved, management source allowlists are enforced, and the CLI and NETCONF share a configuration lock with release on disconnect (v0.11).
- The CLI provides a Junos SRX-style hierarchy with context-aware completion and `?`, logical `edit`/`up`/`top`, independent `match`/`then` editing, `insert`/`activate`/`deactivate`/`rename`, scoped `show`/`show | display set`, atomic `load set`/`load set terminal` with `load override`, canonical `interfaces` and unambiguous abbreviations, `commit and-quit`, `match`/`except`/`count` pipes and legacy shorthand aliases; see [docs/cli.md](docs/cli.md) (v0.13/v0.13.1).
- The SRX policy model supports global named addresses, DNS names, address sets, built-in applications, daily schedules, policy descriptions/log flags and shadowed/unused diagnostics with periodic DNS/schedule refresh; see [docs/policies.md](docs/policies.md) (v0.14).
- VLAN subinterfaces can be assigned to zones, LACP bonds are configured and provisioned through `vpp-ifaces.conf`/HA interfaces, and VRF table IDs isolate overlapping session address spaces in the VPP plugin; see [docs/network.md](docs/network.md) (v0.15).
- Per-zone DoS thresholds, new-session/packet rate limits and source spoofing protection are enforced in the VPP plugin with per-zone drop counters and Prometheus metrics while established sessions remain unaffected; see [docs/dos.md](docs/dos.md) (v0.16).
- WireGuard interfaces/peers and IKEv2 remote-access clients provide per-client zone/policy access controls, split and full tunnel configurations, and immediate rejection of revoked credentials by removing peers/profiles, routes and tunnels; see [docs/wireguard.md](docs/wireguard.md) and [docs/ipsec.md](docs/ipsec.md) (v0.35).
- Stateful NAT64 with DNS64 prefix configuration and static BIB entries, NPTv6 prefix bindings, and deterministic CGNAT port-block allocation with exhaustion accounting are implemented and reconciled to the VPP NAT64/NPT66 plugins and the plugin CGNAT path; see [docs/nat64.md](docs/nat64.md) (v0.36).
- Synchronous Suricata inline IPS (`mode inline`) holds new flows matching `then inspect` policies in the VPP plugin and enforces per-flow verdicts before forwarding, with configurable timeout, verdict socket/command, `failure-policy pass|drop`, and metrics/status alongside the v0.22 reactive EVE blocking; see [docs/suricata.md](docs/suricata.md) (v0.37).
- `commit check detail` validates the candidate and reports policy change impact: added/removed/modified/reordered policies, decision changes for representative test flows, affected active sessions, and potential loss of management access from policy or management allowed-source changes; see [docs/cli.md](docs/cli.md) (v0.38).
- An embedded YANG model, partial NETCONF `edit-config` updates for zones/policies/interfaces/hostname with conflict rejection, a gNMI API, and individual REST/Terraform zone and policy resources are implemented with idempotent reapplication and CLI-consistent validation; see [docs/netconf.md](docs/netconf.md), [docs/gnmi.md](docs/gnmi.md) and [docs/rest-api.md](docs/rest-api.md) (v0.39).
- The Web UI provides structured candidate editors for policy order, address entries and NAT rules, shows candidate diff and v0.38 policy impact analysis before commit, and traces flows against committed/candidate decisions with matching sessions, session events, Suricata alerts and audit entries; see [docs/web-ui.md](docs/web-ui.md) (v0.40).
- Release candidate validation adds `scripts/release-validation.sh` and `scripts/operational-baseline.sh candidate`, publishes automated security/compatibility results, performance baseline, HA continuity matrix and operations/upgrade/recovery procedures in [docs/release-candidate.md](docs/release-candidate.md) (v0.41).
- Incremental VPP plugin `update` reloads preserve unaffected sessions, NAT mappings/port claims and unchanged rule/NAT counters; `VPPDataPlane.Apply`/`SyncPolicyRoutes` use incremental updates, and `show rules`/`show sessions`/`export sessions` snapshot per-shard state without holding all shard locks; see [docs/performance.md](docs/performance.md) (v0.42).
- Management authorization and rescue configuration add admin-only audited `request system configuration rescue save`, lock-respecting `rollback rescue` candidate staging and admin commit recovery, admin-only backup, and secret redaction across CLI/gNMI/NETCONF read output; see [docs/management.md](docs/management.md) and [docs/history-rbac.md](docs/history-rbac.md) (v0.43).
- IPS evaluator validation rejects missing/nonexistent/non-executable `verdict-command` at `commit check`/commit, verifies real command allow/drop and timeout/failure policy behavior through the verdict socket, and adds a live Suricata validation script plus separate new-flow vs packet/stream coverage documentation; see [docs/suricata.md](docs/suricata.md) (v0.44).
- Policy regression tests define named flows with expected permit/deny decisions via `set security regression-test`, evaluate them against the candidate in `commit check detail`, and report test name, expected/actual decision and matching rule on mismatch without changing candidate or running state; see [docs/cli.md](docs/cli.md) and [docs/operations.md](docs/operations.md) (v0.45).
- DHCP and IPv6 addressing provide DHCPv4 server/relay/client roles with lease allocation and renewal, DHCPv6-PD clients, and LAN router advertisements that reflect updated delegated prefixes; `show system dhcp` and `show system router-advertisement` expose runtime state; see [docs/dhcp.md](docs/dhcp.md) (v0.46).
- QoS and traffic control configure class-of-service classification, DSCP marking, token-bucket policing and per-class shaping; the QoS engine verifies per-class throughput, latency, drops and egress DSCP under congestion, and `show class-of-service` exposes configured classes and classifiers; see [docs/qos.md](docs/qos.md) (v0.47).
- PKI and certificate management validate CA chains, CRLs, expiry and revocation, emit expiration alerts, reload management TLS services and reconnect VPNs after renewal, and expose status via `show security pki`; see [docs/pki.md](docs/pki.md) (v0.48).
- DHCP/IPv6 live-network validation adds lease and delegated-prefix persistence across daemon restarts, a live namespace validation script for real DHCPv4 clients and IPv6 RA observation, and restart/restore tests; see [docs/dhcp.md](docs/dhcp.md) (v0.48.1).
- QoS enforcement in VPP renders class/classifier policy into the plugin, marks IPv4/IPv6 DSCP, enforces token-bucket rate/policing limits and reports per-class packets/bytes/drops via `show qos`; see [docs/qos.md](docs/qos.md) (v0.48.2).
- IPS inspection coverage adds reactive block timing and inline verdict latency metrics, extends the live Suricata script with replay timing/EVE timestamp and verdict-adapter checks, and documents new-flow vs packet/stream inspection coverage; see [docs/suricata.md](docs/suricata.md) (v0.48.3).
- Junos-style CLI consistency adds `rollback load N` alias, `commit confirmed` default 10 minutes, shared navigation/edit/round-trip/rollback tests, a CLI consistency validation script and documented arca-router behavior differences; see [docs/cli-consistency.md](docs/cli-consistency.md) (v0.48.4).
- End-to-end DHCP/IPv6 RA tests use arca-firewall itself as a UDP DHCPv4 responder with a separate client, relay forwarding, renewal, restart persistence and DHCPv6-PD/RA updates; see [docs/dhcp.md](docs/dhcp.md) (v0.48.5).
- Live QoS measurements and support boundaries document VPP vs Go marking/policing/queue shaping/L2 support, verify unmarked IPv4/IPv6 matched DSCP and unmatched preservation, and extend the live QoS script with optional iperf3/DSCP measurements; see [docs/qos.md](docs/qos.md) (v0.48.6).
- Automated release decisions add `make release-validation` aggregation of mandatory/optional checks with JSON, JUnit XML and Markdown readiness reports and a self-test that blocks on skipped/failed mandatory checks; see [docs/release-validation.md](docs/release-validation.md) (v0.48.7).
- VPP coverage and parallel performance baseline map routed/bridged IPv4/IPv6 ownership, locks, synchronous I/O and unsupported features, add a live baseline collection script and coverage tests, and document 0/1/2/4-worker measurement conditions; see [docs/vpp-coverage.md](docs/vpp-coverage.md) (v0.48.8).
- IPS verdict waits are isolated from forwarding workers with a bounded async verdict queue/cache and dedicated worker, generation-based stale-verdict invalidation, failure policy on delay/outage/saturation and tests for unrelated established traffic; see [docs/suricata.md](docs/suricata.md) (v0.48.9).
- Parallel session/NAT/QoS processing replaces global hash locking with 64 striped session hash locks and striped NAT port locks with rotating allocation hints, bypasses QoS classification/locking when disabled while preserving shared aggregate class rates, and tests concurrent config updates/statistics reads; see [docs/vpp-coverage.md](docs/vpp-coverage.md) (v0.48.10).
- First-packet buffering for IPS adds a bounded first-packet buffer model/tests (exactly-once allow, deny, saturation/timeout/config-change reclamation) and VPP buffer/reload hooks; see [docs/suricata.md](docs/suricata.md) (v0.48.11).
- Parallel IPS verdicts add multiple verdict workers, flow-indexed duplicate suppression and non-blocking submission with tests for concurrency, delayed verdicts and worker startup failure; see [docs/suricata.md](docs/suricata.md) (v0.48.12).
- Policy/NAT lookup and session expiry add a per-zone-pair rule candidate index and incremental bounded session cleanup with first-match/NAT equivalence regression tests; see [docs/performance.md](docs/performance.md) (v0.48.13).
- Parallel QoS separates lock-free classification from per-class rate-control locks, preserving aggregate class limits across workers and isolating unrelated classes with concurrency/source-hook tests; see [docs/qos.md](docs/qos.md) (v0.48.14).
- Data-plane monitoring distinguishes workers from session shards and exposes packets, lock waits and IPS verdict counters via `show datapath` and Prometheus; benchmark script rejects failed/missing traffic measurements; see [docs/vpp-coverage.md](docs/vpp-coverage.md) (v0.48.15).
- Read-only VPP binary API adapter adds stats/session comparison with CLI, reconnect-on-restart monitor, bulk-read/forwarding tests and a lab validation script; see [docs/vpp-binary-api.md](docs/vpp-binary-api.md) (v0.48.16).
- IPS first-packet buffering and forwarding resumption combine async verdict queue with bounded buffer, exactly-once allow resumption, deny drop, reclamation and stale verdict invalidation on reload; see [docs/suricata.md](docs/suricata.md) (v0.48.17).
- Live GoVPP integration adds read-only `arca_fw.api` definitions, handler skeleton and GoVPP-compatible RPC reader adapter with API/RPC/session tests; live VPP 26.10 GoVPP validation remains lab-gated; see [docs/vpp-binary-api.md](docs/vpp-binary-api.md) (v0.48.18).
- Data-plane counter accuracy separates per-node packet observations from shard lock acquisitions/contention in `show datapath`, Go parser and Prometheus, with reconciliation tests; see [docs/vpp-coverage.md](docs/vpp-coverage.md) (v0.48.19).
- IPS verdict processing indexes cached and in-flight requests with hash buckets, suppresses duplicate requests and applies failure policy directly on worker startup failure without synchronous I/O fallback; see [docs/suricata.md](docs/suricata.md) (v0.48.20).
- Modular VPP plugin adds module ownership headers for sessions/NAT/QoS/IPS/statistics/API, documents lock and buffer ownership and before/after comparison, and preserves the single translation unit; see [docs/vpp-modules.md](docs/vpp-modules.md) (v0.48.21).
- The [read-only VPP Binary API](docs/vpp-binary-api.md) added `arca_fw.api` generation and handler compilation to CMake and tested comparisons with mocks. Handler registration, session and QoS replies and live GoVPP connectivity remain scheduled for v0.48.25 (v0.48.22).
- [IPS first-packet buffering](docs/suricata.md) tested resumption in a Go model and added verdict checks and counters to routed and bridged VPP paths. Retaining live VPP buffers and resuming on the original worker remain scheduled for v0.48.25 (v0.48.23).
- Data-plane diagnostics add `show security flow drop-statistics`, bounded `security flow traceoptions` and per-worker packet counters in `show datapath`/Prometheus with diagnostics/trace-limit tests; see [docs/diagnostics.md](docs/diagnostics.md) (v0.48.24).
- VPP Binary API and IPS integration registers generated read-only handlers and adds bounded retained-packet slots with pending/denied distinction; both remain **Experimental** because live L3/L4 validation is `NOT_RUN` locally and lab-gated; see [docs/vpp-binary-api.md](docs/vpp-binary-api.md) and [docs/suricata.md](docs/suricata.md) (v0.48.25).
- Implementation and validation review records the feature trace, evidence levels, integration gaps, remaining work and support status in [docs/feature-review.md](docs/feature-review.md); v0.48.25 Binary API, IPS and diagnostics remain **Experimental** with L3/L4 `NOT_RUN` locally (v0.48.26).
- English and Japanese documentation index ([docs/README.md](docs/README.md)), feature support matrix ([docs/feature-matrix.md](docs/feature-matrix.md)), CLI comparison ([docs/cli-comparison.md](docs/cli-comparison.md)) and validated deployment examples ([docs/deployment-examples.md](docs/deployment-examples.md)) organize all guides by purpose, separate current candidate evidence from historical lab measurements and label features missing required live traffic tests as `Experimental` (v0.49.1).
- Automated builds and distribution add Debian 12/13 CI build/install and live VPP API smoke workflows, CycloneDX SBOM/license review scripts and GitHub Release artifact checksums/signing; local GitHub Actions and keyless signing execution remain `NOT_RUN`; see [docs/release-automation.md](docs/release-automation.md) and [docs/license-review.md](docs/license-review.md) (v0.49.0).
- Multi-WAN links with health probes and policy-based routing reroute new flows according to link health and ordered policies, update the main default route, retain per-WAN table routes for pinned sessions, and document established-session, return-path and SNAT behavior; see [docs/routing.md](docs/routing.md) (v0.34).
- A transparent bridge firewall places zone-assigned VPP interfaces in L2 bridge domains without changing host addresses or gateways, enforces zone policies and stateful sessions on bridged IPv4/IPv6 traffic, keeps VLAN subinterfaces isolated per bridge domain, and passes ARP plus IPv6 ND/ICMPv6 errors; see [docs/network.md](docs/network.md) (v0.33).
- A read-only SNMPv3/USM agent exposes identity, HA, session, drop, NAT and configuration counters matching CLI/Prometheus data; scoped, size-limited PCAP capture and sanitized support bundles (excluding secrets and captures by default) are available; see [docs/telemetry.md](docs/telemetry.md) (v0.32).
- IPFIX flow export and Syslog session logging, per-session packet/byte counters, top talkers, session/policy filters, packet tracing, structured JSON/XML output and `no-more` support are implemented; see [docs/telemetry.md](docs/telemetry.md) (v0.17).
- HA supports redundant witnesses with majority quorum, maintenance mode (file or environment) that drains active nodes and blocks promotion, and a documented one-node-at-a-time rolling-upgrade procedure; losing one witness keeps forwarding while quorum remains, and partition tests verify the two nodes are never active simultaneously; see [docs/ha.md](docs/ha.md) (v0.30).
- HA sync is incremental with periodic/failure full resync, virtual MAC support is available for active/standby data interfaces, and path monitoring can demote an active node on upstream reachability failure; see [docs/ha.md](docs/ha.md) (v0.18).
- External authentication maps RADIUS, TACACS+ and OIDC users/groups to RBAC roles; scoped API bearer tokens (role + read/configure/commit/restore scopes, expiry, revocation) and mTLS client certificates (CA + CRL revocation) are enforced by the REST/Web/gRPC APIs; see [docs/history-rbac.md](docs/history-rbac.md) (v0.31).
- Configuration revision history, audit logging with secret redaction, RBAC across CLI/NETCONF/gRPC, and a gRPC management API are implemented; see [docs/history-rbac.md](docs/history-rbac.md) (v0.19).
- Named SNAT address pools, twice NAT and hairpin NAT are implemented with bidirectional session translation and pool-exhaustion failure accounting while preserving existing flows; see [docs/nat.md](docs/nat.md) (v0.20).
- Separate `security ike` (`proposal`, `policy`, `gateway`) and `security ipsec` (`proposal`, `policy`, `vpn`) hierarchies allow proposal/policy reuse across sites, bind VPNs to interfaces-managed tunnels such as `st0.0`, and keep protected traffic on the tunnel route with no cleartext WAN fallback; see [docs/ipsec.md](docs/ipsec.md) (v0.28.1).
- IPsec NAT-T and ESP over UDP, certificate (RSA signature) authentication, IPv6 endpoints/selectors, and multiple traffic-selector pairs are implemented; tunnel failure keeps protected traffic on the tunnel drop route; see [docs/ipsec.md](docs/ipsec.md) (v0.21).
- Suricata inline IPS mode blocks the triggering 5-tuple flow with fail-open/fail-closed inspection failure handling and notification; threat intelligence feeds install IPv4/IPv6/CIDR source blocks and retain the last good feed on update failure; see [docs/suricata.md](docs/suricata.md) and [docs/threat-feeds.md](docs/threat-feeds.md) (v0.22).
- The authenticated HTTPS Web UI provides dashboard, session tracing to policy/NAT, zone matrix, network/system/audit views and candidate editing with Compare, Commit Check, Commit Confirmed and Commit under RBAC/CSRF enforcement and shared locking; see [docs/web-ui.md](docs/web-ui.md) (v0.23).
- The authenticated HTTPS REST API provides idempotent full-configuration apply and validation with invalid-update safety, plus Terraform provider and Ansible modules; see [docs/rest-api.md](docs/rest-api.md) (v0.24).
- Routing syntax shared with arca-router (`routing-options`, `protocols`, `policy-options`, `routing-instances`) supports static routes with ECMP, BGP groups/neighbors/networks, OSPF interfaces, BFD profiles, prefix lists, policy statements and VRFs; static and dynamic routes install next-hop IPs, output interfaces, ECMP paths and VRF table IDs in the VPP FIB, and `show route`/`show bgp summary` expose the results; see [docs/routing.md](docs/routing.md) (v0.28).
- FRR integration generates BGP/OSPF/BFD configuration, reloads FRR on change, reads learned routes via vtysh, synchronizes them into the VPP FIB with zone mapping so route changes/convergence apply the correct zone policy; see [docs/routing.md](docs/routing.md) (v0.25).
- Operational baseline procedures/results for short load, recovery, upgrade and downgrade on Debian 12/13 amd64 are published with a reproducible baseline script, and README/feature-guide limitations are reconciled; see [docs/operations.md](docs/operations.md) (v0.26).
- NAT rule sets (`security nat source|destination|static rule-set`) preserve translation order, reusable `security screen ids-option` profiles can be shared across zones, and zone `host-inbound-traffic` permissions intersect with `to-zone local` policies for traffic to the firewall; see [docs/nat.md](docs/nat.md), [docs/dos.md](docs/dos.md) and [docs/management.md](docs/management.md) (v0.27.1).
- Integrated interface management aligns `interfaces … unit … family …` with arca-router, adds IPv4/IPv6 addresses, MTU, VLAN IDs, aggregated links (`ae`) and IPIP tunnels (`st`), provisions VPP interfaces and automatically restores interfaces and zone/VRF bindings after a VPP restart; see [docs/network.md](docs/network.md) (v0.27).
- A shared configuration hierarchy schema now drives `edit`/`up`/`top`, relative `set`/`delete`, scoped `show`, completion, `?`, unambiguous abbreviations and rendering across all configuration hierarchies; legacy shorthand remains available as compatibility aliases; see [docs/cli.md](docs/cli.md) (v0.26.1).
- The VPP plugin splits sessions, NAT port state, rule/NAT counters and zone/screen protection into 64 lock-protected shards, preserving bidirectional session ownership via a generation-checked global session index and unique SNAT ports via a global NAT-port ownership hash; configuration reloads/CLI acquire all shard locks in order and `show rules` aggregates shard counters; see [docs/performance.md](docs/performance.md) (v0.29).
- The VPP plugin supports multiple VPP workers with thread-safe shared state; lab throughput, connection rate, session and p99 latency measurements by worker count are published in [docs/performance.md](docs/performance.md) (v0.12). HA synchronizes sessions incrementally with periodic and failure-triggered full resync (v0.18).

## Proposed milestones from v0.49.2

v0.49.1 status: English and Japanese guides are organized by purpose in [docs/README.md](docs/README.md), with the feature support matrix ([docs/feature-matrix.md](docs/feature-matrix.md)), CLI comparison ([docs/cli-comparison.md](docs/cli-comparison.md)) and validated deployment examples ([docs/deployment-examples.md](docs/deployment-examples.md)). Debian 12 / VPP 26.10 API integration compared 0, 1, 64, 65 and 1,000 imported sessions with the CLI (L3); see [procedure and limitations](docs/vpp-binary-api.md). CI workflows for Debian 12/13, SBOM, license review and release checksums/signing are implemented; actual GitHub Actions execution and keyless signing remain `NOT_RUN` locally. IPS first-packet delivery (L4) and Debian 12/13 CI/lab execution remain open until the lab/CI run passes.

Pause new features after v0.48.24. Address implementation and validation gaps in v0.48.25–26 and prioritize release preparation and quality assurance in v0.49.x. Split VPP plugin implementations incrementally, checking forwarding performance and behavioral equivalence at each step.

Versions indicate the proposed order of work. Release dates remain open. We aim to align configuration history, monitoring and API workflows with arca-router.

| Stage | Scope | Exit criteria |
| --- | --- | --- |
| v0.49.2 | Debian 12/13, VPP integration tests and remaining VPP data-plane work | Exercise HA, VPN, route failover, DHCP, QoS, IPS, Web UI, Terraform and Ansible on both platforms. Complete the remaining VPP items below (IPS C-side packet reinjection, Binary API control-plane migration from `vppctl`, and double-buffered config reload). Include environments, procedures and outcomes in the v0.48.7 reports. Require live traffic tests for supported features at release time. |
| v0.49.3 | VPP, IPS and HA improvements (candidate) | Integrate the Binary API, configuration updates, first-packet delivery and HA delta sync developed during v0.49.2. Pass required candidate tests on both systems and report TRex losses and remaining coverage gaps. |
| v0.49.4 | Management interface consistency (candidate) | [Debian 12/13 evidence](docs/management-consistency.md): verified common CLI, Web UI, NETCONF, REST, gRPC and gNMI settings, RBAC, shared locks, pending conflicts, idempotent IaC and restored rule order and references. UDP per OS: 8 sent, 6 received, 2 denied. IaC during HA takeover remains untested. |
| v0.49.5 | Device capabilities and dependency diagnostics (candidate) | [Debian 12/13 results](docs/capabilities.md): all nine `show system capabilities` rows matched the Web UI. `commit check` and `commit` identified settings and missing NAT64 plugin, FRR and IPS evaluator. Healthy live FRR remains untested. |
| v0.49.6 | Configuration drift detection (candidate) | [Debian 12/13 evidence](docs/configuration-drift.md): `show system configuration-drift` detected equal-count VPP, FRR and nftables changes. Verified `request system reconcile` review, authorization, read-back and audit. HA takeover remains untested. |
| v0.49.7 | Validation profiles | Before tagging, remove the interim `release_ready=true` in `release.yml` and restore the default of `false`. Define mandatory checks for `development`, `ci` and `release`. Test that missing, skipped or failed mandatory checks, including live traffic, block publication. |
| v0.49.8 | Data plane consistency and resource alarms | Check configuration generations, session indexes, NAT port ownership, IPS queues and HA synchronization with `show security dataplane consistency`. Verify warning, critical and recovery states for session, NAT, buffer and queue utilization with `show system alarms`. |
| v0.50.0 | Release candidate feature freeze and final validation | Run the `release` profile on candidate packages and measure performance and recovery times under v0.41 test conditions. Publish results alongside HA, security and compatibility findings. Verify upgrades from v0.48.0, downgrades and backup restoration. |
| v1.0.0 | Stable release | Meet the release criteria below and publish tested packages with supported scope, known limitations and compatibility policies. |

### Validation evidence and release decisions

Record the tested version, environment, evidence level, result and limitations in the v0.49.1 feature matrix and validation reports. Use L0 for source inspection, L1 for unit tests, L2 for models and mocks, L3 for live process integration, L4 for live VPP traffic, L5 for physical NICs and L6 for sustained load. Require L3 evidence for GoVPP connectivity and L4 for IPS first-packet delivery.

- `development`: Require Go tests and `go vet`. Lab checks are optional; record why any were omitted.
- `ci`: Also require race detection, VPP plugin builds, DEB creation and installation.
- `release`: v0.49.3–v0.49.6 require all mandatory development checks and all CI jobs to pass on the same commit. Label features awaiting validation Experimental. From v0.49.7 also require live VPP traffic, HA, performance measurements and live tests for supported features including IPS, DHCP and QoS on Debian 12 and 13.

### Acceptance criteria for v0.48.25–26

- **Binary API (L3):** Register read-only handlers in VPP 26.10. Connect through the live API socket with generated GoVPP bindings. Generate known traffic and compare statistics, session contents and QoS replies with CLI output. Verify reconnection after a VPP restart.
- **IPS (L4):** Distinguish pending from denied verdicts and bound VPP buffer retention by size and time. On routed and bridged IPv4 and IPv6 paths, verify that the original worker forwards a single UDP datagram and an initial TCP SYN exactly once without retransmission when allowed and never when denied. Verify reclamation and stale verdict handling on saturation, timeout and configuration changes.
- **Review:** Check for stubs, unregistered or unused handlers, code excluded from builds, settings with no runtime effect, tests relying on models or mocks, and discrepancies between APIs, documentation and implementation. Record reasons for unexecuted tests and require live evidence for claims of verified forwarding.

### VPP validation environment for v0.49.x

- **v0.49.0:** Generate the Binary API and Go bindings in CI, load the built plugin into VPP and verify API registration and a live statistics read. Mock tests and socket presence alone cannot satisfy this check.
- **v0.49.1:** Separate current behavior from historical measurements in the feature matrix. Exclude features missing required live traffic tests from stable support and label them `Experimental` if shipped.
- **v0.49.2:** Provide a reproducible Debian 12/13 lab with a client, HA pair, witness, upstream router and server. Publish configurations and instructions for setup, testing and teardown. Repeat the v0.48.24 diagnostics and v0.48.25 live API and traffic tests with candidate packages.

### v0.49.2 VPP development and v0.49.3 candidate

The following evidence covers development builds. v0.49.3 uses the interim release criteria above.

Experimental: production conntrack statistics, sessions, QoS display, HA leases, dynamic source blocklist replacement and HA session delta application use [GoVPP](docs/vpp-binary-api.md). Read recovery and repeated writes (L3), routed IPv4/IPv6 UDP blocking, unblocking, lease expiry, delivery changes after session upserts and deletions, and CLI comparison (L4) passed on Debian 12 with 0/1/2/4 workers and Debian 13 with 0/1/2 workers. HA pair failover, impact under load and other traffic configurations remain open.

Already completed in v0.49.1 (`vpp-plugin/arca_fw.c`, `arca_fw_api_handlers.c`, `arca_fw_snapshot.h`): stack-allocated `nexts_buf[VLIB_FRAME_SIZE]` in all 6 packet nodes, cache-line-aligned `arca_shard_t` and per-worker `arca_worker_stats_t`, `clib_spinlock_trylock` uncontended fast path in `fw_shard_lock_timed`, lock-free `clib_bihash` reads in `hash_lookup` with `fw_owner_shard_hint4`/`6`, 2-ahead buffer prefetching, `n_blocks_active`/`n_flow_blocks_active` empty bypass, non-NAT `fw_session_add_keys`/`del_keys` deduplication, dedicated `clib_rwlock_t block_lock` replacing `lock_all_shards` for dynamic blocks, per-worker event rings (`arca_worker_events_t`), cursor-based `arca_fw_api_snapshot_qos`, non-blocking `pthread_mutex_trylock` in `inline_verdict_async`, and `vlib_buffer_contents` outside `ips_buffer_lock`.

Routed IPv4/IPv6 TCP after HA delta application passed initial SYN, bidirectional data, FIN and RST initiated by either side and session removal on Debian 12 and 13 (four workers each). CLI-configured IPv4 DNAT and SNAT passed rule selection, graceful TCP teardown and UDP round trips on both systems (L4). Untagged bridging and isolation across VLANs 100 and 200 passed IPv4/IPv6 UDP and TCP checks at L4 on Debian 12 (0/1/2/4 workers) and 13 (0/1/2 workers). [IPS first-packet delivery with a test adapter](docs/suricata.md) passed after atomic handoff on both systems with four workers.

IPS deadline checks passed on both paths in all seven configurations (L4, IPv4 UDP, test adapter). A late allow after queueing or a partial reply no longer suppresses a fresh check. The `pass` and `drop` policies passed 364 timeout, disconnect and explicit denial checks at L4. A real Suricata outage remains untested.

Reloaded CLI configuration, the daemon verdict socket, a test `verdict-command`, VPP delivery and operational counters passed 252 attempts across the same seven configurations (L4). Suricata 7.0.10 offline PCAP analysis and EVE outage, retry and recovery passed 84 UDP probes. Live capture, reactive flow blocking and expiry passed 112 IPv4/IPv6 UDP probes. Sensor process failure detection remains untested.

Source retries passed L2. API 2.4.0 atomic flow replacement passed 1,024 entries over the live socket (L3) and 140 UDP probes covering rejection, retention and retry across seven Debian 12/13 configurations (L4). Legacy CLI updates remain non-atomic.

[Reload and HA measurements](docs/vpp-binary-api.md): reload and lease updates no longer lock all shards. Session scans still hold a VPP barrier. Four-worker commit time fell on both systems; Debian 13 UDP p99 increased. Manual switchover and failback passed on a VPP pair within each VM (L4). Witness election, failover during TCP teardown and matched v0.48.10 comparison: NOT_RUN.

The occupancy bitmap reduced update time with one SNAT flow in all seven configurations (L4). Zero loss across 13,008 packets before and after. Debian 12 with four workers saw UDP p99 rise from 11.160 to 11.345 ms. Selective pruning from 8,192 sessions was a functional check only.

The Go IPS queue now counts in-flight requests toward capacity and duplicate suppression. Saturation, duplicate submissions and reload generation isolation passed 100 runs with the race detector (L2). VPP removed verdict mutexes. Sending 65 requests to one socket worker held 64, rejected one overflow and left none pending after reload (L4).

Rule and NAT indexes reduced commit time with 8,192 resident sessions in all seven configurations (L4). UDP p99 on a separate SNAT flow fell from 22.98–29.74 ms to 10.66–11.99 ms. Zero loss across 59,589 packets before and after. A separate L4 run delivered all 465,475 packets across 8,192 active flows and one SNAT flow during 420 commits. Sustained load: NOT_RUN.

Incremental reloads use a reverse index for immediate pruning, migrate only affected counters and enable missing features. Median mean commit times fell with 0/1/2/4 workers on both systems, with zero loss across 1,063,148 packets before and after (L4). UDP p99 rose in five configurations. Candidate checks still hold the barrier and the 5 ms target remains unmet.

[Latency analysis](docs/vpp-binary-api.md): removed the implicit `show rules` barrier. Median update barrier hold was about 1.1 ms with four workers. Across eight normal-build configurations UDP p99 was 8.54–12.91 ms with default AF_PACKET V3 and 0.84–3.58 ms with lab V2 (L4). Default p99 still exceeds 5 ms and four-worker commits exceed 25 ms. Production settings remain unchanged.

Follow-up (Experimental): compact state JSON reduced median trial mean commit time to 21.859–24.071 ms with four workers (4/4 within 25 ms). V2 is selectable. Default V3 still misses the latency target. Single-witness UDP SNAT takeover passed between two instances on one VM. Separate host failure remains untested.

In supplemental same-VM measurements at 32k and 64k pps V2 median UDP p99 stayed within 5 ms; some mean commits exceeded 25 ms. [Cross-VM takeover](docs/ha.md) passed both directions with manager failure and local virtual endpoints. VM shutdown and shared L2 convergence remain untested.

The v0.49.3 candidate now creates new AF_PACKET ports with V2 by default. Existing ports retain their mode until recreated. Set `ARCA_VPP_AF_PACKET=default` for VPP's own default (V3 on 26.10).

[Separate-VM TRex STL](docs/vpp-binary-api.md) at 128k / 256k pps with and without commits: Debian 12 V2 delivered all packets in 12/12 trials, V3 lost packets in 12/12. V2 high-load commits exceeded 25 ms. With a third VM hosting a single witness and endpoints, both takeover directions preserved TCP and UDP sockets. Switch convergence, VM power loss and physical NICs remain untested.

Complete the following three remaining VPP items in v0.49.2 alongside the Debian 12/13 lab runs:

1. **IPS retained-packet C-side reinjection and lock-free handoff (`vpp-plugin/arca_fw.c`):** Implement actual VPP buffer reinjection of held first packets (`arca_ips_held_t` -> `vlib_buffer_alloc` / payload restore -> `vlib_put_frame_to_node` or `vlib_frame_queue` handoff back to the original worker `h->worker`), and replace shared `ips_buffer_lock` / `verdict_mu` contention with per-worker lock-free rings or per-worker buffer slots where needed. **Exit criteria (L4):** `scripts/vpp-ips-live-validation.sh` passes on Debian 12/13 with VPP 26.10 for routed and bridged IPv4/IPv6 single UDP datagrams and initial TCP SYN (forwarded once without retransmission on allow, never on deny; bounded reclamation and stale-verdict rejection on saturation, timeout and reload).
2. **Control-plane migration from `vppctl` to Binary API (`internal/dataplane/vpp.go`, `vpp-plugin/arca_fw.api`, `vpp-plugin/arca_fw_api_handlers.c`):** Promote read-only `arca_fw.api` (GoVPP) reads to the primary runtime path in `VPPDataPlane` for stats, sessions and QoS with automatic VPP-restart reconnection, then add Binary API RPCs for high-frequency control operations (HA lease updates, incremental session sync, dynamic source/flow block updates) to eliminate `exec.Command("vppctl", ...)` fork/exec overhead and VPP main-thread CLI contention. **Exit criteria (L3):** Live GoVPP reads match CLI snapshots under traffic and recover after VPP restart; high-frequency HA/block updates succeed over the Binary API on Debian 12/13 without CLI regressions.
3. **Low-disruption configuration reload (`vpp-plugin/arca_fw.c`):** Replace `lock_all_shards()` during `update` reloads (which currently stalls all 64 shards while rewriting rule/NAT/PBR/CGNAT arrays) with an immutable double-buffered configuration snapshot switched by generation pointer (or minimal `vlib_worker_thread_barrier_sync` pointer swap). **Exit criteria (L4):** Compare 0/1/2/4 VPP workers on Debian 12/13 during concurrent `commit` reloads against the v0.48.10 baseline, recording packet loss and p99 latency while verifying preservation of unaffected sessions, NAT port ownership and unchanged rule/NAT counters.

### VPP and multi-worker acceptance criteria

Use v0.48.10 as the baseline and repeat measurements under the same conditions after each change. Use the results to prioritize optimizations.

- Use native VPP features or `arca_fw` for per-packet decisions, rewrites and traffic control. Document which paths enforce queue-based shaping and bridged QoS. Require forwarding evidence beyond Go simulations. Keep configuration, routing control, DHCP lease management and external service integration separate from forwarding.
- Compare 0 (main thread only), 1, 2 and 4 workers on the same hardware with a consistent RX queue placement policy. Record per-worker packet counts, lock wait times, throughput, new connections per second, loss and p99 latency. Measure the effects of commits, session listings, HA synchronization and delayed IPS verdicts separately.
- Send opposite directions of a flow to different workers. Verify unique sessions and NAT port allocations and ensure aggregate rate limits do not multiply with worker count. Never resume forwarding on stale verdicts after configuration changes or timeout. Repeat in v0.49.2 and identify unmeasured configurations.

### CLI alignment tests with arca-router

Share examples with the [arca-router v1.8–v1.12 plan](https://github.com/akam1o/arca-router/blob/main/ROADMAP.md) and verify the expected configuration and behavior on both products.

- **v0.26.1:** Test separate `[edit …]` prompt lines, `up` for named levels, Tab, `?`, abbreviations, `run show`, pipes and `load` / `save`. Keep `rollback N` candidate-only. Its equivalent on arca-router v1.7 is `rollback load N`; there, `rollback N` for N > 0 applies immediately.
- **v0.27–v0.28:** Share examples for `interfaces … unit … family …`, static routes, BGP, OSPF, VRFs and routing policies. Compare filters and output fields for `show interfaces terse`, `show route` and `show bgp summary`.
- **From v0.29:** Evaluate a shared Go module for parsing, completion, hierarchy navigation and configuration rendering. Keep SRX-specific security hierarchies, persistence, commits and data plane application in the product.

### CLI acceptance criteria for new features from v0.29

- Define SRX-style hierarchies in the shared schema. Align keyword order and hierarchy with arca-router for shared features and document behavioral differences in English and Japanese examples.
- Verify that full commands at the root and relative commands after `edit` produce the same candidate. Retain legacy shorthand as compatibility aliases.
- Reload `show configuration | display set` output into an empty candidate and verify configuration values, rule order and activation state. Include shared locks, `commit check`, `commit confirmed` and `rollback` in regression tests.

### Proposed benchmark targets

Use separate short tests to target 10 Gbps forwarding, 100,000 new connections/s, 1 million concurrent sessions, 500,000 NAT sessions, 10,000 policies, 100,000 address objects and at most one second of traffic interruption during HA failover. These are proposed targets, not measurements or simultaneous guarantees. Record CPU, NIC, worker count, packet sizes and mix, and enabled features with each result.

### v0.13.1 CLI acceptance tests (verified in v0.13.1)

1. Make `up` leave one logical level including its name. Verify that it returns from `security-zone trust` to `security zones` and from `policy allow-web` to its zone pair. Display `[edit …]` on the line above the prompt.
2. In configuration mode, scope `show` to the current subtree. Reapplying the relative commands from `show | display set` at the same level produces no diff.
3. Apply `load set` and `load set terminal` commands to the existing candidate. Leave it unchanged on input errors. Replace the entire candidate with `load override`.
4. Use `interfaces` as the canonical zone keyword and verify that the legacy `interface` alias produces the same result. Accept only unambiguous abbreviations.
5. Exit configuration mode on `commit and-quit` only after success. Chain `match`, `except` and `count` and verify the filtered count.

### Follow-up CLI features and checks

- **v0.14 (verified in v0.14.0):** Define named addresses, `dns-name` entries and `address-set` groups under `security address-book global` and reference them directly by name in policies. Verify matches for `any`, lists such as `[ office-a office-b ]` and built-in applications such as `arca-https`. Set `description`, `scheduler-name`, `then log session-init` and `then log session-close` independently and verify schedules and log output.
- **v0.17 (verified in v0.17.0):** Check `show security policies` details, hit counts and zone filters against actual data. Verify `show security flow session` summaries and prefix, port and protocol filters. Support `display json`, `display xml` and `no-more`.
- **v0.19 (verified in v0.19.0):** Track revisions with `commit comment` and `show system commit`. Discard pending edits with `rollback 0` and verify restoration and comparison of the previous revision with `rollback 1` and `show | compare rollback 1`. Test configuration import and export with `load merge terminal` and `save`.

### v0.13 CLI acceptance tests (verified in v0.13.0)

1. Verify context-aware Tab completion and `?` under `security zones`, `security policies`, `security address-book` and `applications`. Recall and edit commands from history.
2. Navigate with `edit`, `up` and `top`. Change `match` and `then` independently with `set` and `delete`. Inspect active policies with `run show security policies` and pending changes with `show | compare`.
3. Edit policies with `insert`, `activate`, `deactivate` and `rename`. Run `commit check` and `commit`, then verify that decisions reflect rule order and activation state.
4. Import `show configuration | display set` output into an empty candidate with `load set`. Verify the distinction between `load merge` and `load override` and reproduce the same policies using legacy syntax.

## Proposed v1.0 release criteria

Define the supported scope of the stable release. Individual features above may ship later, provided the supported scope meets these criteria:

- Require `PASS` for every mandatory test. Distinguish `FAIL`, `ERROR`, `SKIP`, `NOT_RUN` and `UNSUPPORTED`. A missing result or any outcome other than `PASS` on a mandatory check blocks release.
- Verify VPP plugin builds and startup and clean DEB installation on Debian 12/13 amd64. Use live traffic to verify IPv4/IPv6 forwarding, NAT translation and exhaustion, and continuity of unaffected sessions during policy changes.
- Verify RBAC on each management interface, `commit confirmed` timeout and management access recovery using `rollback rescue`.
- Publish `LICENSE`, `SECURITY.md`, English and Japanese installation and operations guides, release notes, signed artifacts and verification instructions.

- Pass acceptance tests covering denied traffic, prevention of cleartext VPN leaks, automatic configuration recovery and HA failover.
- Set performance and recovery thresholds in advance for each hardware and workload profile. Publish reproducible procedures and measurements.
- Publish compatibility policies for the CLI, configuration and APIs. Document and verify upgrades, downgrades and backup restoration on supported platforms.

## Proposed work after the v1.0 release

**Run the 168-hour (seven-day) sustained load test after v1.0 ships. It is not a v1.0 release requirement.** Track memory usage, session and NAT resource reclamation, packet loss, latency and HA synchronization over time. Publish test conditions and results.

| Stage | Proposed scope |
| --- | --- |
| v1.1 | Virtual firewalls (logical systems) with per-tenant configuration, session, permission and resource isolation |
| v1.2 | Layer 7 application identification and policy integration |
| v1.3 | arca-dns integration, DNS proxy, DNS security and URL filtering |
| v1.4 | Kubernetes and OpenStack integration, dynamic address groups based on labels or tags and policies referencing arca-lb VIPs |
| v1.5 | Integration with the proposed arca-manager, shared objects, staged configuration rollout and zero-touch provisioning with device authentication and automatic recovery |
| v1.6 | EVPN/VXLAN security gateway with VNI-to-VRF and zone mappings and inter-tenant traffic inspection |
| v1.7 | Remote access VPN enhancements: IPv6 for WireGuard, dynamic IKEv2 clients and roaming |
| v1.8 | Multi-WAN and SD-WAN: use Junos RPM-style probes to measure latency, jitter and loss per VRF for path selection and session handling during failover |
| v1.9 | arca-lake integration for long-term retention and policy-based searches across session, NAT, threat and audit logs |
| v1.10 | Identity-based traffic policies: map VPN and directory users and groups to traffic sources and remove expired mappings |
| v1.11 | Policy lifecycle management: persistent UUIDs, authors, last hits, review deadlines and automatic expiration of temporary permits |
| v1.12 | Configuration groups and external archives: `apply-groups` inheritance, `display inheritance`, automatic backups on commit and failure notifications |
| TBD | Per-administrator candidates with `configure private`, conflict detection and declarative commit policies to protect management access |
| TBD | External notifications for failures, recovery, certificate expiration and configuration changes via webhooks, SMTP or Alertmanager, with duplicate suppression |
| TBD | Extend the VPP Binary API to configuration updates and HA synchronization, inspect packet content and streams inline, and add queue-based shaping and priority scheduling |
| v2.0 | Integrate application control, threat prevention and analytics in a next-generation firewall (NGFW) with arca-router FlowSpec integration |

## Original milestones and acceptance criteria through v0.10

The following sections describe the original targets. See the feature guides and [stability tests](docs/stability.md) for recorded results.

| Stage | Scope | Exit criteria |
| --- | --- | --- |
| Feasibility study | Session tracking and policy updates in VPP | Reproduce the two-zone tests and record the data plane decision and limitations. |
| v0.1 | Stateful IPv4 filtering, `arcafwctl`, automatic configuration recovery | Pass the traffic and recovery tests below. |
| v0.2 | Address books, application sets, policy diagnostics | Identify the winning rule and decision reason when rules overlap. Reject undefined references before applying changes. |
| v0.3 | IPv4 SNAT, DNAT and static NAT | Show original and translated addresses and ports in one session. Preserve existing flows and log new translation failures when ports run out. |
| v0.4 | IPv6, ICMPv6 and dual stack | Pass the v0.1 traffic tests over IPv6 and verify neighbor discovery and path MTU discovery. |
| v0.5 | Session start and close logs, Prometheus, configuration backup and restore | Monitor permit, deny and session counts. Restore the configuration on a second host and pass the same traffic tests. |
| v0.6 | Stability testing for standalone deployments | Test installation, upgrades, downgrade, failure recovery and sustained load on each supported platform. Publish results, known limits and compatibility policies for CLI and configuration. |
| v0.7 | Active/standby HA and session sync | Preserve synchronized TCP connections and NAT mappings across failover and prevent split-brain forwarding. |
| v0.8 | Site-to-site IPsec VPN (IKEv2) | Preserve connections during rekeying and prevent cleartext transmission of protected traffic when the tunnel goes down. |
| v0.9 | NETCONF | Share configuration locks with the CLI and automatically roll back unconfirmed changes on timeout. |
| v0.10 | Suricata IDS/IPS integration | Verify IDS detection, IPS blocking and forwarding behavior when inspection stops. |

## Feasibility study: evaluating VPP

Place one host in `trust` and one in `untrust`. Route both directions through the firewall. Use static routes with NAT disabled to isolate policy decisions and session tracking.

1. Check whether existing VPP features distinguish replies to permitted connections from new connections in the reverse direction. Repeat with multiple workers.
2. Delete a permit rule under load. Record session invalidation, rejection of new connections and packet handling during the update. Restart the data plane and verify that forwarding stays disabled until policy is restored.
3. Record CPU, NIC, worker count, packet size and rule count. Measure throughput, new connections per second, concurrent sessions and p99 latency.

VPP is the first candidate. If its existing features fall short of the v0.1 criteria, compare a VPP plugin with Linux nftables and conntrack using the same tests. Document the decision and remaining limitations before implementation.

## v0.1 acceptance tests

`arca-firewalld` persists configuration. `arcafwctl` supports interactive and single-command use. Separate rules govern transit traffic and management access to the firewall itself.

### Traffic and sessions

- Assign interfaces to zones. Evaluate each source and destination zone pair in first-match order. Deny unmatched traffic and forwarding from unassigned interfaces.
- Permit only TCP/443 from `trust` to `untrust`. Verify at both endpoints that connections and replies pass while new reverse connections and TCP/80 are blocked.
- Test UDP and ICMP Echo with separate rules. Allow matching replies while the session is active and reject late replies after expiry.
- Commit the removal of a permit rule and verify that affected sessions expire. When the session table fills, reject and count new flows that cannot be tracked.
- Check rule hit counts with `arcafwctl show security policies`. Inspect endpoints, protocol, matching rule and expiry with `arcafwctl show security flow session`.

### Configuration changes and recovery

1. Edit the candidate in `configure`. Inspect `show | compare` and run `commit check`. Forwarding must remain unchanged.
2. Apply a change that blocks management access with `commit confirmed 5`. Without a confirming `commit` within five minutes, verify automatic restoration of the last confirmed configuration and reconnect.
3. Repeat with a CLI disconnect and with a daemon restart during the confirmation window. Verify rollback by the original deadline. If the daemon starts after expiry, recover from the confirmed configuration.
4. Confirm a change before the deadline and verify persistence across restarts. Simulate a partial apply failure and verify restoration of the previous configuration. If restoration fails, stop forwarding and log the failure.

## Acceptance tests for v0.7 through v0.10

| Feature | Scope | Exit criteria |
| --- | --- | --- |
| Active/standby HA and session sync | Replicate confirmed configuration, sessions and NAT mappings to the standby. | Stop the active node, verify that synchronized TCP connections retain their NAT mappings and measure the interruption. Disconnect the sync link and verify that both nodes never forward simultaneously. |
| Site-to-site IPsec VPN (IKEv2) | Assign route-based tunnels to zones and apply policy to decrypted traffic. | Keep permitted TCP connections alive during rekeying. Verify that protected traffic cannot leave in cleartext when the tunnel goes down. |
| NETCONF | Share the candidate configuration with the CLI and support locking, validation, `confirmed-commit` and rollback. | Verify that a NETCONF lock prevents conflicting CLI edits. Let an unconfirmed change expire and verify that both interfaces show the same restored configuration. |
| Suricata IDS/IPS integration | Correlate IDS alerts with sessions and matching rules before adding inline IPS blocking. | Log the same test traffic in both modes, allowing it in IDS mode and blocking it in IPS mode. Stop the inspection process and verify that the firewall follows the configured failure policy and raises an alert. |
