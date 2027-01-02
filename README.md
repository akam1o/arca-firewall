# arca-firewall

[English](README.md) | [日本語](README.ja.md)

**arca-firewall** is a VPP-based dual-stack IPv4/IPv6 zone stateful firewall
with IPv4 SNAT, DNAT and static NAT for Linux. `arca-firewalld` manages persistent configuration,
candidate/commit workflow and automatic rollback, while `arcafwctl` provides
interactive and single-command CLI.

The transit data plane is the `arca_fw_plugin` VPP plugin (VPP 26.10). The
management interface remains on Linux and its `to-zone local` policies are
enforced by the Linux nftables management plane. See [docs/README.md](docs/README.md) for the purpose-organized documentation
index (installation, configuration, operations/recovery, automation and
reference), [docs/feature-matrix.md](docs/feature-matrix.md) for the v0.49.1
feature support matrix, [docs/cli-comparison.md](docs/cli-comparison.md) for
CLI comparisons, [docs/deployment-examples.md](docs/deployment-examples.md) for
deployment examples, [docs/feasibility.md](docs/feasibility.md) for the data
plane decision and limitations, and
[docs/architecture.md](docs/architecture.md) for the implementation structure.

## Features

### Stateful filtering and operations

- Interfaces assigned to zones; per source/destination zone pair first-match
  policy evaluation; unmatched traffic and unassigned interfaces are denied.
- Separate transit policies and management access policies (`to-zone local`).
- Stateful TCP, UDP and ICMP/ICMPv6 Echo inspection with configurable session expiry.
- IPv6 and dual-stack forwarding with ICMPv6, Neighbor Discovery and Path MTU
  Discovery (ICMPv6 Packet Too Big).
- Per-rule hit counters (`show security policies`) and active sessions with
  original/translated endpoints, protocol, applied rule, expiry and reason
  (`show security flow session`).
- Removing a permit rule expires its existing sessions on commit.
- Configurable session table limit; untrackable new flows are rejected and the
  drop count is recorded.
- Candidate editing in `configure` with a Junos SRX-style hierarchy (`edit`,
  `up`, `top`, Tab completion, `?`, relative `set`/`delete`), `show | compare`,
  `show configuration | display set`, `load set|merge|override`, `commit check`,
  `commit check detail`, `commit`, `commit confirmed <minutes>`, `rollback`.
- Confirmed-commit rollback survives CLI disconnect, daemon restart and expiry
  while the daemon is stopped.
- Failed apply restores the previous configuration; if restore fails, forwarding
  is stopped (fail-closed) and a critical error is logged.

### Address books, applications and policy diagnostics

- Named address books containing IPv4/IPv6 addresses/CIDRs referenced by policies
  (`source-address-book` / `destination-address-book`).
- Named applications (`protocol` + `destination-port`) and application sets
  grouping multiple applications; a policy referencing an application set
  matches any member application.
- `show security policy-match ...` reports the winning rule, decision reason,
  matched conditions and all matching rules in first-match order.
- `show security flow session` includes a `REASON` column showing the
  first-match decision and number of matching rules.
- Undefined references are rejected by `commit check` and `commit` before the
  data plane is changed.

### Observability and backup

- Session start/close events are emitted by the VPP plugin and logged by the
  daemon (journald); inspect recent events with `arcafwctl show system events`.
- Prometheus metrics are served at `http://127.0.0.1:9101/metrics` by default
  (`--metrics-addr` on `arca-firewalld`), including per-policy permit/deny
  counters, default/management drops, session limit drops, NAT translation
  failures and active/limit session counts.
- `arcafwctl backup <file>` exports the committed configuration as a portable
  JSON bundle with format version and checksum.
- `arcafwctl restore <file>` validates and atomically applies a backup on the
  firewall host (for example a replacement/second host), persisting it across
  restarts.

### Junos SRX-style CLI (v0.13)

- Hierarchical configuration contexts with `edit`, `up`, `top` and relative
  `set`/`delete`/`activate`/`deactivate`/`insert`/`rename` commands. `up`
  removes one logical level including its name and `[edit ...]` is shown above
  the prompt.
- Context-aware Tab completion and `?` under `security zones`,
  `security policies`, `security address-book` and `applications`; history
  recall and line editing.
- `set`/`delete` edit `match` and `then` independently; `insert`, `activate`,
  `deactivate` and `rename` manage policy order and state.
- Configuration mode scopes `show` and `show | display set` to the current
  subtree; relative commands from `show | display set` can be reapplied without
  a diff.
- `load set` and `load set terminal` apply commands to the existing candidate
  atomically; `load override` replaces the candidate.
- `interfaces` is the canonical zone keyword (`interface` remains an alias);
  unambiguous abbreviations are accepted.
- `commit and-quit` leaves configuration mode only after a successful commit;
  `show`/`run show` output supports chained `match`, `except` and `count`
  pipes.
- Existing shorthand commands remain supported as compatibility aliases. See
  [docs/cli.md](docs/cli.md) for the full syntax and SRX differences.

### SRX policy model, address sets, DNS, schedules and diagnostics (v0.14)

- Global address book (`security address-book global`) with named addresses,
  `dns-name` entries and `address-set` groups referenced directly by name or
  list in policies (`source-address [ office-a office-b ]`, `any`).
- Built-in applications such as `arca-https` available without definitions.
- Periodic DNS resolution refresh and schedule transitions reapply the data
  plane when resolved addresses or active policy sets change.
- Daily schedules (`set security schedules ...`) with optional weekdays;
  `scheduler-name`, `description`, `then log session-init` and
  `then log session-close` are independently editable.
- Policy diagnostics (`show security policies diagnostics`) distinguish
  shadowed, unused, inactive and active/used rules.
- See [docs/policies.md](docs/policies.md) for syntax, behavior and limitations.

### VLANs, LACP bonds and VRFs (v0.15)

- VLAN subinterfaces assigned to zones via `set interfaces <parent> vlan <id>
  [unit <name>] [zone <zone>]`.
- LACP/aggregate bonds (`set interfaces <bond> lacp mode <active|passive|on>
  members <iface>...`) with zone/VRF assignment; the VPP interface setup script
  and HA controller create VLAN subinterfaces and bonds.
- VRFs (`set vrf <name> table <id>` and `set interfaces <iface> vrf <name>`);
  the VPP plugin includes the VRF table in session keys so overlapping address
  spaces are isolated and replies match the correct VRF.
- See [docs/network.md](docs/network.md) for configuration and limitations.

### DoS protection, rate limits and source spoofing protection (v0.16)

- Per-zone protection under `security zones security-zone <zone> protection`:
  `max-sessions`, `session-rate`/`session-burst`, `packet-rate`/`packet-burst`,
  `anti-spoof` and `allowed-source`.
- Existing sessions bypass new-session and packet rate buckets; excess and
  spoofed new flows are dropped and counted per zone.
- `show security zones protection` and Prometheus
  `arca_firewall_zone_drops_total{zone,reason}` expose per-zone drop counters.
- See [docs/dos.md](docs/dos.md) for configuration and limitations.

### IPFIX, Syslog, top talkers and packet tracing (v0.17)

- IPFIX flow export and RFC5424 Syslog session logging configured under
  `telemetry`; `show system telemetry` displays the exporter settings.
- Per-session packet/byte counters in the VPP plugin and session views,
  including `summary`, `top-talkers`, prefix/port/protocol filters and
  `display json`/`display xml`/`no-more` output options.
- Policy table `detail` and `from-zone`/`to-zone` filters.
- Packet tracing (`show security packet-trace` / `show security flow trace`)
  predicts anti-spoof, NAT and policy decisions and compares them with the
  observed session table.
- See [docs/telemetry.md](docs/telemetry.md) for syntax and limitations.

### Incremental HA sync, virtual MAC and path monitoring (v0.18)

- HA sync sends configuration only when changed and sessions incrementally
  (`SYNC`/`DEL` delta via `vppctl arca-fw sync sessions`), with initial,
  periodic (`ARCA_HA_FULL_SYNC_SECONDS`) and post-failure full resync.
- Virtual MAC support via `virtual-mac <mac>` in `vpp-ifaces.conf` (or
  `ARCA_HA_VIRTUAL_MAC` fallback) for active/standby data interfaces.
- Path monitoring (`ARCA_HA_PATH_TARGETS`, interval, failure threshold) demotes
  the active node and releases the witness lease on path failure; standby does
  not acquire while its path is unhealthy.
- `show system status` reports path monitor state and last interruption time.
- See [docs/ha.md](docs/ha.md) for configuration and limitations.

### Configuration history, audit logs, RBAC and gRPC (v0.19)

- Revision history with `commit comment <text>`, `show system commit`,
  `rollback 0`/`rollback N`, `show | compare rollback N`, and `save <file>`;
  history persists in daemon state.
- Audit log (`show system audit [limit N]`) recording author, action, outcome
  and redacted details across CLI, NETCONF and gRPC; secret values are masked.
- RBAC (`set system rbac ...`) with `read-only`, `operator` and `admin` roles
  enforced across CLI, NETCONF and gRPC.
- gRPC management API on `127.0.0.1:9444` (`arca.firewall.v1.Firewall/Execute`
  using `google.protobuf.Struct`).
- See [docs/history-rbac.md](docs/history-rbac.md) for commands and limitations.

### Dataplane health (v0.49.8 candidate)

Use `show security dataplane consistency` to check the active generation, indexes, NAT ownership, IPS and HA. `show system alarms` lists current resource warnings. See [diagnostics and limits](docs/dataplane-health.md).

### Validation profiles (v0.49.7)

Only the `release` profile can authorize publication. It verifies CI and live measurements for both Debian packages. See [validation profiles](docs/release-validation.md).

### Configuration drift (v0.49.6)

Use `show system configuration-drift` to compare managed VPP, nftables and FRR state. `request system reconcile` previews the changes; an administrator can confirm the reviewed digest. [Scope and recovery](docs/configuration-drift.md)

### Device capabilities (v0.49.5)

Use `show system capabilities` or the Web UI dashboard to see availability, requirements and reasons. [Examples and test coverage](docs/capabilities.md)

### Management consistency (v0.49.4)

- REST and gNMI writes now report conflicts while the shared lock is held, candidate edits exist or a confirmed commit is pending. See [conflict handling](docs/management-consistency.md) before retrying automation.
- NETCONF partial edits are atomic. Management paths now share inline IPS evaluator and PKI validation.

### VPP and HA improvements (v0.49.3)

- Added GoVPP statistics and incremental synchronization, double-buffered configuration and IPS first-packet buffering and reinjection.
- With VPP on Debian 12 and [TRex on a separate VM](docs/vpp-binary-api.md), V2 delivered all 11,520,000 packets across 12 trials at 128k and 256k pps, both with and without configuration changes.
- [HA tests with a third-VM witness](docs/ha.md) confirmed that existing TCP connections and UDP sockets remained usable after takeover. Features awaiting validation remain Experimental.
- New AF_PACKET host interfaces use V2 by default. Existing ports keep their mode until recreated. Set `ARCA_VPP_AF_PACKET=default` in `/etc/arca-firewall/vpp.env` to use the VPP default (V3 on 26.10).

### English and Japanese guides and feature support matrix (v0.49.1)

- Organized all English and Japanese guides by installation, configuration,
  operations and recovery, automation and reference in
  [docs/README.md](docs/README.md) / [docs/README.ja.md](docs/README.ja.md).
- Published the v0.49.1 feature support matrix in
  [docs/feature-matrix.md](docs/feature-matrix.md) /
  [docs/feature-matrix.ja.md](docs/feature-matrix.ja.md), separating current
  candidate evidence from historical measurements and labeling features missing
  required live traffic evidence as `Experimental`.
- Published CLI comparisons (`arcafwctl`, Junos SRX, `arca-router`) in
  [docs/cli-comparison.md](docs/cli-comparison.md) and validated deployment
  examples in [docs/deployment-examples.md](docs/deployment-examples.md).
- Bumped version to `0.49.1`.

### Automated builds and release distribution (v0.49.0)

- Added Debian 12/13 CI workflows that run Go tests with race detection, build
  the VPP plugin with generated API/GoVPP bindings, build/install the Debian
  package and run the live VPP API smoke test.
- Added GitHub Releases automation (`scripts/release-artifacts.sh`) producing
  `SHA256SUMS`, `release-manifest.json`, CycloneDX SBOMs, license review and
  validation reports, with Sigstore signing in CI.
- Added license review/SBOM scripts, docs and release-validation checks;
  actual GitHub Actions execution and keyless signing remain `NOT_RUN` locally.
- Bumped version to `0.49.0`.

### Implementation and validation review (v0.48.26)

- Added the feature trace and support matrix in
  [docs/feature-review.md](docs/feature-review.md) (English/Japanese) covering
  configuration input, validation/apply, observation, evidence levels, gaps,
  remaining work and support status for the v0.49.1 matrix.
- Recorded local L3/L4 `NOT_RUN`/`SKIP` results and kept v0.48.25 Binary API,
  IPS and diagnostics labeled **Experimental**; no stubs or TODO placeholders
  were found, and build-excluded/generated-API and model/mock dependencies are
  explicitly listed.
- Added a documentation coverage test and updated release-validation docs.

### VPP Binary API and IPS integration status (v0.48.25)

- Registered read-only VPP 26.10 binary API handlers through generated
  `arca_fw.api.c`/`setup_message_id_table()` with plugin message ID offsets;
  added QoS reconnect/CLI comparison and live validation scripts.
- Distinguished pending/denied IPS verdicts, added bounded per-worker retained
  packet slots with timestamps and timeout reclamation, and live validation
  hooks for routed/bridged IPv4/IPv6 UDP/TCP SYN.
- Both features are labeled **Experimental**; live L3/L4 validation is
  `NOT_RUN` on the local host and requires the Debian/VPP lab scripts.

### Data-plane diagnostics (v0.48.24)

- Added `show security flow drop-statistics`, bounded `security flow
  traceoptions` (file/match/records/duration/max-size with 0600 output) and
  per-worker packet counters (`WORKER` lines in `show datapath` + Prometheus).
- Added diagnostics, trace-limit, parser and metrics tests; updated docs and
  version to 0.48.24.

### First-packet buffering in VPP for IPS (v0.48.23)

- Routed and bridged IPv4/IPv6 inspection paths now call the first-packet gate
  with bounded buffer store/release/reclaim accounting and original-worker
  exactly-once resumption on allowed verdicts.
- Added routed/bridged IPv4/IPv6 UDP/TCP SYN pipeline tests and plugin
  source-hook tests; updated docs and version to 0.48.23.

### Live read-only VPP Binary API (v0.48.22)

- Integrated `arca_fw.api` generation and `arca_fw_api_handlers.c` compilation
  into CMake (`API_FILES`, `ARCA_FW_HAVE_GENERATED_API`) with read-only stats,
  session dump and QoS handler markers.
- Added GoVPP-compatible QoS reader (`arca_fw_qos_dump`) and CLI QoS parser for
  binary/CLI comparison tests; updated docs and version to 0.48.22.

### Modular VPP plugin (v0.48.21)

- Added module ownership headers for sessions, NAT, QoS, IPS, statistics and
  read-only API (`vpp-plugin/arca_fw_*.h`, `arca_fw_modules.h` included by
  `arca_fw.c`) documenting lock and buffer ownership while preserving the single
  translation unit/ABI.
- Added `docs/vpp-modules.md` / Japanese version with ownership matrix and
  before/after comparison procedure (decision/translation regression tests and
  lab performance baseline); added module source-hook tests and version 0.48.21.

### Indexed verdict processing and worker failure policy (v0.48.20)

- Indexed VPP cached verdicts and in-flight requests with flow-key hash buckets
  and linked chains, suppressing duplicate requests and unlinking on reuse/reload.
- Worker startup failure now applies the configured failure policy directly with
  no synchronous I/O fallback on forwarding workers; added source-hook and Go
  zero-worker tests.
- Updated docs and version to 0.48.20.

### Data-plane counter accuracy (v0.48.19)

- Separated per-node packet observations from shard lock acquisitions and
  contention in `show datapath`/`DatapathStats`/Prometheus
  (`arca_firewall_vpp_lock_acquisitions_total`).
- Added counter reconciliation tests and updated docs; version bumped to
  0.48.19.

### Live GoVPP integration (v0.48.18)

- Added `vpp-plugin/arca_fw.api` read-only stats/session/QoS message
  definitions and `arca_fw_api_handlers.c` handler skeleton for generated-API
  lab builds.
- Added GoVPP-compatible `VPPBinaryRPC`/`VPPRPCReader` adapter over injected RPC
  transport and tests for API definitions, RPC calls and session conversion.
- Updated docs and version to 0.48.18; live VPP 26.10 GoVPP validation remains
  lab-gated (`SKIP` on local host).

### First-packet buffering and forwarding resumption (v0.48.17)

- Added `FirstPacketPipeline` combining async verdict queue and bounded
  first-packet buffer: exactly-once allow resumption for UDP/TCP SYN, drop on
  deny, cached forwarding, saturation/timeout/reload reclamation and stale
  verdict invalidation via generation reset.
- Added tests for exactly-once resumption, deny, cached forwarding and reload
  stale-verdict handling; updated docs and version to 0.48.17.

### Read-only VPP Binary API (v0.48.16)

- Added read-only `VPPBinaryReader`/`VPPBinaryMonitor` adapter with reconnect
  on read failure, binary-vs-CLI stats/session comparison (including content
  mismatch detection when counts match) and CLI snapshot conversion.
- Added tests for equivalence, concurrent bulk reads with simulated forwarding
  and reconnect after simulated VPP restart; added
  `scripts/vpp-binary-api-validation.sh` (`SKIP` without GoVPP/VPP) and docs;
  version bumped to 0.48.16.

### Data-plane monitoring and benchmarks (v0.48.15)

- Added `vppctl arca-fw show datapath` reporting workers vs session shards,
  packet counts, lock waits and IPS verdict counters; added Go parser and
  daemon Prometheus metrics (`arca_firewall_vpp_*`) alongside verdict latency
  metrics.
- Updated `scripts/vpp-performance-baseline.sh` to reject benchmark runs with
  failed traffic generation or missing measurements.
- Added parser/metrics/source-hook tests; updated docs and version to 0.48.15.

### Parallel QoS (v0.48.14)

- Separated QoS classification (lock-free on immutable config) from per-class
  rate control with `qos_class_locks`, preserving aggregate class token-bucket
  limits across workers while isolating unrelated classes.
- Added concurrent Go QoS tests and plugin source-hook tests; updated docs and
  version to 0.48.14.

### Policy/NAT lookup and incremental session expiry (v0.48.13)

- Added per-zone-pair rule candidate index in the VPP plugin to narrow
  first-match lookups while preserving rule order.
- Added incremental per-shard session expiry cleanup with bounded batches and
  cursor during packet processing.
- Added first-match policy/NAT translation equivalence regression tests and
  plugin source-hook tests; updated docs and version to 0.48.13.

### Parallel IPS verdicts (v0.48.12)

- Extended `AsyncVerdictQueue` with multiple verdict workers, flow-indexed
  duplicate suppression and non-blocking submission; tests cover concurrent
  workers, duplicate suppression, delayed verdicts and worker startup failure
  saturating into failure policy.
- VPP plugin starts 4 verdict pthreads sharing the bounded queue/cache; added
  source-hook tests; updated docs and version to 0.48.12.

### First-packet buffering for IPS (v0.48.11)

- Added bounded `FirstPacketBuffer` model/tests for exactly-once allow
  delivery of a UDP datagram/TCP SYN, never-delivered deny, saturation drops,
  timeout expiry and buffer clear on config changes.
- Added bounded first-packet buffer constants/hooks and reload clearing to the
  VPP plugin source; updated docs and version to 0.48.11.

### Parallel session, NAT and QoS processing (v0.48.10)

- Replaced global session hash locking with 64 striped hash locks keyed by flow
  key, and NAT port ownership locking with striped locks keyed by translated
  IP/protocol/VRF plus an atomic rotating allocation hint.
- Bypassed QoS classification/locking when QoS is disabled (`qos_enabled` flag)
  and kept shared class token buckets to preserve aggregate per-class rates
  across workers when enabled.
- Added plugin parallel-processing source-hook tests and concurrent
  commit/rollback + session/Suricata/metrics read tests; updated English/Japanese
  VPP coverage/performance, architecture, compatibility, README and roadmap docs;
  version bumped to 0.48.10.

### Isolate IPS verdict waits from forwarding workers (v0.48.9)

- Replaced blocking inline verdict socket I/O in VPP packet paths with a bounded
  asynchronous verdict queue/cache processed by a dedicated pthread worker;
  forwarding workers take only a short verdict mutex and no shard lock during
  external checks.
- Pending flows are held until a cached allow/drop verdict; established
  sessions and non-inspected traffic remain unaffected. Failure policy applies
  on delay, outage and queue saturation (`INLINE_QUEUE pending/queue_drops`);
  config reload bumps a verdict generation and clears cache/queue to prevent
  stale verdicts resuming traffic.
- Added `internal/suricata.AsyncVerdictQueue` model/tests for delay, outage,
  timeout, saturation and concurrent unrelated flows, plus plugin source-hook
  tests; updated English/Japanese docs, README and roadmap; version bumped to
  0.48.9.

### VPP coverage and parallel performance baseline (v0.48.8)

- Added `docs/vpp-coverage.md` / Japanese version mapping routed and bridged
  IPv4/IPv6 processing ownership, shared locks, synchronous I/O and unsupported
  features, plus the 0/1/2/4-worker baseline conditions and procedure.
- Added `scripts/vpp-performance-baseline.sh` to collect live VPP baseline
  metadata/statistics and optional traffic output on a lab host, writing JSON
  and Markdown reports (prints `SKIP` without VPP).
- Added `internal/dataplane/vpp_coverage_test.go` verifying plugin hooks and
  coverage documentation; live baseline collection was not possible on the
  local host without VPP.
- Updated English/Japanese docs, README and roadmap; version bumped to 0.48.8.

### Automated release decisions (v0.48.7)

- Extended `scripts/release-validation.sh` to aggregate mandatory and optional
  checks and emit JSON, JUnit XML and Markdown reports with environment,
  per-check status/duration/reason, summary counts, blocking checks and
  `release_ready`.
- Mandatory `FAIL`/`SKIP`/`NOT RUN`/missing checks block release and exit
  non-zero; optional lab checks (DHCP/IPv6 RA, QoS, Suricata) report `SKIP`
  without blocking.
- Added `make release-validation`, `make release-validation-selftest` and
  `scripts/release-validation-selftest.sh` verifying that skipped/failed
  mandatory checks produce `NOT READY` and non-zero exit; see
  [docs/release-validation.md](docs/release-validation.md).
- Updated English/Japanese docs, README and roadmap; version bumped to 0.48.7.

### Live QoS measurements and support boundaries (v0.48.6)

- Documented VPP/Go QoS support boundaries: routed IPv4/IPv6 DSCP marking and
  token-bucket policing/rate limiting are enforced in VPP; VPP queue-based
  shaping/priority scheduling and bridged QoS are not implemented, while the Go
  engine models queueing/shaping/latency.
- Added IPv4/IPv6 unmarked-traffic tests verifying matched classes receive the
  configured DSCP and unmatched traffic preserves its original DSCP.
- Extended `scripts/qos-live-validation.sh` with optional `iperf3` throughput
  measurement, receiver DSCP capture and DSCP-marked probes (prints `SKIP`
  without VPP/lab tools).
- Fixed per-packet QoS result metadata for queued packets.
- Updated English/Japanese QoS, architecture, compatibility, README and roadmap
  docs; version bumped to 0.48.6.

### End-to-end DHCP and IPv6 RA tests (v0.48.5)

- Added `dhcp.UDP4Responder` and daemon end-to-end tests using arca-firewall
  itself as the DHCPv4 server over real UDP sockets with a separate client,
  relay forwarding, renewal, lease persistence across engine restart and
  DHCPv6-PD changes reflected in LAN router advertisements.
- Updated English/Japanese DHCP, architecture, compatibility, README and roadmap
  docs; version bumped to 0.48.5.

### Junos-style CLI consistency (v0.48.4)

- Added `rollback load <N>` as a compatibility alias for candidate-only revision
  loading (`rollback N` remains candidate-only in arca-firewall).
- `commit confirmed` now defaults to 10 minutes when minutes are omitted,
  matching arca-router; completion includes default and revision candidates.
- Added shared CLI consistency tests for navigation, candidate editing,
  configuration round trip (set output -> `load override`, policy order/active
  state, QoS/DHCP), rollback and default confirmed commit; added
  `scripts/cli-consistency-validation.sh` and recorded behavior/product
  differences in [docs/cli-consistency.md](docs/cli-consistency.md).
- Updated English/Japanese docs, README and roadmap; version bumped to 0.48.4.

### IPS inspection coverage and timing (v0.48.3)

- Added reactive blocking timing metrics (EVE alert timestamp to block
  application) and synchronous inline verdict latency metrics in
  `show security suricata` and Prometheus.
- Extended `scripts/suricata-live-validation.sh` to measure PCAP replay time
  and validate EVE alert timestamps, and to run an optional synchronous
  verdict-command adapter (`--adapter` / `ARCA_SURICATA_VERDICT_ADAPTER`) with
  verdict and latency checks; reports `SKIP` when Suricata/adapter is absent.
- Added daemon tests for reactive block timing, inline verdict timing and
  failure-policy drop behavior; documented new-flow vs packet/stream coverage
  separately in [docs/suricata.md](docs/suricata.md).
- Updated English/Japanese docs, README and roadmap; version bumped to 0.48.3.

### QoS enforcement in VPP (v0.48.2)

- Rendered QoS policy into the VPP plugin configuration (`QOS_LINE`,
  `QOS_DEFAULT`, `QOS_CLASS`, `QOS_CLASSIFIER`) and added plugin-side IPv4/IPv6
  classification, DSCP rewriting (IPv4 TOS/IPv6 traffic class with IPv4 checksum
  update), token-bucket rate/policing enforcement and per-class packet/byte/drop
  statistics via `vppctl arca-fw show qos`.
- Added `scripts/qos-live-validation.sh` for live VPP QoS status and optional
  receiver DSCP capture/probes (prints `SKIP` without VPP/lab prerequisites).
- Added dataplane rendering and plugin source-hook tests; see
  [docs/qos.md](docs/qos.md).
- Updated English/Japanese docs, README and roadmap; version bumped to 0.48.2.

### DHCP/IPv6 live-network validation and lease persistence (v0.48.1)

- Persisted DHCPv4 leases and DHCPv6-PD delegated prefixes in daemon state and
  restored them across restarts; expired leases are ignored and restored leases
  remain renewable, with restored PD prefixes continuing to drive LAN router
  advertisements.
- Added `scripts/dhcp-ipv6-live-validation.sh` for a root network-namespace
  smoke test with `ip`, `dnsmasq` and `dhclient` (DHCPv4 acquisition/renewal
  and IPv6 RA prefix observation); it reports `SKIP` when lab prerequisites are
  absent.
- Added runtime snapshot/restore and daemon restart-persistence tests; see
  [docs/dhcp.md](docs/dhcp.md).
- Updated English/Japanese docs, README and roadmap; version bumped to 0.48.1.

### PKI and certificate management (v0.48)

- Added `security pki` configuration for trusted CA bundles/CRLs and local
  certificate/key pairs (`set security pki ca|local ...`), with validation,
  set/human/JSON/NETCONF XML rendering and round-trip support.
- Added `internal/pki` chain/CRL validation: CA/intermediate chain verification,
  expiry checks, CRL signature/validity checks, revoked serial rejection,
  key-pair matching and expiration/renewal status.
- `commit check`/`commit` validate configured PKI files and reject missing,
  expired, revoked, mismatched or broken-chain certificates/CRLs; mTLS client
  authentication now uses the same CRL validation.
- Added expiration alerts and renewal detection with `show security pki`;
  renewed management certificates reload Web UI/REST TLS for new connections
  (`ReloadTLS`), and renewed VPN certificates reconnect IPsec/VPN profiles
  (`VPPDataPlane.ReconnectVPN`).
- Added tests for chain/expiry/revocation/CRL validation, expiration alerts,
  commit-check rejection, management TLS reload, VPN reconnect and config/NETCONF
  round-trip; see [docs/pki.md](docs/pki.md).
- Updated English/Japanese docs, README and roadmap; version metadata bumped to
  0.48.0.

### QoS and traffic control (v0.47)

- Added `class-of-service` configuration for packet classification, forwarding
  classes, DSCP marking, token-bucket policing and per-class shaping
  (`set class-of-service ...`), with validation, set/human/JSON/NETCONF XML
  rendering and round-trip support.
- Added the `internal/qos` engine that classifies and remarks packets, enforces
  ingress policing and per-class shaping with queue limits, schedules classes by
  priority, and reports per-class throughput, latency, drops and egress DSCP
  values under congestion.
- Added `show class-of-service` (and `show security qos` alias) plus
  `Engine.RunQoSSimulation` for read-only packet evaluation against the active
  configuration.
- Added tests covering shaping near the configured rate, queue tail drops,
  priority scheduling/latency, token-bucket policing/refill, classifier
  matching, DSCP marking/preservation, config/NETCONF round-trip and daemon
  status; see [docs/qos.md](docs/qos.md).
- Updated English/Japanese docs, README and roadmap; version metadata bumped to
  0.47.0.

### DHCP and IPv6 addressing (v0.46)

- Added `system services` configuration for DHCPv4 servers, relays and clients,
  DHCPv6-PD clients, and IPv6 router advertisements (`set system services ...`),
  with validation, set/human/JSON/NETCONF XML rendering and round-trip support.
- Implemented DHCPv4 allocation and T1 renewal (OFFER/ACK/NAK/RELEASE/DECLINE),
  relay forwarding with giaddr/option 82 and reply delivery, and a DHCPv6-PD
  client (Solicit/Advertise/Request/Reply/Renew) with a small delegating server
  for tests.
- Router advertisements derive LAN prefix options from delegated DHCPv6-PD
  prefixes; a renewal that changes the delegated prefix updates the generated RA
  prefix and lifetimes.
- Added `show system dhcp` and `show system router-advertisement` status output
  and tests covering server/relay/client lease allocation and renewal, pool
  exhaustion, PD delegation/renewal and RA prefix changes; see
  [docs/dhcp.md](docs/dhcp.md).
- Updated English/Japanese docs, README and roadmap; version metadata bumped to
  0.46.0.

### Policy regression tests (v0.45)

- Added `set security regression-test <name> ... expect permit|deny` to define
  named policy test flows with expected decisions; tests are stored in the
  configuration and rendered/round-tripped through CLI set/human, JSON and
  NETCONF XML paths.
- `commit check detail` now evaluates all policy regression tests against the
  candidate and reports each test name, expected and actual decision and
  matching rule. On mismatch it reports the flow and description and fails the
  detail check without modifying the candidate, committed configuration or
  running state; plain `commit check` and `commit` are unchanged.
- Updated tests, English/Japanese CLI, operations, architecture, compatibility,
  README and roadmap docs; version metadata bumped to 0.45.0.

### IPS evaluator and Suricata integration validation (v0.44)

- `commit check` and `commit`/`commit confirmed` now reject `suricata mode
  inline` when the IPS evaluator is missing: empty `verdict-command`,
  nonexistent path or non-executable file fails with a clear evaluator error.
- Added end-to-end tests using real `verdict-command` helpers through the
  daemon verdict socket (allow/drop, command timeout with `failure-policy
  drop`/`pass`, failure counters and status `Evaluator: command <path>`).
- Added `scripts/suricata-live-validation.sh` to validate a live Suricata
  installation (`-T` rules and optional pcap EVE alert replay) and documented
  coverage separately for new-flow verdicts versus packet/stream inspection in
  [docs/suricata.md](docs/suricata.md); live Suricata was not available on the
  local validation host.
- Updated English/Japanese Suricata, architecture, compatibility, README and
  roadmap docs; version metadata bumped to 0.44.0.

### Management authorization and rescue configuration (v0.43)

- Added `request system configuration rescue save` (admin, audited) to write the
  committed configuration as a checksummed mode-0600 rescue bundle at `--rescue`
  (default `/var/lib/arca-firewall/rescue.json`).
- Added `rollback rescue` (operator, shared configuration lock) to verify and
  stage the rescue bundle as the candidate without applying; `commit` (admin)
  restores management access. Missing/corrupt/invalid rescue files leave the
  candidate unchanged.
- Hardened management authorization and secret redaction: `backup` is now
  admin-only (contains secrets for restore); CLI `show configuration`,
  `| display set/json/xml`, compare, gNMI Get and NETCONF get/get-config redact
  secret fields (REST/Web/gRPC were already redacted); NETCONF edit-config still
  accepts secrets as input.
- Updated English/Japanese management, history/RBAC, CLI, NETCONF, gNMI,
  architecture, compatibility, operations, README and roadmap docs; version
  metadata bumped to 0.43.0.

### Incremental data plane updates and statistics collection (v0.42)

- The VPP plugin now supports incremental `vppctl arca-fw update <file>` reloads:
  unaffected sessions and NAT mappings/port claims are preserved, rule/NAT
  counters are migrated for unchanged entries, and only sessions whose rule or
  NAT definition was removed/changed are pruned. `VPPDataPlane.Apply` uses
  incremental updates after the first apply and `SyncPolicyRoutes` uses them too.
- Statistics collection (`show rules`, `show sessions`, `export sessions`) now
  snapshots per-shard state one shard at a time and releases shard locks before
  formatting/output instead of holding all 64 shard locks, reducing packet-path
  lock contention during monitoring/HA sync.
- Added plugin/dataplane tests and documented the v0.42 vs v0.41 loss/p99
  comparison procedure in [docs/performance.md](docs/performance.md); version
  metadata bumped to 0.42.0.

### Release candidate validation (v0.41)

- Added `scripts/release-validation.sh` for host-independent release candidate
  checks (Go tests/vet/formatting, Linux amd64 cross-builds, Terraform/Ansible,
  shell syntax and diff checks) and the `candidate` mode of
  `scripts/operational-baseline.sh` to repeat the v0.26 check/load/recovery and
  optional upgrade/downgrade sequence on Debian 12/13 hosts.
- Published [docs/release-candidate.md](docs/release-candidate.md) with the
  automated security/compatibility results, performance baseline, HA continuity
  matrix and operations/upgrade/recovery procedures; no configuration schema or
  data-plane changes were introduced in v0.41.
- Updated English/Japanese operations, performance, HA, compatibility, README
  and roadmap docs; version metadata bumped to 0.41.0.

### Web UI configuration editors and traffic analysis (v0.40)

- Added structured Web UI candidate editors for policy order (move up/down
  within a zone pair), address books/global named addresses, and NAT rules
  (`snat`/`dnat`/`static`/`twice`/`hairpin`), backed by the shared lock,
  RBAC/CSRF checks, generated CLI-equivalent commands and optional
  `expected_hash` stale-candidate rejection.
- Configuration review now includes candidate impact analysis from v0.38
  (policy changes, test-flow decisions, affected sessions, management-access
  warnings) alongside the redacted diff before Commit/Commit Confirmed.
- Added traffic tracing (`/trace` and `POST /api/trace`) comparing committed vs
  candidate policy/NAT decisions and correlating matching sessions, session
  events, Suricata alerts and audit entries; session detail links to a
  pre-populated trace.
- Updated English/Japanese Web UI, architecture, compatibility, operations,
  README and roadmap docs; version metadata bumped to 0.40.0. See
  [docs/web-ui.md](docs/web-ui.md).

### YANG, partial NETCONF, gNMI and individual Terraform resources (v0.39)

- Added an embedded YANG model (`yang` package, module `arca-firewall`,
  revision `2026-12-31`) advertised in the NETCONF hello capability.
- NETCONF `edit-config` now supports partial updates with `default-operation`
  (`merge`/`replace`/`none`) and element `operation` attributes
  (`merge`/`replace`/`create`/`delete`/`remove`/`none`) for `hostname`, `zones`,
  `interfaces` and `policies`. Unrelated configuration is preserved, operations
  use the same validation/normalization as the CLI, and conflicting
  `create`/`delete` requests return NETCONF errors; legacy full replacement
  remains the default when no operation is requested.
- Added a gNMI server (`--gnmi-addr`, default `127.0.0.1:9339`) supporting
  `Capabilities`, `Get`, `Set` and ONCE/POLL `Subscribe` for `/config`,
  `/zones`, `/interfaces` and `/policies` paths with idempotent atomic applies.
- Added individual REST resources `GET/PUT/DELETE /api/v1/config/zones/{name}`
  and `/api/v1/config/policies/{from}/{to}/{name}` with optimistic concurrency
  (`expected_hash` / `If-Match`) conflict rejection and idempotent reapply.
- Added Terraform resources `arca_firewall_zone` and `arca_firewall_policy`
  backed by those endpoints, preserving unrelated configuration and policy
  order.
- Updated English/Japanese NETCONF, gNMI, REST/Terraform, architecture,
  compatibility, operations, README and roadmap docs; version metadata bumped to
  0.39.0. See [docs/netconf.md](docs/netconf.md), [docs/gnmi.md](docs/gnmi.md)
  and [docs/rest-api.md](docs/rest-api.md).

### Policy change impact analysis (v0.38)

- Added `commit check detail` to validate the candidate and compare committed
  vs candidate policy decisions for representative test flows, active sessions
  and management-access probes derived from committed `to-zone local` permit
  policies.
- Reports policy changes (added/removed/modified/reordered), changed test-flow
  decisions, active sessions that would be denied or match a different rule,
  and a clear `WARNING potential loss of management access` when candidate
  policies or `management allowed-source` restrictions would remove existing
  management access.
- Analysis is read-only: it runs before apply, does not commit or modify the
  candidate, and does not block commits. See [docs/cli.md](docs/cli.md).

### Synchronous Suricata inline IPS (v0.37)

- Added `set suricata mode inline` (aliases `sync`, `synchronous`, `inline-ips`)
  alongside the v0.22 reactive `mode ips` EVE flow blocking. Inline mode holds
  new flows in the VPP plugin and requests a synchronous verdict from the
  daemon over a Unix socket (`verdict-socket`, default
  `/run/arca-firewall/suricata-verdict.sock`) with a configurable
  `inspection-timeout` (default 1000 ms).
- Added per-policy inspection with `then inspect` / `then permit inspect`; the
  plugin queries only inspect-enabled permit policies before forwarding the
  triggering packet. `verdict-command` runs an external synchronous verdict
  helper (JSON request on stdin, `allow`/`pass` or `drop`/`deny` on stdout).
- Applied `failure-policy pass|drop` to verdict timeouts, evaluator/command
  failures and plugin socket failures, with timeout/failure counters,
  `show security suricata` status and metrics
  (`arca_firewall_suricata_verdict_*`, `arca_firewall_suricata_mode{mode="inline"}`).
- Updated JSON/NETCONF XML, CLI schema/completion, plugin config/CLI
  (`show inline`), English/Japanese Suricata, CLI, architecture, compatibility,
  operations, README and roadmap docs; version metadata bumped to 0.37.0. See
  [docs/suricata.md](docs/suricata.md).

### NAT64, NPTv6 and CGNAT (v0.36)

```
arca-fw# set security nat64 prefix 64:ff9b::/96
arca-fw# set security nat64 pool 203.0.113.10-203.0.113.12
arca-fw# set security nat64 inside-interface host-eth1
arca-fw# set security nat64 outside-interface host-eth2
arca-fw# set security nat64 dns64
arca-fw# set security nptv6 binding site interface host-eth3 internal fd00:1::/48 external 2001:db8:1::/48
arca-fw# set security cgnat rule cgn1 inside-prefix 10.0.0.0/30 outside-pool 203.0.113.10-203.0.113.11 block-size 64 from-zone inside to-zone outside
arca-fw# commit
arca-fw# show security nat64
arca-fw# show security nptv6
arca-fw# show security cgnat
```

### NAT pools, twice NAT and hairpin NAT (v0.20)

- Named SNAT address pools (`set security nat pool <name> address <ip>`,
  optional `port-range`) with `translate source-pool <name>`; pool exhaustion
  drops new flows and increments translation failure counters while existing
  sessions continue.
- Twice NAT (`set security nat twice ...`) translating destination before
  policy and source after permit, with bidirectional session translation.
- Hairpin NAT (`set security nat hairpin ...`) for internal clients reaching
  internal servers through a public address.
- Packet trace prediction and `show configuration | display set` support all
  new NAT modes.
- See [docs/nat.md](docs/nat.md) for syntax and limitations.

### Policy change impact analysis (v0.38)

```
arca-fw# configure
arca-fw# set security policies from-zone trust to-zone untrust policy deny-https match protocol tcp destination-port 443
arca-fw# set security policies from-zone trust to-zone untrust policy deny-https then deny
arca-fw# insert security policies from-zone trust to-zone untrust policy deny-https before policy allow-web
arca-fw# commit check detail
configuration check succeeds
Policy impact analysis (committed -> candidate)
Policy changes: 1
  + added trust/untrust/deny-https (action=deny)
Test flows: 4 evaluated, 1 decision change(s)
  ! trust/untrust/allow-web test flow: permit (trust/untrust/allow-web) -> deny (trust/untrust/deny-https) [...]
Active sessions: 2 checked, 1 affected
  ! tcp 192.0.2.10:40000 -> 198.51.100.10:443 rule=trust/untrust|allow-web: session would be denied by candidate policy (permit (trust/untrust|allow-web) -> deny)
Management access: OK (1 probe flow(s) preserved)
```

### Synchronous Suricata inline IPS (v0.37)

```
arca-fw# set suricata enabled true
arca-fw# set suricata eve-log /var/log/suricata/eve.json
arca-fw# set suricata mode inline
arca-fw# set suricata failure-policy drop
arca-fw# set suricata inspection-timeout 1000
arca-fw# set suricata verdict-socket /run/arca-firewall/suricata-verdict.sock
arca-fw# set suricata verdict-command /usr/local/bin/arca-verdict
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web then permit inspect
arca-fw# commit
arca-fw# show security suricata
```

### NAT64, NPTv6 and CGNAT (v0.36)

- Added `security nat64` configuration with IPv6 prefix (default
  `64:ff9b::/96`), IPv4 pools, inside/outside interfaces, static BIB entries
  and a `dns64` flag; the daemon validates the prefix, provides RFC 6052
  synthesis/extraction helpers and reconciles the VPP NAT64 plugin.
- Added `security nptv6 binding <name> interface <iface> internal <prefix>
  external <prefix>` configuration reconciled to VPP `npt66` bindings.
- Added `security cgnat rule <name> inside-prefix <cidr> outside-pool
  <start>-<end> block-size <n> [from-zone] [to-zone]` with deterministic
  round-robin outside address/port-block allocation over ports 1024..65535
  and exhaustion handling in the VPP plugin (`nat_failures` increment).
- Added `show security nat64`, `show security nptv6`, `show security cgnat`,
  metrics (`arca_firewall_nat64_enabled`, `arca_firewall_nptv6_bindings`,
  `arca_firewall_cgnat_rules`), JSON/NETCONF XML round-trip, CLI
  schema/completion, and English/Japanese NAT64, CLI, architecture,
  compatibility, operations, README and roadmap docs; version metadata bumped
  to 0.36.0. See [docs/nat64.md](docs/nat64.md).

### WireGuard and IKEv2 remote access VPN (v0.35)

- Added WireGuard interfaces and peers under `security wireguard`:
  `interface <name> listen-port <port> private-key <key> source-address <ip>
  address <cidr> zone <zone> [mtu <n>] [disabled]` and
  `peer <iface> <peer> public-key <key> endpoint <ip> port <port>
  allowed-ip <cidr>... [preshared-key <key>] [keepalive <n>] [revoked] [disabled]`.
  The daemon provisions VPP WireGuard interfaces/peers, installs per-peer
  `allowed-ip` routes via the interface, and recreates an interface when peers
  change so revoked peers and routes are removed immediately.
- Added IKEv2 remote-access clients under `security ike remote-access <name>`:
  gateway, ipsec-policy, remote-address, client-id, client-address,
  local-subnet, zone, optional per-client PSK and revoked/disabled flags. Each
  client becomes an effective profile `ra_<name>` with tunnel `ipsec-ra_<name>`;
  split (`local-subnet` protected prefix) and full (`0.0.0.0/0` or `::/0`)
  tunnels are supported, per-client zones/policies provide access control, and
  revocation removes the VPP profile, route and tunnel (tearing down SAs).
- Added `show security wireguard`, `show security ike remote-access`, VPN
  metrics (`arca_firewall_wireguard_interfaces`, `arca_firewall_wireguard_peers`,
  `arca_firewall_ike_remote_access_clients`), JSON/NETCONF XML round-trip, CLI
  schema/completion, and English/Japanese WireGuard, IPsec, CLI, architecture,
  compatibility, operations, README and roadmap docs; version metadata bumped to
  0.35.0. See [docs/wireguard.md](docs/wireguard.md) and
  [docs/ipsec.md](docs/ipsec.md).

### Multi-WAN and policy-based routing (v0.34)

- Added `routing-options wan-link <name>` configuration for multiple uplinks:
  interface, gateway, optional ICMP health probe, interval/timeout,
  failure/success thresholds, priority, VPP table and disabled flag.
- Added `routing-options policy-based-route <name>` matching from-zone,
  source/destination address or address book, protocol and destination port,
  with `then wan-link <name>`. Rules are evaluated in order by the VPP plugin
  before route lookup.
- The daemon probes WAN links (default `ping` via the mapped host interface,
  injectable for tests), selects the preferred healthy WAN or the next healthy
  WAN of the same family by priority, updates effective PBR rules in the VPP
  plugin and installs default routes in each WAN table plus the active WAN in
  the main table.
- Established sessions stay pinned to the WAN table stored when they were
  created (`pbr_table` in the VPP session, also carried in HA session sync),
  while new flows follow current link health and policy. Per-WAN table default
  routes remain installed so pinned sessions keep their return path; SNAT
  translations remain bound to the session and port allocation stays unique
  per source VRF.
- Added `show security wan`, WAN metrics (`arca_firewall_wan_link_healthy`,
  `arca_firewall_wan_probes_total`, `arca_firewall_policy_routes`), JSON/NETCONF
  XML round-trip, CLI schema/completion, and English/Japanese routing, CLI,
  architecture, compatibility, operations, README and roadmap docs; version
  metadata bumped to 0.34.0.

### Transparent bridge firewall (v0.33)

- Added `bridge-domain` configuration to place zone-assigned VPP interfaces
  into a transparent L2 bridge domain without changing host IP addresses or
  gateways:
  ```
  set bridge-domain trunk domain-id 100 interface host-eth1 host-eth2
  ```
- The daemon provisions each bridge domain in VPP with `set interface l2
  bridge <iface> <domain-id>` and detaches removed members with `set interface
  l3 <iface>`. Each bridge domain is a separate VPP L2 bridge, so VLAN
  subinterfaces placed in different domains remain isolated.
- The VPP plugin enforces the existing zone-pair policy and stateful session
  model on bridged IPv4 and IPv6 traffic via `l2-output-ip4`/`l2-output-ip6`
  feature arcs, using the ingress and egress bridge-member zones. ARP and other
  non-IP L2 frames pass, and ICMPv6 ND (RS/RA/NS/NA) plus ICMPv6 errors are
  allowed to preserve neighbor discovery and PMTUD.
- Configuration JSON/NETCONF XML round-trip, CLI rendering, completion,
  VPP provisioning, restart recovery and English/Japanese network, CLI,
  architecture, compatibility, operations, README and roadmap docs updated;
  version metadata bumped to 0.33.0.

### SNMPv3, packet capture and support bundles (v0.32)

- Added a read-only SNMPv3/USM agent configured under `system snmp`
  (`enabled`, `listen`, `engine-id`, `v3 user ...`) with SHA/SHA-256
  authentication, AES-128-CFB privacy and Get/GetNext/GetBulk/discovery. Data
  OIDs under `1.3.6.1.4.1.32473` expose identity, HA role, session counters,
  drops, NAT failures, policy/zone/route counts matching CLI/Prometheus data.
- Added scoped, size-limited PCAP capture (`capture interface|zone ...`):
  protocol/source/destination/port filters, max-packets, max-bytes, snaplen,
  duration and packet-boundary PCAP truncation, written under the capture
  directory with admin authorization.
- Added sanitized support bundles (`arcafwctl support-bundle <file>`): tar.gz
  with manifest, redacted config/status/audit/sessions. Secrets and packet
  captures are excluded by default; `include-captures` and `include-secrets`
  explicitly add them (secrets require an RBAC-enabled admin).
- Updated English/Japanese telemetry, CLI, architecture, compatibility,
  operations, README and roadmap docs; added `Suggests: tcpdump` and bumped
  version metadata to 0.32.0.

### External authentication, scoped API tokens and mTLS (v0.31)

- Added `system auth` configuration for external authentication mapped to RBAC
  roles:
  - RADIUS servers (PAP, Filter-Id/Class groups) and TACACS+ servers (ASCII
    login) with user-role/group-role mappings
  - OIDC providers with JWKS/JWT verification (issuer, audience, expiry,
    username/groups claims) and role mappings
  - mTLS client CA and CRL files with CN/group role mappings; revoked
    certificate serials are rejected on every request
  - Scoped API bearer tokens with role, `read`/`configure`/`commit`/`restore`
    scopes, optional RFC3339 expiry and immediate revocation
- REST/Web/gRPC API authentication accepts local credentials, external
  RADIUS/TACACS+, API tokens, OIDC JWTs and (for HTTPS REST/Web) mTLS client
  certificates. Scoped tokens enforce read scopes on views and action scopes in
  the engine; revoked tokens/CRLs are rejected immediately.
- Configuration JSON/NETCONF XML round-trip, secret masking and English/Japanese
  history-RBAC, REST/Web UI, architecture, compatibility, operations, README and
  roadmap docs updated; version metadata bumped to 0.31.0.

### Redundant witnesses, maintenance mode and rolling upgrades (v0.30)

- `ARCA_HA_WITNESS` accepts a comma-separated list of independent witnesses.
  A node is active only while it holds a majority quorum (`floor(N/2)+1`) of
  witness leases; losing one witness keeps forwarding with quorum, while
  losing quorum stops forwarding first, then releases reachable leases and
  demotes. Partial leases from failed quorum acquisition are released. Single
  witness URLs remain supported.
- Maintenance mode is controlled by the existence of
  `/var/lib/arca-firewall/ha-maintenance` (configurable with
  `ARCA_HA_MAINTENANCE_FILE`) or `ARCA_HA_MAINTENANCE=1`: an active node
  drains/demotes and releases leases, and a node in maintenance does not
  promote. `show system status` reports witness/quorum/held counts and
  maintenance state.
- Documented a one-node-at-a-time rolling upgrade procedure (standby upgrade,
  planned switchover, old active upgrade, verification) that preserves quorum
  and records the leadership interruption. Updated English/Japanese HA,
  architecture, compatibility, operations, README and roadmap docs and bumped
  version metadata to 0.30.0.

### Per-worker sharded VPP sessions, NAT and counters (v0.29)

- Split the VPP plugin's mutable packet-path state into 64 lock-protected shards:
  each shard owns a session slice/free list, rule/NAT hit counters, zone
  protection token buckets/drop counters and screen state. A global session
  index maps flow keys to `(owner shard, index, generation)` with a short-lived
  lock, preserving bidirectional session ownership across workers.
- SNAT port uniqueness is maintained with a global NAT-port ownership hash and
  lock taken only for new allocations/releases, not established packets.
  Configuration reloads and CLI operations acquire all shard locks in order;
  global session/zone limits use atomic counters and `show rules` aggregates
  shard counters and reports `SHARDS 64`.
- Updated English/Japanese performance, architecture, compatibility, operations,
  README and roadmap docs and bumped version metadata to 0.29.0.

### Separate IKE and IPsec hierarchies (v0.28.1)

- Added independent `security ike` (`proposal`, `policy`, `gateway`) and
  `security ipsec` (`proposal`, `policy`, `vpn`) hierarchies. IKE/IPsec
  proposals and policies are reusable across multiple gateways and VPNs.
- `security ipsec vpn <name> bind-interface st0.0` binds a VPN to an
  interfaces-managed tunnel (`interfaces st0 tunnel ...`), supports one or more
  `traffic-selector local <cidr> remote <cidr>` pairs, optional zone,
  protocol/port narrowing and initiation; tunnel source/destination can supply
  missing gateway endpoint addresses and must match when both are configured.
- Effective VPNs are applied through the existing VPP IKEv2/IPsec profile path
  using proposal transforms, with remote-selector routes only via the bound
  tunnel (no WAN cleartext fallback). Removing a VPN leaves the interfaces-managed
  `st0` tunnel in place.
- Added `show security ike [proposals|policies|gateways]`, extended
  `show security ipsec` with tunnel binding, JSON/NETCONF XML round-trip,
  shared schema completion/scoped show, PSK redaction updates and legacy
  `security ipsec profile` compatibility. Updated English/Japanese IPsec, CLI,
  architecture, compatibility, README and roadmap docs and bumped version
  metadata to 0.28.1.

### Shared routing hierarchy, ECMP and VRFs (v0.28)

- Added the routing hierarchy shared with arca-router:
  - `routing-options` (`autonomous-system`, `router-id`, static routes with
    repeated next hops for ECMP, distance and BFD)
  - `protocols` (`bgp` groups/neighbors/networks, `ospf` areas/interfaces with
    passive/metric/priority/BFD, `bfd profile`)
  - `policy-options` (`prefix-list`, `policy-statement` terms with from/then)
  - `routing-instances` (VRF instance type, route distinguisher, VRF targets,
    import/export policies, interfaces and table ID)
- Static and dynamic routes install next-hop IP, output interface, ECMP paths
  and VRF table IDs in the VPP FIB (`ip route ... table <id> via <next-hop>
  <interface> [weight <n>]`). Static routes are synchronized even when FRR is
  disabled.
- FRR rendering now emits static IPv4/IPv6 routes, VRFs, prefix lists, policy
  route maps, BGP group import/export policies on member neighbors and OSPF
  interface priority/BFD.
- Added `show route [terse|<prefix>]` and `show bgp summary`, shared schema
  completion/scoped show, JSON/NETCONF XML round-trip, and legacy `set routing
  ...` compatibility aliases. Updated English/Japanese routing, CLI,
  compatibility, operations, README and roadmap docs and bumped version metadata
  to 0.28.0.

### NAT rule sets, security screens and traffic to the device (v0.27.1)

- Added `security nat source|destination|static rule-set <name>` with
  `from zone` / `to zone` and ordered `rule <name> match ... then ...` entries
  (`source-nat pool|address`, `destination-nat pool|address`, `static-nat
  prefix`). Rule order within each rule-set is preserved for policy trace,
  rendering and VPP plugin evaluation; destination NAT pools are supported.
- Added reusable `security screen ids-option <name>` profiles (TCP SYN flood,
  land, WinNuke, TCP sync, ICMP ping-of-death/IP sweep/fragment/large, UDP
  flood, IP source-route/tear-drop/unknown-protocol/spoofing) and zone binding
  via `security zones security-zone <zone> screen <profile>`, allowing one
  profile to be shared by multiple zones. Screen drops are counted and exposed
  through `show security screen` and Prometheus metrics.
- Added zone `host-inbound-traffic system-services ...` and `protocols ...`
  permissions. Local nftables rules now require both a matching `to-zone local`
  permit policy and the source zone's host-inbound permission (intersection),
  while zones without host-inbound configuration preserve previous behavior.
- Updated English/Japanese NAT, DoS/screen, management, CLI, compatibility,
  README and roadmap documentation, and bumped version metadata to 0.27.1.

### Integrated interface management (v0.27)

- The canonical `interfaces` hierarchy now aligns with arca-router's
  `interfaces … unit … family …` syntax: configure IPv4/IPv6 addresses under
  `unit <n> family inet|inet6 address <cidr>`, VLAN IDs with
  `unit <n> vlan-id <id>`, and interface MTU with `mtu <n>`.
- Aggregated links use `set interfaces <member> ether-options 802.3ad ae0`
  and `set interfaces ae0 aggregated-ether-options lacp active|passive|on`;
  the existing `bond … lacp … members …` and `vlan … unit …` syntax remains
  available as compatibility aliases.
- Tunnel interfaces (`st0`, `st1`, …) support IPIP source/destination
  configuration (`set interfaces st0 tunnel source <ip> destination <ip>`)
  together with unit addresses and MTU.
- The daemon creates/restores VPP host interfaces, bonds, VLAN subinterfaces,
  tunnels, MTU, addresses and interface state on apply and automatically
  recovers missing interfaces plus zone/VRF bindings after a VPP restart.
  `show interfaces [terse|<name>]` displays configured MTU, zones and
  addresses. See [docs/network.md](docs/network.md).

### Shared configuration schema for the SRX-style CLI (v0.26.1)

- A single hierarchy schema now drives `edit`/`up`/`top`, relative
  `set`/`delete`, scoped `show`, Tab completion, `?`, unambiguous
  abbreviations and configuration rendering across every configuration
  hierarchy (`system`, `management`, `telemetry`, `routing`, `interfaces`,
  `vrf`, `applications`, `suricata`, and `security` zones/policies/address-book/
  schedules/NAT/IPsec/flow/threat-feed).
- `show` and `show | display set` are scoped to any `[edit ...]` level;
  relative `show | display set` commands reapply at the same level without a
  diff, including named zones, policies, interfaces, NAT/IPsec/routing objects
  and system/RBAC users.
- Existing shorthand commands remain compatibility aliases, and ambiguous
  abbreviations such as `int` continue to be rejected. See
  [docs/cli.md](docs/cli.md) for the hierarchy and examples.

### Operational baseline and documentation review (v0.26)

- Published short operational baseline procedures and results for Debian 12 and
  Debian 13 amd64 (VPP 26.10): short management/control-plane and ICMP traffic
  load, daemon/VPP recovery restarts, and v0.25↔v0.26 upgrade/downgrade with
  configuration preservation.
- Added reproducible `scripts/operational-baseline.sh` (`check`, `load`,
  `recovery`, `upgrade`, `downgrade`) and consolidated operational guidance,
  results and limitations in [docs/operations.md](docs/operations.md).
- Reconciled README and feature-guide limitations (routing/FRR, Suricata IPS,
  threat feeds, Web UI, REST API, NETCONF locks, Terraform/Ansible) and updated
  compatibility/platform notes.
- No configuration schema or management API breaking changes in v0.26.

### FRR integration, BGP, OSPF and BFD (v0.25)

- Optional FRR integration (`set routing frr ...`) generates FRR configuration
  for BGP neighbors/networks, OSPF interfaces/areas and BFD timers, writes it
  atomically (0600) and reloads FRR via the configured `frr-reload.py`-compatible
  command only when content changes.
- The daemon monitor reads learned dynamic routes from `vtysh` JSON
  (`show ip route json` / IPv6), tracks learned/changed/withdrawn routes and
  synchronizes them into the VPP FIB (`ip route ... via <interface>`).
- Outgoing interfaces map to firewall zones, so route changes/convergence apply
  the zone policy of the active egress zone; route withdrawal removes managed
  VPP routes without touching IPsec/static routes.
- `show security routing` displays FRR/BGP/OSPF/BFD config, route table with
  zones and last error; metrics expose route counts/changes and routing health.
- See [docs/routing.md](docs/routing.md) for configuration, verification and
  limitations.

### REST API, Terraform provider and Ansible modules (v0.24)

- Authenticated HTTPS REST API (`--rest-addr`, `--rest-tls-cert`,
  `--rest-tls-key`, `--rest-users`; disabled by default) with declarative
  `PUT /api/v1/config`, validation, status, config, session, policy, NAT,
  zone, network, system and audit endpoints.
- Idempotent full-configuration apply: reapplying identical configuration
  returns `changed:false` with no data-plane apply or new revision; invalid
  updates leave committed/candidate/pending/running configuration intact;
  apply failures restore the previous configuration.
- RBAC enforced server-side (writes/validation require RBAC enabled; admin for
  apply, operator for validate); secrets redacted unless admin requests
  `include_secrets=true`; actions audited.
- Terraform provider (`integrations/terraform-provider-arca-firewall`) with
  `arca_firewall_config` resource/data source, semantic JSON diff suppression,
  drift detection and non-destructive destroy.
- Ansible collection modules (`integrations/ansible`): `arca_firewall_config`
  with check mode/validate and `arca_firewall_info`.
- See [docs/rest-api.md](docs/rest-api.md) for endpoints, examples and
  limitations.

### Web UI dashboard, session viewer and candidate workflow (v0.23)

- Authenticated HTTPS Web UI (`--web-addr`, `--web-tls-cert`, `--web-tls-key`,
  `--web-users`; disabled by default) with dashboard, server-side filtered and
  paginated session viewer, policy/NAT tracing links, zone matrix, network,
  system/HA and audit views.
- Candidate configuration workflow using the shared CLI/NETCONF lock and engine:
  apply `set`/`delete` commands, Compare (redacted diff), Commit Check
  (authorized as `validate`), Commit Confirmed with timeout/countdown on every
  page, and Commit/confirm.
- RBAC and CSRF enforced server-side; Web changes are denied while RBAC is
  disabled; stale candidate hashes after comparison are rejected; actions are
  audited and pending rollback survives browser disconnect/daemon restart.
- See [docs/web-ui.md](docs/web-ui.md) for setup, permissions and limitations.

### Suricata inline IPS and threat intelligence feeds (v0.22)

- Suricata `mode ids|ips`: IDS mode logs alerts and passes traffic unless
  `block-alerts` blocks the source; IPS mode blocks the triggering 5-tuple flow
  in the VPP plugin (IPv4/IPv6 prerouting) with `block-timeout` expiry.
- `failure-policy pass|drop` controls forwarding when inline inspection (EVE
  log availability) is unavailable; the daemon logs/notifies, exposes health in
  `show security suricata`/status/metrics, and applies the plugin inspection
  drop gate for fail-closed IPS.
- Threat intelligence feeds: `set security threat-feed <name> url <url>
  [interval <seconds>]` fetches IPv4/IPv6/CIDR lists, installs them into the
  plugin blocklist (CIDR-aware, up to 4096 entries), persists the last good
  entries, and retains them on update/parse failure with error notification.
- See [docs/suricata.md](docs/suricata.md) and
  [docs/threat-feeds.md](docs/threat-feeds.md).

### IPsec NAT-T, certificate authentication, IPv6 and multiple traffic selectors (v0.21)

- IPv4/IPv6 IKEv2 endpoints and traffic selectors, including IPv4-in-IPv6 and
  IPv6-in-IPv4 via the IPIP tunnel.
- NAT traversal (NAT-T) enabled by default with `nat-traversal false` to
  disable and `udp-encap` for ESP over UDP 4500; the plugin bypasses local
  IPv4/IPv6 ESP and ESP-in-UDP endpoint pairs.
- Certificate (RSA signature) authentication with `set ipsec local-key <file>`
  and per-profile `auth-method rsa-sig certificate <peer-cert>`.
- Multiple `local-subnet`/`remote-subnet` pairs per profile; each remote
  selector is routed through the tunnel.
- See [docs/ipsec.md](docs/ipsec.md) for syntax and limitations.

### VPP multi-worker support (v0.12)

- Thread-safe `arca_fw` plugin state under VPP worker threads, with a shared
  spinlock protecting sessions, NAT port allocation, counters, events,
  blocklist and reloads.
- `rx-queues <n>` in `vpp-ifaces.conf` (also HA interface setup) distributes
  host-interface RX queues across VPP workers.
- Lab measurements by worker count are published in
  [docs/performance.md](docs/performance.md).

### Management controls, ESP filtering and shared locks (v0.11)

- `set management allowed-source <cidr>` restricts new management connections
  in the Linux nftables management plane and in the NETCONF SSH server.
- Zone policies can match `protocol esp` for transit ESP while local IPsec
  traffic remains protected via local IPsec endpoint pairs; tunnel failure
  routes drop protected traffic instead of leaking cleartext.
- Shared candidate configuration lock across `arcafwctl configure` and NETCONF
  `<lock>`/`<unlock>`, automatically released on disconnect.
- See [docs/management.md](docs/management.md) for configuration, verification
  and limitations.

### Suricata EVE JSON integration (v0.10, updated v0.22)

- Tails Suricata EVE JSON alerts (`suricata` configuration section), logs them
  and exposes recent alerts via `arcafwctl show security suricata` and
  Prometheus metrics.
- Optional automatic source blocking (`block-alerts` / `block-timeout`) using
  the VPP plugin dynamic IPv4/IPv6 blocklist with automatic expiry.
- `mode ids|ips` adds inline IPS flow blocking and `failure-policy pass|drop`
  handles inspection failure with notification.
- See [docs/suricata.md](docs/suricata.md) for configuration, verification and
  limitations.

### NETCONF over SSH (v0.9)

- NETCONF over SSH server (SSH subsystem `netconf`) exposing candidate/running
  configuration, validate, commit, confirmed commit, discard/cancel and
  close-session RPCs.
- Authentication with SSH authorized keys (`/etc/arca-firewall/netconf_authorized_keys`)
  and/or `ARCA_NETCONF_PASSWORD`; default listener is `127.0.0.1:830`.
- See [docs/netconf.md](docs/netconf.md) for deployment, supported RPCs,
  configuration XML and limitations.

### Site-to-site IPsec VPN (v0.8, updated v0.21)

- IKEv2 site-to-site VPN profiles applied through the VPP IKEv2/IPsec plugins,
  with PSK or certificate (RSA signature) authentication, IPv4/IPv6 endpoints
  and selectors, NAT-T/UDP encapsulation and multiple traffic-selector pairs.
- Each profile creates a zone-assigned tunnel interface (`ipsec-<name>`) and
  routes the remote traffic selectors through it; zone policies still apply to
  the protected traffic.
- `arcafwctl show security ipsec` / `show security ipsec sa` display profiles
  and IKEv2 SA status; see [docs/ipsec.md](docs/ipsec.md) for configuration,
  transforms, VPP requirements and limitations.

### Active/standby HA (v0.7)

- Two-node active/standby HA with one or more `arcafw-witness` lease services
  (majority quorum; single witness supported), maintenance mode and documented
  rolling-upgrade procedure for split-brain prevention and fail-closed fencing.
- Configuration and session synchronization from active to standby over TCP/9443;
  existing sessions survive failover.
- The VPP plugin enforces a short forwarding lease, and `arca-firewall-vpp-ifaces`
  / the HA manager promote and demote VPP data interfaces on lease changes.
- See [docs/ha.md](docs/ha.md) for deployment, environment variables, witness
  setup, required management rule (`tcp/9443`) and verification results.

### IPv4 NAT (IPv4 only)

- SNAT with optional source port range (`translate source <ip> [port-range a-b]`).
- DNAT with destination address and optional port translation
  (`translate destination <ip> [translate-port <port>]`).
- Static 1:1 NAT between internal and external zones/addresses.
- Session display shows original source/destination and translated
  source/destination addresses and ports in the same row.
- When a SNAT port range is exhausted, existing flows continue to work, new
  translations are rejected and the translation failure count is recorded
  (`show security nat` and daemon journal).

## Build

Requirements:

- Go 1.27 toolchain for the control plane binaries.
- VPP 26.10 and `vpp-dev` (headers and CMake plugin support) for the VPP plugin.
- `vpp-crypto-engines` at runtime for IPsec (declared as a package dependency).
- Linux `nftables` and `conntrack` for the management plane.

```sh
make test
make build          # bin/arca-firewalld, bin/arcafwctl and bin/arcafw-witness (linux/amd64)
make vpp-plugin     # build/vpp-plugin/vpp_plugins/arca_fw_plugin.so (on a host with VPP dev headers)
DEBIAN_MAJOR=$(. /etc/os-release; echo "$VERSION_ID") make deb  # requires VPP dev headers and dpkg-deb
```

On Debian 12/13 amd64 with VPP 26.10:

```sh
. /etc/os-release
sudo dpkg -i "dist/arca-firewall_0.49.8-1.debian${VERSION_ID}_amd64.deb"
sudo cp /usr/share/doc/arca-firewall/vpp-ifaces.conf.example /etc/arca-firewall/vpp-ifaces.conf
sudoedit /etc/arca-firewall/vpp-ifaces.conf /etc/arca-firewall/config.json
sudo systemctl enable --now vpp arca-firewall-vpp-ifaces arca-firewalld
```

`arca-firewall-vpp-ifaces.service` recreates the configured VPP host interfaces and
addresses after VPP starts or restarts. Supported platforms, upgrade/downgrade
and compatibility policies are in [docs/compatibility.md](docs/compatibility.md);
current operational baseline procedures/results are in
[docs/operations.md](docs/operations.md) (historical v0.6 stability results are
in [docs/stability.md](docs/stability.md)),
active/standby HA deployment and verification are in [docs/ha.md](docs/ha.md),
IPsec VPN configuration is in [docs/ipsec.md](docs/ipsec.md), NETCONF over SSH
is in [docs/netconf.md](docs/netconf.md), Suricata integration is in
[docs/suricata.md](docs/suricata.md), and v0.11 management/ESP/lock controls are
in [docs/management.md](docs/management.md), and multi-worker performance
measurements are in [docs/performance.md](docs/performance.md).

Install the plugin into VPP's plugin directory (for example
`/usr/lib/x86_64-linux-gnu/vpp_plugins/arca_fw_plugin.so`) and restart VPP.
Create VPP interfaces for the data NICs (for example `host-eth1` and
`host-eth2` with `create host-interface` and interface addresses); the daemon
binds zone names to VPP interface names from the configuration. Keep the
management NIC on Linux and assign it to the `mgmt` zone.

Install the binaries and `packaging/systemd/arca-firewalld.service`, write
`/etc/arca-firewall/config.json` (see `configs/example.json`), and start the
service. The initial configuration must include a management permit rule,
otherwise the management input policy denies new management connections.

```sh
sudo systemctl enable --now arca-firewalld
sudo arcafwctl show system status
sudo arcafwctl configure
```

## CLI examples

```
arca-fw> configure
arca-fw# set security zones security-zone trust
arca-fw# set security zones security-zone untrust
arca-fw# set security zones security-zone trust interfaces host-eth1
arca-fw# set security zones security-zone untrust interfaces host-eth2
arca-fw# set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443
arca-fw# set security policies from-zone trust to-zone untrust policy allow-https then permit
arca-fw# edit security policies from-zone trust to-zone untrust policy allow-https
[edit security policies from-zone trust to-zone untrust policy allow-https]
arca-fw# set match source-address 192.0.2.0/24
[edit security policies from-zone trust to-zone untrust policy allow-https]
arca-fw# top
[edit]
arca-fw# show | compare
arca-fw# show configuration | display set
arca-fw# commit check
arca-fw# commit
arca-fw# run show security policies
arca-fw# run show security flow session | match allow | count
```

### Address sets, DNS, schedules and diagnostics (v0.14)

```
arca-fw# set security address-book global address office-a 192.0.2.0/24
arca-fw# set security address-book global address office-b 198.51.100.0/24
arca-fw# set security address-book global address web dns-name app.example.com
arca-fw# set security address-book global address-set office address office-a
arca-fw# set security address-book global address-set office address office-b
arca-fw# set security schedules work daily start-time 09:00 end-time 17:00 days mon tue wed thu fri
arca-fw# set security policies from-zone trust to-zone untrust policy allow-office match application arca-https source-address [ office office-a ]
arca-fw# set security policies from-zone trust to-zone untrust policy allow-office description allow office hours
arca-fw# set security policies from-zone trust to-zone untrust policy allow-office scheduler-name work
arca-fw# set security policies from-zone trust to-zone untrust policy allow-office then permit
arca-fw# set security policies from-zone trust to-zone untrust policy allow-office then log session-init
arca-fw# show security policies diagnostics
```

### VLANs, LACP and VRFs (v0.15)

```
arca-fw# set vrf blue table 10
arca-fw# set vrf red table 20
arca-fw# set interfaces host-eth1 vlan 100 unit host-eth1.100 zone trust
arca-fw# set interfaces host-eth2 vlan 100 unit host-eth2.100 zone untrust
arca-fw# set interfaces host-eth1.100 vrf blue
arca-fw# set interfaces host-eth2.100 vrf red
arca-fw# set interfaces bond0 lacp mode active members ens19 ens20 zone trust
arca-fw# set interfaces bond0 vrf blue
```

### DoS protection and spoofing protection (v0.16)

```
arca-fw# set security zones security-zone trust protection max-sessions 1000
arca-fw# set security zones security-zone trust protection session-rate 100
arca-fw# set security zones security-zone trust protection session-burst 200
arca-fw# set security zones security-zone trust protection packet-rate 10000
arca-fw# set security zones security-zone trust protection anti-spoof
arca-fw# set security zones security-zone trust protection allowed-source 192.0.2.0/24
arca-fw# show security zones protection
```

### Telemetry, top talkers and packet tracing (v0.17)

```
arca-fw# set telemetry ipfix collector 192.0.2.50 port 4739 protocol udp source-id 1 interval 30
arca-fw# set telemetry syslog host 192.0.2.60 port 514 protocol udp facility local0
arca-fw# show security flow session protocol tcp destination-port 443 source-prefix 192.0.2.0/24
arca-fw# show security flow session summary
arca-fw# show security flow session top-talkers 10
arca-fw# show security policies detail from-zone trust to-zone untrust
arca-fw# show security packet-trace in-interface host-eth1 to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
arca-fw# show security policies | display json
```

### HA incremental sync, virtual MAC and path monitoring (v0.18)

```
# /etc/arca-firewall/vpp-ifaces.conf
ens19 host-ens19 mac 02:00:00:00:00:19 virtual-mac 02:00:00:00:aa:19 10.10.1.1/24

# /etc/arca-firewall/ha.env
ARCA_HA_WITNESS=http://192.0.2.100:9500,http://192.0.2.101:9500,http://192.0.2.102:9500
ARCA_HA_FULL_SYNC_SECONDS=30
ARCA_HA_PATH_TARGETS=192.0.2.1,198.51.100.1
ARCA_HA_PATH_INTERVAL_MS=1000
ARCA_HA_PATH_FAILURES=3

arca-fw> show system status
```

### Configuration history, audit, RBAC and gRPC (v0.19)

```
arca-fw# commit comment allow office web
arca-fw# show system commit
arca-fw# rollback 1
arca-fw# show | compare rollback 1
arca-fw# show system audit limit 20
arca-fw# set system rbac enabled true
arca-fw# set system rbac user alice role admin
arca-fw# set system rbac user bob role operator
arca-fw# set system rbac user carol role read-only
sudo arcafwctl --user alice save /tmp/fw.set
```

### NAT pools, twice NAT and hairpin NAT (v0.20)

```
arca-fw# set security nat pool web-pool address 198.51.100.1
arca-fw# set security nat pool web-pool address 198.51.100.2
arca-fw# set security nat pool web-pool port-range 40000-40100
arca-fw# set security nat snat snat-pool from-zone trust to-zone untrust protocol tcp destination-port 443 translate source-pool web-pool
arca-fw# set security nat twice twice-web from-zone trust to-zone untrust protocol tcp destination-port 8080 destination-address 203.0.113.10 translate source 192.0.2.1 translate destination 10.0.0.20 translate-port 80
arca-fw# set security nat hairpin hairpin-web from-zone trust to-zone trust protocol tcp destination-port 443 destination-address 198.51.100.10 translate source 192.0.2.1 translate destination 10.0.0.30 translate-port 443
```

### IPsec IPv6, NAT-T, certificate auth and multiple selectors (v0.21)

```
arca-fw# set ipsec local-key /etc/arca-firewall/ipsec/local.key
arca-fw# set security ipsec profile site6 zone untrust interface host-ens20 local-address 2001:db8:1::1 remote-address 2001:db8:2::1 local-subnet 2001:db8:10::/64 remote-subnet 2001:db8:20::/64 local-subnet 2001:db8:11::/64 remote-subnet 2001:db8:21::/64 auth-method rsa-sig certificate /etc/arca-firewall/ipsec/peer.pem nat-traversal true udp-encap initiator
```

### Suricata IPS and threat feeds (v0.22)

```
arca-fw# set suricata enabled true
arca-fw# set suricata eve-log /var/log/suricata/eve.json
arca-fw# set suricata mode ips
arca-fw# set suricata failure-policy drop
arca-fw# set security threat-feed badhosts url https://192.0.2.10/badhosts.txt interval 3600
arca-fw# commit
arca-fw# show security suricata
arca-fw# show security threat-feed
```

Tab completes commands, keywords and configured values; `?` lists candidates.
Legacy shorthand commands such as
`set policy trust untrust allow-https match protocol tcp destination-port 443 then permit`
continue to work as aliases.

Configuration can be exported and reloaded in set format:

```
arca-fw# show configuration | display set > /tmp/fw.set
arca-fw# load set /tmp/extra.set
arca-fw# load set terminal
set security address-book extra address 192.0.2.0/24
EOF
arca-fw# load override /tmp/fw.set
arca-fw# commit check
arca-fw# commit and-quit
```

Single-command use:

```sh
sudo arcafwctl 'show | compare'
sudo arcafwctl show security policies
sudo arcafwctl show security flow session
sudo arcafwctl show security nat
sudo arcafwctl show security ipsec
sudo arcafwctl show security suricata
sudo arcafwctl show security address-book
sudo arcafwctl show security applications
sudo arcafwctl show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
sudo arcafwctl show system events
sudo arcafwctl show system status
sudo arcafwctl backup /tmp/arca-firewall-backup.json
sudo arcafwctl restore /tmp/arca-firewall-backup.json
curl -s http://127.0.0.1:9101/metrics | head
sudo arcafwctl set flow timeout udp 30
sudo arcafwctl commit confirmed 5
sudo arcafwctl commit
```

### Address books and application sets

```
arca-fw# set security address-book corp-nets address 192.0.2.0/24
arca-fw# set security address-book server-net address 198.51.100.10
arca-fw# set applications application https protocol tcp destination-port 443
arca-fw# set applications application http protocol tcp destination-port 80
arca-fw# set applications application-set web application https
arca-fw# set applications application-set web application http
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web match application-set web source-address-book corp-nets destination-address-book server-net
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web then permit
```

### IPv6 and dual-stack

```
arca-fw# set address-book v6-nets address 2001:db8:1::/48
arca-fw# set application icmpv6-echo protocol icmpv6
arca-fw# set policy trust untrust allow-icmpv6 match application icmpv6-echo then permit
arca-fw# set policy trust untrust allow-v6-web match protocol tcp destination-port 443 source-address-book v6-nets then permit
arca-fw# commit check
arca-fw# commit
```

### NAT

```
arca-fw# set nat snat snat-udp from-zone trust to-zone untrust protocol udp destination-port 5000 source-address 192.0.2.10 translate source 198.51.100.1 port-range 40000-40001
arca-fw# set nat dnat dnat-web from-zone untrust to-zone trust protocol tcp destination-port 8080 destination-address 192.0.2.10 translate destination 192.0.2.20 translate-port 80
arca-fw# set nat static static-1 internal-zone trust external-zone untrust internal-address 192.0.2.30 external-address 198.51.100.30
arca-fw# commit check
arca-fw# commit
arca-fw# show security nat
```

## Limitations

- IPv6 NAT/NAPT is not implemented (classic NAT rules are IPv4 only; see
  [docs/nat.md](docs/nat.md)). NAT64/NPTv6 rely on the VPP `nat64`/`npt66`
  plugins (`npt66` is disabled by default), DNS64 synthesis is provided by an
  external resolver, and CGNAT uses deterministic per-host port blocks
  (ports 1024..65535; see [docs/nat64.md](docs/nat64.md)).
- IPsec is site-to-site IKEv2; proposals configure transforms, while per-profile
  SA lifetimes and PFS group selection are stored/rendered but not exposed by
  the VPP 26.10 IKEv2 profile CLI used here. IKEv2 client profiles, CA-chain/CRL
  validation, multiple local keys and custom `ipsec-over-udp` ports are not
  implemented. VPP 26.10 negotiates one traffic-selector range per side, so
  multiple selector pairs use a covering CIDR in the profile while routing only
  the configured remote selectors. See [docs/ipsec.md](docs/ipsec.md).
- HA is active/standby for two nodes with one or more required witness
  services; there is no preemption or VRRP, an even witness count requires all
  witnesses, and losing more than `N - quorum` witnesses stops forwarding by
  design (see [docs/ha.md](docs/ha.md)).
- Integrated interface management (v0.27) configures VPP host interfaces,
  bonds, VLAN subinterfaces, IPIP tunnels, MTU and addresses from the CLI and
  automatically restores interfaces and zone/VRF bindings after a VPP restart.
  `/etc/arca-firewall/vpp-ifaces.conf` and `arca-firewall-vpp-ifaces.service`
  remain supported for MAC/RX-queue/HA state control; do not configure
  conflicting addresses in both places.
- The `arca_fw_plugin` supports VPP worker threads with 64 sharded session/NAT/
  counter tables, a short-lived global session index lock and a global NAT-port
  ownership lock for new allocations; per-shard lock-free counters and
  lock-free session indexing are future work. See
  [docs/performance.md](docs/performance.md).
- FRR integration is external: the daemon renders FRR configuration and reloads
  it via a configured `frr-reload.py`-compatible command. Route sync installs
  next-hop IPs, output interfaces, ECMP paths and VRF table IDs
  (`ip route ... table <id> via <next-hop> <interface>`) in the VPP FIB for
  BGP/OSPF/IS-IS dynamic routes and configured static routes; prefix lists and
  policy statements are defined by arca-firewall and rendered as FRR route
  maps. Route state/counters remain in-memory and are not HA-synchronized. See
  [docs/routing.md](docs/routing.md).
- Suricata `mode ips` remains EVE-log-driven and blocks the triggering 5-tuple
  after the alert is observed; `mode inline` (v0.37) holds new flows for a
  synchronous verdict over a Unix socket using a per-policy `then inspect`
  flag, with configurable timeout and `failure-policy pass|drop`. Inline mode
  requires an external evaluator (`verdict-command` or injected evaluator),
  Suricata is not embedded and traffic is not mirrored; the plugin socket call
  runs on the packet path (bounded by `inspection-timeout`), inspection health
  is based on EVE log availability/readability, and blocks/verdict state are
  in-memory and not HA-synced. Threat feeds are plain-text IP/CIDR blocklists
  with local state caching and no HA synchronization. See
  [docs/suricata.md](docs/suricata.md) and [docs/threat-feeds.md](docs/threat-feeds.md).
- Web UI and REST API are disabled by default, require HTTPS and authentication
  (local Basic users, external RADIUS/TACACS+ Basic, Bearer API tokens/OIDC and
  optional mTLS client certificates), and require RBAC enabled for changes (Web
  UI also uses CSRF tokens and shared configuration locks). Interactive OIDC
  browser login is not implemented, and REST remains a declarative
  full-configuration API plus individual zone/policy resources. Web UI v0.40
  provides structured policy-order/address/NAT editors, candidate impact review
  and flow tracing; editing other configuration sections still uses raw
  `set`/`delete` commands. See [docs/history-rbac.md](docs/history-rbac.md),
  [docs/web-ui.md](docs/web-ui.md) and [docs/rest-api.md](docs/rest-api.md).
- NETCONF uses the `urn:arca-firewall:config:1.0` YANG/XML model (v0.39 adds
  the embedded YANG module and partial `edit-config` operations for hostname,
  zones, interfaces and policies; legacy full replacement remains the default).
  It still does not implement startup datastore, `<copy-config>`, kill-session
  or subtree filtering; candidate `<lock>`/`<unlock>` is shared with the CLI
  and released on disconnect. gNMI (v0.39) supports Capabilities/Get/Set and
  ONCE/POLL Subscribe; streaming subscriptions are not implemented. See
  [docs/netconf.md](docs/netconf.md).
- Management plane policies (`to-zone local`) are enforced on Linux with
  nftables and conntrack; transit/NAT traffic bypasses Linux. Management source
  allowlists apply to new connections; configuration locks are per-daemon and
  not HA-synchronized. See [docs/management.md](docs/management.md).
- The metrics endpoint listens on loopback by default and has no authentication;
  pass `--metrics-addr 0.0.0.0:9101` (or the desired address) to expose it to a
  protected Prometheus network.
- Policy/configuration changes reload the complete VPP plugin configuration
  atomically rather than incrementally updating rules.
- Terraform provider and Ansible modules require the REST API and an RBAC admin
  credential; v0.39 adds individual `arca_firewall_zone` and
  `arca_firewall_policy` Terraform resources backed by partial REST endpoints.
  Terraform `destroy` only removes state for the full-config resource (retains
  firewall configuration), while individual resources delete only their object;
  live `ansible-playbook` collection tests are not bundled. See
  [docs/rest-api.md](docs/rest-api.md).
- SNMPv3 is read-only Get/GetNext/GetBulk (SHA/SHA-256 + AES-128-CFB); SNMPv1/v2c,
  SET and traps are not implemented. Packet capture uses host `tcpdump` and
  writes files on the daemon host under `/var/lib/arca-firewall/captures/`.
  Support bundles exclude secrets and captures by default; explicit inclusion
  flags are audited. See [docs/telemetry.md](docs/telemetry.md).
- Transparent bridge filtering applies zone policies to bridged IPv4/IPv6
  traffic without NAT; ARP/non-IP frames and IPv6 ND/ICMPv6 errors pass to keep
  neighbor discovery working. Use separate VLAN subinterfaces and bridge
  domains per VLAN; provider bridging (QinQ) is not supported. See
  [docs/network.md](docs/network.md).
- WireGuard in this integration supports IPv4 outer endpoints and IPv4 inner
  prefixes, requires a configured peer endpoint and one inner CIDR per
  interface. IKEv2 remote access uses a fixed per-client public endpoint/tunnel
  for VPP IKEv2 (dynamic endpoints use WireGuard); CA-chain/CRL revocation is
  not implemented and revocation uses `revoked`/`disabled`/delete.
- Multi-WAN health probes use the host `ping` command by default; install
  `iputils-ping` or inject a custom prober. Failover reroutes new flows and the
  main default route, while established sessions remain pinned to their
  original WAN until expiry/TCP close. Per-WAN SNAT requires matching rules for
  the selected egress zone; see [docs/routing.md](docs/routing.md).
- Operational baseline numbers are short VM observations, not performance
  guarantees; the 168-hour sustained load test is planned after v1.0. See
  [docs/operations.md](docs/operations.md).
