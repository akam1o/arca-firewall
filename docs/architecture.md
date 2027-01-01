# Architecture

English | [日本語](architecture.ja.md)

The transit data plane is the VPP `arca_fw_plugin`; the management plane stays
on Linux.

```
arcafwctl (interactive / single command)
    │ JSON over Unix socket /run/arca-firewall/arcafw.sock
    ▼
arca-firewalld
    ├── candidate configuration (edited by set/delete/rollback)
    ├── committed configuration + pending confirmed commit
    ├── persistent state /var/lib/arca-firewall/state.json
    ├── committed configuration /etc/arca-firewall/config.json
    ├── optional HA manager (witness lease, peer sync on :9443)
    └── data plane
          ├── VPP arca_fw_plugin (VPP 26.10)
          │     ├── ip4-unicast prerouting: sessions + DNAT/static inbound
          │     ├── ip4-output postrouting: policy, sessions, SNAT/static outbound
          │     └── l2-output-ip4/ip6: transparent bridge policy + sessions
          └── Linux management plane (nftables table inet arca_fw_local)
```

## Configuration model

- `address_books` maps a name to a list of IPv4/IPv6 addresses/CIDRs.
- `applications` defines reusable protocol/destination-port matches;
  `application_sets` groups named applications. A policy references an
  application or application set through its `application` field.
- Zones are named groups of interfaces. The reserved `local` zone represents
  the firewall itself and is used only as a policy destination.
- `interfaces` maps an interface to one zone. Interfaces used by transit
  policies/NAT are VPP interface names (for example `host-eth1`); management
  interfaces (for example `eth0`) remain Linux interfaces.
- `nat_rules` defines SNAT, DNAT and static NAT rules.
- `policies` is an ordered list; within a source/destination zone pair the first
  matching rule wins. Transit rules apply to VPP interfaces; `to-zone local`
  rules apply to the Linux management plane.
- `flow` sets the session table limit and TCP/UDP/ICMP timeouts.
- Policies and applications support `tcp`, `udp`, `icmp`, `icmpv6` and `any`;
  TCP/UDP policies match both IPv4 and IPv6 unless restricted by addresses.

Validation runs on `commit` and `commit check`: undefined zone, address-book,
application and application-set references, invalid protocols/ports/addresses,
NAT parameters, duplicate policies and invalid limits are rejected before
touching the data plane.

## VPP plugin mapping

- The daemon renders a text configuration (`FLOW`, `IFACE`, `RULE`, `SNAT`,
  `DNAT`, `STATIC`) and loads it atomically with `vppctl arca-fw load <file>`.
- `arca-fw-prerouting` on `ip4-unicast` looks up active sessions by 5-tuple.
  Established forward packets get forward NAT; reverse packets get reverse NAT.
  New flows matching DNAT/static-inbound rules get destination translation and
  a pending session before route lookup.
- IPv6 feature nodes (`arca-fw-prerouting-v6` on `ip6-unicast` and
  `arca-fw-postrouting-v6` on `ip6-output`) implement the same first-match
  policy/session logic for IPv6; ICMPv6 errors (types 1-4) are passed for
  PMTUD/ND, and IPv6 sessions are stored in the same 40-byte bihash.
- `arca-fw-postrouting` on `ip4-output` evaluates first-match zone-pair policy
  for new flows (original source, post-DNAT destination/port), creates sessions,
  applies SNAT/static-outbound translation and rewrites source/port/checksums.
- SNAT port ranges allocate unique translated source ports per protocol/source
  IP; when exhausted, the new flow is dropped, existing sessions are untouched
  and the translation failure counter is incremented.
- `vppctl arca-fw show rules` returns rule hits, NAT attempts and global stats
  (default drops, session limit drops, NAT failures, active sessions, limit).
- `vppctl arca-fw show sessions` returns active sessions with original and
  translated endpoints, protocol, applied rule and remaining expiry.
- Reloading configuration preserves sessions whose permit rule and NAT rule
  still exist and removes sessions for deleted rules.

## Management plane and recovery

- `to-zone local` policies (IPv4 and IPv6) are rendered to Linux nftables table
  `inet arca_fw_local` with conntrack marks; locally originated firewall traffic
  receives mark `0x1` so replies are accepted.
- `commit` validates, applies atomically, and updates the committed
  configuration.
- `commit confirmed N` applies the candidate and persists a deadline plus the
  previous committed configuration; a timer restores the previous configuration
  at the deadline unless confirmed first.
- On daemon startup a fail-closed VPP configuration (no rules/interfaces) is
  loaded first so transit forwarding is denied until persisted policy is
  restored.
- If an apply fails, the previous configuration is restored. If restoration also
  fails, the fail-closed configuration stays active and a critical error is
  recorded and logged.
- The daemon monitors NAT failure counters and logs new translation failures.

## Observability and backup

- The VPP plugin keeps a ring of session START/CLOSE events (timeout,
  rule-removed, config-reload, tcp-close, tcp-reset). The daemon polls and
  drains them every second, logs them, and keeps the recent events for
  `show system events`.
- `arca-firewalld` serves Prometheus text metrics on `--metrics-addr`
  (default `127.0.0.1:9101`): per-policy hits/decisions, default and
  management drops, session-limit drops, NAT translation failures and active
  session count/limit.
- `arcafwctl backup <file>` exports the committed configuration as a JSON
  bundle (`format`, `version`, checksum, config). `restore` verifies the
  format/version/checksum and configuration validation, applies the bundle
  atomically with the same restore-on-failure behavior as commit, persists it,
  and clears any pending confirmed commit.

## NAT pools, twice NAT and hairpin NAT (v0.20)

- `internal/config` adds `NATPools` and SNAT `TranslateSourcePool`, plus NAT
  rule kinds `twice` and `hairpin` combining source and destination
  translation. Validation covers pool addresses/port ranges, undefined pools,
  single source vs pool exclusivity and required translations.
- `RenderVPPConfig` emits `SNAT_POOL` for pool SNAT rules and `TWICE` for
  twice/hairpin rules. The VPP plugin parses pools into per-rule IPv4 address
  lists, allocates the first pool address/port with a free translation (or
  preserves source port without a port range), and increments `nat_failures`
  when the pool is exhausted while existing sessions continue.
- Twice/hairpin rules apply destination translation in prerouting (before
  policy lookup) and source translation in postrouting (after permit) using the
  same session entry, giving bidirectional translation. `TraceFlow` predicts
  pool/twice/hairpin translations.

## IPS evaluator validation and Suricata coverage (v0.44)

- `validateSuricataConfig` requires `verdict-command` when Suricata is enabled
  in `inline` mode, and `Engine.validateInlineEvaluatorLocked` checks at
  `commit check`/commit/confirmed commit that the command exists and is
  executable (skipped when tests inject a `VerdictEvaluator`).
- `scripts/suricata-live-validation.sh` validates a live Suricata binary/rules
  and optional pcap EVE alert replay. New-flow decisions are enforced by the
  VPP plugin + daemon verdict socket + `verdict-command`; packet/stream
  inspection remains Suricata's own EVE/alert path (no embedding/mirroring).

## Management authorization and rescue configuration (v0.43)

- `Engine.requestCommandLocked` implements `request system configuration rescue
  save`: admin-only (`configure` token scope), audited, writes the committed
  configuration as a checksummed `backupBundle` to `RescuePath` (mode 0600).
- `rollback rescue` verifies the rescue bundle format/version/SHA-256 and
  validates the config before replacing the candidate; it respects the shared
  configuration lock and never applies immediately. Missing/corrupt/invalid
  files leave the candidate unchanged.
- `Config.RedactedClone` clears secret fields for read/display paths. CLI show
  config/display set/compare, gNMI `GNMIConfig`, NETCONF `get`/`get-config` and
  structured CLI output use redaction; Web/REST/gRPC already redact. `backup`
  is admin-only because restore bundles contain secrets.

## Incremental data plane updates and statistics collection (v0.42)

- The `arca_fw` plugin distinguishes full `load` from incremental `update`.
  Reload snapshots old rule/NAT tables, copies unchanged counters on `update`,
  and prunes only sessions whose rule key/NAT name was removed or whose rule/NAT
  definition changed (releasing NAT port claims). Unaffected sessions, NAT
  mappings and counters remain intact.
- `VPPDataPlane.Apply` sends `update` after the initial applied configuration
  and `load` for the first apply/fail-closed/recovery; `SyncPolicyRoutes` uses
  incremental update.
- `show rules`, `show sessions` and `export sessions` avoid all-shard locks:
  rule/NAT counters are aggregated per shard under short per-shard locks, and
  sessions are copied per shard then formatted/output after unlocking.
  Configuration reload and counter snapshots use the plugin config lock and
  shard locks in a consistent order.

## Web UI editors and traffic analysis (v0.40)

- `internal/webui` adds structured candidate editor endpoints
  (`/configuration/policy-move`, `/configuration/address`, `/configuration/nat`
  and `/api/configuration/*`) that validate RBAC/CSRF/optional `expected_hash`,
  generate CLI-equivalent `insert`/`set`/`delete` commands from the candidate
  snapshot, and call `Engine.WebApply` so lock, audit and candidate semantics
  match the CLI/NETCONF path.
- `Engine.WebSnapshot` now includes address books, global named addresses,
  candidate policies/NAT rules and the rendered v0.38
  `config.AnalyzePolicyImpact` report (diff + impact review before commit).
- `Engine.WebTrace` (`/trace`, `POST /api/trace`) evaluates the flow with
  `Config.TraceFlow` against committed and candidate configs, then correlates
  matching active/ended sessions, recent session events, Suricata alerts and
  relevant audit entries. The session detail view links to a pre-populated
  trace.

## YANG, partial NETCONF, gNMI and individual resources (v0.39)

- `internal/yang` embeds `arca-firewall.yang` (module `arca-firewall`, namespace
  `urn:arca-firewall:config:1.0`, revision `2026-12-31`) and exposes its NETCONF
  capability; the NETCONF hello advertises it.
- `internal/netconf/partial.go` parses raw `<config>` XML into a node tree and
  applies partial `edit-config` operations (`merge`, `replace`, `create`,
  `delete`, `remove`, `none`) to `hostname`, `zones`, `interfaces` and
  `policies`. It uses the same `config` normalization/validation as CLI edits,
  preserves unrelated configuration, rejects conflicting create/delete
  operations and is idempotent for merge. Legacy full replacement remains when
  no operation/default-operation is present.
- `internal/gnmi` implements gNMI `Capabilities`, `Get`, `Set` and ONCE/POLL
  `Subscribe` over gRPC using `github.com/openconfig/gnmi`. Paths cover
  `/config`, `/zones`, `/interfaces` and `/policies`; `Set` delegates to
  `Engine.GNMIApply`, which applies atomically with CLI-equivalent validation and
  idempotent no-op behavior.
- REST individual endpoints (`/api/v1/config/zones/{name}` and
  `/api/v1/config/policies/{from}/{to}/{name}`) call `Engine.RESTPartialApply`,
  which supports optimistic concurrency (`expected_hash`/`If-Match`) conflict
  rejection (HTTP 409), preserves unrelated config/order, and reuses the same
  validate/apply/rollback/revision path. The Terraform provider adds
  `arca_firewall_zone` and `arca_firewall_policy` resources over these
  endpoints.

## Documentation index and feature support matrix (v0.49.1)

- [docs/README.md](README.md) indexes all guides by installation, configuration,
  operations and recovery, automation and reference;
  [feature-matrix.md](feature-matrix.md) separates current candidate evidence
  from historical measurements and labels features missing live L3/L4 traffic
  tests as `Experimental`; [cli-comparison.md](cli-comparison.md) and
  [deployment-examples.md](deployment-examples.md) provide CLI comparisons and
  validated configuration examples.

## Automated builds and distribution (v0.49.0)

- GitHub Actions runs Go race tests, Debian 12/13 VPP plugin builds,
  package build/install and live API smoke tests; the tag workflow assembles
  checksums, CycloneDX SBOMs, license review, validation reports and Sigstore
  signatures; see [release-automation.md](release-automation.md).

## Implementation and validation review (v0.48.26)

- [feature-review.md](feature-review.md) traces each feature from configuration
  to observation, records evidence levels/gaps and keeps lab-gated features
  Experimental until live L3/L4 validation passes.

## VPP Binary API and IPS integration (v0.48.25)

- Generated API handlers register through `arca_fw.api.c` and
  `setup_message_id_table()` with plugin message ID offsets; QoS monitor adds
  reconnect/CLI comparison.
- IPS gate distinguishes pending/denied and retains bounded per-worker packet
  slots with timestamps and timeout reclamation. Both features remain
  Experimental until lab L3/L4 validation passes.

## Data-plane diagnostics (v0.48.24)

- `security flow traceoptions` bounds trace file/match/records/duration/max-size;
  `show security flow drop-statistics` reports drop/NAT/zone/worker counters;
  VPP plugin tracks per-worker packet observations exposed in `show datapath`
  and Prometheus.

## VPP first-packet gate (v0.48.23)

- Routed/bridged IPv4/IPv6 paths call `ips_first_packet_gate` with bounded
  first-packet store/release/reclaim accounting and original-worker resumption.

## Live read-only VPP Binary API build (v0.48.22)

- CMake generates `arca_fw.api` bindings and compiles read-only API handlers;
  GoVPP-compatible reader adds QoS snapshot retrieval and CLI comparison.

## Modular VPP plugin (v0.48.21)

- Module ownership headers (`arca_fw_sessions.h`, `nat.h`, `qos.h`, `ips.h`,
  `stats.h`, `api.h`, aggregated by `arca_fw_modules.h`) document locks and
  buffers per module; `arca_fw.c` remains one translation unit.

## Indexed IPS verdict processing (v0.48.20)

- VPP plugin indexes verdict cache and pending requests by flow-key hash
  buckets; duplicate requests are suppressed and worker startup failure applies
  failure policy without synchronous I/O fallback.

## Data-plane counter accuracy (v0.48.19)

- Plugin packet counters increment per forwarding node pass; shard lock
  acquisitions/contention are separate counters exposed through `show datapath`,
  Go `DatapathStats` and Prometheus.

## Live GoVPP integration (v0.48.18)

- `vpp-plugin/arca_fw.api` defines read-only stats/session/QoS messages;
  `arca_fw_api_handlers.c` holds generated-API handler skeleton. Go
  `VPPBinaryRPC`/`VPPRPCReader` adapts an injected GoVPP-compatible RPC transport
  to `VPPBinaryReader`.

## First-packet resumption and stale verdicts (v0.48.17)

- `FirstPacketPipeline` pairs `AsyncVerdictQueue` with `FirstPacketBuffer` for
  exactly-once allow resumption, deny drop, saturation/timeout reclamation and
  generation-based stale verdict invalidation (`Reset`/`Reload`).

## Read-only VPP Binary API (v0.48.16)

- `VPPBinaryReader`/`VPPBinaryMonitor` manage read-only binary API stats and
  session reads with reconnect-on-restart; `CompareVPPBinaryWithCLI` and
  `CLIStatsFromVPPOutput` compare binary results with VPP CLI snapshots.

## Data-plane monitoring and benchmarks (v0.48.15)

- VPP plugin `show datapath` reports worker count, shard count, packet count,
  lock-wait count/microseconds and inline verdict counters; Go
  `ParseVPPShowDatapath`/`DatapathStats` and daemon Prometheus expose
  `arca_firewall_vpp_*` metrics. Benchmark script rejects failed traffic
  generation or missing measurements.

## Parallel QoS (v0.48.14)

- `qos_apply` classifies lock-free from immutable config and locks only the
  selected class (`qos_class_locks[idx]`) for token-bucket police/rate and
  counters; shared per-class buckets preserve aggregate rates across workers
  while unrelated classes do not contend.

## Policy/NAT lookup and incremental expiry (v0.48.13)

- VPP config load builds `pair_rule_head`/`rule_next` per-zone-pair candidate
  lists; packet lookup walks only the matching zone pair in first-match order.
- Per-shard `cleanup_cursor` and `fw_sessions_cleanup_step` reclaim expired
  sessions in bounded batches during packet processing; regression tests verify
  first-match/NAT equivalence after adding non-matching rules.

## Parallel IPS verdicts (v0.48.12)

- `AsyncVerdictQueue` supports multiple background workers and pending/cache
  indexing with duplicate suppression; `Submit` is non-blocking and zero
  workers saturate into failure policy. VPP plugin starts 4 verdict pthreads.

## First-packet buffering for IPS (v0.48.11)

- `suricata.FirstPacketBuffer` bounds first packets per flow by packet count,
  bytes and wait time; `OnVerdict` releases allow payloads exactly once or drops
  on deny, `Expire`/`Clear` reclaim on timeout/reload. VPP plugin adds bounded
  buffer constants/accounting hooks and reload clear.

## Parallel session/NAT/QoS processing (v0.48.10)

- Session index operations use 64 striped hash locks (`hash_locks`) keyed by
  flow key; NAT port ownership uses 64 striped `nat_port_locks` keyed by
  IP/protocol/VRF and a rotating atomic allocation hint.
- `qos_enabled` lets packet paths and `qos_apply` bypass classification/locking
  when QoS is unconfigured; when enabled, shared class token buckets under
  `qos_lock` preserve aggregate rates across workers. Concurrent config and
  statistics read tests cover engine synchronization.

## Async IPS verdict isolation (v0.48.9)

- VPP packet paths call `inline_verdict_async`: cache hit returns immediately,
  otherwise a bounded queue (256) is submitted to a dedicated pthread worker;
  pending flows are held without creating sessions and forwarding workers take
  only a short verdict mutex (no shard lock during external I/O).
- Queue saturation applies failure policy and increments `inline_queue_drops`;
  config reload bumps `verdict_gen`, clears cache/queue and discards in-flight
  old-generation results. `internal/suricata.AsyncVerdictQueue` models and tests
  delay/outage/timeout/saturation/concurrency behavior.

## VPP coverage and parallel baseline (v0.48.8)

- `docs/vpp-coverage.md` maps routed/bridged IPv4/IPv6 nodes, shard/hash/NAT/QoS
  locks, synchronous inline verdict I/O and unsupported features.
- `scripts/vpp-performance-baseline.sh` records VPP metadata, `show rules`,
  optional traffic output and baseline conditions into JSON/Markdown reports;
  it skips cleanly without VPP. `internal/dataplane/vpp_coverage_test.go`
  verifies plugin hooks and documentation coverage.

## Automated release validation (v0.48.7)

- `scripts/release-validation.sh` records every check with mandatory flag,
  status (`PASS`/`FAIL`/`SKIP`/`NOT RUN`), duration, reason and command, then
  generates JSON, JUnit XML and Markdown reports via Python with environment
  metadata and `release_ready`.
- Mandatory checks must all be `PASS`; skipped/failed/missing mandatory checks
  set `release_ready=false`, add blocking entries and exit non-zero. Optional
  lab scripts may skip. `Makefile` targets and a self-test cover report
  generation and blocking behavior.

## Live QoS measurements and support boundaries (v0.48.6)

- `internal/qos` per-packet results retain class/input/output DSCP metadata for
  queued packets, and tests verify unmarked IPv4/IPv6 matched-class marking and
  unmatched DSCP preservation.
- VPP `arca_fw` enforces routed IPv4/IPv6 DSCP marking and token-bucket
  policing/rate limits; queue-based shaping/priority scheduling and bridged QoS
  are not implemented in VPP (documented in `docs/qos.md`). The Go engine models
  queueing/shaping/priority/latency.
- `scripts/qos-live-validation.sh` adds optional iperf3 throughput, receiver
  DSCP capture and DSCP-marked probes.

## End-to-end DHCP responder (v0.48.5)

- `dhcp.UDP4Responder` wraps a `net.PacketConn`, parses DHCPv4 packets, invokes
  a handler (daemon server or relay) and writes replies back to the sender.
- Daemon end-to-end tests exercise real UDP client/server exchange, relay
  forwarding via `giaddr`/option 82, renewal, restart persistence and
  DHCPv6-PD/RA prefix updates with arca-firewall itself as responder.

## Junos-style CLI consistency (v0.48.4)

- `rollback load <revision>` is accepted as a candidate-only alias of
  `rollback <revision>`; `rollback <revision>` remains candidate-only in
  arca-firewall for safety. `commit confirmed` accepts omitted minutes
  (default 10).
- Completion exposes `rollback load` and revision candidates, and default/
  minute candidates for `commit confirmed`.
- Shared CLI acceptance tests and `scripts/cli-consistency-validation.sh`
  verify navigation, candidate editing, set-output round trip (including policy
  order/inactive state, QoS and DHCP), rollback and confirmed commit; docs
  record behavior and differences from arca-router.

## IPS inspection coverage and timing (v0.48.3)

- `HandleSuricataAlert` records reactive block latency from the EVE alert
  timestamp to applied flow/source block (last/max/avg/count) and exports
  Prometheus gauges/counters.
- `handleInlineVerdict` records synchronous verdict evaluation latency
  (last/max) alongside allow/drop/failure/timeout counters; failure policy
  behavior is unchanged and tested for pass/drop.
- `scripts/suricata-live-validation.sh` measures PCAP replay time, validates the
  EVE alert timestamp, and optionally runs a verdict-command adapter checking
  allow/drop output and latency; docs separate new-flow decisions from
  packet/stream inspection.

## QoS enforcement in VPP (v0.48.2)

- `RenderVPPConfigAt` emits `QOS_LINE`, `QOS_DEFAULT`, `QOS_CLASS` and
  `QOS_CLASSIFIER` from `config.QoSConfig`.
- The VPP plugin parses/stores QoS classes and classifiers, resolves class
  references on load, classifies IPv4/IPv6 packets, rewrites DSCP in the IPv4
  TOS/IPv6 traffic-class field (updating IPv4 checksum), applies per-class
  token-bucket police/rate limits, and exposes packets/bytes/drops via
  `vppctl arca-fw show qos`. Config reload resets QoS runtime tokens/counters.
- `scripts/qos-live-validation.sh` checks live VPP QoS status and optionally
  captures receiver DSCP values/probes, skipping when VPP is unavailable.

## DHCP/IPv6 persistence and live validation (v0.48.1)

- `dhcp.Runtime.Snapshot`/`Restore` capture and restore active DHCPv4 leases
  and DHCPv6-PD delegated prefixes; `Server.RestoreLeases` filters expired and
  out-of-pool entries and `PDClient.RestorePrefixes` resumes renewal timers.
- Daemon state stores `dhcp.server_leases`/`dhcp.pd_prefixes`, restores them on
  startup after applying configuration and persists on DHCP/PD message handling.
- `scripts/dhcp-ipv6-live-validation.sh` runs an optional network-namespace
  smoke test with real `dnsmasq`/`dhclient` tools and skips when unavailable.

## PKI and certificate management (v0.48)

- `config.PKIConfig` stores trusted CA bundles/CRLs and local certificate/key
  pairs with warn-days and service bindings under `security pki`; validation,
  set/human/JSON/NETCONF XML round-trips are supported.
- `internal/pki` parses PEM/DER certificates and CRLs, verifies CA chains with
  intermediates, validates CRL signatures and `thisUpdate`/`nextUpdate`, rejects
  revoked serials and expired/not-yet-valid certificates, checks key-pair
  matching, computes expiration alerts and detects file-content renewals.
- `Engine.validatePKILocked` rejects invalid/expired/revoked PKI during
  `commit check`/commit; `PollPKI` logs alerts and renewal events, invokes
  registered management TLS reloaders (`webui`/`restapi` `ReloadTLS`) and
  reconnects IPsec/VPN profiles (`VPPDataPlane.ReconnectVPN`). `show security
  pki` reports CA/certificate status, alerts and reload counters. mTLS client
  authentication uses the same pki chain/CRL verification.

## QoS and traffic control (v0.47)

- `config.QoSConfig` stores line rate, default forwarding class, forwarding
  classes (queue, priority, DSCP marking, shaper, policer, queue limit) and
  classifiers (protocol, destination port, CIDR addresses, DSCP, target class)
  under `class-of-service`; validation and set/human/JSON/NETCONF XML
  round-trips are supported.
- `internal/qos.Engine` snapshots the config, classifies packets in sorted
  classifier order, applies egress DSCP marking/preservation, enforces
  per-class token-bucket policing, bounds per-class queues, shapes by per-class
  rate capped by line rate, and schedules ready classes by priority. `Process`
  returns per-packet results and per-class throughput/latency/drop/DSCP reports.
- Daemon `show class-of-service` (`show security qos` alias) prints configured
  classes/classifiers and `Engine.RunQoSSimulation` evaluates packets against
  the active config without changing state. VPP dataplane QoS offload is not
  implemented; the Go engine is the enforcement/reporting model.

## DHCP and IPv6 addressing (v0.46)

- `config.ServicesConfig` stores DHCPv4 servers/relays/clients, DHCPv6-PD
  clients and router advertisements under `system services`; validation covers
  pools/subnets, lifetimes, interfaces and `pd-client` references, and rendering
  round-trips through set/human/JSON/NETCONF XML.
- `internal/dhcp` implements DHCPv4 packet marshal/parse, a lease server
  (DISCOVER/OFFER/REQUEST/ACK/NAK/RELEASE/DECLINE with T1 renewal and expiry),
  relay forwarding (giaddr, hops, option 82), a client state machine, DHCPv6-PD
  Solicit/Advertise/Request/Reply/Renew with IA_PD/IAPREFIX, a delegating test
  server, and ICMPv6 Router Advertisement marshal/parse with prefix options
  derived from delegated prefixes.
- `dhcp.Runtime` reconciles configured services with the active config,
  preserves unchanged server/PD state, and is applied from
  `Engine.syncRuntimeLocked`; daemon methods expose server/relay/PD handling and
  `show system dhcp` / `show system router-advertisement` report runtime state.

## Policy regression tests (v0.45)

- `config.PolicyTest` stores named flows under `Config.PolicyTests`, configured
  with `set security regression-test <name> ... expect <permit|deny>` and
  rendered/round-tripped through set/human/JSON/NETCONF configuration paths.
  Validation checks zones, protocol, addresses, ports and expected action.
- `Config.RunPolicyTests` evaluates every test with `Config.MatchFlow` against
  the candidate without touching runtime state and returns each test name,
  expected/actual decision, matching rule and flow. `commit check detail` appends
  the report to the impact analysis and returns an error listing mismatches.
  Plain `commit check` and normal `commit` remain validation/apply only.

## Policy change impact analysis (v0.38)

- `config.AnalyzePolicyImpact` compares committed and candidate policy decisions
  using `Config.MatchFlow` for representative test flows derived from policies,
  active sessions converted from data-plane `Session` records, and management
  probes derived from committed active `to-zone local` permit policies.
- `commit check detail` validates the candidate, then runs the analysis without
  applying or modifying configuration. The report lists added/removed/modified/
  reordered policies, changed test-flow decisions, affected active sessions
  (denied or matched to a different rule), and management-access risk from
  candidate policy decisions or narrowed `management allowed-sources`. Plain
  `commit check` remains a validation-only command.
- The analysis is read-only and advisory; it does not block commits or persist
  state.

## Synchronous Suricata inline IPS (v0.37)

- `config.SuricataConfig` adds `InspectionTimeout` (ms), `VerdictSocket` and
  `VerdictCommand`; `mode inline` (aliases `sync`/`synchronous`/`inline-ips`)
  coexists with reactive `ids`/`ips`. `config.Policy.Inspect` is set with
  `then inspect` or `then permit inspect` and validated as permit-only.
- `RenderVPPConfig` emits `INLINE_SOCKET`, `INLINE_TIMEOUT_MS`,
  `INLINE_FAILURE` and `INSPECT_RULE <rule-key>` for active inspected permit
  policies. The `arca_fw` plugin parses them into per-rule `inspect` flags and
  synchronous socket settings. On a new flow matching an inspected rule (IPv4
  and IPv6 routed postrouting plus L2 bridge paths), the plugin sends
  `CHECK <family> <proto> <src> <sport> <dst> <dport> <from-zone> <to-zone>
  <rule-key>` to the Unix socket, waits up to the timeout and drops the packet
  without creating a session on `DROP`. Socket failures/timeouts follow
  `INLINE_FAILURE` and update plugin counters exposed by `show inline`.
- `internal/suricata.VerdictServer` accepts requests on the daemon-owned Unix
  socket. The daemon verifies the matched policy is an active inspected permit
  policy, evaluates via the injected `VerdictEvaluator` or a
  `CommandEvaluator` running `verdict-command` (JSON stdin, allow/drop stdout),
  and applies `failure-policy pass|drop` on timeout/error. Counters are exposed
  in `show security suricata` and `arca_firewall_suricata_verdict_*` metrics;
  the server starts/stops on commit according to the active mode and socket.
- Inspection health (`SuricataInspectionOK`) continues to gate EVE availability
  and applies the plugin inspection drop gate for `failure-policy drop` in both
  reactive `ips` and synchronous `inline` modes.

## NAT64, NPTv6 and CGNAT (v0.36)

- `config.NAT64` (`security nat64`) stores the IPv6 prefix, IPv4 pools,
  inside/outside interfaces, static BIB entries and `DNS64` flag.
  `VPPDataPlane.reconcileNAT64` deletes changed/removed entries and applies
  `nat64 add prefix`, `nat64 add pool address`, `nat64 add static bib` and
  `set interface nat64 in <inside> out <outside>`, with an applied flag to
  skip unchanged configurations. `NAT64SynthesizeIPv6`/`NAT64ExtractIPv4`
  implement RFC 6052 embedding for prefix lengths 32/40/48/56/64/96.
- `config.NPTv6Binding` (`security nptv6 binding`) is validated (zone-assigned
  interface, one binding per interface, IPv6 prefixes 1..64 and distinct) and
  reconciled through `set npt66 binding interface <iface> internal <prefix>
  external <prefix>`; removed bindings are deleted.
- `config.CGNATRule` (`security cgnat rule`) validates an IPv4 inside CIDR,
  ordered outside pool and block size 1..64512. `Mapping` computes deterministic
  round-robin blocks over ports 1024..65535 with `BlocksPerOutsideIP` and
  total capacity; hosts beyond capacity are reported exhausted.
  `RenderVPPConfig` emits `CGNAT <name> <from> <to> <inStart> <inEnd>
  <outStart> <outEnd> <blockSize>`. The `arca_fw` plugin parses up to 128
  rules, applies them before SNAT in outbound policy processing, claims ports
  inside the host block via the NAT port table and increments `nat_failures`
  when blocks or ports are exhausted.
- `show security nat64|nptv6|cgnat` and the `arca_firewall_nat64_enabled`,
  `arca_firewall_nptv6_bindings` and `arca_firewall_cgnat_rules` metrics expose
  state. NAT64/NPTv6 rely on the VPP `nat64`/`npt66` plugins and DNS64
  synthesis is performed by an external resolver.

## WireGuard and IKEv2 remote access (v0.35)

- `config.WireGuardInterface` (`security wireguard interface`) and
  `config.WireGuardPeer` (`security wireguard peer`) define VPP WireGuard
  interfaces and peers. `VPPDataPlane.reconcileWireGuard` creates the interface
  (`wireguard create ...`), renames/assigns address/MTU/state, adds active peers
  with allowed IPs and installs `ip route add <allowed-ip> via <iface>` routes.
  Revoked/disabled peers are excluded from the active view; any peer change
  recreates the interface without revoked peers and removes their routes. The
  interface is rendered as `IFACE <name> <zone>` so zone policies provide
  per-client access control by source address.
- `config.IKERemoteAccess` (`security ike remote-access`) derives an effective
  `ra_<name>` IPsec profile with tunnel `ipsec-ra_<name>`, per-client remote ID,
  selectors and optional per-client PSK override. It reuses the VPP IKEv2
  reconcile path; revocation excludes the profile and removes its VPP profile,
  route and tunnel (tearing down SAs). Split/full tunnels are expressed by
  `local-subnet` protected prefixes or `0.0.0.0/0`/`::/0`.
- `show security wireguard`, `show security ike remote-access` and metrics
  (`arca_firewall_wireguard_interfaces`, `arca_firewall_wireguard_peers`,
  `arca_firewall_ike_remote_access_clients`) expose active/revoked state.

## Multi-WAN and policy-based routing (v0.34)

- `config.WANLink` (`routing-options wan-link`) defines an uplink interface,
  gateway, optional ICMP probe and thresholds, priority and a unique VPP FIB
  table (auto-allocated from 1000 when omitted). `config.PolicyBasedRoute`
  (`routing-options policy-based-route`) matches from-zone, source/destination,
  protocol and destination port and selects a WAN link.
- `routing.WANMonitor` tracks per-link health with failure/success thresholds
  and interval scheduling. `Engine.PollWAN` (also called after commit/startup)
  probes links, computes effective PBR rules with same-family healthy fallback,
  calls `DataPlane.SyncPolicyRoutes`, and merges per-WAN and main-table default
  routes into `SyncRoutes`. `show security wan` and Prometheus metrics expose
  link health, probe counts and effective PBR count.
- `VPPDataPlane.SyncPolicyRoutes` re-renders the plugin configuration with
  `PBR <from-zone|any> <src-csv> <dst-csv> <proto> <port> <table>` lines. The
  VPP plugin parses `PBR` into an ordered rule list, evaluates it in the IPv4
  and IPv6 prerouting feature nodes before route lookup by setting
  `sw_if_index[VLIB_TX]` to the chosen FIB table, and stores the chosen table in
  the session (`pbr_table`). Established forward packets use the pinned session
  table; reverse packets use the normal reverse-session/return lookup. Per-WAN
  table default routes remain installed while a link is enabled so pinned
  sessions keep a route; the main default route follows the best healthy WAN.
  HA session sync carries `pbr_table` as an optional 16th token.

## Transparent bridge firewall (v0.33)

- `config.BridgeDomain` stores named transparent L2 bridge domains with a unique
  VPP domain ID (`1..16777215`) and zone-assigned member interfaces. The CLI,
  schema, JSON/NETCONF XML and human/set rendering include `bridge-domain`.
- `VPPDataPlane.reconcileInterfaces` attaches members with `set interface l2
  bridge <iface> <domain-id>` and detaches removed members with `set interface
  l3 <iface>` on apply; `RenderVPPConfig` emits `BRIDGE <name> <id> <members>`
  directives. Bridge membership is restored with interfaces and plugin
  configuration after a VPP restart.
- The VPP plugin registers `arca-fw-l2-ip4` and `arca-fw-l2-ip6` nodes on the
  `l2-output-ip4`/`l2-output-ip6` feature arcs and enables them on interfaces
  during config load. The nodes parse Ethernet (including optional VLAN tags)
  and IPv4/IPv6 headers, use the ingress/egress bridge member zones for
  first-match policy, screens and shared stateful sessions, pass ARP/non-IP
  frames and allow IPv6 ND (ICMPv6 types 133-136) plus ICMPv6 errors (types
  1-4). Bridged traffic is not NATed.

## SNMPv3, packet capture and support bundles (v0.32)

- `internal/snmp` implements a read-only SNMPv3/USM UDP agent (SHA/SHA-256
  authentication, AES-128-CFB privacy, Get/GetNext/GetBulk/discovery Report).
  `config.SNMPConfig` (`system snmp`) defines listen address, engine ID and USM
  users. The daemon starts/stops the agent on commit via `syncRuntimeLocked`
  and exposes `Engine.SNMPData` OIDs under `1.3.6.1.4.1.32473` mirroring CLI
  status and Prometheus counters.
- `internal/capture` builds scoped `tcpdump` invocations, enforces packet/byte
  limits by rewriting the PCAP only at packet boundaries, and `Engine.captureLocked`
  resolves zone-to-interface mappings, writes mode-0600 PCAPs under the capture
  directory and requires admin authorization.
- `Engine.SupportBundle` creates a tar.gz with manifest, redacted config/status/
  audit/sessions; secrets and capture files are excluded by default, and
  `include-secrets` requires an RBAC-enabled admin while `include-captures`
  explicitly adds capture files. `arcafwctl support-bundle` decodes and writes
  the archive locally.

## External authentication, API tokens and mTLS (v0.31)

- `internal/config` adds `AuthConfig` under `system auth`: RADIUS/TACACS+
  servers and user/group role maps, OIDC providers (issuer/client/JWKS/claims
  and role maps), mTLS CA/CRL and role maps, and scoped API tokens (role,
  scopes, expiry, revoked).
- `internal/auth.Service` reads the active configuration on each request. It
  authenticates RADIUS PAP (UDP, Filter-Id/Class groups), TACACS+ ASCII login
  (TCP with GETDATA continuation), OIDC RS256/384/512 JWTs against JWKS with
  issuer/audience/expiry checks, mTLS certificates against the CA plus a CRL
  reloaded per request, and constant-time API bearer tokens. Resolved roles and
  scopes are passed to the engine (`SetExternalIdentity` / `token:<name>`),
  where `Engine.authorizeLocked` enforces role rank and scopes.
- REST/Web HTTPS servers request client certificates when mTLS is configured
  (`VerifyClientCertIfGiven`) and accept local/external Basic, Bearer tokens/OIDC
  and mTLS; gRPC accepts Bearer/Basic metadata when external auth is configured
  and retains the legacy trusted identity only when it is not. Token revocation,
  expiry and CRL revocation reject subsequent requests.

## Configuration history, audit logs, RBAC and gRPC (v0.19)

- `Engine` persists configuration `Revision`s and `AuditEntry` records in the
  daemon state file. Successful commits append revisions with author/comment;
  `rollback 0` discards the candidate, `rollback N` loads an earlier revision
  into the candidate and `show | compare rollback N` diffs against it.
- Mutating CLI/NETCONF/gRPC operations record audit entries with author,
  action, outcome and redacted detail (pre-shared keys/passwords/tokens/secrets
  masked). `show system commit` and `show system audit` expose the history.
- `RBACConfig` (`set system rbac ...`) defines users, roles (`read-only`,
  `operator`, `admin`) and default role. `Engine.Authorize` is enforced in
  `ExecuteForAuthorContext`, NETCONF RPCs and the gRPC API; the author comes
  from `arcafwctl --user`/`$USER`, NETCONF SSH username, or gRPC request
  user/`x-arca-user` metadata.
- `internal/grpcapi` serves `arca.firewall.v1.Firewall/Execute` using standard
  protobuf `Struct` request/response over gRPC (default listener
  `127.0.0.1:9444`, `--grpc-addr` to change/disable). Requests are routed to
  the same `ExecuteForAuthorContext`/`LoadForAuthor`/`RestoreForAuthor` engine
  paths.

## Redundant witnesses, maintenance mode and rolling upgrades (v0.30)

- `ARCA_HA_WITNESS` accepts comma-separated witness base URLs. `Config.WitnessURLs`
  is normalized and the manager computes majority quorum `len/2+1`. Acquisition
  requires quorum grants; partial grants are released on failure. Renewal tries
  `/lease/renew` on each witness and falls back to `/lease/acquire` for a
  restarted/expired witness; losing quorum demotes the node.
- Demotion and shutdown stop forwarding first (`SetLease(0)`, interface
  demotion), then release reachable witness leases. Because a new active node
  also needs a majority of the same witnesses, partitions cannot produce two
  forwarding nodes.
- Maintenance mode is checked from `ARCA_HA_MAINTENANCE` or the existence of
  `ARCA_HA_MAINTENANCE_FILE` (default `/var/lib/arca-firewall/ha-maintenance`).
  While enabled, an active node drains/demotes and releases leases; a standby
  node skips acquisition. Status reports witness/quorum/held counts and
  maintenance state. The rolling-upgrade procedure is documented in
  `docs/ha.md`.

## Incremental HA sync, virtual MAC and path monitoring (v0.18)

- HA sync payloads carry optional configuration (sent only when its hash
  changes), a full-session flag and an incremental `sessions_delta` of `SYNC`
  upserts and `DEL` removals. Initial sync, periodic full sync
  (`ARCA_HA_FULL_SYNC_SECONDS`) and post-failure recovery send full snapshots;
  failed peer syncs set a full-resync flag.
- The VPP plugin adds `arca-fw sync sessions <file>` to apply session upserts
  and deletions without replacing unrelated sessions. The Go dataplane exposes
  `SyncSessions` and the engine forwards HA deltas.
- `vpp-ifaces.conf`/setup script/HA interface controller support
  `virtual-mac <mac>` (or `ARCA_HA_VIRTUAL_MAC` fallback) applied on promotion.
- The HA manager probes `ARCA_HA_PATH_TARGETS` with ICMP ping on
  `ARCA_HA_PATH_INTERVAL_MS`; after `ARCA_HA_PATH_FAILURES` consecutive failures
  it releases the witness lease and demotes. Standby nodes skip acquisition
  while their path is unhealthy. Status reports path state and the last
  leadership interruption duration.

## IPFIX, Syslog, top talkers and packet tracing (v0.17)

- `internal/config` adds `telemetry` configuration for IPFIX collectors and
  Syslog receivers, and `TraceFlow` which predicts anti-spoof, pre/post-policy
  NAT and zone-pair policy decisions.
- `internal/telemetry` implements RFC5424 Syslog sending and a minimal IPFIX
  exporter (templates 256/257 and data sets with original/translated endpoints,
  packet/byte counts, end timestamp and rule key).
- The VPP plugin tracks per-session packet/byte counters and appends them to
  `SESSION` lines; the Go dataplane parses both 12-field legacy and 14-field
  lines. The daemon configures telemetry from the active configuration, sends
  Syslog on session events in `PollEvents`, and exports current sessions to
  IPFIX periodically (`ExportTelemetry`, called from the monitor loop).
- CLI show extensions: policy `detail` and zone filters; session
  prefix/port/protocol filters, `summary` and `top-talkers`; packet trace
  prediction vs observed session; `| display json`/`| display xml` structured
  views and `| no-more` no-op handling.

## DoS protection, rate limits and spoofing protection (v0.16)

- `internal/config` adds per-zone `ZoneProtection` settings (max sessions,
  session/packet token-bucket rate and burst, anti-spoof and allowed source
  prefixes/references) under `security zones security-zone <zone> protection`.
  `RenderVPPConfig` emits `ZONE_PROTECT <zone> <max> <rate> <burst>
  <packet-rate> <packet-burst> <anti> <allowed-csv>` lines.
- The VPP plugin keeps per-zone protection state, active-session counters and
  second-granularity token buckets. Anti-spoof and packet-rate checks run on
  new-flow packets in prerouting; max-session and session-rate checks run when
  new sessions are finalized in postrouting. Established sessions bypass the
  rate buckets, and per-zone drops are counted separately.
- `arca-fw show rules` emits `ZONE <zone> <session-drops> <rate-drops>
  <packet-drops> <spoof-drops> <active-sessions>` lines; the Go dataplane
  parses them into `zone:<zone>:<reason>` counters. `show security zones
  protection` displays configuration and counters, and Prometheus exports
  `arca_firewall_zone_drops_total{zone,reason}`.

## VLANs, LACP bonds and VRFs (v0.15)

- `internal/config` models VLAN subinterfaces (`VLANs`), LACP bonds (`Bonds`),
  VRFs (`VRFs` table IDs) and interface VRF assignments (`InterfaceVRFs`).
  The canonical `interfaces` hierarchy supports `vlan`, `lacp mode ... members`,
  `zone`, `vrf` and deletion commands; validation rejects duplicate VRF tables,
  duplicate VLAN parent/ID pairs, overlapping bond members and unassigned
  interfaces.
- `RenderVPPConfig` emits `IFACE <iface> <zone> <vrf-table>` for interfaces in
  a VRF (3 fields otherwise). The VPP `arca_fw` plugin parses the optional VRF
  field, stores it per interface, includes the VRF in the 40-byte session key
  and records forward/reverse VRF IDs per session; SNAT port allocation is also
  isolated per source VRF. HA session sync includes VRF IDs with backward
  compatibility for old snapshots.
- `vpp-ifaces.conf`, `arca-firewall-vpp-ifaces.sh` and the HA
  `VPPInterfaceController` support `vlan <id>` subinterfaces and `bond`
  declarations/membership using VPP `create sub-interfaces`, `create bond` and
  `bond add` commands, preserving existing host-interface/rx-queues behavior.

## SRX policy model, DNS, schedules and diagnostics (v0.14)

- `internal/config` adds global named addresses (`NamedAddress` with static
  addresses and `dns-name`), `AddressSet` groups, daily `Schedule` windows,
  policy `description`/`scheduler-name`/log flags and built-in applications
  (`arca-https`, `arca-http`, `arca-ssh`, `arca-dns`, `arca-icmp`).
- Policies reference named addresses/sets via `SourceAddressRefs` /
  `DestinationAddressRefs` (including `[ a b ]` lists); resolution expands
  named addresses, DNS results and address sets into concrete CIDRs for
  `MatchFlow`, VPP rule rendering and Linux nftables management sets.
- `Engine` resolves DNS names on commit/startup and periodically via
  `RefreshDynamic` (called by the monitor loop every 5 seconds). When resolved
  DNS results or schedule active states change, the active configuration is
  reapplied without changing committed configuration definitions. Schedule
  state is evaluated at render time (`RenderVPPConfigAt`,
  `RenderLocalRulesetAt`).
- `Config.PolicyDiagnostics` classifies policies as inactive, shadowed (covered
  by an earlier policy in the same zone pair), unused (zero hits) or used;
  `show security policies diagnostics` / `show security policy-diagnostics`
  expose the table with shadowing policy and reason. Policy log flags add
  explicit `session-init` / `session-close` log lines in `PollEvents`.

## Junos SRX-style CLI (v0.13)

- v0.13.1 adds logical `up`/`top` navigation with the `[edit ...]` context shown
  above the prompt, context-scoped `show`/`show | display set` rendering
  (`Config.RenderSubtree`/`RenderSetSubtree`), atomic `load set`/`load set
  terminal` merging into the candidate (`load override` replaces it), canonical
  `interfaces` with unambiguous abbreviation resolution, `commit and-quit`
  (releasing the lock only on success), and `show`/`run show` output pipelines
  (`match`, `except`, `count`). The client sends the edit context with show
  requests; the daemon applies scoped rendering and output filters.

- `internal/config` implements the SRX hierarchy (`security zones
  security-zone`, `security policies from-zone ... to-zone ... policy`,
  `security address-book`, `applications`) alongside the legacy shorthand
  aliases. Policies keep an additive `inactive` flag; inactive rules are
  skipped by policy matching, VPP/nftables rendering, metrics and session
  reason lookup.
- `SetPolicyActiveCommand`, `InsertPolicyCommand` and `RenamePolicyCommand`
  operate on the ordered policy list; `match` and `then` fields are edited and
  cleared independently. `RenderSet` emits `set`/`deactivate` lines and
  `ApplyConfigContent` parses them for `load set|merge|override`.
- `internal/cli` provides context-aware completion (`Tab`, `?`), relative
  command prefixing for `edit` contexts, `up`/`top` navigation and a
  raw-terminal line editor with history editing. `arcafwctl` owns the
  interactive context and sends complete commands to the daemon.
- The engine adds `run show ...` (operational view from configuration mode),
  `show configuration | display set`, activate/deactivate/insert/rename,
  `LoadFor` for set-format loads, and displays candidate vs active policy
  status in `show security policies`. The shared CLI/NETCONF lock and
  commit/rollback behavior are unchanged.

## Multi-worker VPP support (v0.12, sharded in v0.29)

- The `arca_fw` plugin splits packet-path mutable state into 64 shards
  (`ARCA_NUM_SHARDS`). Each shard has its own spinlock, session slice/free list,
  active session count, rule/NAT hit counters, zone-protection token
  buckets/drop counters and screen state. A global session index (short-lived
  `hash_lock`) maps each flow key to `(owner shard, index, generation)` so
  forward/reverse packets reach the same owner shard and stale aliases are
  rejected by generation checks.
- Packet nodes parse outside the lock, choose a home shard from the packet
  tuple, lock that shard for config checks and lookup, and switch to the owner
  shard when needed. Established packets update only per-shard state under the
  shard lock. SNAT port uniqueness uses a global NAT-port ownership hash with a
  lock taken only for new allocations/releases. Config reloads and CLI
  operations acquire all shard locks in ascending order; global active-session
  and per-zone active-session limits use atomics. `show rules` aggregates
  shard counters and reports `SHARDS 64`.
- Time is read from the current VPP thread (`vlib_time_now(vlib_get_main())`).
- `vpp-ifaces.conf` supports optional `rx-queues <n>` (setup script and HA
  interface controller) so host-interface RX queues can be distributed across
  VPP workers. Lab measurements by worker count and the v0.29 design are in
  `docs/performance.md`.

## Management controls, ESP filtering and locks (v0.11)

- Optional `management.allowed_sources` is rendered as nftables interval sets and
  drop rules for new management connections in `inet arca_fw_local`, and is
  checked by the NETCONF SSH server before the SSH handshake.
- The `arca_fw` plugin accepts `IPSEC_LOCAL <local> <remote>` directives from
  configured IPsec profiles. Local IPsec ESP pairs bypass transit policy, while
  transit ESP (IP protocol 50) is evaluated by zone policy and can be matched
  with `protocol esp`; sessions record protocol `esp`.
- The candidate configuration has a shared lock (`Engine.AcquireLock` /
  `ReleaseLock`) used by CLI connections (`cli-<id>`, acquired on `configure`,
  released on `exit` or disconnect) and NETCONF sessions (`netconf-<sid>`,
  acquired by `<lock>`, released by `<unlock>` or disconnect). Mutating
  operations check the lock and return a lock error / `lock-denied`.
- The daemon remote-subnet IPsec route points at the tunnel interface; when the
  tunnel is down the route resolves to drop (`dpo-drop`) so protected traffic
  does not fall back to cleartext.

## Suricata integration (v0.10, extended v0.22)

- `internal/suricata` tails the configured Suricata EVE JSON file, parses
  `alert`/`drop` events and calls `Engine.HandleSuricataAlert`; v0.22 also
  reports EVE log availability/readability to the engine.
- The engine keeps the last 200 alerts, per-signature/category/severity
  counters, in-memory source blocks and (IPS mode) 5-tuple flow blocks with
  expiry. Expired entries are removed by the daemon monitor loop and pushed to
  the VPP plugin via `arca-fw clear blocks`/`block` and
  `arca-fw clear flow-blocks`/`block-flow`.
- The VPP `arca_fw` plugin keeps up to 4096 IPv4/IPv6 source prefixes (address
  or CIDR) and 1024 flow blocks and drops matching packets in IPv4/IPv6
  prerouting before session lookup. Blocks are in-memory only and are cleared
  on VPP/daemon restart. `inspection drop|pass` controls the fail-closed IPS
  forwarding gate.
- `show security suricata` lists configuration, inspection health, recent
  alerts, blocked sources and blocked flows; metrics expose alert counts,
  blocked sources/flows and inspection health.
- Legacy backup checksums from v0.1-v0.8 (before the `suricata` config section)
  are verified using the pre-v0.9 JSON layout.

## NETCONF (v0.9)

- `internal/netconf` implements an SSH server with subsystem `netconf` and
  RFC 6242 chunked framing. It authenticates with authorized public keys
  (`netconf_authorized_keys`) and/or `ARCA_NETCONF_PASSWORD`.
- RPCs map onto engine methods: `get`/`get-config` read running/candidate
  datastores, `edit-config` replaces the candidate after validation,
  `validate` validates the candidate, `commit` and confirmed `commit` use the
  same `commitLocked` apply/persist/rollback path as `arcafwctl`,
  `discard-changes` resets the candidate and `cancel-commit` rolls back a
  pending confirmed commit.
- Configuration is serialized as XML in namespace
  `urn:arca-firewall:config:1.0`. `edit-config` replaces the whole candidate;
  startup datastore and subtree filtering are not implemented. Candidate
  `<lock>`/`<unlock>` shares the CLI configuration lock (v0.11).

## FRR integration, BGP, OSPF, BFD and shared routing syntax (v0.25, v0.28)

- `config.RoutingConfig` holds FRR process settings (config file, reload command,
  route sync), BGP (local AS/router-id/groups/neighbors/networks), OSPF
  (router-id and zone-assigned interfaces/areas), BFD timers, shared-hierarchy
  static routes with ECMP next hops, prefix lists, policy statements and VRF
  routing instances. BGP passwords are masked in rendered config and redacted
  in audit/Web output.
- `internal/routing` renders FRR configuration and parses `show ip route json`
  / IPv6 output into selected BGP/OSPF/OSPFv3/IS-IS routes; `RouteTable` tracks
  learned/changed/withdrawn routes.
- `VPPDataPlane.Apply` writes the generated FRR config atomically (0600) and
  runs `<reload-command> --reload <config-file>` only when content changes
  (using the fail-safe apply/restore path on failure). `ReadRoutes` queries
  `vtysh`; `SyncRoutes` reconciles each managed path into the VPP FIB via
  `ip route del/add <prefix> [table <id>] via <next-hop> <interface> [weight
  <n>] [preference <n>]` without touching IPsec routes.
- `Engine.PollRouting` runs in the daemon monitor loop: it merges configured
  static routes with learned dynamic routes, resolves next-hop interfaces, VRF
  tables and firewall zones, logs/counts learned/changed/withdrawn events,
  records errors and synchronizes the route table to VPP. Since VPP routes point
  at the active egress interface, zone-pair policy follows the active route's
  zone after convergence. `show security routing`, `show route`,
  `show bgp summary` and routing Prometheus metrics expose state.

## REST API, Terraform and Ansible (v0.24)

- `internal/restapi` serves an HTTPS-only REST API on `--rest-addr` (disabled by
  default) with mandatory TLS certificate/key and HTTP Basic auth from a users
  file. It exposes declarative full-configuration endpoints (`PUT
  /api/v1/config`, `POST /api/v1/validate`), status/config reads and
  monitoring reads (sessions, policies, NAT, zones, network, system, audit).
- `daemon.Engine` adds `RESTConfig`, `RESTValidate` and `RESTApply`. Normalized
  proposed configuration is compared with the committed configuration; an
  identical apply returns `changed:false` without a data-plane apply or new
  revision. Validation runs before any mutation, so invalid updates leave the
  committed/candidate/pending/running state intact; data-plane apply failures
  use the existing restore-on-failure path. Valid changes clear pending
  confirmed commits, append a revision, persist state and are audited.
- REST writes/validation require RBAC enabled (`admin` for apply, `operator`
  for validate); reads allow any authenticated user. Full config/set output is
  returned only to an RBAC-enabled admin requesting `include_secrets=true`;
  otherwise secrets are redacted.
- `integrations/terraform-provider-arca-firewall` is a standalone Terraform
  Plugin SDK v2 module with an `arca_firewall_config` resource/data source
  using the REST API; identical configs are no-ops, JSON diffs are compared
  semantically, Read detects drift, and destroy only removes state.
- `integrations/ansible` contains `akam1o.arca_firewall` modules:
  `arca_firewall_config` (JSON/set apply, check mode via validate, idempotent
  changed result) and `arca_firewall_info`.

## Web UI (v0.23)

- `internal/webui` serves an HTTPS-only Web UI and JSON API on `--web-addr`
  (disabled by default) with mandatory TLS certificate/key and HTTP Basic
  authentication from a users file (plaintext or sha256 entries).
- Browser sessions use an HttpOnly/Secure/SameSite cookie and a per-session CSRF
  token; all mutating routes verify CSRF server-side. RBAC is enforced
  server-side and independently of visible controls; Web changes are denied
  whenever RBAC is disabled, and roles map to lock/edit/compare/validate
  (`operator`) and apply/confirm (`admin`).
- `daemon.Engine` exposes `WebSnapshot` (read-only dashboard, sessions with
  policy/NAT tracing and ended-session state, policies, NAT rules, zone matrix,
  interfaces, system/HA, audit, redacted candidate/committed/diff and candidate
  hash) plus `WebLock`/`WebUnlock`/`WebApply`/`WebCheck`/`WebCommit`.
- Candidate edits use the shared CLI/NETCONF lock and `load merge` semantics.
  Commit Check authorizes as `validate`; commits verify the reviewed candidate
  hash atomically under the engine lock so a candidate changed after comparison
  is rejected. Actions and denials are recorded in the audit log.
- Pending confirmed commits reuse the daemon timer/persisted state: the server
  exposes the deadline/remaining time on every page and rollback/confirmation
  survives browser disconnect and daemon restart.

## Suricata IPS and threat feeds (v0.22)

- `internal/suricata` continues to tail EVE JSON; the watcher also reports EVE
  log availability/readability to the engine (`SetSuricataInspectionHealth`).
- `config.SuricataConfig` adds `mode` (`ids`/`ips`) and `failure_policy`
  (`pass`/`drop`). In IPS mode `HandleSuricataAlert` installs a 5-tuple flow
  block (`SetFlowBlocks`) with `block-timeout` expiry; `block-alerts` continues
  to add source blocks.
- The engine tracks inspection health and applies the VPP plugin inspection
  drop gate (`SetInspectionPolicy`) when IPS mode uses `failure-policy drop` and
  inspection is unavailable. State changes are logged, counted in metrics and
  shown in `show security suricata`/`show system status`.
- `config.ThreatFeeds` plus `internal/threatfeed` fetch and parse plain-text
  IPv4/IPv6/CIDR feeds. `Engine.PollThreatFeeds` refreshes due feeds, persists
  last-good entries in daemon state, retains them on fetch/parse failure, logs
  notifications and synchronizes the plugin source blocklist.
- The `arca_fw` plugin source blocklist now stores IPv4/IPv6 prefixes (CIDRs,
  up to 4096 entries), adds a 1024-entry 5-tuple flow blocklist checked in
  IPv4/IPv6 prerouting, and an `inspection_drop` gate that drops transit
  traffic when inline inspection fail-closed is active.

## IPsec (v0.8, extended v0.21 and v0.28.1)

- `config.Config` stores legacy `IPsecProfiles` plus the v0.28.1 `security ike`
  (`IKEProposals`, `IKEPolicies`, `IKEGateways`) and `security ipsec`
  (`IPsecProposals`, `IPsecPolicies`, `IPsecVPNs`) hierarchies. Proposals and
  policies are reusable; `EffectiveIPsecProfiles()` converts each VPN to the
  same profile model used by legacy profiles, resolving local/remote addresses
  and zone from the bound `st<N>.0` tunnel interface and its gateway.
- Each effective profile is applied through the VPP IKEv2 plugin and the VPP
  IPsec plugin. The daemon creates an IPIP tunnel for legacy profiles (renamed
  to `ipsec-<profile>`) or uses the interfaces-managed bound tunnel (for
  example `st0` for `bind-interface st0.0`), assigns a deterministic address
  when needed, maps it to the profile zone in the `arca_fw` plugin, configures
  the IKEv2 profile (PSK or RSA signature/certificate, IPv4/IPv6 IDs and
  traffic selectors, responder, proposal transforms, optional
  `disable natt`/`udp-encap`) and adds a route for each remote selector only
  via the tunnel (no cleartext WAN fallback).
- `set ipsec local-key <file>` sets VPP's global local private key
  (`set ikev2 local key`). Certificate profiles configure the peer PEM
  certificate with `auth rsa-sig cert-file`; VPP 26.10 verifies the peer's RSA
  signature against that key.
- VPP 26.10 profiles hold one local and one remote TS range. Multiple
  `local-subnet`/`remote-subnet` pairs are normalized into the smallest
  covering CIDR for the profile, while routes are added for each configured
  remote selector.
- Default transforms are AES-CBC-256 + HMAC-SHA2-256-128 (IKE also modp-2048);
  proposal hierarchies can select other supported encryption/integrity/DH
  algorithms. `vpp-crypto-engines` is required by the package.
- On commit, unchanged effective IPsec profiles keep their IKEv2 SAs;
  changed/removed profiles are deleted and recreated. Removing a VPN leaves an
  interfaces-managed bound tunnel in place. The plugin configuration includes
  `IFACE <tunnel> <zone>` and `IPSEC_LOCAL <local> <remote>` (IPv4 or IPv6) so
  zone policies evaluate protected traffic.
- The `arca_fw` plugin bypasses locally originated packets, same-interface IKE
  UDP 500/4500 responses, and local endpoint ESP (protocol 50) / ESP-in-UDP
  (UDP 4500) pairs in IPv4 and IPv6 postrouting so locally terminated IPsec
  traffic works while the inner packets still pass zone policy.

## HA (v0.7)

- `internal/ha` implements a witness-leased active/standby manager. Each node
  starts with an expired plugin lease and VPP data interfaces down. Only the
  witness lease holder is promoted: it brings VPP interfaces up with their
  addresses and sets a short plugin forwarding lease; the daemon refreshes the
  lease while active.
- If the witness lease cannot be renewed or the daemon stops/freezes, the VPP
  plugin lease expires and prerouting drops transit packets. The demoted node
  also brings its interfaces down.
- The active node pushes the committed configuration and an exported session
  snapshot to the standby over `POST /ha/sync` every heartbeat. The standby
  applies the configuration through the normal validation/apply/persist path
  and replaces its VPP session table with `vppctl arca-fw import sessions`.
- The plugin supports `vppctl arca-fw lease <seconds|off>`,
  `export sessions` and `import sessions <file>`. Session snapshots include
  IPv4/IPv6 original/translated endpoints, protocol, rule, remaining timeout
  and reply state.
- HA settings are read from environment variables (`/etc/arca-firewall/ha.env`).
  Management-plane filtering is node-local, so the `tcp/9443` sync port must be
  permitted by a `mgmt -> local` policy on both nodes.

## Test hooks

For fault-injection verification, the daemon checks for files in `--hooks-dir`
(`/run/arca-firewall` by default): `fail-apply` makes the next apply fail once,
and `fail-restore` makes the subsequent restore attempt fail.
