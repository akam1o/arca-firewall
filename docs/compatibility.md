# Supported platforms and compatibility policy

English | [日本語](compatibility.ja.md)

## Supported platforms (v0.26)

| Component | Supported |
| --- | --- |
| Linux distribution | Debian 12 (bookworm) / Debian 13 (trixie), amd64 |
| VPP | FD.io VPP 26.10 (the plugin is built against the matching VPP development headers) |
| Kernel modules/tools | `nftables` and `conntrack` for the Linux management plane; `iproute2` |
| Go build toolchain | Go 1.27 (for building binaries) |

The VPP plugin ABI is tied to the VPP 26.10 package build used to compile
`arca_fw_plugin.so`. The Debian package declares a dependency on VPP
`>= 26.10, < 26.11`. Rebuild the plugin when changing the VPP version.

## Package and install policy

- `scripts/build-deb.sh` / `make deb` builds `arca-firewall_<version>_amd64.deb`.
- The package depends on `vpp-crypto-engines` for IPsec crypto handlers and
  suggests `suricata` for EVE JSON alert generation and `frr` for dynamic
  routing (neither is required for basic operation).
- The package installs `/usr/bin/arca-firewalld`, `/usr/bin/arcafwctl`,
  `/usr/bin/arcafw-witness`, the VPP plugin, the systemd units
  (`arca-firewalld.service`, `arca-firewall-vpp-ifaces.service`,
  `arcafw-witness.service`) and the VPP interface setup script.
- Optional node-local HA settings are read from `/etc/arca-firewall/ha.env` by
  `arca-firewalld.service`; they do not change the configuration schema. See
  [ha.md](ha.md).
- NETCONF over SSH settings are read from `/etc/arca-firewall/netconf.env`
  (listener address) and `/etc/arca-firewall/netconf_authorized_keys`; see
  [netconf.md](netconf.md).
- `/etc/arca-firewall/config.json` and `/etc/arca-firewall/vpp-ifaces.conf` are
  conffiles; upgrades and downgrades preserve them.
- Runtime state is kept in `/var/lib/arca-firewall/state.json` and is preserved
  across upgrades, downgrades and restarts. Removing the package keeps
  configuration/state; `apt purge` removes `/etc/arca-firewall` and
  `/var/lib/arca-firewall`.
- After upgrading/downgrading the VPP plugin, restart VPP (and the daemon, which
  follows via `PartOf=vpp.service`) so the matching plugin binary is loaded.
- Upgrades/downgrades within v0.x are supported when the older/newer version
  understands the configuration `schema_version` (currently 1). Back up with
  `arcafwctl backup` before major changes.

## Configuration compatibility

- Configuration is JSON with `schema_version` (defaults to 1 when absent, so
  v0.1-v0.5 configurations load unchanged).
- New optional fields in v0.x are additive; missing fields receive defaults
  (for example `flow` defaults, empty address books/application sets/NAT rules,
  disabled `suricata` section with `/var/log/suricata/eve.json` and 300s
  block timeout).
- Unknown `schema_version` values are rejected at validation/commit time before
  changing the data plane.
- Validation rejects undefined references (zones, address books, applications,
  application-set members) and invalid NAT/protocol parameters before apply.
- Configuration backups use `format: arca-firewall-backup`, `version: 1`, and a
  SHA-256 checksum of the normalized configuration. Restore verifies the format,
  version, checksum and validation before applying. Backups created by
  v0.1-v0.8 (without the `suricata` section / older `schema_version` layout)
  remain accepted via legacy checksum verification.

## CLI compatibility

- Commands documented in `README.md`, `docs/cli.md` and `arcafwctl help` are
  the stable CLI surface for v0.x: `configure`, `show`, `show | compare`,
  `show configuration | display set`, `run show ...`, `edit`/`up`/`top`,
  `set`/`delete`, `activate`/`deactivate`, `insert`, `rename`,
  `load set|merge|override` (including `terminal`), `commit check`, `commit`,
  `commit confirmed <minutes>`, `commit and-quit`, `rollback`, `backup`,
  `restore`, the Junos SRX-style hierarchy (`security zones security-zone`
  with canonical `interfaces`, `security policies from-zone ... to-zone ... policy ...`,
  `security address-book`, `applications`), unambiguous keyword/command
  abbreviations, legacy shorthand aliases,
  `set ipsec profile`, `delete ipsec profile`, `set suricata`,
  `delete suricata`, `set management allowed-source`, `delete management`,
  `show security policies`,
  `show security policy-match`, `show security flow session`, `show security nat`,
  `show security ipsec`, `show security ipsec sa`, `show security suricata`,
  `show security threat-feed`, `show security routing`,
  `show security address-book`, `show security applications`,
  `set routing frr|bgp|ospf|bfd`, `set security threat-feed`,
  `set system rbac`, `commit comment`, `rollback [N]`, `show system commit`,
  `show system audit`, `save`, `show system status`, `show system events`.
  `show system status` includes HA role/lease and routing information when
  enabled.
- New commands and optional output columns may be added in minor releases.
  Human-readable table formatting is not intended as a machine-readable API;
  use single-command queries and parse stable fields, or use the Prometheus
  endpoint for metrics.
- Exit status is non-zero on command errors.
- Interactive prompts and `help` text are informational and may change.
- `load set` and `load merge` apply set lines on top of the existing candidate
  atomically; `load override` replaces the candidate. Failed input leaves the
  candidate unchanged. Policy order and inactive state are preserved when
  `show configuration | display set` output is reloaded.
- Configuration mode scopes `show` and `show | display set` to the current edit
  subtree for every configuration hierarchy (`system`, `management`,
  `telemetry`, `routing`, `interfaces`, `vrf`, `applications`, `suricata` and
  `security`); relative `show | display set` output reapplies without a diff.
  `show`/`run show` support chained `match`/`except`/`count` pipes.
- v0.26.1 uses one shared hierarchy schema for navigation, completion, `?`,
  abbreviations and rendering; ambiguous command/keyword abbreviations are
  rejected and exact legacy aliases such as `interface` remain accepted.
- v0.27 adds `interfaces … unit … family inet|inet6 address …`, `mtu`,
  `vlan-id`, `ether-options 802.3ad`, `aggregated-ether-options lacp` and
  `tunnel source|destination`, plus `show interfaces [terse|<name>]`. These
  are additive configuration fields (`interface_configs` in JSON/XML and
  backup bundles); legacy `vlan`/`lacp` interface syntax remains accepted.
- v0.27.1 adds `security nat source|destination|static rule-set` hierarchies,
  `security screen ids-option` profiles with zone `screen` bindings, zone
  `host-inbound-traffic`, `show security screen`, and screen drop metrics.
  Configuration additions (`nat_rule_sets`, `screen_profiles`, `zone_screens`,
  `zone_host_inbound` and NAT rule `rule_set`/`translate_destination_pool`) are
  additive in JSON/XML/backups; existing flat NAT and zone syntax remain
  accepted, and zones without host-inbound-traffic keep prior behavior.
- v0.28 adds the shared routing hierarchy (`routing-options`, `protocols`,
  `policy-options`, `routing-instances`), static routes with ECMP, BGP
  groups/neighbors/networks, OSPF priority/BFD, BFD profiles, prefix lists,
  policy statements, VRF instances, `show route [terse|<prefix>]` and
  `show bgp summary`. These fields are additive in JSON/XML/backups
  (`router_id`, `static_routes`, `prefix_lists`, `policy_statements`,
  `routing_instances`, BGP `groups` and neighbor `group`, OSPF `priority`);
  the v0.25 `set routing ...` syntax remains accepted. Route sync now passes
  next-hop IPs, output interfaces, ECMP paths and VRF table IDs to VPP, and
  configured static routes are synchronized as well.
- v0.28.1 adds additive `ike_proposals`, `ike_policies`, `ike_gateways`,
  `ipsec_proposals`, `ipsec_policies` and `ipsec_vpns` configuration fields and
  the `security ike proposal|policy|gateway` / `security ipsec
  proposal|policy|vpn` hierarchies, plus `show security ike`. Legacy
  `security ipsec profile` / `set ipsec profile` remains accepted; VPNs derive
  the same effective VPP profile model and bind to interfaces-managed tunnels
  such as `st0.0`. JSON/XML/backup compatibility is additive, and PSK values
  are redacted from human/API/audit output.
- v0.49.1 organizes English and Japanese documentation by purpose in
  [docs/README.md](README.md), publishes the per-feature support matrix in
  [feature-matrix.md](feature-matrix.md), CLI comparisons in
  [cli-comparison.md](cli-comparison.md) and validated deployment examples in
  [deployment-examples.md](deployment-examples.md); runtime configuration and
  CLI behavior are unchanged.
- v0.49.0 adds CI build/install workflows for Debian 12/13, CycloneDX SBOM,
  license review and release artifact checksums/signing; runtime configuration
  and CLI behavior are unchanged.
- v0.48.26 adds an implementation/validation review and feature trace matrix;
  no runtime configuration/CLI behavior changed. Binary API, IPS and
  diagnostics remain Experimental pending lab L3/L4 evidence.
- v0.48.25 registers generated read-only VPP API handlers with plugin message
  ID offsets and bounds IPS first-packet slots by size/time; existing
  configuration remains compatible. Live L3/L4 validation is Experimental.
- v0.48.24 adds flow drop statistics, bounded flow traceoptions and per-worker
  counters; existing configuration/CLI behavior remains compatible.
- v0.48.23 integrates bounded first-packet gate accounting across routed and
  bridged IPv4/IPv6 inspection paths; existing configuration remains compatible.
- v0.48.22 integrates read-only API generation/handlers into CMake and adds
  QoS binary/CLI comparison helpers; existing configuration remains compatible.
- v0.48.21 documents modular plugin ownership with headers while preserving
  the single translation unit/ABI and existing behavior.
- v0.48.20 indexes cached/pending IPS verdicts and removes synchronous I/O
  fallback on verdict worker startup failure; existing configuration and
  failure policies remain compatible.
- v0.48.19 separates packet observations from lock acquisitions in monitoring
  counters; existing configuration and CLI behavior remain compatible.
- v0.48.18 adds read-only `arca_fw.api` definitions, handler skeleton and a
  GoVPP-compatible RPC reader adapter; existing configuration remains
  compatible.
- v0.48.17 adds first-packet buffering/forwarding resumption pipeline and
  stale-verdict invalidation; existing configuration and failure policies
  remain compatible.
- v0.48.16 adds a read-only VPP binary API adapter/monitor and CLI
  comparison helpers; existing configuration and CLI behavior remain
  compatible.
- v0.48.15 adds `show datapath`/Prometheus monitoring and stricter benchmark
  measurement validation; existing configuration remains compatible.
- v0.48.14 separates QoS classification from per-class rate-control locks;
  configuration syntax and aggregate class-rate semantics remain compatible.
- v0.48.13 adds per-zone-pair rule indexing and incremental session expiry;
  policy first-match and NAT translation behavior remain compatible.
- v0.48.12 adds parallel verdict workers and duplicate suppression in the
  async queue model/plugin; existing configuration remains compatible.
- v0.48.11 adds bounded first-packet buffering model/hooks for inline IPS;
  existing configuration and failure policies remain compatible.
- v0.48.10 replaces global session/NAT port locking with striped locks and
  bypasses QoS when disabled; configuration syntax and behavior remain
  compatible.
- v0.48.9 isolates inline IPS verdict waits into a bounded async queue/cache
  with generation reset on reload; existing configuration syntax and failure
  policies remain compatible.
- v0.48.8 adds VPP coverage documentation, a baseline collection script and
  source-hook coverage tests; existing configuration and runtime behavior are
  unchanged.
- v0.48.7 adds `make release-validation` report generation (JSON/JUnit XML/
  Markdown) and mandatory-check blocking rules; existing commands and scripts
  remain compatible.
- v0.48.6 documents VPP/Go QoS support boundaries and adds unmarked
  IPv4/IPv6 DSCP verification and optional live measurement tooling; existing
  configuration syntax is compatible.
- v0.48.5 adds a real-UDP DHCPv4 responder API and end-to-end daemon tests;
  existing configuration and protocol behavior remain compatible.
- v0.48.4 adds `rollback load N` candidate-only alias and makes
  `commit confirmed` default to 10 minutes when omitted; `rollback N` remains
  candidate-only in arca-firewall. See [cli-consistency.md](cli-consistency.md).
- v0.48.3 adds Suricata reactive-block/inline-verdict latency metrics and
  extends the live validation script with replay timing/EVE timestamp and
  optional verdict-adapter checks; existing configuration syntax is compatible.
- v0.48.2 renders QoS policy into the VPP plugin and enforces DSCP marking and
  token-bucket rate/policing in the plugin, with `show qos` counters; existing
  configuration syntax and Go QoS engine behavior remain compatible.
- v0.48.1 persists DHCPv4 leases and DHCPv6-PD prefixes in daemon state across
  restarts and adds the optional live DHCP/RA validation script; existing
  configuration syntax and commit behavior remain compatible.
- v0.48 adds `security pki` CA/local certificate configuration, chain/CRL
  validation, expiration alerts, management TLS reload and VPN reconnect after
  renewal, plus `show security pki`. mTLS client authentication now enforces CRL
  signature/expiry validation; existing configuration syntax remains compatible.
  See [pki.md](pki.md).
- v0.47 adds top-level `class-of-service` configuration for classification,
  DSCP marking, policing and shaping plus `show class-of-service` /
  `show security qos`. Existing configuration syntax and commit behavior remain
  compatible; see [qos.md](qos.md).
- v0.46 adds `system services` DHCPv4 (server/relay/client), DHCPv6-PD and
  router-advertisement configuration plus `show system dhcp` and `show system
  router-advertisement`. Existing configuration syntax and commit behavior
  remain compatible; see [dhcp.md](dhcp.md).
- v0.45 adds policy regression tests under `set security regression-test` and
  runs them from `commit check detail`. Existing configuration syntax and
  `commit`/`commit check` behavior remain compatible; mismatches fail only the
  detail check and never change candidate or running state. See
  [cli.md](cli.md) and [operations.md](operations.md).
- v0.44 tightens `suricata mode inline` validation: `commit check` and commit
  reject an empty, nonexistent or non-executable `verdict-command` (missing IPS
  evaluator), adds end-to-end command verdict/timeout tests and the
  `scripts/suricata-live-validation.sh` helper. Existing `ids`/reactive `ips`
  behavior and configuration schema remain compatible; see
  [suricata.md](suricata.md).
- v0.43 adds `request system configuration rescue save` (admin, audited) and
  `rollback rescue` (operator, shared lock; stages candidate) with rescue bundle
  at `--rescue` (default `/var/lib/arca-firewall/rescue.json`). Management
  authorization is hardened: `backup` now requires admin (`restore` scope), and
  CLI/gNMI/NETCONF read output redacts secret fields (REST/Web/gRPC already
  did). Configuration schema and rescue bundle format are additive/compatible.
  See [management.md](management.md) and [history-rbac.md](history-rbac.md).
- v0.42 adds the VPP plugin `update <file>` incremental reload command and
  per-shard statistics snapshotting in `show rules`/`show sessions`/`export
  sessions`; `VPPDataPlane.Apply` and `SyncPolicyRoutes` use `update` after the
  initial load. Configuration schema and management APIs are unchanged; existing
  `load`, sessions and HA sync formats remain compatible. See
  [performance.md](performance.md).
- v0.41 is a release-candidate validation pass: it adds
  `scripts/release-validation.sh`, the `candidate` mode of
  `scripts/operational-baseline.sh`, and the published validation report
  [release-candidate.md](release-candidate.md). No configuration schema,
  persistence, CLI/API behavior or data-plane format changes are introduced;
  all v0.1-v0.40 compatibility guarantees remain in effect.
- v0.40 adds structured Web UI candidate editors (policy order, address
  book/global named addresses, NAT rules), candidate impact review using the
  v0.38 analysis, and `/trace` + `POST /api/trace` traffic tracing with related
  sessions/events/alerts/audit entries. Web API/snapshot JSON gains additive
  fields (`address_books`, `named_addresses`, `candidate_policies`,
  `candidate_nat_rules`, `impact`, trace result). No configuration JSON schema
  changes are introduced; existing Web UI/CLI/NETCONF/API workflows remain
  compatible. See [web-ui.md](web-ui.md).
- v0.39 adds the embedded YANG module (`arca-firewall`, revision 2026-12-31)
  and hello capability, partial NETCONF `edit-config` operations for hostname,
  zones, interfaces and policies (legacy full replacement remains default),
  the gNMI server (`--gnmi-addr`), individual REST zone/policy endpoints and
  Terraform `arca_firewall_zone`/`arca_firewall_policy` resources. No
  configuration JSON schema changes are introduced; existing NETCONF/REST/
  Terraform workflows remain compatible. See [netconf.md](netconf.md),
  [gnmi.md](gnmi.md) and [rest-api.md](rest-api.md).
- v0.38 adds the read-only `commit check detail` command and its impact report
  (policy changes, representative test flows, affected active sessions and
  management-access risk). No configuration schema, persistence or data-plane
  format changes are introduced; plain `commit check` output and behavior are
  unchanged. See [cli.md](cli.md).
- v0.37 adds additive `suricata` fields (`inspection_timeout`, `verdict_socket`,
  `verdict_command`), the `inline` mode value (aliases `sync`, `synchronous`,
  `inline-ips`), policy `inspect` and `then inspect`, VPP plugin directives
  `INLINE_SOCKET`/`INLINE_TIMEOUT_MS`/`INLINE_FAILURE`/`INSPECT_RULE`, and
  `show security suricata` / `vppctl arca-fw show inline` status plus
  `arca_firewall_suricata_verdict_*` metrics. Existing `ids` and reactive `ips`
  EVE behavior and all prior configuration remain unchanged; the previous
  undocumented `mode inline` alias for `ips` now selects synchronous inline IPS
  (use `mode ips` for reactive EVE blocking). See [suricata.md](suricata.md).
- v0.36 adds additive `nat64`, `nptv6_bindings` and `cgnat_rules`
  configuration in JSON/NETCONF XML, the `security nat64`, `security nptv6` and
  `security cgnat` hierarchies, `show security nat64|nptv6|cgnat`, and the
  `arca_firewall_nat64_enabled`, `arca_firewall_nptv6_bindings` and
  `arca_firewall_cgnat_rules` metrics. The VPP plugin adds the `CGNAT`
  directive; existing NAT, IPsec, routing and bridge configuration remain
  unchanged. NAT64/NPTv6 require the VPP `nat64`/`npt66` plugins and DNS64 uses
  an external resolver. See [nat64.md](nat64.md).
- v0.35 adds additive `wireguard_interfaces` and `ike_remote_accesses`
  configuration in JSON/NETCONF XML, `security wireguard
  interface|peer` and `security ike remote-access` hierarchies, `show security
  wireguard`, `show security ike remote-access`, and VPN metrics. Existing
  site-to-site IPsec and all prior configuration remain unchanged; WireGuard
  and remote-access human/status output masks private/preshared keys and PSKs.
- v0.34 adds additive `wan_links` and `policy_based_routes` fields under
  `routing` in JSON/NETCONF XML, the `routing-options wan-link` /
  `policy-based-route` hierarchies, the `show security wan` command, WAN
  metrics and plugin `PBR` directives. Existing routing, FRR, NAT and bridge
  configuration remain unchanged; old 13/15-token HA session snapshots remain
  accepted and default to no PBR pinning.
- v0.33 adds additive `bridge_domains` configuration and the
  `bridge-domain <name> domain-id <id> interface <iface>...` hierarchy in
  JSON/NETCONF XML, plus VPP L2 bridge provisioning and plugin `BRIDGE`
  directives. Existing routed transit, NAT, interface and zone configuration
  remain unchanged; bridge members must be zone-assigned and belong to at most
  one bridge domain.
- v0.32 adds additive `snmp` configuration (`system snmp enabled|listen|engine-id|v3
  user ...`) in JSON/XML and the operational commands `capture` and
  `support-bundle` (plus `arcafwctl support-bundle`). Existing commands and
  configuration remain unchanged; secrets and captures are excluded from
  support bundles by default.
- v0.31 adds additive `auth` configuration (`system auth radius|tacacs|oidc|mtls|
  api-token`) and JSON/NETCONF XML fields (`auth`). REST/Web/gRPC authentication
  accepts external RADIUS/TACACS+/OIDC, scoped API tokens and optional mTLS
  without breaking existing local users-file Basic auth or the legacy gRPC
  trusted-user mode when external auth is not configured. Human/API/audit
  output masks auth secrets and tokens.
- v0.30 extends node-local HA settings: `ARCA_HA_WITNESS` accepts a
  comma-separated witness list (single URL remains valid), and
  `ARCA_HA_MAINTENANCE_FILE`/`ARCA_HA_MAINTENANCE` control maintenance mode.
  No configuration schema, CLI, API or persisted format changes are required;
  `show system status` adds witness/quorum/held and maintenance lines.
- v0.29 changes only the VPP plugin's internal state layout (64 sharded
  session/NAT/counter tables with a generation-checked global session index and
  global NAT-port ownership hash). Configuration, CLI, NETCONF/gRPC/REST/Web
  APIs and persisted formats are unchanged; `show rules` output keeps its
  existing lines and adds a trailing `SHARDS 64` line (ignored by older
  parsers).
- Inactive policies are stored with the additive optional `inactive` field in
  JSON and XML and are skipped by policy matching and data-plane rendering.
- v0.14 adds additive configuration fields for global named addresses, address
  sets, schedules and policy metadata/log flags (`description`,
  `scheduler_name`, `log_session_init`, `log_session_close`); older
  configurations remain valid. See [policies.md](policies.md).
- `show security policies diagnostics` / `show security policy-diagnostics`
  are additive commands. DNS refresh and schedule transitions use the daemon
  monitor interval (5 seconds) and are not stored in the configuration file.
- v0.15 adds additive configuration fields for VLAN subinterfaces, LACP bonds,
  VRFs and interface VRF assignments (`vlans`, `bonds`, `vrfs`,
  `interface_vrfs`). Existing configurations and the 3-field `IFACE` VPP
  directive remain valid; VRF interfaces use `IFACE <iface> <zone> <table>`.
  See [network.md](network.md).
- `vpp-ifaces.conf` keeps its existing fields and adds optional `vlan <id>`,
  `bond <bond-if>` and `bond <name> mode <active|passive|on>` lines; existing
  configurations remain accepted.
- v0.16 adds additive `zone_protections` configuration and the
  `ZONE_PROTECT` VPP directive plus `ZONE` counter lines in
  `arca-fw show rules`. Existing configurations and VPP configs without
  zone protection remain valid. See [dos.md](dos.md).
- v0.17 adds additive `telemetry` configuration, per-session packet/byte
  counters appended to `SESSION` output (the parser accepts both old 12-field
  and new 14-field lines), and additive CLI commands/output formats
  (`show system telemetry`, `show security packet-trace`, `show security flow
  trace`, session filters/summary/top-talkers, policy detail/filters,
  `display json`/`display xml`/`no-more`). See [telemetry.md](telemetry.md).
- v0.18 adds backward-compatible HA sync fields (`config` optional, `full`,
  `sessions_delta`), VPP plugin command `arca-fw sync sessions <file>`, optional
  `virtual-mac <mac>` in `vpp-ifaces.conf` (or `ARCA_HA_VIRTUAL_MAC`), and
  optional path monitoring env vars. Older active nodes that send full
  snapshots remain accepted by the standby. See [ha.md](ha.md).
- v0.19 adds optional `rbac` configuration, revision/audit fields in the
  daemon state file, additive CLI commands (`commit comment`, `rollback N`,
  `show | compare rollback N`, `show system commit`, `show system audit`,
  `save`, `set system rbac ...`), and a gRPC API (`--grpc-addr`, default
  `127.0.0.1:9444`). Older state files without revisions/audit load with an
  initial revision seeded. See [history-rbac.md](history-rbac.md).
- v0.20 adds additive `nat_pools` configuration, NAT rule kinds `twice` and
  `hairpin`, SNAT `translate_source_pool`, VPP directives `SNAT_POOL` and
  `TWICE`, and XML NAT pool fields. Existing SNAT/DNAT/static configurations
  remain valid. See [nat.md](nat.md).
- v0.21 extends IPsec profiles with additive `traffic_selectors`, `auth_method`,
  `certificate_file`, `disable_nat_traversal`, `udp_encapsulation` and global
  `ipsec_local_key` fields; IPv6 endpoints/selectors are now accepted, and
  `set ipsec local-key` / `delete ipsec local-key` are added. Existing IPv4 PSK
  profiles remain valid. See [ipsec.md](ipsec.md).
- v0.22 adds additive Suricata `mode` (`ids`/`ips`) and `failure_policy`
  (`pass`/`drop`) fields, `threat_feeds` configuration, `set security
  threat-feed` commands, `show security threat-feed`, and plugin directives for
  CIDR source blocks, flow blocks and inspection failure handling. Existing
  Suricata IDS configuration and plugin commands remain valid. See
  [suricata.md](suricata.md) and [threat-feeds.md](threat-feeds.md).
- v0.23 adds the optional Web UI HTTPS server (`--web-addr`, `--web-tls-cert`,
  `--web-tls-key`, `--web-users`; disabled by default), Web UI config/API
  routes, and Web-specific daemon methods for candidate locking, editing,
  validation and hash-checked commits. Existing CLI/NETCONF/gRPC behavior and
  configuration schema remain compatible. See [web-ui.md](web-ui.md).
- v0.24 adds the optional REST API HTTPS server (`--rest-addr`,
  `--rest-tls-cert`, `--rest-tls-key`, `--rest-users`; disabled by default),
  idempotent full-configuration endpoints (`/api/v1/config`,
  `/api/v1/validate`, status/monitoring reads) and standalone Terraform/Ansible
  integrations under `integrations/`. Existing configuration schema and
  management interfaces remain compatible. See [rest-api.md](rest-api.md).
- v0.25 adds optional `routing` configuration (FRR, BGP, OSPF, BFD), generated
  FRR config/reload on commit, learned route monitoring via `vtysh` and VPP FIB
  route synchronization, plus `show security routing` and routing metrics.
  Existing configuration schema and management interfaces remain compatible.
  FRR is an optional runtime dependency (`Suggests: frr`). See
  [routing.md](routing.md).
- v0.26 has no configuration schema or management API breaking changes. It adds
  the operational baseline script/procedures/results in
  [operations.md](operations.md) and reconciles feature support/limitations
  across the README and guides. Platform matrix and upgrade/downgrade results
  are recorded there for Debian 12/13 amd64 with VPP 26.10.

## Known limitations

- IPv6 NAT/NAPT is not implemented; classic NAT rules are IPv4 only.
  NAT64/NPTv6/CGNAT are available since v0.36 (see [nat64.md](nat64.md)).
- The VPP plugin supports VPP worker threads with 64 sharded session/NAT/
  counter tables, a short-lived global session index lock and a global NAT-port
  ownership lock for new allocations; per-shard lock-free counters and
  lock-free session indexing are not implemented yet. See
  [performance.md](performance.md).
- HA is active/standby for two nodes with one or more required witness services
  (majority quorum; odd count recommended), no preemption, and no VRRP/shared-MAC
  support. Management-plane filtering is node-local, so both nodes need the
  `tcp/9443` management permit rule. See [ha.md](ha.md) for HA limitations.
- IPsec is site-to-site IKEv2; proposals select transforms, while per-profile
  SA lifetimes and PFS group selection are stored/rendered but not exposed by
  the VPP 26.10 IKEv2 profile CLI used here. IKEv2 client profiles, CA-chain/CRL
  validation, multiple local keys and custom `ipsec-over-udp` ports are not
  supported. VPP 26.10 negotiates one
  traffic-selector range per side, so multiple selector pairs use a covering
  CIDR while only configured remote selectors are routed. Transit ESP is
  filtered by zone policy (`protocol esp`); local IPsec endpoint pairs bypass
  transit policy for IPv4/IPv6 ESP and ESP-in-UDP. See [ipsec.md](ipsec.md) and
  [management.md](management.md).
- NETCONF uses the `urn:arca-firewall:config:1.0` XML/YANG model (v0.39 adds the
  embedded YANG module and partial `edit-config` for hostname/zones/interfaces/
  policies; legacy full replacement remains the default), and does not
  implement startup datastore or subtree filtering. Candidate `<lock>`/
  `<unlock>` is shared with the CLI and released on disconnect (v0.11). gNMI
  (v0.39) supports Capabilities/Get/Set and ONCE/POLL Subscribe only. See
  [netconf.md](netconf.md) and [gnmi.md](gnmi.md).
- Management source allowlists (`management.allowed_sources`) apply to new
  management connections in nftables and the NETCONF server; configuration locks
  are in-memory per daemon and not HA-synchronized. See
  [management.md](management.md).
- Suricata `mode ips` remains EVE JSON tailing and blocks the triggering
  5-tuple flow (and optionally the source IP) after the alert is observed.
  `mode inline` (v0.37) holds new flows matching `then inspect` policies and
  enforces synchronous verdicts from `verdict-command` or an injected
  evaluator, with configurable timeout and `failure-policy pass|drop`.
  Inspection health is based on EVE log availability/readability. It does not
  embed Suricata or mirror traffic, blocks/verdict state are not
  persisted/HA-synced, and all alert/drop events are treated equally. Threat
  feeds are plain-text IP/CIDR blocklists with local state caching and no HA
  synchronization. See [suricata.md](suricata.md) and
  [threat-feeds.md](threat-feeds.md).
- VPP data interfaces and addresses are configured by
  `arca-firewall-vpp-ifaces.service` from `/etc/arca-firewall/vpp-ifaces.conf`
  (or externally); if VPP restarts, the setup unit recreates them and the
  daemon reapplies the configuration via systemd ordering. The optional
  `rx-queues <n>` field configures multiple host-interface RX queues for VPP
  workers. In HA mode the interfaces are created down and promotion/demotion is
  controlled by the HA manager.
- Management plane (`to-zone local`) filtering uses Linux nftables/conntrack;
  transit/NAT traffic bypasses Linux.
- Prometheus metrics listen on loopback by default and have no authentication.
- FRR integration is external and installs next-hop IPs, output interfaces,
  ECMP paths and VRF table IDs in the VPP FIB for BGP/OSPF/IS-IS dynamic routes
  and configured static routes; prefix lists/policy statements are defined by
  arca-firewall and rendered as FRR route maps. See [routing.md](routing.md).
- Web UI/REST API require HTTPS and authentication (local Basic users, external
  RADIUS/TACACS+ Basic, Bearer API tokens/OIDC and optional mTLS) and RBAC
  enabled for changes; interactive OIDC browser login is not implemented, and
  REST is a full-configuration declarative API. See [history-rbac.md](history-rbac.md),
  [web-ui.md](web-ui.md) and [rest-api.md](rest-api.md).
- Operational baseline results in [operations.md](operations.md) are short VM
  observations, not performance guarantees.
