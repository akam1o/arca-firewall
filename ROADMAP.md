# arca-firewall roadmap

English | [日本語](ROADMAP.ja.md)

arca-firewall aims to provide zone-based stateful filtering on Linux. The first use case is an internal network where clients can initiate outbound HTTPS connections and receive replies, while new inbound connections are blocked.

## Current status

The current version is v1.1.0. It adds CLI compatibility with Junos SRX to v1.0.0, the first stable release, and updates gRPC-Go; the changes since v1.0.0 are listed under 1.1.0 in the changelog. The supported scope is the set of features that the feature matrix marks Stable; the other features ship as Experimental. Some of the release criteria below are partly met, and each row says what is missing. The release gate is bound to a commit. For v1.1.0 it passed in full on the release commit `63c1882`: all 38 mandatory checks, on Debian 12 and 13, with the packages that the release publishes. The tag workflow evaluated the gate again before it signed and published the release, and the validation report and the lab evidence of that run are attached to it. In that run `freeze` upgraded from the published v1.0.0 packages. For v1.0.0 the gate passed in full on the release commit `d8abdc3`: all 36 checks that it then had, on Debian 12 and 13, with the packages that the release publishes. The tag workflow evaluated the gate in the same way before it signed and published that release, and the validation report and the lab evidence of that run are attached to it. The gate had passed before on commit `ffcb7d1`, which contains the same changes. After `ffcb7d1`, only the version number, the release that the gate upgrades from, the build script for the Debian changelog of the package and documents changed. One exception to the feature freeze before the release was made after `03b90c1`: routing instances and multi-WAN links got their VPP routing tables, which v0.50.0 documented as not complete. They stay Experimental and outside the release gate; one lab run on `6044592` is recorded in [Routing](docs/routing.md#lab-run-of-routing-instances-and-policy-based-routing).

- The [feature matrix](docs/feature-matrix.md) lists what is implemented, which features are Stable or Experimental, and the evidence behind each status.
- The [changelog](CHANGELOG.md) lists what changed in each release.
- The [README](README.md#limitations) lists the known limitations.

## Proposed v1.0 release criteria

The stable release defines a supported scope. Not every implemented feature has to be part of it: a feature outside the supported scope ships as Experimental. The supported scope has to meet these criteria:

- Require `PASS` for every mandatory test. Distinguish `FAIL`, `ERROR`, `SKIP`, `NOT_RUN` and `UNSUPPORTED`. A missing result or any outcome other than `PASS` on a mandatory check blocks release.
- Verify VPP plugin builds and startup and clean DEB installation on Debian 12/13 amd64. Use live traffic to verify IPv4/IPv6 forwarding, NAT translation and exhaustion, and continuity of unaffected sessions during policy changes.
- Verify RBAC on each management interface, `commit confirmed` timeout and management access recovery using `rollback rescue`.
- Publish `LICENSE`, `SECURITY.md`, English and Japanese installation and operations guides, release notes, signed artifacts and verification instructions.
- Pass acceptance tests covering denied traffic, prevention of cleartext VPN leaks, automatic configuration recovery and HA failover.
- Set performance and recovery thresholds in advance for each hardware and workload profile. Publish reproducible procedures and measurements.
- Publish compatibility policies for the CLI, configuration and APIs. Document and verify upgrades, downgrades and backup restoration on supported platforms.

### Status of the criteria

"Gate" means the mandatory checks of the `release` profile described in [release validation](docs/release-validation.md); the gate entries are explained in the [feature matrix](docs/feature-matrix.md#release-gate).

The gate has run in full four times: on the v0.50.0 commit, on commit `ffcb7d1`, on the release commit of v1.0.0, `d8abdc3`, and on the release commit of v1.1.0, `63c1882`. On `d8abdc3` all 36 checks passed on Debian 12 and 13, with the packages that CI built for that commit and that the release publishes. Where a row cites a gate entry, its status is the one reached in that run. The tag workflow evaluated the gate on the release commit, with the lab evidence recorded for it, before it signed and published the release; the validation report and the lab evidence are attached to the release. In that run `freeze` upgraded from the published v0.50.0 packages; on `ffcb7d1` it upgraded from v0.48.0. For v1.1.0 the gate has 38 checks, with the `junos-cli` entry on each Debian release. All 38 passed on the release commit `63c1882`, on Debian 12 and 13, with the packages that CI built for that commit and that the release publishes, and every gate entry that a row below cites passed again in that run. The tag workflow evaluated the gate before it signed and published the release; the validation report and the lab evidence are attached to it. In that run `freeze` upgraded from the published v1.0.0 packages. An earlier lab run on `03b90c1`, with packages built in the lab, also checked `commit confirmed`, `rollback rescue`, source NAT and an IKEv2 tunnel through the installed Debian 13 package. The other changes made after v0.50.0 have Go unit tests (L1) and shell tests with stand-in commands (L2). The [feature matrix](docs/feature-matrix.md#state-of-the-evidence) gives the details.

| Criterion | Status | Evidence, or what is missing |
| --- | --- | --- |
| Every mandatory test is `PASS` | Met | All 36 mandatory checks of the gate passed on the release commit `d8abdc3`: the 15 checks of the `ci` profile, the check of the lab evidence files and 10 lab entries on each of Debian 12 and 13, with the packages that the release publishes. The lab entries were judged from their raw logs against the thresholds in `scripts/release-gate.json`. The tag workflow evaluated the profile again on that commit and then published the release; the report and the lab evidence are attached to it. The gate had also passed on `ffcb7d1`, from a checkout, and on the v0.50.0 commit with the 32 checks it then had. For v1.1.0 all 38 mandatory checks passed on the release commit `63c1882`: the 15 checks of the `ci` profile, the check of the lab evidence files and 11 lab entries on each of Debian 12 and 13, with the packages that the release publishes. The tag workflow evaluated the profile on that commit and then published the release; the report and the lab evidence are attached to it. |
| Plugin build and startup, clean DEB installation on Debian 12/13 | Met | Gate entries `plugin-deb-install-api` and `freeze`. Both passed on `d8abdc3`, on Debian 12 and 13: CI built the plugin and the package, installed the package and queried the plugin, and `freeze` ran that package in the lab. |
| IPv4/IPv6 forwarding with live traffic | Met | Gate entries `routed`, `bridged` and `trex-128000`. All three passed on `d8abdc3`, which contains the changes made after v0.50.0 to the forwarding path of the plugin and to the transmit path of the host interfaces. `trex-128000` ran with 6 vCPUs on the firewall VM: the four workers of the entry do not fit on the 4 vCPUs of the lab profile. On Debian 13 the egress host interface counted 21 `tx sendto temporary failure` during that entry; every packet was delivered. On `63c1882` it counted 19 on Debian 12 and 21 on Debian 13, and every packet was delivered. |
| NAT translation and exhaustion with live traffic | Met | Translation is covered by `ha`, `ips` and `writes`. `writes` also uses up a source NAT range of two ports; this part was added after v0.50.0. The three entries passed on `d8abdc3`. |
| Unaffected sessions continue during policy changes | Partly met | `trex-128000` runs 20 commits while 8,192 sessions carry traffic and accepts no loss. The gate does not check which sessions a rule change ends and which it keeps. |
| RBAC on each management interface | Partly met | Verified in a lab run for v0.49.4 ([management consistency](docs/management-consistency.md)). The check is optional and not part of the gate. Authentication on gRPC and gNMI and the NETCONF user binding were added later and have unit tests only (L1). |
| `commit confirmed` timeout and recovery with `rollback rescue` | Partly met | Unit and model tests (L1/L2), and one lab check on the installed Debian 13 package of `03b90c1`: an unconfirmed `commit confirmed 1` was rolled back 60 s after the commit, and `rollback rescue` with `commit` restored the rescue configuration, both checked with traffic. The check is not in the gate and was not made on Debian 12. |
| `LICENSE` | Met | Apache License 2.0. The package ships the top-level `LICENSE` file as `/usr/share/doc/arca-firewall/copyright`. |
| `SECURITY.md` | Met | [SECURITY.md](SECURITY.md). The supported-version table in it is a proposal. |
| English and Japanese installation and operations guides | Met | [Installation](docs/install.md) and [operations](docs/operations.md). Apart from the verification of the release, the commands in them that the gate does not run have not been executed on a real host. |
| Release notes | Met | [CHANGELOG.md](CHANGELOG.md). |
| Signed artifacts and verification instructions | Met | The release workflow signed the artifacts of v1.0.0 with cosign, and the [installation guide](docs/install.md#verify-the-release) gives the verification commands. They were run against the published release: cosign 3.1.7 reported `Verified OK` for `SHA256SUMS`, both packages and the nine other signed files, refused `SHA256SUMS` when given the identity of another tag, and every file matched `SHA256SUMS`. The check ran on macOS, not on a Debian host. |
| Declared support scope | Met | [Feature matrix](docs/feature-matrix.md). |
| Acceptance test: denied traffic | Met | Default deny and address blocks in `routed` and `bridged`. |
| Acceptance test: no cleartext VPN leak | Partly met | Gate entry `ipsec`: IP-in-IP between the endpoints of a profile without an SA is dropped, with IPv4 and IPv6 endpoints. It passed on `d8abdc3` and negotiates no SA. One lab check outside the gate, on the installed Debian 13 package: 200 TCP connections through an IKEv2 tunnel left the firewall as ESP only, and with no SA nothing but IKE left it. IPv6 endpoints, certificates, NAT-T, remote access and WireGuard have not been run with traffic. |
| Acceptance test: automatic configuration recovery | Partly met | Recovery after daemon and VPP restarts is in `freeze`. `freeze` passed on `d8abdc3`. Return to the previous configuration after an unconfirmed commit was checked once in the lab, outside the gate; after a failed commit it is tested at L1/L2 only. |
| Acceptance test: HA failover | Partly met | `ha` hands a UDP source-NAT session over between two VPP instances in one virtual machine. It passed on `d8abdc3`. Separate hosts, TCP and the installed services are not in the gate. The shared token, TLS and the configuration sequence added after v0.50.0 have unit tests only (L1). |
| Performance and recovery thresholds defined in advance | Partly met | Thresholds for TCP throughput, connection rate and latency, restart recovery and HA failover are set in `scripts/release-gate.json`, next to the fixed condition of no loss at 128,000 packets per second in `trex-128000`. They exist for the lab virtual machine profile only, not for each hardware and workload profile. The gate of v1.0.0 on `d8abdc3` was judged against them and met them on Debian 12 and 13. Procedures and results are in [performance](docs/performance.md). |
| Compatibility policy for CLI, configuration and APIs | Partly met | [Compatibility policy](docs/compatibility.md) is a proposal that the project owner has not confirmed. |
| Upgrade, downgrade and backup restoration documented and verified | Partly met | Documented in [operations](docs/operations.md). `freeze` verifies upgrade from one earlier release, downgrade to it and restoration of its backup on Debian 12 and 13. In the gate of v1.0.0 on `d8abdc3` that release was v0.50.0, installed from its published packages, and the entry passed; the configuration file stayed unchanged through upgrade and downgrade. On `ffcb7d1` it was v0.48.0, as a package built in the lab. Other paths are not verified. |

## Rules for the remaining work

### Validation levels and profiles

Record the tested version, environment, evidence level, result and limitations in the validation report of each release, and keep the [feature matrix](docs/feature-matrix.md) in step with it. Use L0 for source inspection, L1 for unit tests, L2 for models and mocks, L3 for live process integration, L4 for live VPP traffic, L5 for physical NICs and L6 for sustained load.

- `development`: Require Go tests and `go vet`. Lab checks are optional; record why any were omitted.
- `ci`: Also require race detection, VPP plugin builds, DEB creation and installation.
- `release`: Also require live VPP traffic, HA, performance measurements and live tests of the supported features on Debian 12 and 13. A feature whose required validation is missing is labelled Experimental.

### VPP and multi-worker changes

- Use native VPP features or `arca_fw` for per-packet decisions, rewrites and traffic control. Require forwarding evidence beyond Go simulations. Keep configuration, routing control, DHCP lease management and external service integration separate from forwarding.
- Compare 0 (main thread only), 1, 2 and 4 workers on the same hardware with a consistent RX queue placement policy, before and after the change. Record per-worker packet counts, lock wait times, throughput, new connections per second, loss and p99 latency. Measure the effects of commits, session listings, HA synchronization and delayed IPS verdicts separately.
- Send opposite directions of a flow to different workers. Verify unique sessions and NAT port allocations and ensure aggregate rate limits do not multiply with worker count. Never resume forwarding on stale verdicts after configuration changes or timeout.

### CLI changes

- Define SRX-style hierarchies in the shared schema. Align keyword order and hierarchy with arca-router for shared features and document behavioral differences in English and Japanese.
- Verify that full commands at the root and relative commands after `edit` produce the same candidate. Retain legacy shorthand as compatibility aliases.
- Reload `show configuration | display set` output into an empty candidate and verify configuration values, rule order and activation state. Include shared locks, `commit check`, `commit confirmed` and `rollback` in regression tests.

### Proposed benchmark targets

Use separate short tests to target 10 Gbps forwarding, 100,000 new connections/s, 1 million concurrent sessions, 500,000 NAT sessions, 10,000 policies, 100,000 address objects and at most one second of traffic interruption during HA failover. These are proposed targets, not measurements or simultaneous guarantees. [Performance](docs/performance.md#targets-not-measurements) compares each target with the current state. Record CPU, NIC, worker count, packet sizes and mix, and enabled features with each result.

## v1.1.0: CLI compatibility with Junos SRX

Make a function that Junos SRX also has work with the same syntax and behaviour. Keep the syntax that is specific to arca-firewall, and keep loading existing configuration files, CLI input and API requests. Do not accept a syntax and then behave differently from SRX; refuse an unsupported statement with the reason. These items ship in v1.1.0. The Status column records implementation and verification separately. An item with verification outstanding is not complete and is marked Experimental if it ships.

| Item | Completion criteria | Required verification levels | Status |
| --- | --- | --- | --- |
| Hierarchical display and load | `show configuration` prints the curly-brace format with the same hierarchy as the set statements. `load merge` and `load override` detect the curly-brace and set formats, and a syntax error names the line and applies nothing. Output that is loaded back gives the same configuration. A masked secret value is not stored: it is taken from the same statement of the configuration, or the load fails | L1, L3 | Implemented. L1 passed. L3 passed once on `d19b239`, outside the gate ([lab run](docs/cli.md#lab-run-of-the-junos-style-commands)), and in `junos-cli` in the gate of v1.1.0 on `63c1882`, on Debian 12 and 13 |
| `system host-name` | `set system host-name` and `delete system host-name` are canonical and `hostname` is accepted as a compatibility alias. The display uses `host-name`, and earlier configuration files load | L1 | Implemented. L1 passed |
| `match application any` | `application any` matches every protocol and port and gives the data plane the same rule as a policy without `application`. It is refused together with `protocol` or `destination-port` | L1 | Implemented. L1 passed |
| `show security match-policies` | Makes the same decision as `show security policy-match` with the SRX argument names. Tests cover deactivated policies, order, the implicit deny, IPv4 and IPv6, and missing and invalid arguments | L1 | Implemented. L1 passed |
| `show version` | Shows the host name, product name, daemon and CLI versions, commit, build information, and the VPP and plugin versions. It answers when VPP is not running | L1, L3 | Implemented. L1 passed. L3 passed once on `d19b239`, outside the gate ([lab run](docs/cli.md#lab-run-of-the-junos-style-commands)), and in `junos-cli` in the gate of v1.1.0 on `63c1882`, on Debian 12 and 13 |
| `show configuration <level>` in operational mode | Narrows the committed configuration to a level and combines with `| display set` and `| match`. A level that does not exist is an error, and a level without configuration is empty | L1, L3 | Implemented. L1 passed. L3 passed once on `d19b239`, outside the gate ([lab run](docs/cli.md#lab-run-of-the-junos-style-commands)), and in `junos-cli` in the gate of v1.1.0 on `63c1882`, on Debian 12 and 13 |
| `configure private` | Each administrator gets a candidate made from the committed configuration, and commit compares it three ways with the commits of others. Changes that do not conflict are both kept, and a conflict is refused with the level it is at. `update` takes in committed changes. `configure exclusive` locks as `configure` does and discards the uncommitted changes on exit | L1, L3 | Implemented. L1 passed. L3 passed once on `d19b239`, outside the gate ([lab run](docs/cli.md#lab-run-of-the-junos-style-commands)), and in `junos-cli` in the gate of v1.1.0 on `63c1882`, on Debian 12 and 13 |
| Editing while `commit confirmed` is pending | The candidate can be edited while a confirmation is pending; `commit` applies the changes and confirms, and `commit confirmed` applies them and restarts the timer. Expiry returns to the last confirmed configuration and does not reapply uncommitted changes | L1, L3 | Implemented. L1 passed. L3 passed once on `d19b239`, outside the gate ([lab run](docs/cli.md#lab-run-of-the-junos-style-commands)), and in `junos-cli` in the gate of v1.1.0 on `63c1882`, on Debian 12 and 13 |
| `then source-nat interface` | Source NAT translates to the IPv4 address of the egress interface. New traffic after an address change uses the new address, and while there is no address packets are dropped rather than forwarded untranslated | L1, L3, L4 (IPv4 routed, multiple workers) | Implemented as Experimental. L1 passed. L3 and L4 passed once on `d19b239`, outside the gate, with 0 and with 2 workers ([lab run](docs/nat.md#lab-run-of-source-nat-interface)), and in `junos-cli` in the gate of v1.1.0 on `63c1882`, on Debian 12 and 13 with 2 workers. It stays Experimental: an HA pair, the installed package with its services, ICMP and physical NICs are `NOT_RUN` |

## Proposed work after the v1.0 release

**Run the 168-hour (seven-day) sustained load test after v1.0 ships. It is not a v1.0 release requirement.** Track memory usage, session and NAT resource reclamation, packet loss, latency and HA synchronization over time. Publish test conditions and results.

| Stage | Proposed scope |
| --- | --- |
| v1.2 | Virtual firewalls (logical systems) with per-tenant configuration, session, permission and resource isolation |
| v1.3 | Layer 7 application identification and policy integration |
| v1.4 | arca-dns integration, DNS proxy, DNS security and URL filtering |
| v1.5 | Kubernetes and OpenStack integration, dynamic address groups based on labels or tags and policies referencing arca-lb VIPs |
| v1.6 | Integration with the proposed arca-manager, shared objects, staged configuration rollout and zero-touch provisioning with device authentication and automatic recovery |
| v1.7 | EVPN/VXLAN security gateway with VNI-to-VRF and zone mappings and inter-tenant traffic inspection |
| v1.8 | Remote access VPN enhancements: IPv6 for WireGuard, dynamic IKEv2 clients and roaming |
| v1.9 | Multi-WAN and SD-WAN: use Junos RPM-style probes to measure latency, jitter and loss per VRF for path selection and session handling during failover |
| v1.10 | arca-lake integration for long-term retention and policy-based searches across session, NAT, threat and audit logs |
| v1.11 | Identity-based traffic policies: map VPN and directory users and groups to traffic sources and remove expired mappings |
| v1.12 | Policy lifecycle management: persistent UUIDs, authors, last hits, review deadlines and automatic expiration of temporary permits |
| v1.13 | Configuration groups and external archives: `apply-groups` inheritance, `display inheritance`, automatic backups on commit and failure notifications |
| TBD | Declarative commit policies to protect management access |
| TBD | External notifications for failures, recovery, certificate expiration and configuration changes via webhooks, SMTP or Alertmanager, with duplicate suppression |
| TBD | Extend the VPP Binary API to configuration updates and the full HA session snapshot, inspect packet content and streams inline, and add queue-based shaping and priority scheduling |
| v2.0 | Integrate application control, threat prevention and analytics in a next-generation firewall (NGFW) with arca-router FlowSpec integration |
## Completed milestones

The [changelog](CHANGELOG.md) describes every release. This table only shows the order in which the product was built.

| Versions | Scope |
| --- | --- |
| v0.1–v0.6 | Standalone firewall: stateful IPv4 and IPv6 filtering, address books, NAT, session logs, Prometheus metrics, backup and restore, stability tests |
| v0.7–v0.10 | Active/standby HA with session synchronization, site-to-site IPsec, NETCONF, Suricata integration |
| v0.11–v0.19 | Junos SRX-style CLI and policy model, VLANs, bonds and VRFs, DoS protection, flow export, multiple VPP workers, configuration history, RBAC and gRPC |
| v0.20–v0.29 | NAT pools, IPsec extensions, threat feeds, Web UI, REST API with Terraform and Ansible, interface and routing configuration with FRR, sharded session state |
| v0.30–v0.39 | Redundant witnesses, external authentication, SNMP, transparent bridge, multi-WAN, WireGuard and remote access, NAT64, inline IPS verdicts, commit impact analysis, YANG and gNMI |
| v0.40–v0.48 | Web UI editors, incremental reloads, rescue configuration, policy regression tests, DHCP, QoS, PKI |
| v0.48.1–v0.48.26 | No new features after v0.48.24: live validation of DHCP, QoS and IPS, VPP Binary API, first-packet hold for IPS, data-plane diagnostics, review of implementation against evidence |
| v0.49.0–v0.49.8 | Release preparation: CI builds and signed release artifacts, Debian 12/13 lab, Binary API in the daemon, management interface consistency, capability and drift diagnostics, validation profiles, data-plane consistency checks and resource alarms |
| v0.50.0 | Release candidate and feature freeze: TCP and recovery measurements, upgrade from v0.48.0, downgrade and backup restoration in the gate |
| v1.0.0 | First stable release: authentication and transport security of the management and HA interfaces, commit checks for settings that the data plane does not enforce, VPP routing tables for routing instances and WAN links, measured thresholds in the release gate, Apache License 2.0 |
| v1.1.0 | CLI compatibility with Junos SRX: curly-brace display and load, `show configuration <path>`, `show version`, `show security match-policies`, `system host-name`, `match application any`, `configure private`, editing while a commit awaits confirmation, `source-nat interface` (Experimental); the `junos-cli` entry in the release gate; gRPC-Go update |
