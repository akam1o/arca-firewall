# arca-firewall roadmap

English | [日本語](ROADMAP.ja.md)

arca-firewall aims to provide zone-based stateful filtering on Linux. The first use case is an internal network where clients can initiate outbound HTTPS connections and receive replies, while new inbound connections are blocked.

## Current status

The current version is v0.50.0, a release candidate for v1.0.0. Features are frozen: the work that remains before v1.0.0 is the release criteria below, not new functions. The fixes made after v0.50.0 are listed under Unreleased in the changelog; the release gate has not been run on them.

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

The gate last ran on the v0.50.0 commit. Where a row cites a gate entry, its status is the one reached at v0.50.0. On every later commit the gate is `NOT_RUN`: the changes made after v0.50.0 have Go unit tests (L1) and shell tests with stand-in commands (L2), the VPP plugin changes are compiled only (L3 and L4 `NOT_RUN`), and nothing has been run on Debian, with real VPP or in the lab. The [feature matrix](docs/feature-matrix.md#state-of-the-evidence) gives the details.

| Criterion | Status | Evidence, or what is missing |
| --- | --- | --- |
| Every mandatory test is `PASS` | Met for v0.50.0; `NOT_RUN` since | The 32 mandatory checks that the gate had at v0.50.0 passed on that commit. The gate now has 36 checks (it adds the `writes` and `ipsec` lab entries for each Debian release) and also requires the raw lab logs and the thresholds in `scripts/release-gate.json`. It has not been run on any later commit and has to pass on the v1.0.0 commit. |
| Plugin build and startup, clean DEB installation on Debian 12/13 | Met for v0.50.0 | Gate entries `plugin-deb-install-api` and `freeze`. The plugin and the package scripts changed after v0.50.0; the changed plugin has not been loaded into VPP and the changed package has not been installed. |
| IPv4/IPv6 forwarding with live traffic | Met for v0.50.0 | Gate entries `routed`, `bridged` and `trex-128000`. The forwarding path of the plugin changed after v0.50.0 and has not been tested with traffic since. |
| NAT translation and exhaustion with live traffic | In the gate; `NOT_RUN` on the release commit | Translation is covered by `ha`, `ips` and `writes`. `writes` also uses up a source NAT range of two ports; this part was added after v0.50.0. |
| Unaffected sessions continue during policy changes | Partly met | `trex-128000` runs 20 commits while 8,192 sessions carry traffic and accepts no loss. The gate does not check which sessions a rule change ends and which it keeps. |
| RBAC on each management interface | Partly met | Verified in a lab run for v0.49.4 ([management consistency](docs/management-consistency.md)). The check is optional and not part of the gate. Authentication on gRPC and gNMI and the NETCONF user binding were added later and have unit tests only (L1). |
| `commit confirmed` timeout and recovery with `rollback rescue` | Not met | Unit and model tests only (L1/L2). The timeout test runs the real timer against a test data plane. No test on an installed system. |
| `LICENSE` | Not met | The licence has not been decided. The repository has no `LICENSE` file, and a tag build fails without one (`REQUIRE_LICENSE=1`). |
| `SECURITY.md` | Met | [SECURITY.md](SECURITY.md). The supported-version table in it is a proposal. |
| English and Japanese installation and operations guides | Met | [Installation](docs/install.md) and [operations](docs/operations.md). The commands in them that the gate does not run have not been executed on a real host. |
| Release notes | Met | [CHANGELOG.md](CHANGELOG.md). |
| Signed artifacts and verification instructions | Partly met | The release workflow signs the artifacts with cosign and the [installation guide](docs/install.md#verify-the-release) gives the verification commands. The commands have not been run against a published release. |
| Declared support scope | Met | [Feature matrix](docs/feature-matrix.md). |
| Acceptance test: denied traffic | Met | Default deny and address blocks in `routed` and `bridged`. |
| Acceptance test: no cleartext VPN leak | Not met | IPsec has unit and model tests only (L2). The last live test was made for v0.11. |
| Acceptance test: automatic configuration recovery | Partly met | Recovery after daemon and VPP restarts is in `freeze`. Return to the previous configuration after a failed or unconfirmed commit is tested at L1/L2 only. |
| Acceptance test: HA failover | Partly met | `ha` hands a UDP source-NAT session over between two VPP instances in one virtual machine. Separate hosts, TCP and the installed services are not in the gate. The shared token, TLS and the configuration sequence added after v0.50.0 have unit tests only (L1). |
| Performance and recovery thresholds defined in advance | Partly met | Thresholds for TCP throughput, connection rate and latency, restart recovery and HA failover are set in `scripts/release-gate.json`, next to the fixed condition of no loss at 128,000 packets per second in `trex-128000`. They exist for the lab virtual machine profile only, not for each hardware and workload profile. No lab run has been judged against them yet: the lab is `NOT_RUN` on this tree. Procedures and results are in [performance](docs/performance.md). |
| Compatibility policy for CLI, configuration and APIs | Partly met | [Compatibility policy](docs/compatibility.md) is a proposal that the project owner has not confirmed. |
| Upgrade, downgrade and backup restoration documented and verified | Partly met | Documented in [operations](docs/operations.md). `freeze` verifies upgrade from v0.48.0, downgrade to it and restoration of its backup on Debian 12 and 13; other paths are not verified. |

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
| TBD | Extend the VPP Binary API to configuration updates and the full HA session snapshot, inspect packet content and streams inline, and add queue-based shaping and priority scheduling |
| v2.0 | Integrate application control, threat prevention and analytics in a next-generation firewall (NGFW) with arca-router FlowSpec integration |
## Completed milestones

The [changelog](CHANGELOG.md) describes every release up to v0.50.0. This table only shows the order in which the product was built.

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
