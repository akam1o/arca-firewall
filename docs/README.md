# Documentation index (v0.49.1)

English | [日本語](README.ja.md)

[Configuration drift and recovery](configuration-drift.md)

[Dataplane consistency and resource alarms](dataplane-health.md)

[Device capabilities and commit diagnostics](capabilities.md)

[Management consistency: conflict handling and Debian 12/13 results](management-consistency.md)

This index organizes all arca-firewall guides by task: installation,
configuration, operations and recovery, automation, and reference. For current
per-feature support status, evidence levels (L0–L6) and limitations, see the
[Feature support matrix](feature-matrix.md).

## Start here

- [Feature support matrix (v0.49.1)](feature-matrix.md) — Support status,
  tested environments, L0–L6 evidence, HA results and limitations per feature,
  separated from historical measurements.
- [CLI comparison](cli-comparison.md) — Side-by-side comparison of
  `arcafwctl`, Junos SRX and `arca-router`, plus canonical vs legacy syntax.
- [Deployment examples](deployment-examples.md) — End-to-end configurations for
  routed perimeter, DMZ/NAT, transparent bridge, HA, VPN and BGP/Multi-WAN.
- [Supported platforms and compatibility](compatibility.md) — Debian 12/13,
  VPP 26.10, upgrade/downgrade and CLI/config compatibility policies.

## 1. Installation and platform setup

| Guide | Topics covered |
| --- | --- |
| [Supported platforms and compatibility](compatibility.md) | Debian 12/13 amd64, VPP 26.10 ABI, package layout, conffiles, upgrade/downgrade compatibility |
| [Automated builds and release distribution](release-automation.md) | Debian 12/13 CI builds, `make deb`, GitHub Releases, `SHA256SUMS`, SBOM and Sigstore verification |
| [License review](license-review.md) | Dependency and runtime component licenses, CycloneDX SBOM generation |
| [Data-plane feasibility and design decision](feasibility.md) | Rationale for VPP transit plane (`arca_fw_plugin`) and Linux nftables management plane |
| [Architecture](architecture.md) | Control plane, VPP plugin, management plane, HA, telemetry and automation components |

## 2. Configuration guides

| Guide | Topics covered |
| --- | --- |
| [Junos SRX-style CLI](cli.md) | Interactive `configure`, `edit`/`up`/`top`, completion, `?`, `load`/`save`, `commit check detail`, `commit confirmed`, pipes |
| [Deployment examples](deployment-examples.md) | Copy-ready configurations for standalone perimeter, DMZ/NAT, transparent bridge, HA, IPsec/WireGuard and BGP/Multi-WAN |
| [Policies, address books, DNS and schedules](policies.md) | Global address books, `dns-name`, `address-set`, built-in applications, daily schedules, shadowed/unused diagnostics |
| [NAT (SNAT, DNAT, static, pools, twice/hairpin)](nat.md) | IPv4 SNAT/DNAT/static NAT, rule-sets, named address pools, twice NAT, hairpin NAT and port exhaustion |
| [NAT64, NPTv6 and CGNAT](nat64.md) | Stateful NAT64/DNS64, static BIB entries, NPTv6 prefix translation and deterministic CGNAT port blocks |
| [Interfaces, VLANs, LACP bonds, VRFs and bridge](network.md) | `interfaces ... unit ... family`, VLAN subinterfaces, LACP bonds (`ae`), VRFs, transparent L2 bridge firewall |
| [Routing, FRR, BGP/OSPF/BFD and Multi-WAN/PBR](routing.md) | Static/ECMP routes, FRR BGP/OSPF/BFD integration, policy-options, Multi-WAN health probes and PBR |
| [DoS protection and security screens](dos.md) | Per-zone session/packet rate limits, anti-spoof, reusable `security screen ids-option` profiles |
| [Site-to-site IPsec and IKEv2 remote access](ipsec.md) | `security ike`/`security ipsec` hierarchies, `st0` tunnel binding, NAT-T, RSA-sig, IPv6, remote-access clients |
| [WireGuard VPN](wireguard.md) | WireGuard interfaces/peers, split/full tunnels, zone policies and immediate credential revocation |
| [DHCP and IPv6 Router Advertisements](dhcp.md) | DHCPv4 server/relay/client, lease persistence, DHCPv6-PD and LAN Router Advertisements |
| [QoS and traffic control](qos.md) | Class-of-service classification, DSCP marking, token-bucket policing, shaping and VPP vs Go boundaries |
| [Suricata IDS/IPS integration](suricata.md) | EVE JSON reactive blocking, inline verdict socket/evaluator, async queue, first-packet buffering (`Experimental`) |
| [Threat intelligence feeds](threat-feeds.md) | Dynamic IPv4/IPv6/CIDR source block feeds and last-good retention on update failure |
| [PKI and certificate management](pki.md) | CA chains, CRLs, expiry alerts, TLS reload and VPN reconnection on renewal |
| [Management plane, ESP and shared locks](management.md) | `to-zone local`, `host-inbound-traffic`, management source allowlists, transit ESP and shared candidate locks |
| [Configuration history, audit logs, RBAC and gRPC](history-rbac.md) | Revision history, `rollback`, rescue configuration, secret-redacted audit logs, RBAC, external auth (RADIUS/TACACS+/OIDC), mTLS and API tokens |

## 3. Operations, high availability and recovery

| Guide | Topics covered |
| --- | --- |
| [Operational baseline, upgrade and recovery](operations.md) | Short load checks, daemon/VPP restart recovery, package upgrade/downgrade, policy regression tests |
| [Active/standby HA and witness quorum](ha.md) | Two-node active/standby HA, redundant `arcafw-witness` quorum, incremental sync, virtual MAC, path monitoring, maintenance mode and rolling upgrades |
| [Telemetry, IPFIX, Syslog, SNMPv3 and support bundles](telemetry.md) | Prometheus metrics, IPFIX export, RFC5424 Syslog, SNMPv3/USM, scoped PCAP capture and sanitized support bundles |
| [Data-plane diagnostics and traceoptions](diagnostics.md) | `show security flow drop-statistics`, bounded `security flow traceoptions`, per-worker `show datapath` counters (`Experimental`) |
| [Web UI](web-ui.md) | Authenticated HTTPS dashboard, structured candidate editors, diff/impact analysis, session/flow tracing |
| [Release validation](release-validation.md) | `make release-validation`, JSON/JUnit/Markdown readiness reports and development vs release profiles |
| [Release candidate validation (v0.41 historical)](release-candidate.md) | Historical v0.41 security/compatibility/HA continuity tables and candidate baseline commands |
| [Performance measurements (historical)](performance.md) | Historical v0.12/v0.29/v0.42/v0.48.13 multi-worker, 64-shard, incremental reload and lookup measurements |
| [Stability verification (v0.6 historical)](stability.md) | Historical v0.6 stability verification record |

## 4. Automation and management APIs

| Guide | Topics covered |
| --- | --- |
| [REST API, Terraform and Ansible](rest-api.md) | Authenticated HTTPS REST endpoints, individual zone/policy resources, Terraform provider and Ansible modules |
| [NETCONF over SSH](netconf.md) | Embedded YANG model, full/partial `edit-config`, shared locks, validate, commit and confirmed-commit RPCs |
| [gNMI management API](gnmi.md) | gNMI Capabilities, Get, Set and Subscribe with RBAC and secret redaction |
| [Configuration history, audit logs, RBAC and gRPC](history-rbac.md) | gRPC management API (`127.0.0.1:9444`), scoped API bearer tokens and mTLS client authentication |

## 5. Reference and engineering internals

| Guide | Topics covered |
| --- | --- |
| [Feature support matrix (v0.49.1)](feature-matrix.md) | Support levels, evidence levels (L0–L6), current vs historical results, HA status and limitations |
| [CLI comparison](cli-comparison.md) | `arcafwctl` vs Junos SRX vs `arca-router`, plus canonical vs legacy syntax |
| [Junos-style CLI consistency](cli-consistency.md) | Shared `arca-router` CLI verification and `rollback N` vs `rollback load N` differences |
| [Implementation and validation review (v0.48.26)](feature-review.md) | Pre-v0.49 feature trace from config input to observation, integration gaps and missing evidence |
| [VPP coverage and parallel baseline](vpp-coverage.md) | Routed/bridged IPv4/IPv6 ownership, 64 striped locks, worker vs shard counters and measurement conditions |
| [VPP plugin module structure](vpp-modules.md) | Session, NAT, QoS, IPS, statistics and API module ownership headers and lock boundaries |
| [Read-only VPP Binary API](vpp-binary-api.md) | `arca_fw.api`, generated handlers, GoVPP-compatible reader, L3 Debian 12 smoke results and limitations (`Experimental`) |
