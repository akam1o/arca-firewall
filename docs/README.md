# Documentation

English | [日本語](README.ja.md)

The guides are grouped by task. Which features are supported, on which
platforms and with what evidence is recorded in one place, the
[feature support matrix](feature-matrix.md); the guides link to it instead of
repeating it.

The project overview is in the [README](../README.md), the changes of each
release in the [changelog](../CHANGELOG.md), vulnerability reporting in the
[security policy](../SECURITY.md) and the remaining work for v1.0 in the
[roadmap](../ROADMAP.md).

## Start here

- [Installation](install.md): verify a release, install the packages and bring
  up the first configuration.
- [Feature support matrix](feature-matrix.md): support status, platforms and
  limitations per feature.
- [Deployment examples](deployment-examples.md): complete configurations that
  can be loaded as they are.
- [CLI](cli.md): the command-line interface and how it differs from Junos SRX.
- [Operations](operations.md): routine checks, backup, upgrade and recovery.

## Installation

| Guide | Contents |
| --- | --- |
| [Installation](install.md) | Requirements, release verification, package installation, VPP interfaces, first configuration, removal |
| [Compatibility policy](compatibility.md) | Supported platforms and VPP version, what may change between releases, upgrade and downgrade paths |
| [Feature support matrix](feature-matrix.md) | Support status, validation levels, release gate tests and unsupported items |
| [System capabilities](capabilities.md) | `show system capabilities` and the dependency checks made at commit |

## Configuration

| Guide | Contents |
| --- | --- |
| [CLI](cli.md) | Running `arcafwctl`, the configuration hierarchy, display and load, commit and rollback, differences from Junos SRX |
| [CLI comparison with Junos SRX](cli-comparison.md) | Common tasks side by side, canonical syntax and legacy shorthand |
| [Deployment examples](deployment-examples.md) | Routed perimeter, DMZ with NAT, transparent bridge, HA pair, VPN, BGP with two upstreams |
| [Address books, DNS names, schedules and policy diagnostics](policies.md) | Named addresses, address sets, DNS names, built-in applications, schedules, shadowed and unused policies |
| [NAT](nat.md) | Source, destination and static NAT, rule-sets, pools, twice NAT and hairpin NAT |
| [NAT64, NPTv6 and CGNAT](nat64.md) | NAT64 with DNS64, NPTv6 prefix translation, CGNAT port blocks |
| [Interfaces, VLANs, bonds, VRFs and bridges](network.md) | Interface addresses, VLAN subinterfaces, LACP bonds, VRFs, transparent bridge firewall |
| [Routing](routing.md) | Static routes, FRR integration, BGP, OSPF, BFD, multi-WAN and policy-based routing |
| [Screens and zone protection](dos.md) | Per-zone limits, source spoofing protection, screen profiles |
| [IPsec](ipsec.md) | Site-to-site IPsec with IKEv2 and remote access |
| [WireGuard](wireguard.md) | WireGuard interfaces and peers |
| [DHCP and IPv6 addressing](dhcp.md) | DHCP and router advertisement configuration; not served on a real network |
| [QoS](qos.md) | Forwarding classes, classifiers, DSCP marking, policing and rate limits |
| [Suricata](suricata.md) | IDS and IPS integration with Suricata |
| [Threat intelligence feeds](threat-feeds.md) | Source block lists fetched from a URL |
| [PKI and certificate management](pki.md) | CA and local certificates, CRLs, expiry alerts, renewal |
| [Management access](management.md) | Access to the firewall itself, allowed sources, ESP filtering, the shared configuration lock |
| [History, audit log, RBAC and authentication](history-rbac.md) | Revisions, audit log, roles, external authentication, API tokens, gRPC |
| [Logical systems](logical-systems.md) | Virtual firewalls with their own zones, policies, NAT, routes, users and resource limits |
| [Application identification](application-identification.md) | Applications identified from the first bytes of a flow, `dynamic-application` in security policies |

## Operations

| Guide | Contents |
| --- | --- |
| [Operations](operations.md) | Routine checks, backup and restore, rescue configuration, upgrade, rollback to the previous release, restarts |
| [High availability](ha.md) | Active/standby pair, witness, session synchronisation, maintenance |
| [Data-plane health](dataplane-health.md) | Consistency audit and resource alarms |
| [Configuration drift and reconciliation](configuration-drift.md) | Comparing the configuration with VPP, nftables and FRR, and re-applying it |
| [Flow diagnostics](diagnostics.md) | Drop counters, per-worker counters, traceoptions, flow prediction, packet capture |
| [Telemetry](telemetry.md) | Prometheus metrics, IPFIX, Syslog, SNMPv3, capture and support bundles |
| [Web UI](web-ui.md) | The HTTPS dashboard and candidate editor |
| [Management consistency](management-consistency.md) | How the management interfaces share the candidate and how to resolve conflicts |
| [Performance](performance.md) | What was measured for the release, targets that are not yet measured, tuning |

## Automation

| Guide | Contents |
| --- | --- |
| [REST API, Terraform and Ansible](rest-api.md) | HTTPS REST endpoints, the Terraform provider and the Ansible modules |
| [NETCONF](netconf.md) | NETCONF over SSH and the YANG model |
| [gNMI](gnmi.md) | gNMI Capabilities, Get, Set and Subscribe |
| [History, audit log, RBAC and authentication](history-rbac.md) | The gRPC management API, API tokens and mTLS client authentication |

## Reference

| Guide | Contents |
| --- | --- |
| [Architecture](architecture.md) | Daemon, VPP plugin, management plane, packet path, concurrency |
| [VPP Binary API](vpp-binary-api.md) | Messages of the plugin API, how the daemon uses them, building the bindings |
| [Release validation](release-validation.md) | The release gate, its profiles and the lab procedure |
| [Release automation](release-automation.md) | How a release is built, signed and published |
| [Third-party licence review](license-review.md) | Licences of the dependencies and the generated SBOM |
