# arca-firewall

English | [日本語](README.ja.md)

arca-firewall is a zone-based stateful firewall for Linux whose transit data
plane runs in [FD.io VPP](https://fd.io/). It filters IPv4 and IPv6 traffic
between security zones, translates IPv4 addresses, and is configured through a
CLI modelled on Junos SRX: you edit a candidate configuration with `set` and
`delete`, review it, and `commit` it.

The current version is 1.2.0. Release 1.0.0 was the first stable release.
Features are either **Stable** or **Experimental**; the
[feature support matrix](docs/feature-matrix.md) says which, with the evidence
behind each. Read it before relying on a feature.

## Supported platforms

| Item | Supported |
| --- | --- |
| Operating system | Debian 12 (bookworm) and Debian 13 (trixie), amd64 |
| Data plane | FD.io VPP 26.10 |
| Interfaces | AF_PACKET host interfaces on virtual machines |

All verification so far has been done on virtual machines. Physical NICs and
DPDK drivers have not been tested.

## Architecture

Three programs and one VPP plugin make up the product:

- `arca-firewalld` is the management daemon. It owns the committed and
  candidate configuration, validates changes, programs the data plane and rolls
  back when a commit cannot be applied.
- `arca_fw_plugin.so` is a VPP plugin. It holds the session table and enforces
  zone policies, NAT, block lists and QoS classification on transit packets.
- `arcafwctl` is the CLI. It talks to the daemon over a Unix socket.
- `arcafw-witness` is a small arbiter used by active/standby pairs.

Transit traffic is forwarded by VPP and never passes through the Linux network
stack. Traffic addressed to the firewall itself (`to-zone local`: SSH and the
management APIs) stays on a Linux interface and is filtered with nftables and
conntrack. [Architecture](docs/architecture.md) describes the packet paths, the
commit path, locking and compiled-in limits.

## Features

Status is a summary; an area marked "Stable (core)" also contains Experimental
parts. The [feature support matrix](docs/feature-matrix.md) is authoritative.

| Area | What it covers | Status | Guide |
| --- | --- | --- | --- |
| Zone policies | Stateful TCP and UDP filtering for IPv4 and IPv6, first match per zone pair, default deny | Stable (core) | [Policies](docs/policies.md) |
| Policy objects | Address books, DNS names, applications, schedules, regression tests, impact analysis | Experimental | [Policies](docs/policies.md) |
| Transparent bridge | Filtering between untagged bridge members | Stable (core) | [Network](docs/network.md) |
| NAT | IPv4 source and destination NAT | Stable (core) | [NAT](docs/nat.md) |
| NAT extensions | Static NAT, pools, source NAT to the interface address, twice and hairpin NAT, NAT64, NPTv6, CGNAT | Experimental | [NAT](docs/nat.md), [NAT64](docs/nat64.md) |
| Interfaces | Host interfaces from `vpp-ifaces.conf` | Stable (core) | [Installation](docs/install.md) |
| Interface management | VLANs, bonds, tunnels and VRFs from the CLI | Experimental | [Network](docs/network.md) |
| Routing | Static routes, BGP, OSPF and BFD through FRR, multi-WAN | Experimental | [Routing](docs/routing.md) |
| High availability | Active/standby pair with witness, fencing and session synchronisation | Stable (core) | [High availability](docs/ha.md) |
| VPN | IPsec (IKEv2) site-to-site and remote access, WireGuard | Experimental | [IPsec](docs/ipsec.md), [WireGuard](docs/wireguard.md) |
| Screens and DoS limits | Flood and sweep thresholds, per-zone limits | Experimental | [DoS protection](docs/dos.md) |
| Threat prevention | Address and flow block lists | Stable (core) | [Threat feeds](docs/threat-feeds.md) |
| IDS/IPS integration | Threat feeds, Suricata EVE-driven blocking, inline verdicts | Experimental | [Suricata](docs/suricata.md) |
| QoS | Classification, DSCP rewriting, policing | Experimental | [QoS](docs/qos.md) |
| DHCP and IPv6 addressing | Configuration model only; the daemon does not serve clients | Experimental | [DHCP](docs/dhcp.md) |
| Logical systems | Virtual firewalls with separate configuration, routing table, sessions, users and resource limits. Added in release 1.2.0 | Experimental | [Logical systems](docs/logical-systems.md) |
| Application identification | Seven applications identified from the first bytes of a flow, and `dynamic-application` in security policies. Not in release 1.2.0: on the main branch only | Experimental | [Application identification](docs/application-identification.md) |
| CLI | Candidate, commit, confirmed commit, rollback, load, backup and restore | Stable (core) | [CLI](docs/cli.md) |
| Management APIs | Web UI, REST, gRPC, gNMI, NETCONF, RBAC, audit log | Experimental | [Management](docs/management.md), [REST API](docs/rest-api.md), [NETCONF](docs/netconf.md), [gNMI](docs/gnmi.md), [Web UI](docs/web-ui.md), [History and RBAC](docs/history-rbac.md) |
| Observability | Prometheus metrics, resource alarms, consistency check | Stable (core) | [Data-plane health](docs/dataplane-health.md), [Telemetry](docs/telemetry.md) |
| Telemetry export | IPFIX, syslog, SNMPv3, packet capture, support bundle | Experimental | [Telemetry](docs/telemetry.md), [Flow diagnostics](docs/diagnostics.md) |
| Automation | Terraform provider, Ansible modules | Experimental | [REST API](docs/rest-api.md) |
| PKI | Certificate and CRL handling for management services and VPN | Experimental | [PKI](docs/pki.md) |

## Quick start

This is the short path on a Debian 12 or 13 virtual machine with one management
NIC and two data NICs. The [installation guide](docs/install.md) explains every
step, including how to verify the release signatures.

1. Install VPP 26.10 from the FD.io repository, then the package for your
   Debian release:

   ```sh
   sudo apt install ./arca-firewall_<version>-1.debian12_amd64.deb
   ```

2. List the data NICs in `/etc/arca-firewall/vpp-ifaces.conf`. Each line names
   a Linux interface, the VPP interface to create for it and its addresses:

   ```
   ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
   ens20 host-ens20 198.51.100.1/24 2001:db8:2::1/64
   ```

3. Installation creates `/etc/arca-firewall/config.json`. It permits SSH from
   a zone named `mgmt` and puts the interfaces that carry a default route in
   that zone; the installation output names them, or warns when the host has
   no default route. Check the file before the first start and keep console
   access: once the daemon runs, Linux drops inbound connections that no
   `to-zone local` policy permits. Then restart VPP so that it loads the plugin
   and enable the services; the package does not start them for you:

   ```sh
   sudo systemctl restart vpp
   sudo systemctl enable --now vpp arca-firewall-vpp-ifaces arca-firewalld
   sudo arcafwctl show system status
   ```

4. Create two zones and one policy, and commit. `commit confirmed` rolls the
   change back unless you confirm it with `commit` within the given number of
   minutes:

   ```
   $ sudo arcafwctl
   arca-fw> configure
   arca-fw# set security zones security-zone trust
   arca-fw# set security zones security-zone untrust
   arca-fw# set security zones security-zone trust interfaces host-ens19
   arca-fw# set security zones security-zone untrust interfaces host-ens20
   arca-fw# set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443
   arca-fw# set security policies from-zone trust to-zone untrust policy allow-web then permit
   arca-fw# show | compare
   arca-fw# commit check
   arca-fw# commit confirmed 5
   arca-fw# commit
   ```

5. Send traffic from a host in `trust` to a server in `untrust` on TCP port
   443, then check that the firewall saw it:

   ```sh
   sudo arcafwctl show security flow session
   sudo arcafwctl show security policies
   sudo arcafwctl show security dataplane consistency
   ```

   The session appears in the first command and the `HITS` column of
   `allow-web` increases in the second. Anything else between the two zones is
   dropped and counted under `Default transit drops`.

[Deployment examples](docs/deployment-examples.md) has complete configurations
for common topologies.

## Documentation

| Topic | Document |
| --- | --- |
| Installation, signature verification, uninstall | [docs/install.md](docs/install.md) |
| Upgrade, rollback, backup and restore | [docs/operations.md](docs/operations.md) |
| What is supported and how far it is verified | [docs/feature-matrix.md](docs/feature-matrix.md) |
| Compatibility policy | [docs/compatibility.md](docs/compatibility.md) |
| Reporting a vulnerability, hardening summary | [SECURITY.md](SECURITY.md) |
| Changes in each release | [CHANGELOG.md](CHANGELOG.md) |
| Plans and the 1.0 release criteria | [ROADMAP.md](ROADMAP.md) |
| All guides by task | [docs/README.md](docs/README.md) |

## Building from source

Building needs the Go toolchain named in `go.mod`. The VPP plugin and the
Debian package additionally need a Debian host with VPP 26.10 and `vpp-dev`.

```sh
make test
make build        # bin/arca-firewalld, bin/arcafwctl, bin/arcafw-witness (linux/amd64)
make vpp-plugin   # build/vpp-plugin/vpp_plugins/arca_fw_plugin.so
DEBIAN_MAJOR=$(. /etc/os-release; echo "$VERSION_ID") make deb
```

[Release validation](docs/release-validation.md) describes the checks a build
must pass and [release automation](docs/release-automation.md) how releases are
produced.

## Limitations

The feature support matrix lists the known gaps of every feature. The ones most
likely to affect a deployment are:

- Verified on virtual machines only. There are no physical NIC results and no
  long-duration load results, and no throughput figure is guaranteed. In the
  measured virtual machines throughput did not increase with the number of VPP
  workers; see [performance](docs/performance.md).
- IP fragments are not handled by the data plane.
- NAT is IPv4 only. Source NAT always translates the source port, from
  1024-65535 unless a port range is configured. When the range has no free
  port, a new flow is dropped and counted under `nat-translation-failures`.
- Session, rule, zone and NAT table sizes are compiled into the plugin
  (100,000 sessions, 4,096 rules, 64 zones, 256 NAT rules).
- DHCP server, relay and client, DHCPv6 prefix delegation and router
  advertisements can be configured, but the daemon opens no socket for them.
- QoS has no queues. `rate` drops packets above the rate instead of delaying
  them, and priority and queue limit have no effect. QoS is not applied to
  bridged traffic. The token-bucket code changed after v0.50.0, and no test
  sends traffic above a rate.
- Screens enforce the land check and three rate limits for a whole zone (SYN
  flood, UDP flood, IP sweep) without tracking sources; `commit` refuses every
  other screen option.
- IPsec uses one proposal per policy and has no PFS; `commit` refuses PFS, a
  second proposal and an IKE lifetime other than 28800 seconds. IPsec and
  WireGuard have no traffic test in the release gate.
- Routing instances and multi-WAN links are Experimental. An instance has
  static routes only, and they were run with traffic in one lab run outside
  the release gate, without VPP worker threads.
- High availability is active/standby for two nodes and needs a witness and a
  shared token; traffic between the nodes and the witness needs TLS unless it
  stays on loopback. It is verified with both nodes in one virtual machine.
- `commit confirmed` expiry and `rollback rescue` are covered by unit tests
  only.
- The management APIs other than the CLI are Experimental. The Web UI, REST
  API, gRPC and gNMI are disabled by default; the metrics endpoint has no
  authentication and listens on loopback by default.

## License

arca-firewall is licensed under the Apache License 2.0; see [LICENSE](LICENSE).
The licences of the dependencies are described in the
[third-party licence review](docs/license-review.md).
