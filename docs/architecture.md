# Architecture

English | [日本語](architecture.ja.md)

arca-firewall is a zone-based stateful firewall for Debian 12 and 13 (amd64) on
FD.io VPP 26.10. It consists of a Go daemon (`arca-firewalld`) that owns the
configuration, a CLI client (`arcafwctl`), an optional HA witness
(`arcafw-witness`) and a VPP plugin written in C (`arca_fw_plugin.so`) that
enforces policy, tracks sessions and translates addresses for transit traffic.

Traffic is split between two planes. Packets forwarded through the firewall are
handled inside VPP by the plugin. Packets addressed to the firewall itself
(`to-zone local`: SSH, NETCONF, the Web UI and so on) are handled by the Linux
kernel with an nftables table and conntrack. The daemon renders both from the
same committed configuration. Support status of each feature is in
[feature-matrix.md](feature-matrix.md).

## Components

| Component | Role | Location |
|---|---|---|
| `arca-firewalld` | Daemon. Holds the candidate and committed configuration, validates and commits it, programs VPP and nftables, and serves the management interfaces | `/usr/bin/arca-firewalld`, unit `arca-firewalld.service` |
| `arcafwctl` | CLI client with operational and configuration modes. Sends one JSON request per line to the daemon over a Unix socket | `/usr/bin/arcafwctl`, socket `/run/arca-firewall/arcafw.sock` |
| `arcafw-witness` | Lease server that HA nodes consult to decide which node may forward. Runs on a third host | `/usr/bin/arcafw-witness`, unit `arcafw-witness.service` |
| `arca_fw_plugin.so` | VPP plugin: zone policy, sessions, IPv4 NAT, classification and policing, zone protection, block lists, inline IPS gate, HA lease fence | `/usr/lib/x86_64-linux-gnu/vpp_plugins/` |
| `arca-firewall-vpp-ifaces.service` | One-shot unit that runs `/usr/lib/arca-firewall/vpp-ifaces.sh` after `vpp.service` and before the daemon. It reads `/etc/arca-firewall/vpp-ifaces.conf` and creates AF_PACKET host interfaces, VLAN sub-interfaces and bonds in VPP | `/usr/lib/systemd/system/` |
| VPP | Forwarding engine. Required packages: `vpp`, `vpp-plugin-core`, `vpp-crypto-engines` | `vpp.service`, CLI `vppctl`, Binary API socket `/run/vpp/api.sock` |
| nftables, conntrack, iproute2 | Linux management plane. Required | `nft`, `conntrack` |
| FRR | Optional. Static and dynamic routing; configured through the FRR reload script and read through `vtysh` | `/etc/frr/frr.conf` |
| Suricata | Optional. IDS/IPS alerts are read from the EVE log | `/var/log/suricata/eve.json` |
| `tcpdump`, `ping` | Optional. Packet captures; WAN and HA path probes | — |

The daemon keeps its files in `/etc/arca-firewall` (configuration and
environment files), `/var/lib/arca-firewall` (state, rescue configuration,
captures) and `/run/arca-firewall` (sockets and the rendered plugin
configuration). Installation is described in [install.md](install.md).

## Why a custom VPP plugin

VPP's own ACL plugin provides stateless ACLs and per-interface reflexive ACLs.
That model does not express what a zone-based firewall needs:

- policy between a pair of zones, matching on both the ingress and the egress
  interface;
- a session table that records which rule admitted each flow, so that changing
  one rule ends only the sessions that rule created;
- session listings that show the applied rule, the remaining lifetime and the
  NAT translation together.

The plugin therefore keeps policy, sessions and NAT in one session entry.
Functions that VPP already provides — IKEv2 and IPsec, WireGuard, NAT64, NPTv6,
LACP, bridging and routing — are used unchanged and configured by the daemon.
Management traffic stays in Linux because the management daemons use ordinary
Linux sockets, which nftables and conntrack already filter statefully.

## Configuration model and commit path

### Candidate and committed configuration

The daemon keeps the committed configuration, which is active, and a candidate,
which `set`, `delete` and `load` edit. All management interfaces (CLI, NETCONF,
gNMI, gRPC, REST, Web UI) edit the same candidate. Every edit is normalized and
validated before it is accepted.

One shared lock protects the candidate. NETCONF `<lock>`, the Web UI and the
CLI commands `configure` and `configure exclusive` take it under an owner
name; while it is held, edits and commits from other owners fail with
`configuration is locked by <owner>`. A CLI session releases it when it leaves
configuration mode or disconnects, and after `configure exclusive` the
candidate returns to the running configuration at that point.

A CLI session in `configure private` edits a candidate of its own, which the
daemon holds in memory for the connection and does not store. Its commit
merges the changes of the session into the running configuration statement by
statement, with the configuration the session started from as the common
base, and then goes through the same validation and apply as any commit. A
conflict refuses the commit before anything is applied. The lock and
uncommitted changes in the shared candidate stop a private commit; they do
not stop private edits. See
[Private and exclusive configuration mode](cli.md#private-and-exclusive-configuration-mode).

### Validation and commit

`commit check` runs the validation of `commit` without applying anything:
the configuration model itself, a capability check against the host (required
VPP plugins and, when routing protocols are configured, FRR daemons; failures
are reported as `missing dependencies`), and referenced certificates and keys.
`commit check detail` also lists the sessions the change would end and runs the
policy tests stored in the configuration.

`commit` applies the candidate and, on success, makes it the committed
configuration. Variants are `commit confirmed [minutes]` (default 10), `commit
comment <text>` and `commit and-quit`. After `commit confirmed` the last confirmed
configuration is restored automatically unless a `commit` follows in time.
The candidate can be edited while the confirmation is pending; the edits are
not applied before the next commit and are discarded when the time runs out.
The states and their transitions are listed in
[cli.md](cli.md#editing-while-a-confirmation-is-pending).

### How a commit reaches the data plane

`internal/dataplane` applies a configuration in a fixed order:

1. FRR: render `frr.conf` and run the FRR reload script.
2. VPP interfaces: bonds, VLAN sub-interfaces, bridge domains, addresses, MTU
   and state, compared against the previous configuration.
3. WireGuard, NAT64, NPTv6 and IPsec objects in VPP.
4. The plugin: write a line-oriented configuration to
   `/run/arca-firewall/vpp.conf` and run `vppctl arca-fw load <file>` on the
   first apply, `arca-fw update <file>` afterwards. The answer must be `OK`.
5. The management plane: load the rendered nftables table in one `nft -f`
   transaction and delete conntrack entries of removed local permit policies.

The plugin parses the file into an inactive copy of its tables while forwarding
continues; only the switch to the new copy runs under the VPP worker barrier. A
parse error leaves the active configuration untouched. `update` keeps sessions,
NAT port claims and counters and ends only the sessions whose rule or NAT rule
was removed or changed.

If a step fails, the daemon re-applies the previous configuration. If that also
fails, it installs the fail-closed plugin configuration — no zones and no
rules, so all transit traffic is dropped — and reports that forwarding stopped.

Frequent run-time requests bypass `vppctl`. The HA lease, block lists and
incremental session synchronisation use the plugin's Binary API over
`/run/vpp/api.sock`, falling back to the CLI only when the request could not be
sent. Statistics, session and QoS counter reads prefer the Binary API too. See
[vpp-binary-api.md](vpp-binary-api.md).

### Persistence, history and recovery

| File | Content |
|---|---|
| `/var/lib/arca-firewall/state.json` | Committed and candidate configuration, a pending confirmed commit, the last 100 revisions, the last 1000 audit entries, threat-feed state. Mode 0600, replaced atomically |
| `/etc/arca-firewall/config.json` | Copy of the committed configuration, mode 0600. Read at startup only when `state.json` does not exist |
| `/var/lib/arca-firewall/rescue.json` | Checksummed backup bundle written by `request system configuration rescue save` |

`rollback <n>` and `rollback rescue` load a stored revision or the rescue
configuration into the candidate; nothing changes until `commit`. See
[operations.md](operations.md) and [history-rbac.md](history-rbac.md).

### Startup

The daemon loads its state, installs the fail-closed plugin configuration, and
then applies the committed configuration. If a confirmed commit was pending, it
applies the pending configuration and resumes the timer, or restores the
last confirmed one if the timer expired while the daemon was stopped. Edits
made to the candidate after the confirmed commit are not applied. If the apply
fails, the fail-closed configuration stays active and the daemon exits with an
error. `arca-firewalld.service` is tied to `vpp.service` with `PartOf=`, so
restarting VPP restarts the daemon, which programs the new VPP process.

## Transit data plane (VPP plugin)

### Packet paths

The plugin enables six graph nodes on every interface. A separate input node,
`arca-ips-resume`, re-injects packets released by the inline IPS gate.

| Path | Node | VPP feature arc | What it does |
|---|---|---|---|
| Routed IPv4, before routing | `arca-fw-prerouting` | `ip4-unicast` | Classification and policing, lease check, block lists, anti-spoofing, session lookup and reverse translation, destination NAT for new flows, policy-based routing table selection |
| Routed IPv4, after routing | `arca-fw-postrouting` | `ip4-output` | Zone-pair policy for new flows, IPS gate, session limits, source NAT, session creation, forward translation |
| Routed IPv6, before routing | `arca-fw-prerouting-v6` | `ip6-unicast` | Classification and policing, lease check, block lists, anti-spoofing, session lookup |
| Routed IPv6, after routing | `arca-fw-postrouting-v6` | `ip6-output` | Zone-pair policy, IPS gate, session limits, session creation |
| Bridged IPv4 | `arca-fw-l2-ip4` | `l2-output-ip4` | Lease check, block lists, anti-spoofing, session lookup, zone-pair policy, IPS gate, session creation |
| Bridged IPv6 | `arca-fw-l2-ip6` | `l2-output-ip6` | Same as bridged IPv4 |

- Policy is first-match over the rules of the zone pair formed by the ingress
  and egress interfaces. If either interface has no zone, or no rule matches,
  the packet is dropped.
- For IPv4 a rule matches the original source and the translated destination:
  destination NAT runs before routing, source NAT after the policy decision.
- Bridged paths apply no NAT, no classification or policing and no policy-based
  routing. They skip stacked VLAN tags to find the IP header.
- Passed without a policy lookup: ICMPv6 errors (types 1–4); neighbour
  discovery (types 133–136) on bridged IPv6; on routed paths, ESP and UDP 4500
  between the two addresses of a configured IPsec tunnel and UDP 500/4500
  leaving on the interface it arrived on; packets VPP itself originates.

### Sessions and NAT

The session table has 64 shards. A hash of the first packet's 5-tuple selects
the shard that owns the session. A shared index maps up to four keys per
session — original and translated tuple, forward and reverse — to its shard and
slot, so replies arriving on another worker find the same entry.

Each session records its rule and NAT rule. When an update removes or changes
one of them, the session closes with reason `rule-removed`, `rule-changed`,
`nat-removed` or `nat-changed`; other sessions continue.

For `source-nat interface` the plugin keeps the numerically lowest IPv4
address of each interface. VPP calls the plugin on the main thread when an
address is added or removed, and the plugin stores the new value; a worker
reads one word when it creates a session and looks no address up. When an
address is removed, the sessions that such a rule translated to it close with
reason `nat-address-removed`.

Timeouts are configured per protocol (TCP established, TCP unreplied, UDP,
ICMP). A TCP reset or a completed FIN exchange closes the session at once.
Expired sessions are removed when a lookup hits them, when their shard has no
free slot, or when the session limit is reached. A periodic sweep runs only
from the routed IPv6 nodes; without routed IPv6 traffic the `timeout` close
event of an idle session can be reported late.

NAT is IPv4 only: source NAT (single address or pool, optional port range),
destination NAT, static NAT, twice NAT and CGNAT with deterministic port
blocks. Source NAT always translates the source port; without a configured
port range the port is taken from 1024-65535. Translated ports are claimed in a separate hash so that two workers
never hand out the same port; when none is free the packet is dropped and
counted as a NAT failure. See [nat.md](nat.md).

Session start and close events go to per-thread rings and then to one ring that
the daemon drains once per second for its log, Syslog and `show system events`.

### Locks and ownership

| Lock | Protects |
|---|---|
| Per-shard spinlock (64) | The shard's sessions, free slots, counters, and its zone-protection and screen token buckets |
| `hash_locks` (64 stripes) | Writers of the session index. Readers take no lock |
| `nat_port_locks` (64 stripes) | NAT port claims |
| `block_lock` (reader/writer) | Source and flow block lists |
| Per-thread event locks, `event_lock` | Event rings |
| `qos_class_locks` (one per class) | A forwarding class's token buckets and counters |
| `fw_main.lock` | The switch between configuration copies, and `show rules` |

A packet holds the lock of its owner shard during policy and session work;
classification and policing run before that. A configuration switch runs under
the worker barrier and `fw_main.lock`, not under shard locks. Clearing,
importing or synchronising sessions and changing the inspection failure policy
take all shard locks in ascending order. Statistics and session dumps lock one
shard at a time, so their totals are not taken at a single instant.

Forwarding threads do no socket I/O. Four dedicated threads request inline IPS
verdicts. While a verdict is pending, the forwarding thread keeps a copy of the
first packet and drops the original; on `allow`, `arca-ips-resume` re-injects
the copy once on the same thread. A configuration switch discards held packets
and cached verdicts.

### Source files

The plugin is one translation unit, `vpp-plugin/arca_fw.c`, plus the Binary API
handlers in `arca_fw_api_handlers.c`. `arca_fw_snapshot.h` declares the
snapshot and write functions the handlers call.

Messages are defined in `vpp-plugin/arca_fw.api`; the generated Go bindings are
in `internal/binapi/arca_fw`.

### Compiled-in limits

| Item | Limit |
|---|---|
| Zones | 64 |
| VPP interface index (`sw_if_index`) that can carry a zone | below 1024 |
| Policy rules | 4096 |
| NAT rules | 256 (source pool: 16 addresses per rule) |
| CIDRs per address set | 128 |
| Sessions | 100000 slots divided evenly among the shards, plus 256 spare slots per shard. A flow whose shard is full is dropped even when the total is below `session-limit` |
| Source blocks / flow blocks | 4096 / 1024 |
| Policy-based routing entries / CGNAT entries | 256 / 128 |
| Forwarding classes / classifiers | 32 / 128 |
| Local IPsec endpoints | 64 |
| Pending IPS verdicts / cached verdicts | 256 / 1024 |
| Held first packets per thread | 64 packets, 256 KiB in total, 2048 bytes each |
| Event ring | 1024 entries (256 per thread before collection) |

Throughput and scaling measurements are in [performance.md](performance.md).

### What the plugin does not do

- **Fragments.** No reassembly and no fragment tracking. A non-first fragment
  is not matched against the session of its datagram.
- **Queues.** No queueing or scheduling. `police-rate` and `rate` are both
  token buckets that drop excess packets; `rate` does not delay them, and queue
  priority and `queue-limit` have no effect. Each bucket keeps its own
  microsecond clock; no test sends traffic above a rate.
  See [qos.md](qos.md).
- **Screens.** Only the land check and the SYN-flood, UDP-flood and IP-sweep
  thresholds are enforced, and `commit` refuses every other screen option. The
  thresholds are rate limits for a whole zone without per-source tracking. The
  IP-sweep threshold limits the rate of packets of every protocol that start a
  new flow; it does not detect scanning. Rate thresholds of screens and zone
  protection are counted per shard, so a zone as a whole can admit more than
  the configured value. See [dos.md](dos.md).
- **IPv6 NAT.** The plugin translates IPv4 only.
- **Routing instances.** The daemon creates one IPv4 and one IPv6 VPP FIB
  table for each routing instance and each multi-WAN link and binds the
  interfaces of an instance to its table; the plugin stores the table ID of
  each interface as its VRF ID. An instance has static routes only, and FRR
  does not run per instance (see [routing.md](routing.md)). Policy-based
  routing sends a matching packet to the FIB table with the configured table
  ID and drops it when that table does not exist. All of these are
  Experimental: they were run with traffic in one lab run outside the release
  gate, without VPP worker threads.
- **Deep inspection.** The plugin matches zones, addresses, protocol and ports.
  Application-level decisions come from an external IPS.

### Plugin CLI

The daemon drives the plugin with these `vppctl` commands; they also help when
diagnosing a problem directly on VPP.

| Command | Purpose |
|---|---|
| `arca-fw load <file>` | Replace the configuration and reset counters |
| `arca-fw update <file>` | Replace the configuration, keeping unaffected sessions and counters |
| `arca-fw lease off\|<seconds>` | Disable the HA lease fence, or renew it (`0` fences at once) |
| `arca-fw export sessions`, `import sessions <file>`, `sync sessions <file>` | Dump, replace or incrementally update the session table |
| `arca-fw block <addr>`, `unblock <addr>`, `clear blocks` | Source block list |
| `arca-fw block-flow <proto> <src> <sport> <dst> <dport>`, `clear flow-blocks` | Flow block list |
| `arca-fw inspection drop\|pass` | Failure policy when no IPS verdict is available |
| `arca-fw drain events`, `clear sessions`, `ping` | Read and clear the event ring; close all sessions; check that the plugin answers |
| `arca-fw show rules\|sessions\|qos\|blocks\|flow-blocks\|inspection\|inline\|datapath\|events\|consistency\|config-digest` | State and counters |

`show datapath` reports workers and shards, packets per node visit, shard lock
acquisitions and contended acquisitions, and inline verdict counters. `show
config-digest` prints the SHA-256 of the loaded configuration, which the
daemon's drift check compares with the file it would render. Operator-level
diagnostics are in [diagnostics.md](diagnostics.md).

## VPP functions outside the plugin

The daemon configures these through `vppctl`; the plugin only sees the
resulting interfaces and packets.

| Function | VPP component | Limits |
|---|---|---|
| Host interfaces | `af_packet` | Created by `vpp-ifaces.sh` from `vpp-ifaces.conf` |
| Bonds | `lacp` | Mode `active` or `passive` creates an LACP bond, `on` a static bond without LACP. Changing between `on` and an LACP mode recreates the bond and interrupts its traffic. See [network.md](network.md) |
| VLAN sub-interfaces, bridge domains, routes | VPP core | See [network.md](network.md) |
| IPsec | `ikev2`, one IPIP tunnel per profile | One proposal per policy and no PFS; `commit` refuses PFS, a second proposal and an IKE lifetime other than 28800 seconds. The ESP lifetime is applied, and only the initiating side starts a rekey. Remote access has no EAP and no address pool. See [ipsec.md](ipsec.md) |
| WireGuard | `wireguard` | See [wireguard.md](wireguard.md) |
| NAT64 | `nat64` | The `dns64` flag is displayed only. See [nat64.md](nat64.md) |
| NPTv6 | `npt66` | — |

DHCP server, relay and client, DHCPv6 prefix delegation and router
advertisements exist only as a model inside the daemon: it opens no DHCP or RA
socket and programs nothing in VPP for them. They are Experimental; see
[dhcp.md](dhcp.md).

## Management plane

Traffic to the firewall itself is filtered by the nftables table
`inet arca_fw_local`, which the daemon replaces in one transaction on every
commit.

- The `input` chain has policy drop. It accepts loopback traffic and
  established connections whose conntrack mark belongs to a permit policy or to
  a connection the host opened itself (the `output` chain marks those).
- When `management allowed-source` is set, new connections from other sources
  are dropped before any policy is evaluated.
- Each `from-zone <zone> to-zone local` policy becomes rules that match the
  zone's interfaces, addresses and services. A permit is limited to the zone's
  `host-inbound-traffic` services and tags the connection with the policy's
  own mark, so removing the policy deletes exactly the conntrack entries it
  admitted; a deny drops.

Counters and conntrack entries of this table appear in the same policy and
session listings as the plugin's.

| Listener | Default | Notes |
|---|---|---|
| CLI socket | `/run/arca-firewall/arcafw.sock` | Unix socket, mode 0660 |
| Prometheus metrics, health | `127.0.0.1:9101` | `/metrics`, `/healthz` |
| NETCONF over SSH | `127.0.0.1:830` | See [netconf.md](netconf.md) |
| gNMI | disabled | Set `ARCA_GNMI_ADDR`; see [gnmi.md](gnmi.md) |
| gRPC API | disabled | Set `ARCA_GRPC_ADDR`; see [history-rbac.md](history-rbac.md) |
| REST API | disabled | Set `ARCA_REST_ADDR`; see [rest-api.md](rest-api.md) |
| Web UI | disabled | Set `ARCA_WEB_ADDR`; see [web-ui.md](web-ui.md) |
| SNMP | `127.0.0.1:1161` when configured | SNMPv3 only, 13 OIDs, no traps |
| HA peer synchronisation | `:9443` when HA is enabled | See [ha.md](ha.md) |

Reaching a listener from the network needs both a non-loopback address and a
matching `to-zone local` policy. Authentication, roles and the allowlist are
described in [management.md](management.md).

## High availability

HA is active/standby between two nodes with one or more witnesses. The active
node renews a lease at a majority of the witnesses and a shorter-lived lease
inside its own plugin. When the plugin's lease runs out, all six
forwarding nodes drop every packet, so a node that loses the witnesses stops
forwarding without being told to. With HA disabled the fence is turned off.

The active node sends its configuration and sessions to the standby over
HTTPS, authenticated with a shared token; plain HTTP is accepted only on
loopback or with `ARCA_HA_INSECURE_PLAINTEXT=1`. It sends a full session copy
periodically, and changes in between as ordered batches that the standby
applies through the Binary API. Each configuration sync carries a sequence
number, and the standby refuses a sync that is older than the one it holds. On takeover the standby brings
up the interfaces and addresses listed in `vpp-ifaces.conf`. Roles, timers and
failover procedures are in [ha.md](ha.md).

## Optional integrations

- **FRR.** The daemon renders `frr.conf`, applies it with the FRR reload
  script, and reads routes back with `vtysh` to install them in VPP. Without
  FRR, a commit that configures a routing protocol fails the capability check.
  See [routing.md](routing.md).
- **Suricata.** The daemon tails the EVE log. With `block-alerts` it blocks the
  source address of an alert, and in `ips` mode also the alerted flow; both
  expire after a timeout. In `inline` mode the plugin holds the first packet of
  a flow that matches an inspecting rule and asks the daemon for a verdict,
  which the daemon obtains by running the configured `verdict-command`. A
  verdict is keyed by 5-tuple and covers the whole flow. See
  [suricata.md](suricata.md).
- **Threat feeds.** The daemon fetches address and prefix lists on an interval
  and installs them as source blocks. See [threat-feeds.md](threat-feeds.md).
- **Telemetry.** Session events are sent as Syslog and session records as
  IPFIX; counters are exposed as Prometheus metrics and through the SNMP agent.
  See [telemetry.md](telemetry.md).

## Source layout

| Path | Content |
|---|---|
| `cmd/arca-firewalld`, `cmd/arcafwctl`, `cmd/arcafw-witness` | Entry points of the three binaries |
| `internal/config`, `internal/schema`, `internal/cli` | Configuration model and validation; the shared command hierarchy used for parsing, completion and display; CLI context and line editing |
| `internal/daemon` | Engine: candidate and commit workflow, persistence, monitors, Unix socket API |
| `internal/dataplane` | Rendering and applying configuration to the plugin, VPP, nftables and FRR; Binary API client |
| `internal/binapi/arca_fw` | Generated GoVPP bindings for the plugin's Binary API |
| `internal/ha` | HA manager, witness client and peer synchronisation |
| `internal/netconf`, `internal/gnmi`, `internal/grpcapi`, `internal/restapi`, `internal/webui`, `internal/yang` | Management interfaces and the embedded YANG model |
| `internal/auth`, `internal/pki` | Authentication back ends and role mapping; certificates and keys |
| `internal/routing`, `internal/dhcp` | FRR rendering and route synchronisation; DHCP and RA model |
| `internal/suricata`, `internal/threatfeed`, `internal/telemetry`, `internal/snmp`, `internal/capture` | EVE tailing and verdict server, feeds, Syslog and IPFIX, SNMP agent, packet capture |
| `vpp-plugin/` | Plugin source, Binary API definition and CMake build |
| `packaging/` | Debian control file, maintainer scripts, systemd units, environment file examples |
| `scripts/` | Package build, release validation and lab test scripts |
| `integrations/` | Ansible collection and Terraform provider |
| `configs/` | Example configuration |
