# FRR integration, BGP, OSPF, BFD, shared routing syntax and multi-WAN/PBR (v0.25, updated v0.34)

English | [日本語](routing.ja.md)

v0.25 integrates FRR (Free Range Routing) as the dynamic routing control plane.
arca-firewall renders the FRR configuration for BGP, OSPF and BFD, reloads FRR
on commit, reads learned routes from `vtysh`, and synchronizes them into the
VPP FIB so zone policies apply to the interface/zone of the active route.

v0.28 adds the routing hierarchy shared with arca-router: static routes under
`routing-options`, BGP groups/neighbors/networks, OSPF interfaces and BFD
profiles under `protocols`, prefix lists and policy statements under
`policy-options`, and VRFs under `routing-instances`. Static and dynamic routes
install the next-hop IP and output interface (including multiple ECMP paths and
VRF table IDs) in the VPP FIB. The v0.25 `set routing ...` syntax remains
available as a compatibility alias. v0.34 adds multi-WAN links with ICMP health
monitoring and policy-based routing (PBR).

## Shared routing hierarchy (v0.28)

```
set routing frr enabled true

set routing-options autonomous-system 65001
set routing-options router-id 192.0.2.1
set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2 distance 10
set routing-options static route 203.0.113.0/24 next-hop 192.0.2.3
set routing-options static route 2001:db8:100::/64 next-hop 2001:db8:1::2

set protocols bgp group EBGP type external
set protocols bgp group EBGP import IMPORT
set protocols bgp group EBGP export EXPORT
set protocols bgp group EBGP neighbor 192.0.2.2 peer-as 65002 description uplink local-address 192.0.2.1 bfd
set protocols bgp network 203.0.113.0/24 route-map EXPORT

set protocols ospf router-id 192.0.2.1
set protocols ospf area 0.0.0.0 interface eth1 passive metric 10 priority 5 bfd
set protocols bfd profile arca receive-interval 200 transmit-interval 250 detect-multiplier 4

set policy-options prefix-list PL 203.0.113.0/24
set policy-options prefix-list PL 198.51.100.0/24
set policy-options policy-statement IMPORT term 10 from prefix-list PL
set policy-options policy-statement IMPORT term 10 then accept
set policy-options policy-statement IMPORT term 20 from protocol bgp
set policy-options policy-statement IMPORT term 20 then local-preference 200
set policy-options policy-statement EXPORT term 10 from prefix-list PL
set policy-options policy-statement EXPORT term 10 then accept

set routing-instances BLUE instance-type vrf
set routing-instances BLUE route-distinguisher 65001:100
set routing-instances BLUE vrf-target target:65001:100
set routing-instances BLUE vrf-import IMPORT
set routing-instances BLUE vrf-export EXPORT
set routing-instances BLUE interface eth2
```

- `routing-options static route <prefix> next-hop <ip> [distance <n>] [bfd]`
  accepts repeated `next-hop` clauses for ECMP; the first next hop is mirrored
  in legacy output. Next-hop IPs are resolved to configured interfaces and
  their VRF table IDs when installed in VPP.
- `protocols bgp group <name>` supports `type internal|external`, `import` and
  `export` policies, group `neighbor` and `network` entries; group policies are
  applied to member neighbors.
- `protocols ospf` supports `router-id`, `area <area> interface <iface>`
  with `passive`, `metric`/`cost`, `priority` and `bfd`.
- `protocols bfd profile <name>` supports `receive-interval`,
  `transmit-interval` and `detect-multiplier` (aliases `min-rx`, `min-tx`,
  `multiplier`).
- `policy-options prefix-list <name> <prefix>...` and
  `policy-statement <name> term <term> from ... then ...` define FRR prefix
  lists and route maps. Supported `from` conditions: `prefix-list`, `protocol`,
  `neighbor`, `validation-state`, `as-path`; actions: `accept`, `reject`,
  `local-preference`, `community`.
- `routing-instances <name>` defines a VRF with `instance-type vrf`,
  `route-distinguisher`, `vrf-target [import|export]`, `vrf-import`,
  `vrf-export`, `interface` and `table`. Interfaces bound to a VRF use its
  table ID for VPP route installation; if `table` is omitted a free table ID is
  allocated. See [Routing instance limitations](#routing-instance-limitations)
  before relying on a VRF.
- The same hierarchies work from the top level or after `edit`; scoped
  `show`/`show | display set`, completion, `?` and unambiguous abbreviations
  are generated from the shared schema.

### Routing instance limitations

A routing instance is accepted, stored and displayed, but it does not give a
separate routing table in the data plane:

- The daemon does not create the VPP FIB table (`ip table add <id>`,
  `ip6 table add <id>`) and does not bind the instance's interfaces to it
  (`set interface ip table <iface> <id>`). All interfaces stay in the default
  FIB, so traffic entering a VRF interface is forwarded with the main table and
  overlapping prefixes cannot be kept apart.
- Routes resolved to a VRF interface are sent as `ip route add <prefix> table
  <id> via ...`. VPP refuses them while the table does not exist (`ip route:
  Nonexistent table id <id>`); see [Route sync errors](#route-sync-errors).
- The generated FRR configuration contains only `vrf <name>` / `exit-vrf`.
  `route-distinguisher`, `vrf-target`, `vrf-import` and `vrf-export` are not
  rendered, and learned routes are read from FRR's default VRF only.
- The VRF table ID is passed to the firewall plugin, which keeps sessions and
  SNAT port allocation separate per VRF (see [network.md](network.md)).

SRX difference: on Junos a `vrf` routing instance has its own forwarding
table; here it only labels firewall state.
## Multi-WAN and policy-based routing (v0.34)

```
set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.1 \
    probe 192.0.2.254 interval 2 timeout 1 failure-threshold 3 success-threshold 2 \
    priority 10 table 1001
set routing-options wan-link wan2 interface host-eth3 gateway 203.0.113.1 \
    probe 198.51.100.254 interval 2 timeout 1 failure-threshold 3 success-threshold 2 \
    priority 20 table 1002
set routing-options policy-based-route web \
    from-zone trust source-address 192.0.2.0/24 destination-address 203.0.113.0/24 \
    protocol tcp destination-port 443 then wan-link wan1
```

- `wan-link <name> interface <iface> gateway <ip>` defines a WAN uplink. The
  interface must already be assigned to a zone and must not be in a VRF.
  `gateway` (alias `next-hop`) is the default gateway installed in the link's
  VPP table.
- `probe <ip>` enables ICMP health probing (same address family as the
  gateway). `interval` defaults to 5 seconds, `timeout` to 2 seconds,
  `failure-threshold` to 3 and `success-threshold` to 2. A link becomes healthy
  on its first successful probe, goes down after consecutive failures reach
  `failure-threshold`, and recovers after consecutive successes reach
  `success-threshold`. `priority` defaults to 100 (lower is preferred).
- `table <id>` sets the VPP FIB table for the WAN (1..65535, unique across WAN
  links and VRFs). If omitted, a free table starting at 1000 is allocated.
  `disabled` keeps the configuration but excludes the link from probes,
  effective PBR rules and default-route selection.
- `policy-based-route <name>` matches optional `from-zone`, `source-address`
  and `destination-address` (literal IP/CIDR, named address, address set or
  address book; address family must match the referenced WAN), `protocol`
  (`tcp`, `udp`, `icmp`, `icmpv6`, `any`) and `destination-port`, then selects
  `wan-link <name>`. Rules are evaluated in configuration order by the VPP
  plugin before route lookup. If the preferred WAN is unhealthy, the next
  healthy enabled WAN of the same address family is selected by priority; if
  none is healthy, that PBR rule is omitted and main-table routing (if any
  healthy WAN exists) applies.
- The daemon runs WAN probes in the monitor loop (and after commit/startup).
  The default prober executes `ping -n -c 1 -W <timeout> -I <linux-if> <probe>`
  (`-6` for IPv6), mapping `host-<iface>` or `host-interface` to the Linux
  interface. Tests can inject a prober; install `iputils-ping` in production.
- Effective PBR rules are rendered as `PBR <from-zone|any> <src-csv>
  <dst-csv> <proto> <port> <table>` and reloaded into the VPP plugin when link
  health or configuration changes. The plugin sets the packet's VPP FIB table
  before route lookup and stores the selected table in the session
  (`pbr_table`).
- For each address family, the daemon installs a default route in every enabled
  WAN table and a main-table default route via the highest-priority healthy
  WAN. `show security wan` shows link health, effective PBR rules and errors;
  Prometheus exports `arca_firewall_wan_link_healthy{link}`,
  `arca_firewall_wan_probes_total{link,result}` and
  `arca_firewall_policy_routes`.
- The daemon does not create the per-WAN VPP FIB tables (`ip table add <id>`,
  `ip6 table add <id>`). While a WAN table does not exist, VPP refuses its
  default route, the refusal is reported as described under
  [Route sync errors](#route-sync-errors), and traffic that a PBR rule or a
  pinned session sends to that table has no route there. The main-table
  default route via the highest-priority healthy WAN is installed
  independently, so failover of traffic that no PBR rule matches does not
  depend on the WAN tables.

### Failover, established sessions, return paths and SNAT

- **New flows** follow the current healthy WAN selection and PBR rules. When
  the preferred WAN fails (or recovers), the daemon updates effective PBR
  rules and the main-table default route; new sessions use the new WAN table.
- **Established sessions** remain pinned to the WAN table stored in the
  session at creation (`pbr_table`) until timeout or TCP close/reset. They are
  not migrated by failover; packets for a pinned session continue to use its
  original WAN table (and therefore drop if that WAN is down) while new flows
  use the healthy WAN. The per-WAN table default routes are retained while the
  link is enabled so the pinned path still has a route. Session sync carries
  `pbr_table` as an optional 16th token; older 13/15-token snapshots remain
  accepted with table 0.
- **Return paths** rely on the existing reverse-session lookup: replies arriving
  on the WAN interface match the session's reverse key (interface VRF 0),
  reverse NAT is applied, and the packet is routed to the internal network in
  the main table/VRF. Pinning the forward path prevents a reply arriving on the
  old WAN from being sent out a different WAN. If WAN interfaces are placed in
  different zones, return traffic and policy must permit each WAN's zone.
- **SNAT** is applied by the normal zone-pair policy and remains attached to
  the session; translated source address/port and `nat_port_claimed` are not
  changed on failover. Port allocation is unique per protocol/source IP/source
  VRF across WANs, so an existing SNAT mapping cannot collide with a new flow
  selected onto another WAN. When WANs share one zone (for example `untrust`),
  a single SNAT rule covers both; when they use separate zones, configure SNAT
  rules for each egress zone.
- Bridge-domain transparent traffic does not use PBR; it remains L2-filtered as
  described in [network.md](network.md).

## Legacy routing configuration (v0.25)

```
arca-fw# set routing frr enabled true
arca-fw# set routing frr config-file /etc/frr/frr.conf
arca-fw# set routing frr reload-command /usr/lib/frr/frr-reload.py
arca-fw# set routing frr sync-routes true

arca-fw# set routing bfd enabled true
arca-fw# set routing bfd timers 300 300 3

arca-fw# set routing bgp local-as 65001
arca-fw# set routing bgp router-id 192.0.2.1
arca-fw# set routing bgp neighbor 203.0.113.2 remote-as 65002 \
    description uplink password <password> update-source eth2 bfd \
    route-map-in RM-IN route-map-out RM-OUT
arca-fw# set routing bgp network 10.10.1.0/24 route-map RM-NET

arca-fw# set routing ospf router-id 192.0.2.1
arca-fw# set routing ospf interface eth2 area 0.0.0.0 bfd cost 10
arca-fw# commit check
arca-fw# commit
```

Commands:

| Command | Meaning |
| --- | --- |
| `set routing frr enabled <true\|false>` | Enable/disable daemon-managed FRR config and route sync |
| `set routing frr config-file <path>` | FRR config file written by the daemon (default `/etc/frr/frr.conf`); must be a file directly in `/etc/frr` |
| `set routing frr reload-command <path>` | Reload script run as `<path> --reload <config-file>` (default `/usr/lib/frr/frr-reload.py`); must be a root-owned executable that only root can replace |
| `set routing frr sync-routes <true\|false>` | Synchronize learned BGP/OSPF/ISIS routes into the VPP FIB (default true) |
| `set routing bgp local-as <asn>` | Local BGP AS number |
| `set routing bgp router-id <ipv4>` | BGP router ID |
| `set routing bgp neighbor <ip> remote-as <asn> [description <text>] [password <pw>] [update-source <iface>] [bfd] [route-map-in <name>] [route-map-out <name>]` | BGP neighbor |
| `set routing bgp network <cidr> [route-map <name>]` | Network advertised by BGP |
| `set routing ospf router-id <ipv4>` | OSPF router ID |
| `set routing ospf interface <iface> area <area> [passive] [bfd] [cost <n>]` | OSPF interface (must be zone-assigned) |
| `set routing bfd enabled <true\|false>` | Enable BFD profile |
| `set routing bfd timers <min-rx> <min-tx> <multiplier>` | BFD timers in ms and detect multiplier (also `min-rx`, `min-tx`, `multiplier`) |
| `delete routing [frr [enabled]\|bgp [neighbor <ip>\|network <cidr>]\|ospf [interface <iface>]\|bfd]` | Remove routing configuration |
| `set routing-options ...` | Shared routing-options (`autonomous-system`, `router-id`, `static route`) |
| `set protocols bgp\|ospf\|bfd ...` | Shared protocol hierarchy (BGP groups/neighbors/networks, OSPF areas/interfaces, BFD profiles) |
| `set policy-options prefix-list\|policy-statement ...` | Shared routing policy hierarchy |
| `set routing-instances <name> ...` | VRF instance and interface binding |
| `delete routing-options\|protocols\|policy-options\|routing-instances ...` | Remove shared routing entries |

Validation checks absolute FRR/reload paths, AS numbers, IPv4 router IDs,
neighbor addresses/duplicates, BGP prefixes, OSPF interfaces assigned to zones,
OSPF areas/costs, BFD timers/multiplier, and that BFD-using neighbors/OSPF
interfaces have `routing bfd enabled true`. BGP passwords are masked in
`show configuration` (and redacted in audit logs/Web views).

## FRR configuration rendering and reload

On commit (or rollback/restore) the daemon writes the generated FRR config
atomically (mode 0600) and runs the reload command only when the file content
changes:

```
frr defaults traditional
hostname fw1
log syslog informational
service integrated-vtysh-config
!
bfd
 profile arca
  transmit-interval 300
  receive-interval 300
  detect-multiplier 3
 !
!
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor 203.0.113.2 remote-as 65002
 neighbor 203.0.113.2 update-source eth2
 neighbor 203.0.113.2 bfd profile arca
!
router ospf
 ospf router-id 192.0.2.1
!
interface eth2
 ip ospf area 0.0.0.0
 ip ospf cost 10
 ip ospf bfd
!
```

If writing or reloading FRR fails, the commit fails and the previous
configuration (including the previous FRR config) is restored by the same
fail-safe apply path. When FRR is disabled, the daemon writes a minimal FRR
config and reloads it to withdraw managed routing configuration; route sync
stops and previously managed routes are removed from the VPP FIB.

The daemon writes the FRR config and runs the reload command as root, so a
commit that enables FRR checks both paths:

- `config-file` must be an absolute path without whitespace, `.`/`..` or
  repeated slashes, naming a file directly in `/etc/frr`. An existing entry at
  that path must be a regular file, not a symbolic link or a directory. The
  file is written to a temporary name in the same directory and renamed into
  place.
- `reload-command` must be an absolute path to a regular executable file that
  is owned by root and not writable by group or others. Every directory
  leading to it must be root-owned and not writable by group or others (a
  sticky directory is accepted). A symbolic link is refused; configure the file
  it points to. `show system capabilities` lists the reason in the `FRR` row.

A stored configuration that already names another `config-file` still loads;
the daemon logs the problem at startup and the next commit is refused until
the path is corrected.

FRR is not bundled (`Suggests: frr` in the Debian package). Install FRR and
make sure the configured reload script exists and meets the rules above.
The generated config uses FRR interface names matching the firewall
`interfaces` map (for VPP integration, use the interface names visible to FRR,
for example through FRR's VPP plugin or Linux/VPP mapping).

## Route learning, withdrawal and zone policy

The daemon monitor loop calls `Engine.PollRouting` every second (when FRR is
enabled; static routes are also synchronized when FRR is disabled):

1. Runs `vtysh -c "show ip route json"` and `vtysh -c "show ipv6 route json"`.
2. Parses selected dynamic routes (`bgp`, `ospf`, `ospf6`, `isis`) including all
   active ECMP next hops. Connected, kernel and static routes from FRR are
   ignored because static routes are taken from `routing-options`.
3. Merges configured static routes (each with all configured next hops),
   resolves each next hop to an output interface and VRF table ID using
   `interfaces` and `routing-instances`, and maps the interface to its firewall
   zone.
4. Compares with the in-memory route table and logs/counts learned, changed and
   withdrawn routes (`routing learned|changed|withdrawn ...`).
5. Synchronizes the complete managed route set to the VPP FIB via
   `vppctl ip route del/add <prefix> [table <id>] via <next-hop> <interface>
   [weight <n>] [preference <n>]`. Only paths previously managed by
   arca-firewall are removed on withdrawal; IPsec routes are untouched.

### Route sync errors

`vppctl` exits successfully even when VPP refuses a command, so the daemon
reads VPP's answer for every route it adds. A refused path is not recorded as
installed, the remaining paths are still synchronized, and the refusals are
reported together:

```
Routing error: sync route 10.20.0.0/16 table 10 via 192.0.2.2 host-eth2: ip route: Nonexistent table id 10
```

- `show security routing` prints the error and `arca_firewall_routing_healthy`
  is 0 for as long as a path is refused, not only during the poll that sent the
  command. The daemon log records the error once when it appears or changes.
- At most five refusals are listed, followed by `and <n> more`.
- When VPP answers that a table does not exist, the other paths of that table
  are not sent in the same synchronization.
- Refused paths are sent again at the next synchronization that follows a
  route or configuration change, and the error clears when they are accepted.
  The daemon does not retry on every poll.

The usual cause is a route into a VRF or WAN table that does not exist in VPP
(see [Routing instance limitations](#routing-instance-limitations)).

Because the VPP route points to the interface of the active route, VPP's
interface zone and the normal zone-pair policy decide forwarding after a route
change. For example, if a prefix moves from an `untrust` interface to a
`backup` interface, the `trust -> backup` policy applies instead of
`trust -> untrust`. Convergence after failure is verified by route withdrawal
or next-hop/interface change in FRR output updating the VPP route and zone
mapping.

## Status and metrics

- `arcafwctl show security routing` shows FRR/BGP/OSPF/BFD configuration, route
  sync state, last routing error, learned route count/change count and a route
  table with prefix, protocol, next-hop, interface, zone and metric.
- `arcafwctl show route [terse|<prefix>]` lists dynamic and static routes with
  prefix, protocol, next-hop, interface, zone, VRF table and metric (one row per
  ECMP path); `arcafwctl show bgp summary` lists configured BGP neighbors with
  remote AS, group and state.
- `arcafwctl show system status` includes `Routing: enabled|disabled
  (routes=N changes=M)` and routing errors when configured.
- Prometheus metrics:
  - `arca_firewall_routing_enabled`
  - `arca_firewall_routing_healthy`
  - `arca_firewall_routes{protocol="bgp|ospf|ospf6|isis"}`
  - `arca_firewall_route_changes_total`
- `show configuration | display set` and NETCONF XML round-trip the routing
  configuration.

## Verification (v0.28 additions)

- Config tests cover shared `routing-options`, `protocols`, `policy-options`
  and `routing-instances` parsing, static ECMP, BGP groups/neighbors,
  OSPF priority/BFD, BFD profiles, prefix-list/policy-statement rendering,
  validation failures, scoped show/display set, delete operations and
  RenderSet round-trip.
- FRR rendering tests cover static IPv4/IPv6 routes, VRF declarations, BGP
  groups and route maps, prefix lists, policy route maps and OSPF priority/BFD.
- Dataplane tests cover next-hop IP + interface + VRF table + weight ECMP
  installation, per-path updates/withdrawals.
- Daemon tests cover static route resolution/sync, `show route`,
  `show bgp summary` and zone mapping; CLI tests cover completion and context
  validation; NETCONF tests cover XML round-trip.

## Verification (v0.25)

- Config tests cover FRR/BGP/OSPF/BFD parsing, defaults, validation failures,
  password masking, RenderSet round-trip and delete commands.
- NETCONF XML round-trip test covers routing config.
- Routing tests cover FRR config rendering, `show ip route json`/IPv6 parsing
  (selected routes, active next-hop, connected-route filtering), route table
  learned/changed/withdrawn transitions and protocol counts.
- Dataplane tests cover FRR config writing/reload skip on unchanged content,
  vtysh route reads, and VPP route add/change/delete synchronization.
- Engine tests cover route learning, route change/convergence to a backup zone,
  correct zone policy selection after the route change, withdrawal, error
  reporting/metrics, and routing logs.

## Verification (v0.34 additions)

- Config tests cover WAN link parsing/defaults/auto table allocation, PBR rules,
  validation (duplicate table, probe family, undefined WAN/zone, address family
  mismatch), JSON/RenderSet round-trip and delete operations.
- Routing tests cover health thresholds, same-family fallback selection,
  recovery, disabled/no-probe links, effective PBR rules and per-WAN/main-table
  default route paths.
- Dataplane tests cover `PBR` rendering with failover tables and plugin config
  reload via `SyncPolicyRoutes`; daemon tests cover commit/startup WAN sync,
  failover of effective PBR and main default route, retained per-WAN table
  route, recovery, `show security wan`, `show security routing` and metrics.
- NETCONF tests cover WAN/PBR XML round-trip; plugin source tests verify the
  `PBR` parser, `pbr_lookup` and session `pbr_table` pinning hooks.

## Limitations

- Multi-WAN health checks use ICMP echo via host `ping`; other probe types
  (HTTP/TCP) are not implemented. PBR matches from-zone, source/destination,
  protocol and destination port only; it does not match ingress interface,
  DSCP or user identity. Established sessions are pinned to their original WAN
  and are not migrated on failover. WAN links must use IPv4 or IPv6 gateways
  with probes of the same family; PBR address constraints must match the WAN
  family. HA session sync preserves `pbr_table` when both peers run v0.34 or
  later; older peers import sessions without pinning.
- FRR runs as an external process; arca-firewall generates its config and
  reloads it via the configured `frr-reload.py`-compatible command. It does not
  embed FRR or manage FRR daemons/unit lifecycle.
- Route synchronization installs the next-hop IP and output interface
  (`ip route ... [table <id>] via <next-hop> <interface>`), including ECMP
  paths and VRF table IDs. The VPP adjacency for the next hop (ARP/ND/neighbor)
  must still be reachable through that interface.
- VPP FIB tables for routing instances and WAN links are not created and
  interfaces are not bound to them; routes into such a table are refused by
  VPP and reported as a routing error. A routing instance does not isolate
  routing, and its `route-distinguisher`, `vrf-target`, `vrf-import` and
  `vrf-export` are not rendered to FRR.
- Each route path is installed with its own `vppctl` process, so the time to
  synchronize a large table grows with the number of paths.
- BGP, OSPF/OSPFv3 and IS-IS dynamic routes plus configured static routes are
  synchronized; connected, kernel, blackhole and FRR-managed static routes are
  not synchronized.
- Prefix lists and policy statements are defined by arca-firewall and rendered
  into FRR route maps/prefix lists. BGP neighbors use their resolved
  import/export route maps; route redistribution outside BGP group import/export
  is not generated.
- FRR config rendering applies group import/export to member neighbors and
  global BGP networks; advanced FRR features (EVPN, VRRP, route reflection,
  communities beyond set, AS-path prepend, etc.) are not modeled.
- BFD global profile timers are applied to BGP neighbors via `bfd profile
  arca`; OSPF interface BFD uses FRR defaults/profile support depending on the
  FRR version.
- Route table and change counters are in-memory; they are re-learned from FRR
  after daemon restart and are not HA-synchronized (each node runs FRR).
- FRR config and route sync are applied by the daemon process; `/etc/frr` must
  be writable by the daemon user and the reload command must meet the
  ownership rules described under the FRR commands.
