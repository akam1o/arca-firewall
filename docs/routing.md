# Routing: static routes, FRR (BGP, OSPF, BFD), routing instances, multi-WAN and policy-based routing

English | [日本語](routing.ja.md)

This guide describes how routes reach the VPP FIB: static routes from the
configuration, routes that FRR (Free Range Routing) learns through BGP and
OSPF, the default routes of multi-WAN links, and policy-based routing in the
firewall plugin. The support status of each feature is defined in the
[feature matrix](feature-matrix.md):

| Feature | Status |
| --- | --- |
| Static routes and ECMP | Experimental |
| BGP, OSPF and BFD through FRR | Experimental |
| Routing instances (VRF) | Experimental |
| Multi-WAN and policy-based routing | Experimental |

None of these features is part of the release gate.

## Static routes

```
set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2
set routing-options static route 203.0.113.0/24 next-hop 192.0.2.3
set routing-options static route 2001:db8:100::/64 next-hop 2001:db8:1::2
```

Syntax: `set routing-options static route <prefix> next-hop <ip> |
next-table <table> [distance <1-255>] [bfd]`.

- Repeat the statement with another `next-hop` to add an equal-cost path.
- The next hop has the address family of the prefix.
- `next-table <table>` looks the destination up again in another routing
  table. A route has either next hops or one `next-table`. See
  [Routes between tables](#routes-between-tables).
- `delete routing-options static route <prefix>` removes the route. Add
  `next-hop <ip>` or `next-table` to remove one path.
- The daemon installs static routes in VPP itself, with or without FRR, as
  `ip route add <prefix> via <next-hop> <interface>`, one command per path.
- The daemon finds the interface of a next hop among the addresses configured
  with `set interfaces <name> unit <n> family inet|inet6 address`. It searches
  the interfaces of the table the route is in: for these routes, the
  interfaces that belong to no routing instance. An address that exists only
  in `/etc/arca-firewall/vpp-ifaces.conf` does not count.
- A next hop outside these subnets is sent to VPP without an interface, as
  `ip route add <prefix> via <next-hop>`, and VPP resolves it through its own
  FIB. `show route` lists the path with `-` as the interface and the zone. VPP
  accepts a next hop that it cannot reach and drops the packets of the route.
- `distance` is written into the FRR configuration and shown in the `METRIC`
  column. It does not change the route in VPP. A route that FRR learned for
  the same prefix in the same table replaces the static route, whatever the
  distance.
- `bfd` needs a next hop and is written into the FRR configuration only. The
  daemon keeps the static route in VPP when the BFD session goes down.

## Dynamic routing through FRR

FRR is a separate package and is not installed with arca-firewall. The daemon
writes the FRR configuration, reloads FRR at commit, reads the routes FRR has
selected and installs them in VPP. It does not start or supervise the FRR
daemons.

```
set routing frr enabled true

set routing-options autonomous-system 65001
set routing-options router-id 192.0.2.1

set protocols bgp group EBGP type external
set protocols bgp group EBGP import IMPORT
set protocols bgp group EBGP export EXPORT
set protocols bgp group EBGP neighbor 192.0.2.2 peer-as 65002 description uplink local-address 192.0.2.1 bfd
set protocols bgp network 203.0.113.0/24 route-map EXPORT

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
```

| Statement | Meaning |
| --- | --- |
| `set routing frr enabled <true\|false>` | Write the FRR configuration, reload FRR and read routes from it. Default `false` |
| `set routing-options autonomous-system <asn>` | Local AS number, 1-4294967295 |
| `set routing-options router-id <ipv4>` | Router ID of BGP and OSPF. `set protocols bgp router-id` and `set protocols ospf router-id` set one protocol only |
| `set protocols bgp group <name> type <internal\|external>` | Stored and displayed. FRR derives the session type from the AS numbers |
| `set protocols bgp group <name> import <policy>` | Policy statement applied to routes received from the neighbours of the group |
| `set protocols bgp group <name> export <policy>` | Policy statement applied to routes sent to the neighbours of the group |
| `set protocols bgp group <name> neighbor <ip> peer-as <asn> [description <text>] [local-address <ip>] [bfd]` | BGP neighbour. `local-address` becomes `update-source` in FRR |
| `set protocols bgp network <prefix> [route-map <name>]` | Prefix that BGP advertises. `set protocols bgp group <name> network` is the same statement; the network is not tied to the group |
| `set protocols ospf area <area> interface <iface> [passive] [metric <0-65535>] [priority <0-255>] [bfd]` | OSPFv2 interface. The interface has to be assigned to a zone. `cost` is an alias of `metric` |
| `set protocols bfd profile <name> [receive-interval <ms>] [transmit-interval <ms>] [detect-multiplier <n>]` | BFD timers, 10-60000 ms, multiplier 2-255. Defaults 300, 300 and 3 |
| `set policy-options prefix-list <name> <prefix>...` | Prefix list. IPv4 and IPv6 prefixes can be mixed |
| `set policy-options policy-statement <name> term <term> from <condition> <value>` | Match condition: `prefix-list`, `protocol`, `neighbor`, `validation-state <valid\|invalid\|unknown>`, `as-path` |
| `set policy-options policy-statement <name> term <term> then <action>` | Action: `accept`, `reject`, `local-preference <n>`, `community <value>` |

- A group policy replaces the inbound or outbound route map of every
  neighbour in the group. A policy statement that a group references has to
  exist.
- There is one set of BFD timers. The profile name is accepted and discarded,
  and FRR always receives the profile `arca`. `bfd` on a neighbour or on an
  OSPF interface turns BFD on with the default timers when no profile is
  configured.
- `set protocols ospf3` is accepted as another spelling of `set protocols
  ospf`. Both configure OSPFv2. The daemon does not generate OSPFv3 or IS-IS
  configuration.
- `from as-path <name>` is written as `match as-path <name>`. The daemon
  does not generate the AS-path access list that the name refers to.
- The MD5 password of a BGP neighbour exists only in the
  [short form](#short-forms). `show configuration` does not display it.
- The same statements work from the top level and after `edit`. Completion,
  `?` and `show | display set` use the same hierarchy.

### The FRR configuration file

At each commit, rollback and restore, the daemon renders the whole FRR
configuration from the active configuration:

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

- The file replaces everything in `config-file`. Statements added to FRR by
  hand are lost at the next reload.
- When the content differs from the file on disk, the daemon writes the file
  through a temporary file in the same directory, with mode 0600, and runs
  `<reload-command> --reload <config-file>`. An unchanged file is not written
  and FRR is not reloaded.
- A failed write or reload fails the commit, and the daemon restores the
  previous configuration, including the previous FRR file.
- Static routes of the main table that have a next hop are written as
  `ip route` and `ipv6 route` lines, prefix lists as `ip prefix-list` and
  `ipv6 prefix-list`, and policy statements as route maps. A term becomes a
  `deny` entry only with `then reject`.
  `validation-state unknown` becomes `match rpki notfound`.
- BGP neighbours and networks are written directly under `router bgp`,
  without `address-family` blocks. Redistribution is not generated.
- A routing instance is written as `vrf <name>` and `exit-vrf` only. Its
  static routes and `next-table` routes are not written; the daemon installs
  them in VPP itself.
- Interface names are written unchanged. FRR has to know the interface under
  the name used in the firewall configuration.
- `set routing frr enabled false` writes a file with the four header lines
  only and reloads FRR once. The routes learned from FRR are then removed
  from VPP. Static routes stay.

The daemon writes the file and runs the reload command as root. A commit
that enables FRR therefore checks both paths:

- `config-file` is an absolute path without whitespace, `.`, `..` or repeated
  slashes, and names a file directly in `/etc/frr`. An existing entry at that
  path has to be a regular file: a symbolic link or a directory is refused.
- `reload-command` is an absolute path to an existing, regular, executable
  file that root owns and that group and others cannot write. Every directory
  on the way to it has to be owned by root and not writable by group or
  others, unless it has the sticky bit. A symbolic link is refused: configure
  the file it points to.
- `vtysh -c 'show daemons'` has to answer and list `zebra`, `staticd` when
  static routes are configured, `bgpd` when BGP is configured, `ospfd` when
  OSPF is configured, and `bfdd` when BFD is used.

`show system capabilities` prints the result in the `FRR` row. A commit that
enables FRR is refused while the row is unavailable. A stored configuration
with another `config-file` still loads; the daemon logs the problem at
startup and refuses the next commit until the path is corrected.

[Configuration drift](configuration-drift.md) describes how the daemon
compares the file and the running FRR configuration with the active
configuration.

## Routing instances

A routing instance has its own IPv4 and IPv6 routing table in VPP. A packet
that arrives on an interface of the instance is routed with the routes of
that instance only, so two instances can use the same prefixes.

```
set routing-instances BLUE instance-type vrf
set routing-instances BLUE table 100
set routing-instances BLUE interface host-eth1.100
set routing-instances BLUE interface host-eth2.100
set routing-instances BLUE routing-options static route 172.16.1.0/24 next-hop 10.0.1.10
set routing-instances BLUE route-distinguisher 65001:100
set routing-instances BLUE vrf-target target:65001:100
set routing-instances BLUE vrf-import IMPORT
set routing-instances BLUE vrf-export EXPORT
```

| Statement | Meaning |
| --- | --- |
| `instance-type vrf` | The only instance type |
| `table <id>` | Table ID, 1-65535. Without it the instance takes the lowest free ID |
| `interface <iface>` | Puts the interface into the instance |
| `routing-options static route <prefix> next-hop <ip> \| next-table <table> [distance <1-255>] [bfd]` | Static route in the table of the instance |
| `route-distinguisher <rd>` | Stored and displayed only |
| `vrf-target [import\|export] <target>` | Stored and displayed only |
| `vrf-import <policy>`, `vrf-export <policy>` | Stored and displayed only. The policy statement has to exist |

- The table of an instance holds the connected networks of its interfaces
  and the static routes of the instance. It has no default route and no
  route to the networks of the main table or of another instance unless one
  is configured.
- The next hop of an instance route is looked up among the interfaces of the
  same instance.
- `delete routing-instances <name> routing-options static route <prefix>
  [next-hop <ip> | next-table]` removes a route or one path. `delete
  routing-instances <name> routing-options` removes every static route of
  the instance.
- After `edit routing-instances <name>`, `set routing-options static route
  ...` adds a route to the instance. It produces the same configuration as
  the statement entered from the top level.
- Different instances can use the same address. `commit check` refuses two
  interfaces whose addresses overlap in the same table, the main table
  included.
- Zones and security policies do not depend on the instance. Traffic inside
  an instance needs a policy from the zone of the incoming interface to the
  zone of the outgoing interface.

[Interfaces](network.md#vrfs) describes how the daemon creates the table and
binds the interfaces in VPP, what the table ID does in the firewall plugin,
and the short forms `set vrf` and `set interfaces <iface> vrf`.

### Routes between tables

Each routing table has a name:

| Table | Name |
| --- | --- |
| Main IPv4 table | `inet.0` |
| Main IPv6 table | `inet6.0` |
| IPv4 table of an instance | `<instance>.inet.0` |
| IPv6 table of an instance | `<instance>.inet6.0` |

A `next-table` route sends the packets of a prefix to another table, where
the destination is looked up again:

```
set routing-options static route 10.0.1.0/24 next-table BLUE.inet.0
set routing-instances BLUE routing-options static route 10.10.1.0/24 next-table inet.0
```

- The first statement lets the main table reach `10.0.1.0/24` in `BLUE`. The
  second lets `BLUE` reach `10.10.1.0/24` in the main table.
- A `next-table` route works in one direction. The reply arrives on an
  interface of the other table and needs a route in that table. With the
  first statement alone, the packets reach the host in `BLUE` and VPP drops
  the replies.
- The table has the address family of the prefix, belongs to an existing
  instance or is a main table, and is not the table the route is in.
- `commit check` refuses `next-table` routes for one prefix that lead back
  to the table they started in. It does not detect a loop between routes
  with different prefix lengths.
- The daemon installs the route as `ip route add <prefix> [table <id>] via
  ip4-lookup-in-table <id>`, or `ip6-lookup-in-table` for IPv6.
- The table of a WAN link has no name and cannot be the target of
  `next-table`.

### Routing instance limitations

- `route-distinguisher`, `vrf-target`, `vrf-import` and `vrf-export` are
  stored and displayed only. They are not written into the FRR
  configuration, and no routes are imported or exported with them.
- There is no dynamic routing per instance. FRR runs one routing instance
  and the daemon reads its default VRF. A route that FRR learned is
  installed in the table of the instance that its output interface belongs
  to. Only a Go test covers this.
- `distance` on a static route of an instance is shown in the `METRIC`
  column and has no other effect. `bfd` on such a route has no effect.
- The interface of a WAN link cannot be in an instance.
- A unit that is deleted from the configuration stays in VPP, in the table
  it was in, until VPP restarts.
- The table ID is also passed to the firewall plugin, which keeps sessions
  and source NAT port allocation separate per instance.
- Not verified: tunnel interfaces (IPIP, IPsec, WireGuard) in an instance,
  NAT for traffic of an instance, HA pairs with instances, VPP with worker
  threads and physical NICs. See [Verification](#verification).

## Multi-WAN and policy-based routing

A WAN link is an uplink with a gateway and an optional health probe. The
daemon keeps a default route through the best healthy link. A policy-based
route sends matching new flows to the routing table of one link.

```
set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.1 probe 192.0.2.254 interval 2 timeout 1 failure-threshold 3 success-threshold 2 priority 10 table 1001
set routing-options wan-link wan2 interface host-eth3 gateway 203.0.113.1 probe 198.51.100.254 interval 2 timeout 1 failure-threshold 3 success-threshold 2 priority 20 table 1002
set routing-options policy-based-route web from-zone trust source-address 192.0.2.0/24 destination-address 203.0.113.0/24 protocol tcp destination-port 443 then wan-link wan1
```

Options of `set routing-options wan-link <name>`:

| Option | Default | Meaning |
| --- | --- | --- |
| `interface <iface>` | required | Uplink interface. It has to be assigned to a zone and must not be in a VRF |
| `gateway <ip>` | required | Next hop of the default route. `next-hop` is an alias |
| `probe <ip>` | none | Address to ping, in the address family of the gateway. A link without `probe` always counts as up |
| `interval <1-3600>` | 5 | Seconds between probes |
| `timeout <1-60>` | 2 | Seconds to wait for a reply |
| `failure-threshold <1-100>` | 3 | Consecutive failures that take the link down |
| `success-threshold <1-100>` | 2 | Consecutive successes that bring the link up again |
| `priority <1-65535>` | 100 | Lower is preferred. Links with the same priority are ordered by name |
| `table <1-65535>` | lowest free ID from 1000 | Routing table of the link, unique among WAN links and VRFs |
| `disabled` | enabled | Keeps the link in the configuration without probing or using it |

Options of `set routing-options policy-based-route <name>`:

| Option | Meaning |
| --- | --- |
| `from-zone <zone>` | Source zone. Without it the rule matches every zone |
| `source-address <address>`, `destination-address <address>` | IP address, CIDR, named address, address set or address book. The address family has to be that of the WAN link |
| `protocol <tcp\|udp\|icmp\|icmpv6\|esp\|any>` | Protocol. Default `any` |
| `destination-port <1-65535>` | Destination port. Required with `tcp` and `udp`, not accepted with other protocols |
| `then wan-link <name>` | Required. The preferred WAN link |
| `disabled` | Keeps the rule in the configuration without using it |

`delete routing-options wan-link <name>` and `delete routing-options
policy-based-route <name>` remove an entry.

Health checks:

- The daemon runs `ping -n -c 1 -W <timeout> -I <linux-interface> <probe>`
  once per `interval`, with `-6` for IPv6. Install `iputils-ping`. The Linux
  interface is `eth2` for the VPP interface `host-eth2`.
- A link counts as up until its first probe has finished. A failed first
  probe takes it down at once. After that the thresholds apply.

Routes:

- For each address family the daemon installs a default route in the main
  table through the up link with the lowest `priority` value. When that link
  goes down, the route moves to the next up link.
- A static or learned default route in the main table takes the place of
  this main-table route.
- The daemon also installs a default route in the table of every enabled
  link, whether the link is up or down.

Policy-based routes:

- The plugin evaluates the rules in configuration order before the route
  lookup and uses the first match. It holds up to 256 rules.
- When the preferred link is down, the rule uses the up link of the same
  address family with the lowest `priority` value. When no link is up, the
  rule is left out and the main table decides.
- The plugin stores the table in the session. Later packets of the session
  in the forward direction keep using it until the session ends, also after a
  failover. A session pinned to a link that is down loses its packets; new
  flows use the link that is up.
- Reply packets match the session in the reverse direction and are routed
  with the main table after NAT is reversed.
- Source NAT follows the zone policy and does not change at a failover. One
  rule covers all WAN links that share a zone. Links in different zones need
  one rule per zone.
- HA session synchronisation carries the table only when both nodes run 0.34
  or later.
- Bridged traffic is not policy-routed.

Tables of the WAN links:

- The daemon creates the IPv4 and IPv6 table of every WAN link in VPP
  (`ip table add <id>`, `ip6 table add <id>`) before it installs routes, and
  deletes the tables of a link that is removed from the configuration.
- The table of a link holds one route, the default route through the gateway
  of the link. It holds no connected routes. A packet that a policy-based
  route sends to the table goes to that gateway, also when its destination
  is on a network connected to the firewall.
- The plugin drops a packet that a policy-based route or a pinned session
  sends to a table that does not exist in VPP.

## Short forms

The following statements are aliases. They produce the same configuration as
the hierarchy above.

| Short form | Meaning |
| --- | --- |
| `set routing frr config-file <path>` | FRR configuration file. Default `/etc/frr/frr.conf` |
| `set routing frr reload-command <path>` | Reload program. Default `/usr/lib/frr/frr-reload.py` |
| `set routing frr sync-routes <true\|false>` | `false` stops the daemon from changing routes in VPP. Default `true` |
| `set routing bgp local-as <asn>` | `set routing-options autonomous-system` |
| `set routing bgp router-id <ipv4>` | `set protocols bgp router-id` |
| `set routing bgp neighbor <ip> remote-as <asn> [description <text>] [password <password>] [update-source <iface>] [bfd] [route-map-in <name>] [route-map-out <name>]` | BGP neighbour outside a group |
| `set routing bgp network <prefix> [route-map <name>]` | `set protocols bgp network` |
| `set routing ospf router-id <ipv4>` | `set protocols ospf router-id` |
| `set routing ospf interface <iface> area <area> [passive] [bfd] [cost <n>]` | `set protocols ospf area <area> interface <iface>` |
| `set routing bfd enabled <true\|false>` | Turns BFD on or off |
| `set routing bfd timers <min-rx> <min-tx> <multiplier>` | `set protocols bfd profile`. `min-rx`, `min-tx` and `multiplier` can also be set one at a time |
| `delete routing [frr [enabled]\|bgp [neighbor <ip>\|network <cidr>]\|ospf [interface <iface>]\|bfd]` | Removes the routing configuration or a part of it |

- `sync-routes false` also stops the installation of static routes and WAN
  default routes, not only of learned routes.
- `bfd` in `set routing bgp neighbor` and `set routing ospf interface` needs
  `set routing bfd enabled true`.
- `route-map-in`, `route-map-out` and `route-map` take the name of a policy
  statement. The name is not checked.

## How routes reach VPP

Once per second the daemon:

1. Reads the static routes from the active configuration.
2. With FRR enabled, runs `vtysh -c "show ip route json"` and `vtysh -c
   "show ipv6 route json"`. It keeps the selected route of each prefix when
   the protocol is `bgp`, `ospf`, `ospf6` or `isis`, with every active next
   hop. Connected, kernel and static routes of FRR are ignored.
3. Puts each learned route into the table of the routing instance that its
   output interface belongs to.
4. Merges the routes. A route is identified by its table and its prefix, so
   the same prefix can exist in several tables. A learned route replaces a
   static route with the same prefix in the same table. The WAN default
   routes are added.
5. Looks up the zone of each path from its interface, compares the result
   with the routes it holds, logs each change as `routing learned`, `routing
   changed` or `routing withdrawn` with `table=<id>`, and counts it.
6. When something changed, runs `vppctl ip route del` and `vppctl ip route
   add <prefix> [table <id>] via <next-hop> <interface> [weight <n>]
   [preference <n>]` for each path. It removes only paths that it installed
   itself. Routes of IPsec tunnels are not touched.

Two kinds of path are sent in another form:

- A next hop without an interface in a table other than the main table is
  sent as `via <next-hop> next-hop-table <id>`, so that VPP resolves it in
  that table.
- A `next-table` route is sent as `via ip4-lookup-in-table <id>` or `via
  ip6-lookup-in-table <id>`.

- The daemon passes the interface name that FRR reports to VPP unchanged and
  uses it to look up the zone. A learned route is installed only when FRR
  reports the interface under its VPP name. No mapping between Linux and VPP
  interface names is applied.
- When `vtysh` fails, the error is reported and nothing is synchronised in
  that poll, static and WAN routes included.
- After a route moves to another interface, the zone of the new interface
  decides which policy applies. A prefix that moves from an `untrust`
  interface to a `backup` interface is then matched by `trust` to `backup`
  policies.
- The route table and the change counter are held in memory. After a daemon
  restart the routes are read again. They are not synchronised between HA
  nodes: each node runs its own FRR.
- After a VPP restart the daemon creates the tables again and installs every
  route again, also when no route changed. It detects the restart with the
  check described in
  [How the daemon programs VPP](network.md#how-the-daemon-programs-vpp).
- The next hop has to be reachable through the interface (ARP or neighbour
  discovery in VPP).
- One `vppctl` process is started per path. The time to synchronise a large
  table grows with the number of paths.

### Route sync errors

`vppctl` exits successfully even when VPP refuses a command, so the daemon
reads the reply of VPP for every path it adds. A refused path is not recorded
as installed, the remaining paths are still synchronised, and the refusals
are reported together:

```
Routing error: sync route 10.20.0.0/16 table 10 via 192.0.2.2 host-eth2: ip route: Nonexistent table id 10
```

- While a path is refused, `show security routing` and `show system status`
  keep showing the error, not only during the poll that sent the command, and
  `arca_firewall_routing_healthy` is 0. The daemon log records the error once,
  when it appears or changes.
- Up to five refusals are listed, followed by `and <n> more`.
- When VPP reports that a table does not exist, the other paths into that
  table are not sent in the same synchronisation.
- A refused path is sent again at the next synchronisation, which happens
  after a route or the configuration changes. When VPP accepts it, the error
  clears. The daemon does not retry on every poll.

The daemon creates the tables of routing instances and WAN links before it
installs routes. `Nonexistent table id` therefore means that the table was
removed from VPP outside the daemon. The daemon checks every five seconds
that the tables exist, creates a missing table again and then installs every
route again.

## Show commands

| Command | Output |
| --- | --- |
| `show security routing` | FRR state, file and reload command, BGP, OSPF and BFD settings, number of routes and changes, the routing error, one line per route, then the output of `show security wan` |
| `show route [terse\|<prefix>\|table <table>]` | One line per path: prefix, protocol, next hop, interface, zone, table ID and metric. `<prefix>` has to match exactly. `table <table>` takes a table name such as `inet.0` or `BLUE.inet6.0` and lists the routes of that table |
| `show bgp summary` | Local AS, router ID and the configured neighbours with remote AS and group |
| `show security wan` | Links with interface, gateway, table, priority, state (`up`, `down`, `disabled`), probe and failure counts and the last error; the policy-based routes in effect; the WAN error |
| `show system status` | `Routing: enabled\|disabled (routes=N changes=M)` and the routing error |
| `show system capabilities` | The `FRR` row with the reason when FRR cannot be used |
| `show configuration \| display set` | The routing configuration as `set` statements |

- `show bgp summary` prints `configured` in the `STATE` column for every
  neighbour. It does not read the session state. Use `vtysh -c "show bgp
  summary"` for that.
- `Routing: enabled` and `Routing: disabled` report whether FRR is enabled,
  not whether routes are installed.
- The `TABLE` column shows the table ID, 0 for the main table. A `next-table`
  route shows `next-table:<table>` as the next hop and `-` as the interface
  and the zone.

```
arca-fw> show route
PREFIX         PROTOCOL  NEXT-HOP                INTERFACE       ZONE     TABLE  METRIC
0.0.0.0/0      wan       198.51.100.1            host-eth2       untrust  0      0
0.0.0.0/0      wan       198.51.100.1            host-eth2       untrust  1001   0
10.0.1.0/24    static    next-table:BLUE.inet.0  -               -        0      0
10.10.1.0/24   static    next-table:inet.0       -               -        100    0
172.16.1.0/24  static    10.0.1.10               host-eth2.100   untrust  100    0
```
- NETCONF carries the routing configuration in both directions.

Prometheus metrics:

| Metric | Meaning |
| --- | --- |
| `arca_firewall_routing_enabled` | 1 when FRR is enabled |
| `arca_firewall_routing_healthy` | 1 when FRR is enabled and there is no routing error |
| `arca_firewall_routes{protocol}` | Routes the daemon holds, per protocol: `bgp`, `ospf`, `ospf6`, `isis`, `static`, `wan` |
| `arca_firewall_route_changes_total` | Learned, changed and withdrawn routes |
| `arca_firewall_wan_link_healthy{link}` | 1 when the link is up |
| `arca_firewall_wan_probes_total{link,result}` | Probes per link, `result` is `success` or `failure` |
| `arca_firewall_policy_routes` | Policy-based routes in effect |

`arca_firewall_routing_healthy` is 0 whenever FRR is disabled, also when
static routes are installed without error. With static routes only, read the
routing error from `show security routing`.

## Limitations

- Routing instances are limited as described in
  [Routing instance limitations](#routing-instance-limitations): no dynamic
  routing per instance, and route targets and import and export policies are
  stored only.
- Routes move between tables with `next-table` only. There are no RIB groups
  and no automatic import of connected routes into another table.
- `show route` shows no interface and no zone for a static route whose next
  hop is outside the subnets configured with `set interfaces`.
- Learned routes need the same interface names in FRR and in VPP.
- OSPFv3, IS-IS, BGP address families, redistribution, route reflection,
  EVPN, AS-path prepending and community actions other than `set` are not
  generated. FRR statements outside the generated file are overwritten.
- `distance` and `bfd` on a static route, the BGP group `type` and the BFD
  profile name have no effect in VPP.
- BGP session state is not shown by the firewall CLI.
- WAN health checks use ICMP echo from the host `ping`. There is no TCP or
  HTTP probe.
- A policy-based route matches the source zone, addresses, protocol and
  destination port. It does not match the incoming interface, DSCP or user
  identity.
- Established sessions stay on their WAN link and do not move at a failover.
- Route state is not synchronised between HA nodes.

### Differences from Junos SRX

- `vrf` is the only instance type. `virtual-router` and `forwarding` are not
  accepted. A `vrf` instance here needs no route distinguisher and exchanges
  no routes through BGP, so it behaves like a Junos `virtual-router`.
- `table <id>` under `routing-instances` is an extension. Junos has no
  numeric table ID.
- The table names and `next-table` are the same as on Junos. RIB groups,
  `instance-import`, `instance-export`, `auto-export` and `interface-routes`
  do not exist here.
- `show route table <table>` prints the same columns as `show route`, not the
  Junos route format.
- Junos runs the routing protocols itself. Here FRR runs them, and the
  firewall generates the FRR configuration.
- `set routing-options wan-link` and `set routing-options policy-based-route`
  do not exist on Junos, which uses filter-based forwarding and APBR.
- A policy statement becomes an FRR route map. Only the `from` and `then`
  keywords listed above are accepted.
- `show bgp summary` lists the configuration, not the peer state.
- `set routing frr ...` has no Junos counterpart.

## Verification

The levels are defined in the [feature matrix](feature-matrix.md). Routing
instances, `next-table` routes and one policy-based route were run with
traffic in the lab on commit `0547825`; see
[Lab run](#lab-run-of-routing-instances-and-policy-based-routing). BGP and
OSPF adjacencies, the installation of learned routes in VPP and WAN failover
with traffic are `NOT_RUN`.

| Check | Level | Covers |
| --- | --- | --- |
| `TestSharedRoutingSyntaxParseRenderAndRoundTrip`, `TestSharedRoutingValidationFailures`, `TestRoutingConfigFRRBGPOSPFBFD` (`internal/config`) | L1 | Parsing, validation, `delete` and rendering of the routing hierarchy and the short forms |
| `TestWANLinkAndPolicyBasedRouteConfigRoundTrip`, `TestWANLinkNormalizeAutoTableAndDelete`, `TestWANLinkAndPolicyBasedRouteValidation` (`internal/config`) | L1 | WAN links and policy-based routes: defaults, table allocation, validation |
| The `TestCheckCommandFile...` and `TestCheckOutputFile...` tests (`internal/config`) | L1 | Ownership, mode and location rules for `reload-command` and `config-file` |
| `TestRoutingInstanceStaticRoutesRenderAndRoundTrip`, `TestRoutingInstanceStaticRouteDelete`, `TestRoutingInstanceStaticRouteValidation`, `TestRoutingTableNamesAndNextHopResolution`, `TestInterfaceAddressesOverlapOnlyAcrossRoutingTables` (`internal/config`) | L1 | Static routes of an instance and `next-table`: input from the top level and after `edit`, `delete`, rendering, validation, table names, next-hop lookup per instance, overlapping addresses |
| `TestRoutingSyntaxXMLRoundTrip`, `TestWANConfigXMLRoundTrip` (`internal/netconf`) | L1 | NETCONF XML round trip, with instance routes and `next-table` |
| `TestRenderFRRConfigBGPOSPFBFD`, `TestRenderFRRConfigSharedRoutingSyntax`, `TestParseFRRRoutesAndRouteTable` (`internal/routing`) | L1 | The generated FRR configuration, parsing of the FRR route JSON, learned, changed and withdrawn routes |
| `TestWANMonitorHealthFallbackRecoveryAndRoutes`, `TestWANMonitorDisabledAndNoProbeLinks` (`internal/routing`) | L2 | Thresholds, fallback, recovery and default routes with a stand-in prober |
| `TestRoutingApplyFRRConfigAndSyncRoutes`, `TestFRRCapabilities`, `TestFRRReloadCommandMustNotBeReplaceableByOthers`, `TestFRRConfigIsWrittenThroughAPrivateTemporaryFile` (`internal/dataplane`) | L2 | Writing the FRR file, skipping the reload for an unchanged file, the capability row; FRR is a recorded command runner |
| `TestSyncRoutesNextHopECMPAndVRFTable`, `TestSyncRoutesNextHopWithoutInterface`, `TestSyncRoutesPerTableAndNextTable`, `TestSyncRoutesReportsRouteRefusedForMissingTable`, `TestSyncRoutesLimitsReportedRefusals`, `TestSyncRoutesReinstallsPathWithdrawnEarlier`, `TestVPPRejection` (`internal/dataplane`) | L2 | The `ip route` commands per table, `next-hop-table`, `next-table` and the handling of refusals, against recorded VPP replies |
| `TestWANLinkTablesAreCreated`, `TestVRFTablesAreRestoredAfterVPPRestart` (`internal/dataplane`) | L2 | Creation of the WAN link tables, and tables and routes after a VPP restart, against a recorded command runner |
| `TestRenderVPPConfigWANPolicyRoutes`, `TestSyncPolicyRoutesReloadsAppliedConfig` (`internal/dataplane`) | L2 | The `PBR` lines written for the plugin and the reload after a link change |
| `TestRoutingRouteLearningWithdrawalAndZonePolicy`, `TestSharedRoutingStaticSyncShowRouteAndBGPSummary`, `TestRouteSyncRefusalStaysVisibleUntilRoutesInstall`, `TestWANFailoverPolicyRoutesDefaultRoutesAndMetrics` (`internal/daemon`) | L2 | The poll loop, zone lookup, `show` output, error reporting and metrics with a stand-in data plane |
| `TestRoutingInstanceStaticRoutesAreSyncedPerTable`, `TestRoutingInstanceRouteCandidateCommitAndRollback`, `TestDynamicRouteFollowsItsInterfaceInstance`, `TestWANLinkDefaultsCommitFromTheCLI` (`internal/daemon`) | L2 | Routes per table in the poll loop and in `show route`, candidate, commit and rollback of instance routes, the table of a learned route, a WAN link committed with default values; stand-in data plane |
| `VPP_TEST_MANAGEMENT=1 VPP_TEST_FRR=1` with `scripts/vpp-api-traffic.sh` | L3 | Starts `zebra` and `staticd`, commits one static route and checks that the daemon writes the FRR file, reloads FRR and detects and repairs drift. No BGP or OSPF session. Not part of the release gate. `NOT_RUN`: no recorded run |

### Lab run of routing instances and policy-based routing

Commit `0547825`, run on 2026-12-31, levels L3 and L4. The run is not part
of the release gate, and the probe script is not in the repository.

| Item | Value |
| --- | --- |
| Firewall | One VM, Debian 13 (trixie), kernel 6.12.121+deb13-amd64, VPP v26.10.0-58~g939f95e2d with the main thread only |
| Package | Built on the firewall from `git archive 0547825` with `scripts/build-deb.sh 0.50.0`. The plugin binary was built from `1b8b157`; the plugin source has not changed since |
| Interfaces | AF_PACKET host interfaces `host-ens19` (zone `trust`) and `host-ens20` (zone `untrust`), each with the VLAN units 100 and 200, and `host-ens20.300` |
| Instances | `blue` (table 100) with the units 100, `red` (table 200) with the units 200. Both use 10.0.0.0/24 and 2001:db8:10::/64 on the `trust` side and 10.0.1.0/24 and 2001:db8:11::/64 on the `untrust` side |
| WAN links | `wan1` on `host-ens20` (table 1001, priority 10) and `wan2` on `host-ens20.300` (table 1002, priority 20), both without a probe |
| Hosts | One VM on each side, with one network namespace per VLAN |
| Probe | Sends UDP datagrams or opens TCP connections from one namespace, counts the packets that arrive on the interface of each receiving namespace and the answers that return, and reads the interface and error counters of VPP before and after |

| Step | Configuration | Expected | Measured |
| --- | --- | --- | --- |
| 1 | The two instances without static routes | An instance forwards between its own interfaces only | 8 checks PASS, IPv4 and IPv6 in both instances. UDP: 50 sent, 50 received by the host of the same instance, 0 by the host of the other instance, 50 answered. TCP: 10 of 10 connections |
| 1 | The same | No delivery without a route | 3 checks PASS. 10 datagrams from `blue` to 172.16.1.10 and 10 to 2001:db8:c::10: 0 received, 10 drops counted on the incoming interface. 10 datagrams from the main table to 10.0.1.10: 0 received in `blue` and in `red` |
| 2 | In `blue`: `static route 172.16.1.0/24 next-hop 10.0.1.10` and `static route 2001:db8:c::/64 next-hop 2001:db8:11::10` | The routes exist in `blue` only | 4 checks PASS. From `blue`: 50 sent, 50 received, 50 answered. From `red`: 10 sent, 0 received |
| 3 | In the main table: `static route 10.0.1.0/24 next-table blue.inet.0` and `static route 2001:db8:11::/64 next-table blue.inet6.0` | The packets reach `blue`; no answer returns without a route back | 2 checks PASS. 10 sent, 10 received by the host in `blue`, 0 by the host in `red`, 0 answered |
| 4 | In `blue`, entered after `edit routing-instances blue`: `static route 10.10.1.0/24 next-table inet.0` and `static route 2001:db8:1::/64 next-table inet6.0` | Traffic between the main table and `blue` in both directions | 4 checks PASS, IPv4 and IPv6. UDP: 50 sent, 50 answered. TCP: 10 of 10 connections. The 12 checks of steps 1 and 2 passed again |
| 4 | `policy-based-route lab from-zone trust source-address 10.10.1.0/24 destination-address 198.51.100.0/24 protocol udp destination-port 5001 then wan-link wan2` | UDP port 5001 leaves through `wan2`; other traffic follows the main default route through `wan1` | 2 checks PASS. 20 datagrams to port 5001: 20 received behind `wan2`, 0 behind `wan1`, 20 answered. 10 TCP SYN packets to port 443: 0 behind `wan2`, 10 behind `wan1` |
| 5 | `set routing-instances red table 300`, commit | The interfaces move to the new table with their addresses | 8 checks of step 1 PASS. `vppctl show ip table` lists 0, 100, 300, 1001 and 1002, and after the change back to 200 it lists 0, 100, 200, 1001 and 1002 |
| 6 | A candidate that puts the interfaces of `red` into `blue` | `commit check` refuses it | `interface "host-ens19.200": address 10.0.0.1/24 overlaps 10.0.0.1/24 of interface "host-ens19.100" in the same routing table`. `rollback 0` discarded the candidate |
| 7 | `delete routing-instances red`, commit; then `rollback 1`, commit | The table is deleted and the interfaces return to the main table; the rollback restores the instance | After the commit, `vppctl show ip table` and `show ip6 table` list no table 200 and the units 200 show no table ID. After the rollback: 8 checks of step 1 PASS |
| 8 | `systemctl restart vpp` | The daemon restores tables, interface bindings and routes | After 25 seconds the tables 100, 200, 1001 and 1002 exist for IPv4 and IPv6 and the units are bound. The 18 checks of step 4 PASS. `show system status` reports `Forwarding stopped (fail-closed): false` and nine routes |

Total: 69 checks PASS, 0 FAIL.

`NOT_RUN` for routing instances and policy-based routing:

- VPP with worker threads, and physical NICs.
- Debian 12.
- Tunnel interfaces (IPIP, IPsec, WireGuard) in an instance.
- NAT for traffic of an instance.
- Routes learned from FRR in an instance (L2 only).
- HA pairs with instances or WAN link tables.
- WAN failover with traffic, session pinning after a failover, IPv6
  policy-based routes, and the drop for a table that is missing in VPP.
- A unit deleted from the configuration while it is in an instance (L2
  only).
