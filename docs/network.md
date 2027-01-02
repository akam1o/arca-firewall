# Interface management, VLANs, LACP bonds, VRFs and transparent bridge firewall (v0.15, v0.27, v0.33)

English | [日本語](network.ja.md)

**v0.49.3 candidate:** New AF_PACKET ports created at startup, reconciliation or HA promotion use V2 when unset or when `ARCA_VPP_AF_PACKET=v2`. Set `ARCA_VPP_AF_PACKET=default` in `/etc/arca-firewall/vpp.env` to restore the VPP default (V3 on 26.10). Match settings on both HA nodes. Commit preserves existing ports. Restart VPP and related services during maintenance to recreate ports, allowing for traffic interruption. [Performance tests and limitations](vpp-binary-api.md)

v0.15 adds VLAN-aware interface zones, LACP/aggregate interfaces and VRF
isolation for overlapping address spaces. v0.27 integrates interface
management into the CLI and VPP data plane with arca-router-compatible
`interfaces … unit … family …` syntax, IPv4/IPv6 addresses, MTU, VLAN IDs,
aggregated links (`ae`), tunnels (`st`) and automatic restoration after a VPP
restart. v0.33 adds a transparent L2 bridge firewall that enforces zone
policies between bridge-domain member interfaces without changing host IP
addresses or gateways.

## Integrated interface management (v0.27)

Configure physical/host, aggregate and tunnel interfaces under the canonical
`interfaces` hierarchy using the same `unit` / `family` structure as
arca-router:

```
set interfaces ge-0/0/0 host-interface eth1
set interfaces ge-0/0/0 mtu 9000
set interfaces ge-0/0/0 description uplink to core
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24
set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64
set interfaces ge-0/0/0 unit 0 zone trust
set interfaces ge-0/0/0 unit 7 vlan-id 20
set interfaces ge-0/0/0 unit 7 family inet address 198.51.100.1/24
set interfaces ge-0/0/0 unit 7 zone untrust
```

- `unit <n>` is the logical unit number. Unit `0` is the base interface; units
  greater than `0` become VPP subinterfaces named `<interface>.<unit>`.
- `vlan-id <id>` (1..4094) creates a dot1q subinterface. When the unit number
  and VLAN ID differ, the daemon uses `create sub-interfaces <parent> <unit>
  dot1q <vlan-id> exact-match` so the logical unit remains independent of the
  tag, matching arca-router.
- `family inet address <cidr>` and `family inet6 address <cidr>` add IPv4 and
  IPv6 addresses to the unit. Family/address mismatches, invalid CIDRs,
  duplicate VLAN IDs on the same parent and undefined zone/VRF references are
  rejected by `commit check`.
- `mtu <68..65535>` sets the VPP packet MTU on the interface (and inherited by
  its subinterfaces). `description <text>` is stored and shown in configuration
  output.
- `zone <zone>` / `vrf <name>` can be placed under `unit <n>` or assigned with
  the existing `security zones security-zone <zone> interfaces <iface>` and
  `set interfaces <iface> vrf <name>` commands.
- `host-interface <linux-if>` maps a logical VPP interface name to a Linux
  interface. Without it, `host-<name>` maps to Linux `<name>` and names without
  `/` use themselves as the Linux interface name. Interfaces that already exist
  in VPP (for example created by `vpp-ifaces.conf` or an external tool) are
  still configured with MTU/addresses/state.

The legacy `set interfaces <parent> vlan <id> [unit <name>] [zone <zone>]`
syntax remains supported as a compatibility alias and maps to the same VLAN
subinterface model.

### Aggregated links (`ae`)

```
set interfaces ens19 ether-options 802.3ad ae0
set interfaces ens20 ether-options 802.3ad ae0
set interfaces ae0 aggregated-ether-options lacp active
set interfaces ae0 mtu 9216
set interfaces ae0 unit 7 vlan-id 20
set interfaces ae0 unit 7 family inet address 198.51.100.10/24
set interfaces ae0 unit 7 zone trust
```

- `ether-options 802.3ad <ae>` adds a physical member to an aggregate.
  Members must be physical interfaces without units and cannot belong to two
  aggregates.
- `aggregated-ether-options lacp active|passive|on` sets the LACP mode.
  `active` and `passive` create an LACP bond (`create bond mode lacp`);
  `passive` attaches each member with `bond add <bond> <member> passive`, so
  the member answers LACPDUs but does not start negotiation. `on` creates a
  static aggregate without LACP (`create bond mode xor`). VPP fixes the bond
  mode at creation: changing between `on` and an LACP mode deletes and
  recreates the bond, and changing between `active` and `passive` detaches and
  re-attaches the members. Both interrupt traffic on the aggregate.
- The existing `set interfaces bond0 lacp mode active members ens19 ens20`
  syntax remains available as a compatibility alias and still renders in its
  legacy form.

### Tunnels (`st`)

```
set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2
set interfaces st0 mtu 1400
set interfaces st0 unit 0 family inet address 10.20.0.1/30
set interfaces st0 unit 0 zone untrust
```

- Tunnel interfaces are named `st0`, `st1`, … and use IPIP (`protocol ipip`,
  the default). `source`/`destination` must be IP addresses of the same family
  and must differ.
- The daemon creates an IPIP tunnel with `create ipip tunnel src <source> dst
  <destination>` and renames it to the configured `st` interface name. Tunnel
  interfaces can be assigned zones/VRFs and unit addresses like other
  interfaces.

### VPP provisioning and restart recovery

On apply/startup, the daemon reconciles interfaces before loading the plugin
policy configuration:

1. create host interfaces (`create host-interface v2 name <linux-if>`), bonds
   (`create bond mode lacp|xor id <id>`) and tunnels (`create ipip tunnel ...`),
   renaming them to the configured logical names when needed;
2. attach bond members, set packet MTU, assign IPv4/IPv6 addresses and bring
   interfaces up;
3. create VLAN subinterfaces and configure their MTU/addresses/state;
4. attach bridge-domain members with `set interface l2 bridge <iface>
   <domain-id>` (and detach removed members with `set interface l3 <iface>`);
5. load the plugin configuration (`IFACE <name> <zone> [<vrf-table>]`, `BRIDGE`,
   rules, NAT and IPsec state).

After a VPP restart, the daemon periodically checks for missing managed
interfaces and missing plugin configuration. When a restart is detected it
recreates the interfaces and reloads the plugin configuration, restoring zone
and VRF assignments automatically. `show interfaces [terse|<name>]` displays
the configured interface names, MTU, zones, addresses and VLAN/aggregate/tunnel
metadata. `show configuration` and `show configuration | display set` include
the integrated interface settings and remain scoped under `edit interfaces …`.

## VLANs

A VLAN subinterface can be defined under the canonical `interfaces` hierarchy
and assigned to a zone. The default subinterface name is `<parent>.<vlan>`
unless `unit <name>` is specified.

```
set interfaces host-eth1 vlan 100 zone trust
set interfaces host-eth2 vlan 100 zone untrust
```

The VPP interface name `<parent>.<vlan>` is assigned to the zone through the
normal zone interface mapping and rendered as an `IFACE` directive to the
plugin. Packets arriving on the VLAN subinterface use that subinterface's zone;
the parent interface's own zone mapping is independent.

`delete interfaces <parent> vlan <id>` removes the VLAN subinterface and its
zone/VRF assignment.

## LACP bonds

```
set interfaces bond0 lacp mode active members ens19 ens20 zone trust
set interfaces bond0 vrf blue
```

- Modes: `active`, `passive` or `on` (default `active`). `active` and
  `passive` negotiate LACP (a passive bond only answers the peer's LACPDUs);
  `on` is a static aggregate that sends no LACPDUs, so the peer must also be
  configured without LACP.
- Members must be unique and cannot belong to multiple bonds.
- The bond interface is assigned to a zone (either in the `zone` keyword or
  with `set security zones security-zone <zone> interfaces bond0`).
- `delete interfaces bond0 members ens20` removes a member;
  `delete interfaces bond0` removes the bond definition.

Bond and VLAN interfaces must also be created in the VPP interface setup
configuration (`/etc/arca-firewall/vpp-ifaces.conf`) or by an external VPP
management tool. The setup script and HA interface controller support:

```
# <linux-if> <vpp-if> [mac <mac>] [rx-queues <n>] [vlan <id>] [bond <bond-if>] <addr/prefix>...
ens19 host-ens19 bond bond0
ens20 host-ens20 bond bond0
bond bond0 mode active 10.10.1.1/24
ens21 host-ens21 vlan 100 10.10.100.1/24
```

- `vlan <id>` creates the VPP subinterface `<vpp-if>.<id>` and assigns the
  line's addresses to it.
- `bond <bond-if>` adds the host interface to the bond; the `bond` line creates
  the bond (`create bond mode <mode>`) and assigns its addresses.
- In HA mode interfaces/bonds are created down and promoted/demoted by the HA
  manager; LACP traffic continues on the remaining member links when a member
  fails.

## VRFs

```
set vrf blue table 10
set vrf red table 20
set interfaces host-eth1.100 vrf blue
set interfaces host-eth2.100 vrf red
```

- VRF table IDs are 1..65535 and must be unique. Interface VRF assignments
  require the interface to be assigned to a zone.
- Interfaces in a VRF are rendered to the plugin as
  `IFACE <iface> <zone> <table>` (interfaces outside VRFs retain the 3-field
  format).
- The plugin includes the VRF table in the session hash key and stores separate
  forward/reverse VRF IDs per session. Identical 5-tuples in different VRFs
  therefore create independent sessions and replies match the correct VRF,
  even when addresses overlap. SNAT port allocation is also isolated per
  source VRF.
- HA session synchronization includes the VRF IDs; older session snapshots
  without them remain accepted with VRF 0.

**Limitation: a VRF does not isolate routing.** The VRF ID separates only the
firewall's session and SNAT state. The daemon does not create the VPP FIB
table (`ip table add <id>`, `ip6 table add <id>`) and does not bind the
interface to it (`set interface ip table <iface> <id>`), so every interface
stays in the default FIB and packets from a VRF interface are forwarded with
the main routing table. Overlapping prefixes in different VRFs cannot be
routed separately.

Routes whose next hop is on a VRF interface are sent to VPP as `ip route add
<prefix> table <id> via ...`. Unless the table was created outside the daemon,
VPP refuses them (`ip route: Nonexistent table id <id>`). A refused route is
not counted as installed: `show security routing` prints `Routing error: sync
route <prefix> table <id> via <next-hop> <iface>: ...`, the metric
`arca_firewall_routing_healthy` is 0, and the route is attempted again at the
next route change. The remaining routes are still installed.

## Transparent bridge firewall (v0.33)

A transparent firewall bridges interfaces in a VPP bridge domain while applying
zone-pair policies to the IPv4/IPv6 traffic crossing between bridge members.
Hosts keep their existing IP addresses, subnets and default gateways; the
firewall is inserted as a Layer 2 hop.

```
set security zones security-zone trust
set security zones security-zone untrust
set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443
set security policies from-zone trust to-zone untrust policy allow-web then permit

set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 zone untrust
set bridge-domain trunk domain-id 100 interface host-eth1 host-eth2
```

- `bridge-domain <name> domain-id <id> interface <iface>...` defines a bridge
  domain with a unique VPP domain ID (`1..16777215`). Members must already be
  assigned to zones; an interface may belong to only one bridge domain.
- The daemon provisions each domain with `set interface l2 bridge <iface>
  <domain-id>`. Removing a member or deleting the domain detaches the old
  member with `set interface l3 <iface>` on the next apply. After a VPP restart
  the interfaces, bridge membership and plugin configuration are restored.
- The plugin hooks `l2-output-ip4` and `l2-output-ip6` feature arcs on bridge
  members and evaluates the same first-match zone-pair policies, DoS/screen
  protections and stateful session table as routed transit traffic. The ingress
  bridge member's zone is `from-zone` and the egress member's zone is
  `to-zone`; unassigned zones are dropped by default.
- ARP and other non-IP L2 frames pass so hosts can resolve each other and their
  gateways. ICMPv6 ND (Router Solicitation/Advertisement and Neighbor
  Solicitation/Advertisement) and ICMPv6 errors (types 1-4) are allowed for
  IPv6 neighbor discovery and PMTUD; other IPv6 traffic follows policy.
- Transparent bridge traffic is not NATed; NAT rules apply to routed L3 transit
  traffic. A bridge member is placed in L2 mode in VPP, so configure it without
  relying on routed L3 forwarding on that interface.

**v0.49.2 (Experimental):** The [untagged bridge lab](vpp-binary-api.md) verified IPv4/IPv6 unicast UDP and TCP policy enforcement on Debian 12/13. Bridge sessions counted Ethernet headers. The routed QoS class counters stayed at zero for bridged packets; use session counters for this path.

### VLAN isolation

Put each VLAN in its own dot1q subinterfaces and its own bridge domain. The
VPP subinterface selects the bridge domain by VLAN ID, while the
parent interface never joins a bridge:

```
set interfaces host-eth1 unit 100 vlan-id 100 zone trust
set interfaces host-eth2 unit 100 vlan-id 100 zone untrust
set interfaces host-eth1 unit 200 vlan-id 200 zone trust
set interfaces host-eth2 unit 200 vlan-id 200 zone untrust
set bridge-domain vlan100 domain-id 100 interface host-eth1.100 host-eth2.100
set bridge-domain vlan200 domain-id 200 interface host-eth1.200 host-eth2.200
```

The [v0.49.2 lab](vpp-binary-api.md) verified IPv4/IPv6 UDP and TCP on VLANs 100 and 200 with distinct zone pairs and non-overlapping subnets. The TCP checks cover initial SYN delivery, policy denial, bidirectional data, FIN and RST. VPP reported no VLAN tag rewrite. Overlapping addresses, provider bridging (`dot1ad`) and stacked/QinQ tags were not tested.

## CLI examples

```
arca-fw# set vrf blue table 10
arca-fw# set vrf red table 20
arca-fw# set interfaces host-eth1 vlan 100 unit host-eth1.100 zone trust
arca-fw# set interfaces host-eth2 vlan 100 unit host-eth2.100 zone untrust
arca-fw# set interfaces host-eth1.100 vrf blue
arca-fw# set interfaces host-eth2.100 vrf red
arca-fw# set interfaces bond0 lacp mode active members ens19 ens20 zone trust
arca-fw# show configuration | display set
```

## Limitations

- Integrated interface management provisions VPP host interfaces, bonds,
  VLAN subinterfaces, IPIP tunnels, MTU and addresses from the firewall
  configuration. `/etc/arca-firewall/vpp-ifaces.conf`, its setup script and
  the HA interface controller remain supported for MAC addresses, RX queues,
  virtual MACs and HA promotion/demotion; do not configure conflicting
  addresses in both places.
- VLANs use a single 802.1q tag (`dot1q`) with exact-match; provider bridging
  (`dot1ad`) and stacked/QinQ tags are not exposed.
- Tunnel interfaces support IPIP only (`protocol ipip`); GRE, VXLAN and
  WireGuard are not part of v0.27.
- Interface state is brought up by the data plane in standalone mode; HA
  promotion/demotion still uses the interface controller / `vpp-ifaces.conf`
  state management.
- VRF isolation is applied to transit forwarding sessions in the VPP plugin;
  Linux management-plane (`to-zone local`) rules remain in the host nftables
  table.
- Transparent bridge filtering applies zone policy and sessions to IPv4/IPv6
  bridged traffic without NAT. ARP/non-IP frames and IPv6 ND/ICMPv6 errors pass
  to preserve neighbor discovery and PMTUD. VLAN isolation requires dot1q
  subinterfaces in separate bridge domains.
- LACP link failover behavior depends on the VPP bond implementation; this
  release configures bond membership/mode and verifies generated commands and
  zone/VRF mapping.
