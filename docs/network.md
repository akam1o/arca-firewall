# Interfaces, VLANs, bonds, VRFs and transparent bridging

English | [日本語](network.ja.md)

This guide describes how data interfaces are created in VPP and how they are
used: host interfaces, VLAN subinterfaces, bonds, IPIP tunnels, VRFs and
transparent bridge domains. The support status of each feature is defined in
the [feature matrix](feature-matrix.md):

| Feature | Status |
| --- | --- |
| Host interfaces from `/etc/arca-firewall/vpp-ifaces.conf` | Stable |
| Transparent bridge filtering, untagged, IPv4 and IPv6 | Stable |
| Interfaces, VLAN subinterfaces and IPIP tunnels managed from the CLI | Experimental |
| Bond interfaces | Experimental |
| VRFs (routing instances) | Experimental |

VLAN-tagged bridge domains are not part of the release gate.

## Where interfaces come from

A VPP interface can be created in two places.

| Source | Created by | Use it for |
| --- | --- | --- |
| `/etc/arca-firewall/vpp-ifaces.conf` | `arca-firewall-vpp-ifaces.service`, each time VPP starts | The data NICs of an installed system, MAC addresses, receive queues, HA pairs |
| `set interfaces ...` | `arca-firewalld`, at each commit and after a VPP restart | MTU, addresses, VLAN units, bonds and tunnels managed from the CLI |

Both create AF_PACKET host interfaces. The daemon also configures an interface
that already exists in VPP, so an interface from `vpp-ifaces.conf` can carry
units, addresses and an MTU from the CLI. Do not configure the same address in
both places.

New host interfaces use AF_PACKET v2 and send through the Linux queueing
discipline of the NIC (`qdisc-bypass-disable`). To let VPP choose its own
AF_PACKET version, put
`ARCA_VPP_AF_PACKET=default` in `/etc/arca-firewall/vpp.env` and restart VPP.
The setting applies to the helper service, to the daemon and to HA promotion;
use the same value on both nodes of an HA pair. A commit does not recreate an
existing host interface. See [performance](performance.md) for the
measurements behind this default.

## Host interfaces from `vpp-ifaces.conf`

[Map the data interfaces](install.md#map-the-data-interfaces) describes the
file. Each line maps one Linux NIC to one VPP interface:

```
# <linux-if> <vpp-if> [mac <mac>] [virtual-mac <mac>] [rx-queues <n>] [vlan <id>] [bond <bond-if>] <address/prefix>...
ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
ens21 host-ens21 vlan 100 10.10.100.1/24
ens22 host-ens22 bond bond0
ens23 host-ens23 bond bond0
bond bond0 mode active 10.10.1.1/24
```

- `vlan <id>` creates the subinterface `<vpp-if>.<id>` and puts the addresses
  of the line on it.
- `bond <bond-if>` makes the interface a member of a bond. The bond needs its
  own line, `bond <bond-if> [mode active|passive] [mac <mac>]
  [virtual-mac <mac>] <address/prefix>...`.
- A bond in this file is always an LACP bond. `mode` accepts `active` and
  `passive` only; any other value is refused. Configure a static bond through
  the CLI (see [Aggregated links](#aggregated-links-ae)).
- The number that ends the bond name is the VPP bond ID. Two bonds need names
  that end in different numbers.
- The helper checks the whole file before it changes VPP. When a line is
  invalid, it applies nothing and the unit fails. When VPP rejects a command,
  the helper reports it, applies the remaining lines and then fails.
- On a node with `ARCA_HA_ENABLED=1`, the helper creates the interfaces down
  and assigns no addresses. The HA manager sets them up and assigns the
  addresses when the node becomes active, and sets them down when it is
  demoted. See [high availability](ha.md).

## Interfaces from the CLI

### Units, addresses and VLANs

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

| Statement | Range | Meaning |
| --- | --- | --- |
| `host-interface <linux-if>` | | Linux interface behind this VPP interface |
| `mtu <bytes>` | 68-65535 | VPP packet MTU of the interface and of its units |
| `description <text>` | one line | Stored and shown in the configuration only |
| `unit <n>` | 0-65535 | Logical unit. Unit 0 is the interface itself; unit `<n>` is the VPP subinterface `<interface>.<n>` |
| `unit <n> vlan-id <id>` | 1-4094 | 802.1Q tag of the unit. Not allowed on unit 0 |
| `unit <n> family inet address <cidr>` | | IPv4 address of the unit |
| `unit <n> family inet6 address <cidr>` | | IPv6 address of the unit |
| `unit <n> zone <zone>` | | Security zone of the unit |
| `unit <n> vrf <name>` | | VRF of the unit |

- Without `host-interface`, the name `host-<x>` maps to the Linux interface
  `<x>`, and any other name without `/` maps to the Linux interface of the same
  name. A name that contains `/` needs `host-interface`, or the interface has
  to exist in VPP already.
- The start of the name selects the kind of interface: `ae` and `bond` create
  a bond, `st` creates a tunnel, and every other name is a host interface.
- Give every unit greater than 0 a `vlan-id`. When the VLAN ID differs from the
  unit number, the daemon runs `create sub-interfaces <parent> <unit> dot1q
  <vlan-id> exact-match`. Without `vlan-id` the unit is still accepted, and
  VPP uses the unit number as the VLAN ID.
- The zone can also be assigned with `set security zones security-zone <zone>
  interfaces <interface>`, where the interface of unit `<n>` is
  `<interface>.<n>` and unit 0 is `<interface>`.
- `commit check` rejects an address that does not match its family, an invalid
  CIDR, a `vlan-id` on unit 0 and a reference to an undefined zone or VRF. It
  also rejects two interfaces whose addresses overlap in the same routing
  table.

`delete interfaces <interface>` removes the whole interface from the
configuration. `delete` also accepts each statement, for example `delete
interfaces ge-0/0/0 mtu`, `delete interfaces ge-0/0/0 unit 7` and `delete
interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24`.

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

- `ether-options 802.3ad <ae>` makes an interface a member of the bond. A
  member cannot have units and cannot belong to two bonds.
- `aggregated-ether-options lacp <mode>` selects the bond mode. The default is
  `active`.

| Mode | VPP bond | Behaviour |
| --- | --- | --- |
| `active` | `create bond mode lacp` | Members start LACP negotiation |
| `passive` | `create bond mode lacp`, members added with `passive` | Members answer LACPDUs but do not start negotiation |
| `on` | `create bond mode xor` | Static bond. No LACPDUs are sent, so the peer has to be configured without LACP as well |

- VPP fixes the bond mode when the bond is created. Changing between `on` and
  an LACP mode deletes and recreates the bond. Changing between `active` and
  `passive` detaches the members and attaches them again. Both interrupt the
  traffic of the bond.
- The number that ends the bond name is the VPP bond ID. Give each bond a
  different number.

### Tunnels (`st`)

```
set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2
set interfaces st0 mtu 1400
set interfaces st0 unit 0 family inet address 10.20.0.1/30
set interfaces st0 unit 0 zone untrust
```

- A tunnel interface is named `st<n>`. `source` and `destination` are IP
  addresses of the same family and have to differ.
- The only protocol is IPIP (`protocol ipip`, the default). The daemon runs
  `create ipip tunnel src <source> dst <destination>` and renames the result to
  the configured name.
- The IPIP tunnel carries no encryption. [IPsec](ipsec.md) describes how a VPN
  is bound to an `st` interface.

### Short forms

These older forms are still accepted and produce the same interfaces.

| Short form | Meaning |
| --- | --- |
| `set interfaces <parent> vlan <id> [unit <name>] [zone <zone>]` | VLAN subinterface. The default name is `<parent>.<id>` |
| `set interfaces <bond> lacp mode <active\|passive\|on> members <iface>... [zone <zone>] [vrf <name>]` | Bond with its members |
| `set interfaces <iface> zone <zone>` | Zone of an interface |
| `set interfaces <iface> vrf <name>` | VRF of an interface |

- A VLAN or a bond defined in a short form has to be assigned to a zone, and
  the bond needs at least one member. The same VLAN ID cannot be used twice on
  one parent.
- `show configuration | display set` prints a VLAN or a bond in the form in
  which it was entered.
- Keep the default name of a VLAN subinterface, or use `unit <parent>.<n>`.
  VPP names the subinterface `<parent>.<n>` and the daemon does not rename it,
  so any other unit name fails when the daemon configures it.
- `delete interfaces <parent> vlan <id>` removes the VLAN and its zone and VRF
  assignment. `delete interfaces <bond> members <iface>` removes a member.

### How the daemon programs VPP

At each commit and at startup the daemon reconciles the interfaces before it
loads the policy into the plugin:

1. It creates the IPv4 and IPv6 routing table of every VRF and of every WAN
   link (`ip table add <id>`, `ip6 table add <id>`).
2. It creates the missing host interfaces (`create host-interface v2 name
   <linux-if> qdisc-bypass-disable`), bonds (`create bond mode lacp|xor id <id>`) and tunnels, and
   renames each to its configured name.
3. It adds the bond members, sets the MTU, binds the interface to the table
   of its VRF, adds the addresses and sets each interface up.
4. It creates the missing subinterfaces, binds each to the table of its VRF
   and sets their MTU, addresses and state.
5. It puts the members of each bridge domain into the domain with `set
   interface l2 bridge <iface> <domain-id>`, and returns a removed member to
   routed mode with `set interface l3 <iface>`.
6. It binds the WireGuard and IPsec interfaces of a VRF after it has created
   them.
7. It deletes the routing tables that the configuration no longer uses.
8. It loads the plugin configuration, which binds each interface to its zone
   and VRF ID.

If VPP refuses a command, the commit fails and the daemon applies the previous
configuration again.

Every five seconds the daemon checks that the interfaces it manages, the
routing tables and the plugin configuration still exist in VPP. When something
is missing, as after a VPP restart, it repeats the steps above and installs
every route again.

Apart from the routing tables and the VRF of an interface, the daemon only
adds to VPP. See [Limitations](#limitations) for what stays in VPP when a
statement is deleted.

## VRFs

A VRF is a routing instance with a table ID. The daemon creates an IPv4 and an
IPv6 routing table with that ID in VPP and binds the interfaces of the VRF to
it. A packet that arrives on an interface of the VRF is routed with the routes
of that table only. The interface also carries the ID into the session table
of the plugin.

```
set routing-instances blue instance-type vrf
set routing-instances blue table 10
set routing-instances blue interface host-eth1.100
set routing-instances red instance-type vrf
set routing-instances red table 20
set routing-instances red interface host-eth2.100
```

The short forms `set vrf <name> table <id>` and `set interfaces <iface> vrf
<name>` define the same VRF. [Routing](routing.md#routing-instances) describes
the static routes of an instance, routes between tables and the remaining
statements of `routing-instances`.

- The table ID is 1-65535 and unique. Without `table`, a routing instance
  takes the lowest free ID.
- An interface in a VRF has to be assigned to a zone.
- `delete vrf <name>` is refused while an interface uses the VRF.
- Two VRFs can use the same addresses and prefixes. `commit check` refuses
  two interfaces whose addresses overlap in the same table.
- The plugin puts the VRF ID of the receiving interface into the session key
  and stores the VRF IDs of both directions in the session. The same 5-tuple
  in two VRFs creates two sessions. Source NAT ports are allocated per source
  VRF.
- HA session synchronisation carries the VRF IDs.

How an interface gets into the table of its VRF:

- The daemon runs `set interface ip table <iface> <id>` and `set interface
  ip6 table <iface> <id>` before it adds the addresses. VPP puts the
  connected route of an address into the table the interface is in at that
  moment.
- VPP refuses to move an interface that has addresses. For such an interface
  the daemon removes the addresses of the address family, moves the interface
  and sets the same addresses again. The interface is without these addresses
  between the first and the last command.
- The daemon moves an interface in the same way when the interface leaves a
  VRF and returns to the main table, when the table ID of its VRF changes,
  and when `vpp-ifaces.conf` has created the interface with an address.
- If VPP refuses the move, the daemon sets the addresses again in the old
  table and the commit fails.
- When a VRF or a WAN link is removed from the configuration, the daemon
  removes the routes it installed in the table and deletes the table.
- A unit that is deleted from the configuration while it is in a VRF stays in
  VPP, in the table of that VRF.
- While neither the configuration nor the previous configuration puts an
  interface into a VRF, the daemon sends none of these commands.

## Transparent bridge firewall

A bridge domain forwards frames between its member interfaces at Layer 2. The
plugin applies the zone policy to the IPv4 and IPv6 packets that cross from
one member to another. Hosts keep their addresses, subnets and gateways.

```
set security zones security-zone trust
set security zones security-zone untrust
set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443
set security policies from-zone trust to-zone untrust policy allow-web then permit

set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 zone untrust
set bridge-domain trunk domain-id 100 interface host-eth1 host-eth2
```

| Statement | Range | Meaning |
| --- | --- | --- |
| `set bridge-domain <name> domain-id <id>` | 1-16777215 | VPP bridge domain ID. Unique |
| `set bridge-domain <name> interface <iface>...` | | Member interfaces |
| `delete bridge-domain <name> interface <iface>` | | Remove one member |
| `delete bridge-domain <name>` | | Remove the domain |

- A member has to be assigned to a zone and can belong to one bridge domain
  only.
- A member is in Layer 2 mode in VPP. It does not route, so do not rely on an
  address configured on it.
- The zone of the member that receives the packet is the `from-zone`, and the
  zone of the member that sends it is the `to-zone`. The plugin uses the same
  first-match policies, screens, zone limits, block lists, inline inspection
  and session table as for routed traffic.
- A packet between members without a zone, or without a matching policy, is
  dropped.
- ARP and other non-IP frames pass without a policy check.
- ICMPv6 neighbor discovery (types 133-136) and ICMPv6 errors (types 1-4)
  pass without a policy check. All other IPv6 traffic and all IPv4 traffic,
  including ICMP, follow the policy.
- Bridged traffic is not translated by NAT and is not classified by QoS. The
  QoS class counters stay at zero for bridged packets.
- The byte counter of a bridged session includes the Ethernet header.

### VLAN isolation

Give each VLAN its own subinterfaces and its own bridge domain. The parent
interface does not join a bridge domain.

```
set interfaces host-eth1 unit 100 vlan-id 100 zone trust
set interfaces host-eth2 unit 100 vlan-id 100 zone untrust
set interfaces host-eth1 unit 200 vlan-id 200 zone trust
set interfaces host-eth2 unit 200 vlan-id 200 zone untrust
set bridge-domain vlan100 domain-id 100 interface host-eth1.100 host-eth2.100
set bridge-domain vlan200 domain-id 200 interface host-eth1.200 host-eth2.200
```

The plugin skips up to the IP header through the 802.1Q tags of the frame, and
the daemon configures no tag rewrite, so a frame leaves with the tag it
arrived with.

## Show commands

| Command | Shows |
| --- | --- |
| `show interfaces`, `show interfaces terse` | All configured interfaces and units |
| `show interfaces <name>` | One interface or unit |
| `show configuration \| display set` | The configuration as `set` commands |
| `show security zones` | Zones and their interfaces |

```
arca-fw> show interfaces terse
Interface            Admin Link  MTU    Zone       Address            Description
ge-0/0/0             up    up    9000   trust      192.0.2.1/24,2001:db8:1::1/64 
ge-0/0/0.7           up    up    9000   untrust    198.51.100.1/24    vlan 20
```

- The table is built from the configuration. `Admin` and `Link` always show
  `up`; they are not read from VPP. Use `vppctl show interface` and `vppctl
  show interface address` for the state in VPP.
- The `Description` column shows the VLAN ID, the bond members or the tunnel
  endpoints. It does not show the configured `description`.
- `vppctl show bond` and `vppctl show bridge-domain <id> detail` show the bond
  and bridge state in VPP.

## Limitations

- The daemon only adds to VPP. Deleting an interface, a unit, an address, a
  VLAN, a bond member, a tunnel or an `mtu` statement changes the
  configuration, but the object stays in VPP until VPP restarts. Changing the
  `source` or `destination` of an existing tunnel is not applied until then
  either. Only bond mode changes, bridge domain membership, the VRF of an
  interface and the routing tables of VRFs and WAN links are applied in place.
  An address that stays in VPP this way is still an address of the interface
  for [`source-nat interface`](nat.md#source-nat-to-the-interface-address).
- The daemon sets every interface it manages up at each commit, including
  zone-assigned interfaces whose names start with `host-`, `ae` or `st`. It
  does not check the HA role. On an HA pair this also happens on the standby
  node when a configuration is synchronised; the HA manager sets the
  interfaces down only when it starts and when the node is demoted. The plugin
  lease still blocks forwarding on the standby.
- Host interfaces are AF_PACKET interfaces. DPDK and other VPP drivers are not
  configured by the daemon or by the helper.
- A VLAN unit carries one 802.1Q tag. 802.1ad and stacked tags are not
  configurable.
- A unit greater than 0 without `vlan-id` takes the unit number as its VLAN
  ID. `commit check` does not compare this implicit ID with the `vlan-id` of
  other units.
- Tunnels are IPIP only.
- A VRF has static routes only. FRR does not run per VRF; see
  [Routing instance limitations](routing.md#routing-instance-limitations).
- Tunnel, WireGuard and IPsec interfaces in a VRF have not been run on a real
  VPP.
- Policies for `to-zone local` are enforced by Linux nftables, not by the
  plugin, and do not use the VRF ID.
- Bridged traffic has no NAT and no QoS.
- Link failover of a bond is done by VPP. The daemon configures the mode and
  the members and does not monitor the member links.

### Differences from Junos SRX

- `zone` and `vrf` under `unit` are extensions. Junos assigns an interface to
  a zone under `security zones` and to an instance under `routing-instances`;
  both forms are accepted here.
- Unit 0 is addressed as `<interface>`, not `<interface>.0`.
- A unit with `vlan-id` needs no `vlan-tagging` statement on the interface.
- `aggregated-ether-options lacp on` creates a static bond. Junos has no `on`
  mode; it creates a static bond when `lacp` is absent.
- An `st` interface with `tunnel source ... destination ...` is an IPIP
  tunnel. In Junos `st0` is always a secure tunnel.
- `bridge-domain` is a top-level statement with `domain-id` and `interface`.
  Junos transparent mode uses `bridge-domains` with `vlan-id` and `family
  bridge` on the interfaces.
- `show interfaces terse` prints the configured MTU, zone and addresses, and
  does not report the link state.

## Verification

The levels are defined in the [feature matrix](feature-matrix.md). The gate
entries below were last run in the gate of release 1.0.0 (commit `d8abdc3`),
with the published packages ([state of the evidence](feature-matrix.md#state-of-the-evidence)). The VLAN lab has not been
repeated.

| Check | Level | Covers |
| --- | --- | --- |
| `TestIntegratedInterfaceConfigAndRoundTrip`, `TestIntegratedInterfaceValidationAndDelete`, `TestVLANLACPBondAndVRFConfig`, `TestBridgeDomainConfigRenderRoundTripAndJSON`, `TestBridgeDomainDeleteMemberAndValidation` (`internal/config`) | L1 | Parsing, validation, `delete` and rendering of interfaces, VLANs, bonds, VRFs and bridge domains |
| `TestInterfaceAddressesOverlapOnlyAcrossRoutingTables` (`internal/config`) | L1 | Overlapping addresses are refused in one routing table and accepted in different tables |
| `TestShowInterfacesTerse` (`internal/daemon`) | L1 | `show interfaces` output |
| `TestHostInterfacePacketVersion`, `TestReconcileInterfacesCommands`, `TestReconcileLegacyVLANSubinterface`, `TestRecoverInterfacesRestoresAfterVPPRestart`, the `TestBondMode...` tests, `TestRenderVPPConfigVLANBondVRF`, `TestTransparentBridgeVPPProvisioningAndRender`, `TestTransparentBridgeVLANIsolationAndDetach`, `TestTransparentBridgeConfigWrittenByRecover` (`internal/dataplane`) | L2 | The VPP commands the daemon generates, checked against a recorded command runner, not against VPP |
| `TestVRFInterfacesAreBoundBeforeTheirAddresses`, `TestVRFNotConfiguredAsksVPPNothing`, `TestVRFInterfaceMovesBetweenTables`, `TestVRFBindsInterfaceVPPStartedWithAnAddress`, `TestVRFDeletedUnitStaysInItsTable`, `TestVRFBindFailureRestoresAddresses`, `TestVRFLateInterfacesAreBound`, `TestVRFTablesAreRestoredAfterVPPRestart`, `TestInterfaceAddressesAreKeptOnTheNextCommit`, `TestAddressAlreadySet`, `TestParseInterfaceAddresses` (`internal/dataplane`) | L2 | Creation and deletion of the VRF tables, the order of binding and addresses, moves between tables, the restore after a refused move, interfaces created late, a VPP restart, and an address that VPP already has; recorded command runner |
| `TestParseIfacesConfVLANAndBond`, `TestPromoteCreatesBondsAsTheBootScriptDoes` (`internal/ha`) | L2 | `vpp-ifaces.conf` parsing and the commands of HA promotion |
| `scripts/test-vpp-ifaces.sh` | L2 | The helper service against a stand-in `vppctl` |
| Release gate entry `bridged` | L4 | UDP probes and TCP through an untagged bridge domain, IPv4 and IPv6, on Debian 12 and 13. Last run on `d8abdc3` |
| Release gate entry `freeze` | L4 | The installed helper service, including recovery after a VPP restart. Last run on `d8abdc3` |
| `VPP_TEST_VLAN=1` with `scripts/vpp-api-traffic.sh` (`TestVPPVLANLive`) | L4 | Two VLANs in two bridge domains. Not part of the release gate. Last recorded run at v0.49.2 |
| [Lab run of routing instances](routing.md#lab-run-of-routing-instances-and-policy-based-routing) | L3, L4 | Two VRFs with the same prefixes on routed VLAN units created from the CLI: isolation, a change of the table ID, deletion and rollback of a VRF, and a VPP restart, with IPv4 and IPv6 UDP and TCP. Not part of the release gate. Run on `6044592`, Debian 13, VPP without worker threads |

The v0.49.2 run of the VLAN lab used VLANs 100 and 200 with different zone
pairs and non-overlapping subnets on Debian 12 and 13. It checked IPv4 and
IPv6 UDP and TCP: delivery of a permitted first packet, no delivery of a
denied one, data in both directions, and FIN and RST. Overlapping addresses,
802.1ad and stacked tags were not tested.

Not verified at any level above L2: host interfaces, tunnels and bonds created
from the CLI on a real VPP, LACP negotiation and member failover, and a VRF on
an interface that `vpp-ifaces.conf` created with an address. Routed VLAN units
created from the CLI and VRFs have been run on a real VPP in the lab run of
routing instances only, with the `NOT_RUN` items listed there.
