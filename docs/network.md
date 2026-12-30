# VLANs, LACP bonds and VRFs (v0.15)

English | [日本語](network.ja.md)

v0.15 adds VLAN-aware interface zones, LACP/aggregate interfaces and VRF
isolation for overlapping address spaces.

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

- Modes: `active`, `passive` or `on` (default `active`).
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

- VLAN subinterfaces and bonds are provisioned through `vpp-ifaces.conf` (or
  external VPP configuration); the firewall daemon manages zone/VRF policy
  mapping, not VPP link creation.
- VLANs use a single tag (`dot1q`) by default in the setup script; provider
  bridging (`dot1ad`) and stacked tags are not exposed in `vpp-ifaces.conf`.
- VRF isolation is applied to transit forwarding sessions in the VPP plugin;
  Linux management-plane (`to-zone local`) rules remain in the host nftables
  table.
- LACP link failover behavior depends on the VPP bond implementation; this
  release configures bond membership/mode and verifies generated commands and
  zone/VRF mapping.
