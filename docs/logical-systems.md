# Logical systems

English | [日本語](logical-systems.ja.md)

A logical system is a virtual firewall inside one arca-firewall. It has
security zones, policies, an address book, applications, NAT rules, screens
and static routes of its own, in a routing table of its own. Its users see
and change that system only, and a security profile limits what it can use.
The syntax follows `logical-systems` of Junos SRX.

Logical systems are Experimental. They were added in release 1.2.0. In the
gate of that release the `logical-systems` lab entry passed on Debian 12 and
13, and parts of the verification are still open. What was run and what is
open is listed under
[Verification](#verification), and the support status is in the
[feature support matrix](feature-matrix.md).

## What belongs to a logical system

The configuration outside every logical system is the root system. It owns
the interfaces, the system settings and everything that is not listed here.

| Part | Logical system | Root system |
| --- | --- | --- |
| Interfaces | Uses the logical interfaces the root system gives it | Defines every interface, its VLAN and its addresses, and gives units to logical systems |
| Routing table | One table, with its own static routes | Picks the table ID; owns the routing protocols, VRFs and multi-WAN |
| Security zones, policies, address book, applications, NAT, screens | Its own, with names that are independent of every other system | Its own |
| Session limit, timeouts, IPsec, WireGuard, QoS, DHCP, Suricata, threat feeds, HA, management | Not available | All of it |
| Users and security profiles | Not available | Binds users to a logical system and limits its resources |

Two logical systems can use the same zone, policy, address and rule names and
the same IP addresses. A packet belongs to the system of the zone it arrives
in, and it is forwarded only to a zone of the same system.

## Creating a logical system

The root system defines the interfaces and gives units to the logical system.
Everything else of the logical system is configured under
`logical-systems <name>` with the statements of the root system.

```
set interfaces eth1 unit 11 vlan-id 11
set interfaces eth1 unit 11 family inet address 10.11.1.1/24
set interfaces eth2 unit 11 vlan-id 11
set interfaces eth2 unit 11 family inet address 10.11.2.1/24

set logical-systems LS1 interfaces eth1 unit 11
set logical-systems LS1 interfaces eth2 unit 11
set logical-systems LS1 security zones security-zone trust interfaces eth1.11
set logical-systems LS1 security zones security-zone untrust interfaces eth2.11
set logical-systems LS1 security policies from-zone trust to-zone untrust policy allow match source-address any
set logical-systems LS1 security policies from-zone trust to-zone untrust policy allow match destination-address any
set logical-systems LS1 security policies from-zone trust to-zone untrust policy allow match application any
set logical-systems LS1 security policies from-zone trust to-zone untrust policy allow then permit
set logical-systems LS1 routing-options static route 0.0.0.0/0 next-hop 10.11.2.254
```

`edit logical-systems LS1` enters the logical system, and the same commands
without the prefix give the same candidate configuration. `show`,
`show | display set`, `show configuration logical-systems LS1`, `load`,
`delete`, and `deactivate`, `insert` and `rename` of a policy take the same
hierarchy.

- The name is a letter followed by up to 15 letters, digits, `-` or `_`.
  `all`, `root`, `root-logical-system`, `default`, `local` and `any` are
  reserved. The firewall holds 32 logical systems.
- `set logical-systems <name> interfaces <interface> unit <unit>` gives one
  unit to the system; unit 0 is the interface itself. The interface leaves
  the routing table of the root system and joins that of the logical system.
  An interface in a zone or a VRF of the root system, or in another logical
  system, is refused, and so is the member of a bridge domain or a bond.
- A new logical system gets the lowest routing table ID that no VRF and no
  WAN link uses. The configuration shows it as
  `set logical-systems <name> table <id>`. It can be set to another ID from 1
  to 65535 and cannot be deleted.
- A zone of a logical system takes only interfaces of that system. Its
  policies, NAT rules and zones refer to the addresses, applications and
  screens of the same system; the objects of the root system and of other
  systems are not visible to it.
- `delete logical-systems <name>` removes the system with everything in it.
  Its sessions are closed. Its interfaces return to the routing table of the
  root system without a zone, so their traffic is dropped until the root
  system puts them in a zone.

A logical system has the following statements. Anything else is refused with
the reason.

| Statement | Notes |
| --- | --- |
| `interfaces <interface> unit <unit>` | Set by the root system only |
| `table <id>` | Set by the root system only |
| `security zones security-zone <name>` | `interfaces` and `screen`. No `host-inbound-traffic`: the root system controls traffic to the firewall itself |
| `security policies from-zone <zone> to-zone <zone> policy <name>` | `match` and `then` as in the root system. No zone `local`, no `inspect`, no `scheduler-name` |
| `security address-book global` | Addresses and address sets. No `dns-name` |
| `applications` | Applications and application sets. The predefined `arca-*` applications are available and their names cannot be reused |
| `security nat` | Source, destination and static rules and rule-sets, and pools. No rule to or from zone `local` |
| `security screen ids-option <name>` | As in the root system |
| `routing-options static route <prefix>` | `next-hop`. No `next-table` and no `bfd`. As in the root system, the daemon installs the route in VPP within about a second of the commit ([routing](routing.md#how-routes-reach-vpp)) |

## Users of a logical system

A login class binds its users to a logical system.

```
set system login class ls1-admin logical-system LS1
set system login user alice class ls1-admin
set system rbac user alice role admin
```

The user is the operating system account that runs `arcafwctl`: the daemon
reads it from the credentials of the CLI socket peer
([authentication](history-rbac.md)). The role of the user under `system rbac`
still decides whether the user may read, edit or commit when RBAC is
enabled. `system login`
carries no password, key or permission; those stay with the operating system
account and the role. A process that runs as root or as the account of the
daemon can name any user, so it is not held by the binding.

A user bound to a logical system works in the CLI as if the logical system
were the whole firewall:

```
alice> show configuration | display set
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone trust interfaces eth1.11
set security zones security-zone untrust interfaces eth2.11
set security policies from-zone trust to-zone untrust policy allow match application any
set security policies from-zone trust to-zone untrust policy allow then permit
alice> configure
alice# set applications application blocked protocol udp destination-port 41002
alice# set security policies from-zone trust to-zone untrust policy block match application blocked
alice# set security policies from-zone trust to-zone untrust policy block then deny
alice# insert security policies from-zone trust to-zone untrust policy block before policy allow
alice# commit
```

- The commands have no `logical-systems <name>` prefix, and names appear
  without the system. Error messages use the same names.
- `configure` always opens a private candidate
  ([private configuration mode](cli.md#private-and-exclusive-configuration-mode)).
  `commit` applies the changes of the logical system and nothing else; a
  commit that would change anything outside it is refused. `update` brings in
  what was committed since, `rollback` (or `rollback 0`) discards the changes
  of the session, and `commit check`, `commit and-quit` and `commit comment`
  are available.
- The user can set `security`, `applications` and `routing-options` of the
  system. Interfaces and the table are refused with
  `permission denied: the root system gives logical system "LS1" its interfaces`.
- The user can run `show version`, `show configuration [| display set]`,
  `show security policies`, `policy-match`, `match-policies`,
  `policy-diagnostics`, `zones`, `screen`, `nat`, `address-book`,
  `applications`, `flow session` and `show system security-profile`. Each
  shows the logical system only: its policies with their hit counts, its
  sessions, its NAT rules, and its own row of the security profile.
- Everything else is refused with `permission denied`, including
  `show interfaces`, `show route`, `show system status`, another logical
  system as an argument, `commit confirmed`, `rollback <n>`,
  `load override`, `configure exclusive` and
  `show configuration | display json`.
- REST, gNMI, NETCONF and the Web UI refuse a user bound to a logical system
  with `permission denied: user "alice" is bound to logical system "LS1", which is managed from the CLI`.
  gRPC `Execute` runs the show commands above and refuses editing, because it
  holds no session. An API token is not a login user and always acts on the
  root system.
- The audit log marks each command of such a user with
  `[logical-system <name>]`.

The commit of a logical system waits for the root system in these cases, and
says so:

| State | Message |
| --- | --- |
| A user of the root system holds the configuration lock | `configuration is locked by ...` |
| The shared candidate has uncommitted changes | `the shared candidate has uncommitted changes; ...` |
| A `commit confirmed` of the root system is pending | `a confirmed commit of the root system is pending; ...` |
| Another commit changed the same statements of the logical system | `the changes conflict with the configuration committed since: ...`; use `update` |

When the root system changes the class of a user or deletes the user, the
open private candidate of that user is discarded at the next command. A user
whose `system login user` statement is deleted is no longer bound and becomes
a user of the root system with the role that `system rbac` gives; remove the
role or the account as well when the user should lose access.

## Security profiles

A security profile limits the resources of the systems it is bound to. Each
system gets the limits for itself: two systems with the same profile do not
share them. A system has at most one profile.

```
set system security-profile small flow-session maximum 1000 reserved 200
set system security-profile small policy maximum 100
set system security-profile small zone maximum 8
set system security-profile small nat-source-rule maximum 20
set system security-profile small logical-system LS1
set system security-profile small logical-system LS2
set system security-profile core flow-session reserved 20000
set system security-profile core root-logical-system
```

| Resource | Counts | Checked |
| --- | --- | --- |
| `zone` | Security zones of the system | At commit |
| `policy` | Security policies of the system | At commit |
| `nat-source-rule`, `nat-destination-rule`, `nat-static-rule` | NAT rules of each kind | At commit |
| `flow-session` | Sessions of the system | By the data plane, for each new session |

- `maximum` is the most the system can have. A commit that would exceed the
  maximum of a configuration resource is refused, for example
  `logical system "LS1" has 2 nat-source-rule entries, more than the maximum 1 of security-profile "small"`.
  This also holds for the commit of a user of the logical system.
- `reserved` is the amount that the other systems cannot take. It must not
  exceed `maximum`. The commit is refused when what the systems use or
  reserve is more than the firewall holds: 64 zones, 4,096 policies, 256 NAT
  rules and the sessions of `security flow session-limit`.
- A system without a profile, or without a limit for a resource, is bounded
  only by the limits of the firewall.
- Other resources of Junos security profiles are not accepted.

### Session limits

A session belongs to the system of the policy that permitted it. The data
plane counts the sessions of each system and decides for every new session:

1. A packet of an established session is forwarded. Limits never close a
   session.
2. A packet that would leave through a zone of another system is dropped
   (`BETWEEN SYSTEMS`).
3. A packet that no policy permits is dropped as before and is not counted
   against a limit.
4. When the system is at its `maximum`, the packet is dropped (`MAXIMUM`).
5. When the session table is full, or the free sessions are all reserved for
   other systems, the packet is dropped (`FULL OR RESERVED`).

The sessions a system reserves and does not use stay free for it. Lowering a
maximum below the current use closes no session; new sessions are refused
until the use falls below it.

Every worker updates the same counters, and the check and the new session
are not one atomic step. When several workers create sessions of one system
at the same moment, the system can exceed its maximum by about the number of
workers. The lab run sends one flow at a time and the counts are exact there.

## HA

The root system configures HA ([HA](ha.md)). The sessions of a logical
system are synchronized to the standby firewall like every other session.

- The standby counts a synchronized session in the system that the policy
  which permitted it has in the configuration of the standby, and in the root
  system when the standby does not have that policy.
- The standby takes a synchronized session even when its system is at the
  `maximum`, so that a switchover closes no session that was established on
  the active firewall. After the switchover the system refuses new sessions
  until its usage is below the maximum.
- A session that is synchronized again counts once. A session that the
  synchronization removes is taken off the count of its system.
- The counts of packets dropped at the maximum, dropped because the table is
  full or reserved, and dropped between systems belong to each node and are
  not synchronized. After a switchover `show system security-profile` shows
  what the new active firewall dropped.

## Show commands

A user of the root system sees the root system by default. The following
commands take `logical-system <name>` or `logical-system all` as the last
argument: `show security policies`, `policy-match`, `match-policies`,
`policy-diagnostics`, `zones`, `screen`, `nat`, `address-book`,
`applications` and `flow session`. With `all`, the output of each system
follows a line `Logical system: <name>`; `all` cannot be combined with
`| display <format>`. Other show commands cover the firewall as a whole and
refuse the argument.

```
show security flow session summary logical-system LS1
show security policies logical-system all
show system security-profile logical-system all
show system security-profile flow-session logical-system LS1
show configuration logical-systems LS1
```

`show system security-profile [<resource>|all-resource] [logical-system <name>|all]`
lists what each system uses:

```
LOGICAL SYSTEM       SECURITY PROFILE  RESOURCE      USAGE  RESERVED  MAXIMUM
root-logical-system  -                 flow-session  2      0         -
LS1                  small             flow-session  4      0         4
LS2                  -                 flow-session  6      0         -

Packets dropped at the limits of flow-session:
LOGICAL SYSTEM       MAXIMUM  FULL OR RESERVED  BETWEEN SYSTEMS
root-logical-system  0        0                 5
LS1                  2        0                 2
LS2                  0        0                 2
```

The drops between systems are counted for the system the packet came from.
The fingerprint that `show security dataplane consistency` compares covers
the system of each zone and the session limits.

The metrics endpoint exports the same figures
([data-plane health](dataplane-health.md)):

```
arca_firewall_logical_system_sessions_active{logical_system="LS1"} 4
arca_firewall_logical_system_sessions_maximum{logical_system="LS1"} 4
arca_firewall_logical_system_sessions_reserved{logical_system="LS1"} 0
arca_firewall_logical_system_drops_total{logical_system="LS1",reason="maximum"} 2
arca_firewall_logical_system_drops_total{logical_system="LS1",reason="full_or_reserved"} 0
arca_firewall_logical_system_drops_total{logical_system="LS1",reason="isolation"} 2
```

The root system has the label `root`.

## Limitations

- Logical systems are not connected to each other. There is no logical
  tunnel interface: traffic between two systems, or between a logical system
  and the root system, has to leave the firewall and return through an
  external router.
- Traffic to the firewall itself (zone `local`, `host-inbound-traffic`,
  management access) is controlled by the root system only.
- `inspect` (Suricata), schedulers, DNS names in the address book,
  `next-table`, BFD, routing protocols, IPsec, WireGuard, QoS, DHCP, NAT64,
  NPTv6 and CGNAT are not available in a logical system. Bridge domains and
  bonds cannot have a member that belongs to a logical system.
- The names of a logical system are stored with the system in front. With
  it, a zone name can have 47 characters, the zone and policy names of one
  policy 127 and a NAT rule name 63. All systems together hold 64 zones,
  4,096 policies and 256 NAT rules.
- The session table, the session timeouts, `security flow` and the count of
  packets dropped by the default policy are those of the firewall. Only the
  sessions and the three drop counters above are kept for each system.
- A user of a logical system has the CLI only.
- An interface address that the root system removes stays in VPP until it is
  removed there ([limitation](network.md#limitations)); this is the same for
  the interfaces of a logical system.
- Release 1.1.0 and earlier do not know logical systems. They read such a
  configuration file without an error and treat every object as one of the
  root system, with no separation, no limits and no binding of users. Delete
  the logical systems, the login classes and the security profiles before a
  downgrade.
- On an HA pair the plugin and the HA manager were tested
  ([run on an HA pair](#run-on-an-ha-pair)). The daemon synchronizing a
  configuration with logical systems to its peer has not been run.

### Differences from Junos SRX

- The root system configures the interfaces, VLANs and addresses under
  `interfaces`, and `logical-systems <name> interfaces <interface> unit <unit>`
  only assigns the unit. Junos configures the unit and its addresses inside
  the logical system.
- A logical system has one routing table, with the ID shown as
  `logical-systems <name> table`. It has no `routing-instances` and no
  routing protocols.
- There is no interconnect logical system and no `lt-` interface.
- `system login class` has the `logical-system` statement only. Permissions
  come from `system rbac`, and a user has no `authentication` statement.
- `system security-profile` limits `zone`, `policy`, `flow-session`,
  `nat-source-rule`, `nat-destination-rule` and `nat-static-rule`. The other
  resources of Junos are refused.
- A user of a logical system always edits a private candidate, and cannot
  use `commit confirmed`, `rollback <n>`, `load override` or
  `configure exclusive`.
- `show ... logical-system root-logical-system` is not accepted; leave the
  argument out to see the root system.
- `set system se` is ambiguous between `services` and `security-profile`;
  earlier releases completed it to `services`.
- There are no tenant systems (`tenants`).

## Verification

| Check | Level | Covers |
| --- | --- | --- |
| `TestLogicalSystemSetFormatReadsBack`, `TestLogicalSystemHierarchyReadsBack`, `TestLogicalSystemNamesStayApart`, `TestRootCommandsLeaveLogicalSystemsAlone`, `TestLogicalSystemCommandsLeaveTheRestAlone`, `TestLogicalSystemRejections`, `TestLogicalSystemValidation`, `TestLogicalSystemLoginAndProfile`, `TestLogicalSystemNameFieldsAreSorted`, `TestLogicalSystemViewShowsOneSystem`, `TestReplaceLogicalSystemChangesOneSystem`, `TestReplaceLogicalSystemKeepsTheInterfacesOfOthers`, `TestLogicalSystemViewsMerge`, `TestLogicalSystemLocalText` (`internal/config`) | L1 | The statements in both display forms and their read-back, equal names in several systems, what is refused, the limits of a profile at commit, the view of one system and its merge into the whole configuration |
| `TestLogicalSystemCompletion` (`internal/cli`), `TestLogicalSystemXMLRoundTrip` (`internal/netconf`), the schema tests (`internal/schema`) | L1 | Completion inside and outside a logical system, the NETCONF XML of the root system, the shared schema |
| `TestRenderVPPConfigLogicalSystems`, `TestParseVPPShowRulesLogicalSystems`, `TestScopeKeepsOneSystem` (`internal/dataplane`) | L2 | The lines written for the plugin, its counters, and the sessions and rules of one system |
| `TestLogicalSystemUserSeesOneSystem`, `TestRootUserNamesTheSystemToShow`, `TestLogicalSystemUserEditsOneSystem`, `TestLogicalSystemCommitLeavesTheOtherSystems`, `TestLogicalSystemUserIsRefusedOutsideTheCLI`, `TestLogicalSystemBindingChange` (`internal/daemon`) | L2 | The commands of a bound user, the commit of one system, conflicts, locks, the refusal outside the CLI, and a changed binding, with a stand-in data plane |
| `scripts/logical-systems-live.py`, run by `scripts/vpp-api-traffic.sh` with `VPP_TEST_LSYS=1`; in the release gate as `logical-systems` from release 1.2.0 | L3, L4 | The plugin, the daemon and packets, in the [lab run](#lab-run) below |
| `scripts/logical-systems-pair.py` and `TestVPPLogicalSystemDeltaLive` (`internal/dataplane`), run by `scripts/vpp-api-traffic.sh` with `VPP_TEST_PAIR=1 VPP_TEST_LSYS_PAIR=1`; in the release gate as part of `logical-systems` from release 1.2.0 | L3, L4 | The plugins of two VPP instances, the HA managers and packets, in the [run on an HA pair](#run-on-an-ha-pair) below |

- The unit tests of the plugin-facing code use a stand-in data plane; the
  isolation, the limits and the counters are measured only in the lab run.
- Screens and applications of a logical system, and TCP through one, have no
  test with packets: the lab run sends UDP. ICMP, static and destination NAT
  in a logical system are not sent either (`NOT_RUN`).

### Lab run

Commit `546896a`, run on 2027-01-02, levels L3 and L4. The run is not a
run of the release gate: the plugin and the daemon were built in the lab, not
taken from a package.

| Item | Value |
| --- | --- |
| Firewall | One VM, Debian 13.8 (trixie), kernel 6.12.122+deb13-amd64, six vCPUs |
| VPP | v26.10.0-58~g939f95e2d. `scripts/vpp-api-traffic.sh` starts an instance of its own in separate namespaces. Run with the main thread only and with 1, 2 and 4 workers |
| Build | The plugin on the firewall with `scripts/build-plugin.sh` against the headers of VPP 26.10; `arca-firewalld` cross-compiled from the same tree with Go 1.26.0. `show version` reported `arca-firewalld version: dev` |
| Interfaces | AF_PACKET host interfaces `host-edge1` and `host-edge2`, each on a veth pair to a network namespace. The root system uses the untagged interfaces (192.0.1.0/24 to 192.0.2.0/24). `LS1` has the units of VLAN 11 and `LS2` those of VLAN 12, both with 10.11.1.1/24, 2001:db8:11:1::1/64 and 10.11.2.1/24, 2001:db8:11:2::1/64, and hosts with the same addresses behind each |
| Driver | `scripts/logical-systems-live.py`. Part A loads directives into the plugin, because the daemon never writes a rule between two systems. Part B sends commands over the CLI socket of the daemon as the root user and as `alice` (`LS1`) and `bob` (`LS2`) |
| Packets | Each check sends one UDP datagram per flow, without retransmission, one flow at a time. It counts the datagrams that arrive at the socket of the receiver, the frames on the receiver's interface, and the answers. On both links it reads the VLAN tag of every frame the firewall sent: each datagram has to leave once, in the VLAN of the receiver |

```bash
sudo env VPP_TEST_LSYS=1 VPP_TEST_WORKERS=2 \
  bash scripts/vpp-api-traffic.sh build/arca_fw_plugin.so build/arca-firewalld
```

The results were the same with 0, 1, 2 and 4 workers: 68 checks with packets
sent 168 datagrams, of which 111 were delivered and answered and 57 were
dropped. In every check the three counts and the VLAN agreed with the
expected value. The six numbers of a system are its sessions, maximum,
reservation, and the packets dropped at its maximum, at a full or reserved
table, and between systems.

| Step | Change | Expected | Measured |
| --- | --- | --- | --- |
| A1 | The plugin holds rules that permit from a zone of `LS1` to a zone of `LS2` and back | Dropped and counted; no session | IPv4: 8 sent, 0 received. IPv6: 4 sent, 0 received. Reverse: 4 sent, 0 received. Dropped between systems: `LS1` 12, `LS2` 4. Sessions: 0 |
| A2 | `LS1` has a maximum of 4 | Four sessions; the other flows are dropped and counted | 6 IPv4 flows: 4 received, the first four. 2 IPv6 flows: 0 received. Dropped at the maximum: 4. The same 6 flows again: 4 received, counter 6 |
| A3 | Update as a commit does: `LS2` leaves, `LS0` arrives, the maximum of `LS1` becomes 6 | `LS1` keeps its sessions and counters, and takes two more | After the update `LS1` had 4 sessions and the counter 6, and the 6 flows gave 4 received. With the maximum 6: 6 of 6 received. 2 IPv6 flows: 0 received. `LS1`: 6 sessions, counter 10 |
| A4 | A table of 10 sessions, 6 of them reserved for `LS0`; `LS1` holds 6 | `LS1` is refused what is reserved | 4 new flows: 0 received, 4 counted as full or reserved. With 2 reserved: 2 of 4 received, counter 6, `LS1` 8 sessions. The 6 established flows: 6 received |
| A5 | A reservation above the maximum; a 33rd system | Refused; the running configuration stays | `ERR line 10: logical system reserves more than its maximum` and `ERR line 40: too many logical systems`. Sessions and counters unchanged |
| B1 | The root user commits `LS1` and `LS2`, the users, and a profile with `flow-session maximum 4` for `LS1` | The data plane holds the maximum; the configuration loads back | The plugin reported the maximum 4 for `LS1`. `show configuration` and `show configuration \| display set` loaded with `load override`: `show \| compare` printed `No changes.` for both. Data plane in sync |
| B2 | Traffic in the three systems; `LS1` and `LS2` send the same 5-tuples | Each system forwards in its own VLAN; only `LS1` is limited | Root system: 2 of 2. `LS1`: IPv4 2 of 2, IPv6 2 of 2, 2 more flows 0 of 2 (maximum). `LS2`: IPv4 2 of 2, IPv6 2 of 2, 2 more 2 of 2. Sessions 2, 4 and 6. The same flows again: 12 of 12. `LS2` from `untrust` to `trust`, no policy: 0 of 2, 2 default drops |
| B2b | Routes added in VPP, outside the daemon, that lead from one system into another | Dropped and counted by the system the packet came from | Root system into `LS1`: IPv4 0 of 3, IPv6 0 of 2. `LS2` into the root system: 0 of 2. `LS1` into `LS2`: 0 of 2. Dropped between systems: root 5, `LS1` 2, `LS2` 2. `show system security-profile`, `show security flow session summary logical-system <name>` and the metrics showed the numbers of the plugin |
| B3a | `alice` looks at the firewall and tries to leave her system | She sees `LS1` without its name; the rest is refused | `show configuration` had no `logical-systems`, `LS2`, `host-name` or VLAN 12. Sessions shown: 4. 17 commands refused, among them `show interfaces`, `show route`, `logical-system LS2`, `set interfaces`, `set system`, `commit confirmed 1`, `rollback 1`, `load override` and a zone with an interface of `LS2`. Her `show configuration \| display set` loaded back: `No changes.` |
| B3b | `alice` commits an application, a deny policy for UDP port 41002, and `insert ... before policy allow` | The port is closed in `LS1` only; sessions stay | Sessions and counters of the three systems unchanged by the commit. `LS1` to the port: 0 of 3, policy hits 3. `LS2` to the same port: 2 of 2. The 12 established flows: 12 of 12. `bob` did not see the policy |
| B3c | `alice` and `bob` commit at the same time; two sessions of `alice` change one statement; the root user holds the lock, then leaves uncommitted changes | Both commits are in the configuration; the conflict and the root system make her wait | Both addresses committed. Second session: `the changes conflict with the configuration committed since:`, then `update` and `commit`. Under `configure exclusive` and under `configure`: `configuration is locked by cli-6`. After the root user left: `the shared candidate has uncommitted changes; ...`. After the root `rollback`: committed. The audit log had `[logical-system LS1]` and `[logical-system LS2]` |
| B4 | The root user raises the maximum of `LS1` to 8, then `commit confirmed 1` of a deny in `LS2` without confirming, then `rollback 1` of a maximum of 9 | Two more flows in `LS1`; `LS2` closed until the rollback; no other session is touched | `LS1`: 2 of 2 more, 6 sessions. While pending: `LS2` 0 of 2, its sessions 0, `bob`'s commit `a confirmed commit of the root system is pending; ...`, root system and `LS1` 8 of 8. Rolled back after 60 s: `LS2` 2 of 2, root system and `LS1` 8 of 8, `bob` committed. `rollback 1` changed the maximum only, back to 8 |
| B5 | `session-limit` at 4 above the 10 sessions in use; 6 reserved for `LS2`, which holds 2 | The 4 free sessions are of `LS2` only | `LS1`: 0 of 2. Root system: 0 of 1. `LS2`: 4 of 4, then 0 of 1 (full). Dropped at a full or reserved table: root 1, `LS1` 2, `LS2` 1. Without the reservation and the limit: `LS1` 1 of 1 |
| B6 | `alice` and `bob` commit the same source NAT rule, to the same address 10.11.2.77; `alice` adds a static route to 10.77.0.0/24, which both tenants have behind 10.11.2.2 | Each rule translates its own system; the route is of `LS1` only | `LS1`, rule of `alice`: 2 of 2 from 10.11.2.77, while `LS2` sent the same 5-tuples untranslated, 2 of 2 from 10.11.1.2. After the rule of `bob`: `LS2` 2 of 2 and `LS1` 2 of 2, both from 10.11.2.77. Flows established before the rules: 4 of 4 from 10.11.1.2. The route was in the table of `LS1` and not in that of `LS2`: `LS1` 1 of 1, `LS2` 0 of 1. A second rule: `logical system "LS1" has 2 nat-source-rule entries, more than the maximum 1 of security-profile "small"` |
| B7 | The root user deletes `LS2` and `bob` | The sessions of `LS2` close; the other systems keep theirs | `LS2` had 10 sessions; afterwards the plugin listed the root system with 2 and `LS1` with 12. Flows of `LS2`: 0 of 2, 2 default drops. Root system and `LS1`: 8 of 8 established, 1 of 1 new. `show security flow session logical-system LS2`: `logical system "LS2" is not defined`. Data plane in sync |

The checks of the gate entry passed on the log of the run with 2 workers
(`scripts/validation_profiles.py`): the 15 steps, the 68 flows with 168
datagrams sent, 111 delivered, 19 checks with none delivered, 8 datagrams
from 10.11.2.77 and 6 from 10.11.1.2, and the counters of the plugin at seven
points.

The other lab entries of the gate ran once on the same VM with the plugin of
this run, as `scripts/release-lab.sh` runs them but with binaries built in
the lab: `routed`, `bridged`, `writes`, `ips`, `dhcp`, `ipsec`, `alarms` and
`junos-cli` with 2 workers, and `ha` without workers. Every log passed the
checks of its gate entry (`scripts/validation_profiles.py`), and none had
`SKIP`, `FAIL` or `NOT RUN`. `routed` and `writes` request the Binary API of
the plugin over the API socket with the generated bindings and compare the
answers (L3). These are not gate results. `plugin-deb-install-api`, `freeze`
and `trex-128000` need the package or the generator VM and were not run
(`NOT_RUN`).

`NOT_RUN`:

- The release gate. At the time of this run the entry `logical-systems` had
  not run with a package built by CI, and not on Debian 12. The later run is
  under [Run in the gate of release 1.2.0](#run-in-the-gate-of-release-120).
- HA of logical systems with the daemon: `arca-firewalld` synchronizing a
  configuration with logical systems to its peer, two VMs, several workers,
  a synchronization with sessions of several systems, and IPv6 and TCP
  sessions. The run on an HA pair loads directives into two VPP instances on
  one VM and sends IPv4 UDP of `LS1` only.
- The installed package and its services, a bridged path, physical NICs (L5)
  and long runs (L6).
- TCP, ICMP, screens, applications other than a UDP port, destination and
  static NAT in a logical system.
- New sessions of one system created by several workers at once. The run
  sends one flow at a time, so it does not measure by how much a system can
  exceed its maximum.
- A downgrade to release 1.1.0 with logical systems in the configuration.
- REST, gNMI, NETCONF and the Web UI as a user of a logical system: unit
  tests only (L2).
- A login through `arcafwctl` from the OS account of the user. The driver
  runs as root and names `alice` and `bob` in its requests.

#### Measurement before and after the change

The plugin changed on the path of every new session, with or without logical
systems. The plugin of commit `272bc2f` and the plugin of this run were
measured on the same VM, in the same instance layout as above, with
`scripts/tcp-baseline.go`: one TCP stream for 5 s, then eight loops that open
and close connections for 5 s. The cases ran in turn, five rounds, so each
value is the median of five runs with the lowest and highest in parentheses.

- **before**: the plugin of `272bc2f`, no logical system.
- **plain**: this plugin, no logical system.
- **root**: this plugin, two logical systems defined, one with a
  reservation; the traffic is of the root system.
- **lsys**: this plugin; the traffic is of a logical system with a maximum of
  50,000 sessions, while another system holds a reservation.

| Workers | Case | Stream, Mbps | Connections per second | Connect time p99, ms |
| --- | --- | --- | --- | --- |
| 0 | before | 2,097 (1,978 to 2,233) | 4,808 (4,738 to 4,828) | 6.84 (6.37 to 7.23) |
| 0 | plain | 2,138 (2,114 to 2,338) | 4,803 (4,795 to 4,852) | 6.95 (6.62 to 7.00) |
| 0 | root | 2,120 (2,075 to 2,182) | 4,782 (4,754 to 4,810) | 6.88 (6.62 to 7.18) |
| 0 | lsys | 2,239 (2,005 to 2,451) | 4,809 (4,797 to 4,831) | 6.78 (6.65 to 6.89) |
| 1 | before | 2,142 (1,951 to 2,369) | 4,837 (4,833 to 4,853) | 6.92 (6.62 to 7.20) |
| 1 | plain | 2,105 (2,088 to 2,144) | 4,834 (4,788 to 4,846) | 6.96 (6.18 to 7.01) |
| 1 | root | 2,182 (1,944 to 2,188) | 4,879 (4,856 to 4,883) | 6.43 (6.00 to 6.77) |
| 1 | lsys | 2,089 (1,982 to 2,288) | 4,862 (4,834 to 4,888) | 6.58 (6.44 to 7.02) |
| 2 | before | 3,175 (2,962 to 3,798) | 4,676 (4,668 to 4,749) | 7.44 (7.26 to 7.47) |
| 2 | plain | 3,383 (2,889 to 3,892) | 4,663 (4,626 to 4,702) | 7.36 (7.34 to 7.63) |
| 2 | root | 3,938 (2,977 to 4,031) | 4,654 (4,637 to 4,781) | 7.46 (7.02 to 7.51) |
| 2 | lsys | 2,978 (2,906 to 3,913) | 4,724 (4,595 to 4,778) | 7.33 (7.26 to 7.56) |
| 4 | before | 3,156 (3,002 to 3,592) | 4,671 (4,615 to 4,733) | 7.45 (7.30 to 7.67) |
| 4 | plain | 3,064 (2,823 to 3,675) | 4,668 (4,258 to 4,752) | 7.38 (7.20 to 7.50) |
| 4 | root | 3,294 (2,928 to 3,900) | 4,671 (4,623 to 4,798) | 7.38 (7.22 to 7.56) |
| 4 | lsys | 3,886 (2,951 to 4,004) | 4,680 (4,633 to 4,720) | 7.41 (7.35 to 7.54) |

No packet was dropped at a limit or between systems in any run, and all 80
runs completed. Compared with the plugin of `272bc2f` at the same number of
workers, the median connection rate of the new plugin is between 0.5% lower
and 1.0% higher, and the median p99 connect time between 7.0% lower and 1.6%
higher. The stream rate varies more from run to run than between the cases:
with 2 and 4 workers it was between 2,823 and 4,031 Mbps, and with the old
plugin between 2,962 and 3,798 Mbps. The measurement shows no cost of the
change, and cannot show one that is smaller than this spread. The values
compare the cases with each other; the VM and the instance layout differ
from those of the gate, so they are not comparable with the thresholds of the
gate. Packets per worker, lock wait time, loss under load, and the effect on
commits, session listing, HA synchronization and IPS verdicts were not
measured (`NOT_RUN`).

### Run on an HA pair

Run on 2027-01-02, levels L3 and L4. The plugin is the one in the Debian 13
package that CI built from commit `1f1e76c`; the driver and the checks of the
gate are those of the commit that added this test. The run is not a run of
the release gate.

| Item | Value |
| --- | --- |
| Firewall | The VM of the lab run above: Debian 13.8 (trixie), kernel 6.12.122+deb13-amd64, 4 vCPUs, VPP v26.10.0-58~g939f95e2d |
| Layout | `scripts/vpp-api-traffic.sh` starts two VPP instances in private namespaces, node a and node b, without workers. Both attach to the same AF_PACKET interfaces `host-edge1` and `host-edge2` and have the same addresses. A node without the lease forwards no packet |
| Configuration | The same directives, loaded into both plugins directly: the root system, `LS1` with `flow-session maximum 4`, and `LS2`. UDP port 41000 is permitted from zone `trust` to zone `untrust` of `LS1`. The daemon is not used |
| Driver | `scripts/logical-systems-pair.py`. H1 to H7 export and import the sessions and give the lease through the CLI of the plugin. H3 also sends the same delta with `TestVPPLogicalSystemDeltaLive`, which requests the Binary API over the API socket with the generated bindings and fails on a fallback to the CLI. H8 starts the witness and two HA managers (`TestPairManagerLive`) |
| Packets | One UDP datagram per flow, sent once. The run compares the datagrams delivered and the replies, and which node counted the packets on its sessions |

```bash
sudo env VPP_TEST_PAIR=1 VPP_TEST_LSYS_PAIR=1 VPP_TEST_WORKERS=0 \
  VPP_TEST_HA=./ha.test VPP_TEST_WITNESS=./witness \
  bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

"Sessions" in the table are the sessions of `LS1` that the plugin reports.
The root system and `LS2` had 0 sessions and 0 drops on both nodes at every
step, and every listed session was one of the rule of `LS1`.

| Step | Action | Expected | Measured |
| --- | --- | --- | --- |
| H1 | Node a holds the lease. Three new flows | Node a forwards them. 3 sessions on a, none on b | 3 of 3 through a. a 3, b 0 |
| H2 | Node a exports its sessions and node b imports all of them, twice | 3 sessions on b, and 3 after the second import | 3 on b, and 3 after the second import |
| H3 | One more flow on a. A delta for b: add, the same add again, remove; as text and through the Binary API | 4, 4 and 3 sessions on b | Text: 4, 4, 3. Binary API: 3 to 4, 4 to 4, 4 to 3, 3 to 4 |
| H4 | Both leases end, then node b gets the lease | Nothing is delivered while no node holds the lease. Node b forwards the 4 established flows and drops 2 new flows at the maximum of 4 | No lease: 0 of 1. Established: 4 of 4 through b. New: 0 of 2. Dropped at the maximum: 2 on b, 0 on a |
| H5 | One session is removed on b, then 2 new flows | One is admitted and the next is dropped | 1 of 2. b: 4 sessions, 3 dropped at the maximum |
| H6 | Node a imports the sessions of b and gets the lease back | Node a forwards the 4 established flows and drops 1 new flow. Each node has its own drop count | No lease: 0 of 1. Established: 4 of 4 through a. New: 0 of 1. Dropped at the maximum: 1 on a, 3 on b |
| H7 | The maximum on b becomes 2. Node b imports the 4 sessions of a and gets the lease | Node b takes all 4, forwards them and drops a new flow | b: 4 sessions, maximum 2. Established: 4 of 4 through b. New: 0 of 1. Dropped at the maximum on b: 4 |
| H8 | The witness and two HA managers start. 4 flows through a, then the manager of a is killed | The managers synchronize 4 sessions to b. Node a loses the lease and b is promoted. Node b forwards the 4 established flows and drops 2 new flows. The switchover stays within the gate threshold of 7,000 ms | b after the synchronization: 4. 3.3 s after the kill: 0 of 1. Established: 4 of 4 through b, 4,730 ms after the kill. New: 0 of 2. Dropped at the maximum on b: 2 |

The test gave the same results when run alone and when `scripts/release-lab.sh`
ran it as `logical-systems`. The log of the latter passed the checks of the
gate entry (`scripts/validation_profiles.py`): the 8 steps, the counters of
both nodes at 19 points, 17 sends, the 4 answers of the Binary API and the
time of the switchover. In the same run the other lab entries of the gate,
`routed`, `bridged`, `writes`, `ips`, `dhcp`, `ipsec`, `alarms`, `junos-cli`
and `ha`, passed their checks. These are not gate results.

To see that the test detects a fault, the plugin was built on the same VM
with one change to its source at a time and the test was run against each
build. The plugin built without a change passed all 8 steps, and each of the
7 changed plugins failed.

| Change | Failed step | What the test reported |
| --- | --- | --- |
| A synchronized session always counts in the root system | H2 | b: 3 in the root system, 0 in `LS1` |
| An import of all sessions does not set the counts of the systems to 0 first | H2, second import | b: 6 in `LS1` |
| A delta as text counts a session that exists as a new one | H3, the same add again | b: 5 in `LS1` |
| A delta as text does not keep the system of a session that exists | H3, remove | b: 4 in `LS1` |
| A delta through the Binary API does not keep the system of a session that exists | H3, remove through the Binary API | b: 4 in `LS1` |
| The `maximum` of a system is not checked | H4 | The 2 flows over the maximum were delivered |
| A drop at the maximum counts as full or reserved | H4 | b: 0 dropped at the maximum, 2 as full or reserved |

`NOT_RUN`:

- The release gate, and Debian 12, at the time of this run. The later run
  is under [Run in the gate of release 1.2.0](#run-in-the-gate-of-release-120).
- Two VMs. The two VPP instances share the links inside one VM.
- Several workers. The pair test runs without workers.
- `arca-firewalld` synchronizing the configuration and the sessions. The
  directives are loaded into the plugins directly, and the HA managers are
  those of the test binary.
- A synchronization with sessions of several systems, IPv6, TCP, sessions
  with NAT, and a switchover with a reservation (`reserved`).

### Run in the gate of release 1.2.0

Commit `a51e14c`, run on 2027-01-02, levels L3 and L4. `scripts/release-lab.sh`
ran the two tests above one after the other as the gate entry
`logical-systems`. The daemon and the plugin are those of the packages that CI
built for this commit and that release 1.2.0 publishes.

| Item | Debian 12 | Debian 13 |
| --- | --- | --- |
| Firewall | One VM, kernel 6.1.0-59-amd64, 4 vCPUs | One VM, kernel 6.12.122+deb13-amd64, 4 vCPUs |
| VPP | v26.10.0-58~g939f95e2d | v26.10.0-58~g939f95e2d |
| `scripts/logical-systems-live.py`, 2 workers | The 15 steps A1 to A5 and B1 to B7 passed | The 15 steps A1 to A5 and B1 to B7 passed |
| `scripts/logical-systems-pair.py`, no workers | The 8 steps H1 to H8 passed | The 8 steps H1 to H8 passed |
| H8, from the stop to the delivery | 4,730 ms | 4,478 ms |

Both logs passed the checks of the gate entry
(`scripts/validation_profiles.py`), which are the ones listed for the two runs
above. The logs are in the `lab-logs.tar.gz` attached to release 1.2.0.

`NOT_RUN`. This run adds Debian 12 and the installed package to the two runs
above. The other items that they list are still open, among them:

- TCP, ICMP, screens, applications other than UDP ports, destination NAT and
  static NAT in a logical system, and a logical system under load.
- `arca-firewalld` synchronizing a configuration with logical systems and its
  sessions to the peer, two VMs, and several workers on the HA pair.
- The login with `arcafwctl` from the OS account of a user.
- An upgrade and a downgrade with logical systems in the configuration. The
  configuration of the gate entry `freeze` has no logical system.
- A bridged path, physical NICs (L5) and long runs (L6).
