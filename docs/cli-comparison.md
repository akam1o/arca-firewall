# CLI comparison with Junos SRX

English | [日本語](cli-comparison.ja.md)

This page maps common tasks to `arcafwctl` commands and to the Junos SRX
commands an operator would use for the same task. The [CLI reference](cli.md)
describes the commands themselves.

The arca-firewall column was run against the configuration engine of the
daemon. The Junos SRX column has not been checked on a Junos device or against
a particular Junos release; use it as a guide, not as a reference. The
differences that were verified in the implementation are listed in
[Differences from Junos SRX](cli.md#differences-from-junos-srx).

## Modes, navigation and the candidate configuration

| Task | arca-firewall (`arcafwctl`) | Junos SRX | Notes |
| --- | --- | --- | --- |
| Enter and leave configuration mode | `configure`, `exit` | `configure`, `exit` | arca-firewall `configure` locks the configuration for the session |
| Edit with a lock and discard uncommitted changes on exit | `configure exclusive` | `configure exclusive` | arca-firewall does not ask before it discards, and other sessions cannot edit the shared candidate meanwhile |
| Edit a candidate of the session | `configure private`, `update` | `configure private`, `update` | Commit merges with the commits made since and refuses a conflict. After a conflict, arca-firewall leaves the private candidate as it is until `update` |
| Move through the hierarchy | `edit <path>`, `up`, `top` | `edit <path>`, `up`, `top` | |
| Completion and help | Tab, `?`, unambiguous abbreviations | Tab or Space, `?`, unambiguous abbreviations | |
| Show the candidate | `show`, `show \| display set` | `show`, `show \| display set` | Scoped to the current `[edit ...]` level |
| Show the committed configuration | `show configuration [path]`, `show configuration [path] \| display set` | `show configuration [path]`, `show configuration [path] \| display set` | With a path, arca-firewall takes `\| display set` only |
| Show one part of the candidate | `show configuration <path>` in configuration mode, `show` inside `edit <path>` | `show <path>` in configuration mode, `show` inside `edit <path>` | In configuration mode, arca-firewall runs `show <path>` as the operational command |
| Compare | `show \| compare`, `show \| compare rollback <n>` | `show \| compare`, `show \| compare rollback <n>` | |
| Load | `load set\|merge\|override <file\|terminal>` | `load set\|merge\|override <file\|terminal>` | `merge` and `override` read the curly-brace format or set commands. Inside an edit level the text is always relative to it. No `replace`, `update` or `patch` |
| Save | `save <file>` | `save <file>` | arca-firewall writes set commands with secrets masked. Loading the file keeps the secrets of unchanged statements only |
| Run an operational command in configuration mode | `run show ...` | `run <command>` | |
| Reorder, rename, deactivate | `insert ... before\|after ...`, `rename ... to ...`, `activate`, `deactivate` | `insert`, `rename`, `activate`, `deactivate` | Security policies only in arca-firewall |
| Validate | `commit check`, `commit check detail` | `commit check` | `detail` adds the policy impact report and the regression tests |
| Commit | `commit`, `commit comment <text>`, `commit confirmed [minutes]`, `commit and-quit` | `commit`, `commit comment <text>`, `commit confirmed [minutes]`, `commit and-quit` | Default confirmation time is 10 minutes in arca-firewall. The candidate can be edited while a confirmation is pending, as on Junos. `commit check` does not confirm |
| Load an earlier revision | `rollback <n>`, `rollback load <n>` | `rollback <n>` | Loads the candidate only; `commit` applies it |
| Rescue configuration | `request system configuration rescue save`, `rollback rescue` | `request system configuration rescue save`, `rollback rescue` | See [operations](operations.md#rescue-configuration) |
| Backup and restore | `arcafwctl backup <file>`, `arcafwctl restore <file>` | — | See [operations](operations.md#backup-and-restore) |

## Interfaces, zones, policies and NAT

| Task | arca-firewall (`arcafwctl`) | Junos SRX |
| --- | --- | --- |
| Interface address | `set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24` | `set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24` |
| VLAN subinterface | `set interfaces host-eth1 unit 100 vlan-id 100 family inet address 192.0.3.1/24` | `set interfaces ge-0/0/0 vlan-tagging`, `set interfaces ge-0/0/0 unit 100 vlan-id 100 family inet address 192.0.3.1/24` |
| LACP bond | `set interfaces host-eth2 ether-options 802.3ad ae0`, `set interfaces ae0 aggregated-ether-options lacp active` | `set interfaces ge-0/0/1 gigether-options 802.3ad ae0` (`ether-options` on some platforms), `set interfaces ae0 aggregated-ether-options lacp active` |
| Zone assignment | `set security zones security-zone trust interfaces host-eth1` | `set security zones security-zone trust interfaces ge-0/0/0.0` |
| Services to the firewall itself | `set security zones security-zone mgmt host-inbound-traffic system-services ssh` | `set security zones security-zone mgmt host-inbound-traffic system-services ssh` |
| Transparent bridge | `set bridge-domain br100 domain-id 100 interface host-eth3 host-eth4` | Layer 2 transparent mode; the statements differ |
| Global address | `set security address-book global address web 192.0.2.10/32` | `set security address-book global address web 192.0.2.10/32` |
| Security policy, match | `set security policies from-zone trust to-zone untrust policy allow-https match application arca-https` | `set security policies from-zone trust to-zone untrust policy allow-https match source-address any destination-address any application junos-https` |
| Security policy, action | `set security policies from-zone trust to-zone untrust policy allow-https then permit` | `set security policies from-zone trust to-zone untrust policy allow-https then permit` |
| Source NAT | `set security nat source rule-set rs1 from zone trust`, `... to zone untrust`, `... rule r1 match source-address 192.0.2.0/24`, `... rule r1 then source-nat address 198.51.100.1` or `... rule r1 then source-nat interface` | Same rule-set structure with `then source-nat interface` or `then source-nat pool <pool>` |
| Screen | `set security screen ids-option edge tcp syn-flood attack-threshold 100`, `set security zones security-zone untrust screen edge` | `set security screen ids-option edge tcp syn-flood attack-threshold 100`, `set security zones security-zone untrust screen edge` |
| IKE and IPsec VPN | `set security ike proposal\|policy\|gateway ...`, `set security ipsec proposal\|policy\|vpn <name> bind-interface st0.0 ...` | Same hierarchy; several keywords differ, for example Junos `external-interface` and `address` for the gateway where arca-firewall uses `local-interface` and `remote-address` |

In arca-firewall a policy `match` does not need `source-address`,
`destination-address` and `application`; what is left out matches anything.
`source-address any`, `destination-address any` and `application any` can be
written as on Junos.
Not every screen option that the CLI accepts is enforced; see
[screens and zone protection](dos.md).

## Logical systems

Logical systems were added in release 1.2.0 and are Experimental; see
[logical systems](logical-systems.md).

| Task | arca-firewall (`arcafwctl`) | Junos SRX | Notes |
| --- | --- | --- | --- |
| Give a logical interface to a logical system | `set interfaces eth1 unit 11 vlan-id 11`, `set interfaces eth1 unit 11 family inet address 10.11.1.1/24`, `set logical-systems LS1 interfaces eth1 unit 11` | `set logical-systems LS1 interfaces ge-0/0/1 unit 11 vlan-id 11 family inet address 10.11.1.1/24` | arca-firewall configures the unit and its address in the root system |
| Zone, policy, NAT, application, static route of a logical system | `set logical-systems LS1 security ...`, `set logical-systems LS1 applications ...`, `set logical-systems LS1 routing-options static route ...` | The same hierarchy under `logical-systems LS1` | arca-firewall has no `routing-instances` and no routing protocols in a logical system |
| Bind a user to a logical system | `set system login class ls1-admin logical-system LS1`, `set system login user alice class ls1-admin` | The same statements, with `authentication` under the user | The user is the operating system account; permissions come from `system rbac` |
| Limit the resources of a logical system | `set system security-profile small flow-session maximum 1000 reserved 200`, `set system security-profile small logical-system LS1` | The same statements | arca-firewall limits `zone`, `policy`, `flow-session` and the three kinds of NAT rule |
| Show what the systems use | `show system security-profile all-resource logical-system all` | `show system security-profile all-resource logical-system all` | The columns differ |
| Show the policies or sessions of a logical system | `show security policies logical-system LS1`, `show security flow session logical-system all` | `show security policies logical-system LS1`, `show security flow session logical-system all` | |

## Application identification

Application identification was added after release 1.2.0, is Experimental and
is not in a release; see
[application identification](application-identification.md).

| Task | arca-firewall (`arcafwctl`) | Junos SRX | Notes |
| --- | --- | --- | --- |
| Permit applications on their default ports | `set security policies from-zone trust to-zone untrust policy web match dynamic-application [ junos:HTTP junos:SSL ]`, `set security policies from-zone trust to-zone untrust policy web then permit` | The same statements, with `match source-address any destination-address any application junos-defaults` | arca-firewall supplies `application junos-defaults` as Junos does at commit, and identifies seven applications |
| Deny an application on every port | `set security policies from-zone trust to-zone untrust policy nossh match application any dynamic-application junos:SSH`, `set security policies from-zone trust to-zone untrust policy nossh then deny` | The same statements | arca-firewall closes the session without a reset |
| Show the application of the sessions | `show security flow session`, `show security flow session dynamic-application junos:HTTP` | `show security flow session extensive`, `show security flow session dynamic-application junos:HTTP` | arca-firewall adds the column `APPLICATION` to the session table |
| Ask which policy decides for a flow | `show security match-policies from-zone trust to-zone untrust source-ip 192.0.1.2 destination-ip 192.0.2.2 source-port 40000 destination-port 443 protocol tcp dynamic-application junos:SSL` | The same command | The output format differs. Without `dynamic-application`, arca-firewall shows the decision before identification |
| Show the sessions of each application | `show services application-identification statistics applications` | `show services application-identification statistics applications` | arca-firewall counts sessions only, since VPP started |
| Show the counters of the identification | `show services application-identification counter` | `show services application-identification counter` | The counters differ |

## Routing and operational commands

| Task | arca-firewall (`arcafwctl`) | Junos SRX |
| --- | --- | --- |
| Static route | `set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2` | `set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2` |
| BGP neighbour | `set protocols bgp group EBGP type external`, `set protocols bgp group EBGP neighbor 198.51.100.2 peer-as 65002` | `set protocols bgp group EBGP type external`, `set protocols bgp group EBGP neighbor 198.51.100.2 peer-as 65002` |
| VRF | `set routing-instances BLUE instance-type vrf`, `set routing-instances BLUE interface host-eth2` | `set routing-instances BLUE instance-type virtual-router` or `vrf`, `set routing-instances BLUE interface ge-0/0/2.0` |
| Interfaces | `show interfaces terse`, `show interfaces <name>` | `show interfaces terse`, `show interfaces <name>` |
| Routes and BGP | `show route`, `show bgp summary` | `show route`, `show bgp summary` |
| Policies | `show security policies [detail]` | `show security policies [detail]` |
| Policy lookup for a flow | `show security match-policies ...`, `show security policy-match ...` | `show security match-policies ...` |
| Shadowed and unused policies | `show security policies diagnostics` | `show security shadow-policies ...` |
| Sessions | `show security flow session [summary]`, `show security flow session top-talkers` | `show security flow session [summary]` |
| Drop reasons | `show security flow drop-statistics` | — |
| Commit history | `show system commit` | `show system commit` |
| Audit log | `show system audit [limit <n>]` | — |
| Daemon and data plane status | `show system status` | — |
| Version | `show version`, `arcafwctl --version` | `show version` |

## Canonical syntax and legacy shorthand

The short forms are accepted and produce the same configuration. Use the
canonical form in new configurations; `show configuration | display set`
prints it.

| Area | Canonical syntax | Short form |
| --- | --- | --- |
| Zone | `set security zones security-zone <zone>` | `set zone <zone>` |
| Zone interface | `set security zones security-zone <zone> interfaces <iface>` | `set security zones security-zone <zone> interface <iface>`, `set interfaces <iface> zone <zone>`, `set interface <iface> zone <zone>` |
| Address book | `set security address-book <name> address <ip-or-cidr>` | `set address-book <name> address <ip-or-cidr>` |
| Application | `set applications application <name> protocol <proto> [destination-port <port>]` | `set application <name> protocol <proto> [destination-port <port>]` |
| Application set | `set applications application-set <name> application <application>` | `set application-set <name> application <application>` |
| Security policy | `set security policies from-zone <src> to-zone <dst> policy <name> match ...` and `... then <permit\|deny>` | `set policy <src> <dst> <name> match ... then <permit\|deny>` |
| Named NAT rule | `set security nat snat\|dnat\|static <name> ...` | `set nat snat\|dnat\|static <name> ...` |
| IPsec profile | `set security ipsec profile <name> ...` | `set ipsec profile <name> ...` |
| Flow settings | `set security flow session-limit <n>`, `set security flow timeout <name> <seconds>` | `set flow session-limit <n>`, `set flow timeout <name> <seconds>` |
| Host name | `set system host-name <name>` | `set system hostname <name>` |

Named NAT rules and IPsec profiles are older statements that exist beside the
`security nat ... rule-set` and the `security ike` and `security ipsec vpn`
hierarchies. They are not converted to those hierarchies; see [NAT](nat.md)
and [IPsec](ipsec.md).
