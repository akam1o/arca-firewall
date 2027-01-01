# CLI comparison: arca-firewall, Junos SRX and arca-router (v0.49.1)

English | [日本語](cli-comparison.ja.md)

`arcafwctl` uses a Junos SRX-style configuration hierarchy aligned with
`arca-router` for shared interface, routing and candidate workflows. This
reference compares common operations across `arca-firewall`, Junos SRX and
`arca-router`, and maps legacy v0.x shorthand commands to canonical syntax.

See [cli.md](cli.md) for the full command reference and
[cli-consistency.md](cli-consistency.md) for automated cross-product CLI checks.

## Mode, navigation and candidate workflow

| Task | arca-firewall (`arcafwctl`) | Junos SRX | arca-router | Notes |
| --- | --- | --- | --- | --- |
| Enter / exit config mode | `configure` / `exit` | `configure` / `exit` | `configure` / `exit` | `arca-fw>` (operational) vs `arca-fw#` (configure); `[edit ...]` shown on line above prompt |
| Navigate hierarchy | `edit <path>`, `up`, `top` | `edit <path>`, `up`, `top` | `edit <path>`, `up`, `top` | `up` exits one logical level including its name (e.g. `security-zone trust` -> `security zones`) |
| Completion and help | `Tab`, `?`, unambiguous abbreviations | `Tab`, `?`, unambiguous abbreviations | `Tab`, `?`, unambiguous abbreviations | Ambiguous abbreviations are rejected |
| Show active / candidate | `show configuration`, `show`, `show \| display set` | `show configuration`, `show`, `show \| display set` | `show configuration`, `show`, `show \| display set` | In config mode, `show` is scoped to the current `[edit ...]` subtree |
| Compare candidate diff | `show \| compare`, `show \| compare rollback N` | `show \| compare`, `show \| compare rollback N` | `show \| compare`, `show \| compare rollback N` | Shows pending diff before commit |
| Load / save config | `load set\|merge\|override <file\|terminal>`, `save <file>` | `load set\|merge\|override`, `save <file>` | `load set\|merge\|override`, `save <file>` | `load set`/`merge` are atomic on error; `load override` replaces candidate |
| Run operational command in config mode | `run show ...` | `run show ...` | `run show ...` | Supports pipes (`match`, `except`, `count`) and `display json\|xml`, `no-more` |
| Edit rule order & state | `insert ... before\|after ...`, `activate`, `deactivate`, `rename ... to ...` | Same | Same for ordered lists | Preserved across `show \| display set` -> `load override` round trips |
| Validate before commit | `commit check`, `commit check detail` | `commit check` | `commit check` | `commit check detail` adds policy impact analysis, management reachability warnings and regression tests |
| Commit / confirmed / quit | `commit`, `commit comment <text>`, `commit confirmed [minutes]`, `commit and-quit` | Same | Same | `commit confirmed` defaults to 10 minutes; persists across disconnect/restart |
| Rollback candidate | `rollback 0`, `rollback N`, `rollback load N` | `rollback 0`, `rollback N` | `rollback 0`, `rollback load N` | **Key difference:** in `arca-firewall` (and Junos), `rollback N` loads revision `N` into the candidate only. In `arca-router`, `rollback N` (`N > 0`) applies immediately; use `rollback load N` for portable candidate-only rollback |
| Rescue configuration | `request system configuration rescue save`, `rollback rescue` | `request system configuration rescue save`, `rollback rescue` | Not present | Admin-only, audited, respects shared configuration lock |
| Backup / restore | `arcafwctl backup <file>`, `arcafwctl restore <file>` | `request system configuration ...` | Product-specific | Portable checksummed JSON bundle; admin-only |

## Interfaces, zones, security policies and NAT

| Task | arca-firewall (`arcafwctl`) | Junos SRX | arca-router |
| --- | --- | --- | --- |
| Interface IP address | `set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24` | `set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24` | `set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24` |
| VLAN subinterface | `set interfaces host-eth1 unit 100 vlan-id 100 family inet address ...` | `set interfaces ge-0/0/0 unit 100 vlan-id 100 family inet address ...` | Same |
| LACP bond (`ae`) | `set interfaces host-eth1 ether-options 802.3ad ae0`, `set interfaces ae0 aggregated-ether-options lacp active` | Same | Same |
| Zone assignment | `set security zones security-zone trust interfaces host-eth1` | `set security zones security-zone trust interfaces ge-0/0/0.0` | N/A (router) |
| Host inbound traffic | `set security zones security-zone mgmt host-inbound-traffic system-services ssh` | `set security zones security-zone mgmt host-inbound-traffic system-services ssh` | N/A |
| Transparent bridge | `set bridge-domain br100 domain-id 100 interface host-eth1 host-eth2` | `set vlans ...` / transparent mode | Bridge/EVPN (product-specific) |
| Global address book | `set security address-book global address web 192.0.2.10/32` | `set security address-book global address web 192.0.2.10/32` | N/A |
| Security policy | `set security policies from-zone trust to-zone untrust policy allow-https match application arca-https`, `... then permit` | `set security policies from-zone trust to-zone untrust policy allow-https match application junos-https`, `... then permit` | N/A |
| Source NAT rule-set | `set security nat source rule-set rs1 from zone trust`, `... to zone untrust`, `... rule r1 match ... then source-nat address <ip>` | `set security nat source rule-set rs1 from zone trust ... then source-nat interface\|pool` | N/A |
| Security screen | `set security screen ids-option edge tcp syn-flood attack-threshold 100`, `set security zones security-zone untrust screen edge` | Same | N/A |
| IKE / IPsec VPN | `set security ike proposal\|policy\|gateway ...`, `set security ipsec proposal\|policy\|vpn <name> bind-interface st0.0 ...` | Same hierarchy model | N/A |

## Routing and operational inspection

| Task | arca-firewall (`arcafwctl`) | Junos SRX | arca-router |
| --- | --- | --- | --- |
| Static / ECMP route | `set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2` | Same | Same |
| BGP neighbor | `set protocols bgp group EBGP type external`, `set protocols bgp group EBGP neighbor 198.51.100.2 peer-as 65002` | Same | Same |
| VRF / routing-instance | `set routing-instances BLUE instance-type vrf`, `set routing-instances BLUE interface host-eth2` | Same | Same |
| Show interfaces | `show interfaces terse`, `show interfaces <name>` | `show interfaces terse`, `show interfaces <name>` | `show interfaces terse` |
| Show routes / BGP | `show route`, `show bgp summary` | `show route`, `show bgp summary` | `show route`, `show bgp summary` |
| Show policies & match | `show security policies [detail]`, `show security policy-match ...`, `show security policies diagnostics` | `show security policies [detail]`, `show security match-policies ...` | N/A |
| Show sessions & drops | `show security flow session [summary\|top-talkers]`, `show security flow drop-statistics` | `show security flow session [summary]` | N/A |
| Show commit / audit | `show system commit`, `show system audit [limit N]`, `show system status` | `show system commit`, `show system status` | `show system commit`, `show system status` |

## Canonical syntax vs legacy v0.x shorthand aliases

Legacy shorthand commands remain accepted as compatibility aliases in v0.49.x,
but new configurations and documentation use the canonical SRX-style syntax:

| Area | Canonical syntax (recommended) | Legacy shorthand alias |
| --- | --- | --- |
| Zone interface keyword | `set security zones security-zone <zone> interfaces <iface>` | `set security zones security-zone <zone> interface <iface>` or `set interfaces <iface> zone <zone>` |
| Interface addressing | `set interfaces <iface> unit 0 family inet address <cidr>` | `vpp-ifaces.conf` only (still supported for VPP host-interface creation) |
| NAT rules | `set security nat source\|destination\|static rule-set <rs> ...` | `set security nat snat\|dnat\|static <name> ...` |
| IPsec VPN | `set security ike ...` + `set security ipsec vpn ... bind-interface st0.0 ...` | `set ipsec profile <name> ...` |
| Rollback candidate load | `rollback load <N>` (portable with `arca-router`) | `rollback <N>` (also candidate-only in `arca-firewall`) |
| Built-in applications | `arca-https`, `arca-http`, `arca-dns`, `arca-ssh` | Custom `applications application <name>` definitions |
