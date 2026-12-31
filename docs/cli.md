# Junos SRX-style CLI (v0.13)

English | [日本語](cli.ja.md)

v0.13 adds a hierarchical configuration workflow modeled on Junos SRX. v0.13.1
refines hierarchy navigation, scoped display, configuration loading,
abbreviations, `commit and-quit` and output filters. v0.14 adds global named
addresses, DNS names, address sets, schedules, built-in applications, policy
metadata/log flags and policy diagnostics; see [policies.md](policies.md).
v0.26.1 introduces a shared hierarchy schema that drives navigation,
completion, `?`, abbreviations and scoped rendering for every configuration
hierarchy. v0.27 adds integrated interface management using arca-router's
`interfaces … unit … family …` syntax (see [network.md](network.md)).
v0.27.1 adds NAT rule-set, security screen and host-inbound-traffic hierarchies
(see [nat.md](nat.md), [dos.md](dos.md), [management.md](management.md)). v0.28
adds the routing hierarchy shared with arca-router (`routing-options`,
`protocols`, `policy-options`, `routing-instances`; see
[routing.md](routing.md)) plus `show route` and `show bgp summary`. v0.28.1 adds
separate `security ike` and `security ipsec` proposal/policy/gateway/vpn
hierarchies and `show security ike` (see [ipsec.md](ipsec.md)). The existing
v0.36 adds `security nat64`, `security nptv6` and `security cgnat`
hierarchies plus `show security nat64|nptv6|cgnat` (see [nat64.md](nat64.md)).
v0.37 adds `suricata mode inline`, synchronous verdict settings and policy
`then inspect` (see [suricata.md](suricata.md)). v0.38 adds `commit check detail`
for policy change impact analysis (test flows, active sessions and management
access).
The existing short-form commands remain available as compatibility aliases.

## Interactive mode

`arcafwctl` starts in operational mode (`arca-fw>`). Enter configuration mode
with `configure` (`arca-fw#`). The configuration hierarchy can be navigated
with:

```
arca-fw# edit security zones
[edit security zones]
arca-fw# edit security-zone trust
[edit security zones security-zone trust]
arca-fw# set interfaces eth1
[edit security zones security-zone trust]
arca-fw# up
[edit security zones]
arca-fw# top
[edit]
arca-fw# exit
```

- The current `[edit ...]` context is printed on the line above the prompt.
- `edit <path>` enters any hierarchy path (relative paths are appended to the
  current context; absolute paths are accepted). The same schema validates and
  resolves abbreviations for `system`, `management`, `telemetry`, `routing`,
  `interfaces`, `vrf`, `applications`, `suricata`, `security` zones, policies,
  address books, schedules, NAT, IPsec, flow and threat feeds.
- `up` removes one logical level including its name: from
  `security zones security-zone trust` it returns to `security zones`, from
  `security policies from-zone trust to-zone untrust policy allow-web` it
  returns to the zone pair, and from `routing bgp neighbor 192.0.2.2` it
  returns to `routing bgp`. `top` returns to the top of configuration mode.
- Inside a context, `set`/`delete`/`activate`/`deactivate`/`insert`/`rename`
  are relative to that context. For example, in
  `edit security policies from-zone trust to-zone untrust policy allow-web`,
  `set match protocol tcp` is equivalent to the full top-level command; in
  `edit interfaces host-eth1`, `set zone trust` is equivalent to
  `set interfaces host-eth1 zone trust`; and in
  `edit security nat snat snat1`, `set destination-port 8443` updates only
  that field.
- Tab completes commands, keywords and configured values (zones, interfaces,
  address books, named addresses, address sets, applications, application sets,
  schedules, policies, VRFs, NAT pools, IPsec profiles, threat feeds, BGP
  neighbors, RBAC users). `?` lists the candidates and descriptions for the
  current position.
- Up/Down recall history; Left/Right, Home/End, Backspace/Delete and
  Ctrl-A/E/K/U/W edit the current line.

## Configuration hierarchy

```
set security zones security-zone <name> [interfaces <iface>]
delete security zones security-zone <name> [interfaces <iface>]

set security address-book <name> address <ip-or-cidr>
delete security address-book <name> [address <ip-or-cidr>]
set security address-book global address <name> <ip-or-cidr>
set security address-book global address <name> dns-name <fqdn>
set security address-book global address-set <name> address <member>
delete security address-book global address <name> [address <cidr> | dns-name <fqdn>]
delete security address-book global address-set <name> [address <member>]

set security schedules <name> daily start-time <HH:MM> end-time <HH:MM> [days <day>...]
delete security schedules <name>

set applications application <name> [term <term>] protocol <proto> [destination-port <port>]
delete applications application <name>
set applications application-set <name> application <application-name>
delete applications application-set <name> [application <application-name>]

set security policies from-zone <src> to-zone <dst> policy <name> match <criteria>
set security policies from-zone <src> to-zone <dst> policy <name> description <text>
set security policies from-zone <src> to-zone <dst> policy <name> scheduler-name <schedule>
set security policies from-zone <src> to-zone <dst> policy <name> then <permit|deny> [inspect]
set security policies from-zone <src> to-zone <dst> policy <name> then inspect
set security policies from-zone <src> to-zone <dst> policy <name> then log <session-init|session-close>
delete security policies from-zone <src> to-zone <dst> policy <name> [match [field...] | then [inspect | log ...] | description | scheduler-name]
activate|deactivate security policies from-zone <src> to-zone <dst> policy <name>
insert security policies from-zone <src> to-zone <dst> policy <name> before|after [policy] <other>
rename security policies from-zone <src> to-zone <dst> policy <old> to [policy] <new>

set security nat <snat|dnat|static> <name> ...
set security nat source|destination|static rule-set <name> [from zone <zone>] [to zone <zone>] rule <rule> match ... then ...
set security nat64 prefix <ipv6-prefix> | pool <ip4-start>[-<ip4-end>] | inside-interface <iface> | outside-interface <iface> | static-bib <name> ipv6 <addr> ipv6-port <port> ipv4 <addr> ipv4-port <port> protocol <tcp|udp|icmp> | dns64
delete security nat64 [prefix|pool <range>|inside-interface|outside-interface|static-bib <name>|dns64]
set security nptv6 binding <name> interface <iface> internal <ipv6-prefix> external <ipv6-prefix>
delete security nptv6 binding <name>
set security cgnat rule <name> inside-prefix <ipv4-cidr> outside-pool <ip4-start>[-<ip4-end>] block-size <n> [from-zone <zone>] [to-zone <zone>]
delete security cgnat rule <name>
show security nat64 | nptv6 | cgnat
set security screen ids-option <name> <tcp|icmp|udp|ip> <option> ...
set security zones security-zone <zone> screen <profile>
set security zones security-zone <zone> host-inbound-traffic system-services <service>... | protocols <protocol>...
set security ike proposal <name> encryption-algorithm <alg> hash-algorithm <alg> dh-group <group> [lifetime-seconds <n>]
set security ike policy <name> proposals <proposal>... (pre-shared-key <key> | auth-method rsa-sig certificate <file>)
set security ike gateway <name> ike-policy <policy> local-interface <iface> remote-address <ip> [local-address <ip>] [local-id <id>] [remote-id <id>] [nat-traversal false] [udp-encapsulation] [initiator]
set security ipsec proposal <name> protocol esp encryption-algorithm <alg> authentication-algorithm <alg> [lifetime-seconds <n>]
set security ipsec policy <name> proposals <proposal>... [perfect-forward-secrecy keys <group>]
set security ipsec vpn <name> bind-interface st0.0 ike gateway <gateway> ike ipsec-policy <policy> traffic-selector local <cidr> remote <cidr> [zone <zone>] [protocol <p>] [port-range <a-b>] [initiate]
set security ike remote-access <name> gateway <gateway> ipsec-policy <policy> remote-address <ip> [client-id <id>] client-address <cidr> local-subnet <cidr> zone <zone> [pre-shared-key <secret>] [revoked] [disabled]
set security wireguard interface <name> listen-port <port> private-key <key> source-address <ip> address <cidr> zone <zone> [mtu <n>] [disabled]
set security wireguard peer <iface> <peer> public-key <key> endpoint <ip> port <port> allowed-ip <cidr>... [preshared-key <key>] [keepalive <n>] [revoked] [disabled]
delete security wireguard interface|peer <name> [...]
delete security ike remote-access <name>
set security ipsec profile <name> ...
set security flow session-limit <n>
set security flow timeout <tcp-established|tcp-unreplied|udp|icmp> <seconds>
set security threat-feed <name> url <url> [interval <seconds>]

set system hostname <name>
set system rbac enabled <true|false> | default-role <role> | user <name> role <role>
set system auth radius|tacacs server <host> [port <n>] [secret <secret>] [timeout <n>]
set system auth radius|tacacs user-role|group-role <name> role <role>
set system auth oidc provider <name> issuer <url> [client-id <id>] [client-secret <secret>] [jwks-url <url>] [username-claim <claim>] [groups-claim <claim>]
set system auth oidc provider <name> user-role|group-role <name> role <role>
set system auth mtls ca <file> [crl <file>] | user-role|group-role <name> role <role>
set system auth api-token <name> token <secret> role <role> [scope <scope>]... [expires-at <RFC3339>] [revoked]
set system snmp enabled <true|false> | listen <host:port> | engine-id <hex>
set system snmp v3 user <name> auth-protocol <SHA|SHA-256|NONE> auth-password <secret> priv-protocol <AES|NONE> priv-password <secret> [security-level <level>]
set bridge-domain <name> domain-id <id> interface <iface>...
delete bridge-domain <name> [interface <iface>]
set management allowed-source <ip-or-cidr>
set telemetry ipfix collector <host> port <port> [protocol <udp|tcp>] [source-id <id>] [interval <seconds>]
set telemetry syslog host <host> port <port> [protocol <udp|tcp>] [facility <name>]
set interfaces <iface> zone <zone> | vrf <name> | mtu <68..65535> | description <text>
set interfaces <iface> unit <n> [vlan-id <id>] [family inet|inet6 address <cidr>] [zone <zone>] [vrf <name>]
set interfaces <iface> ether-options 802.3ad <ae>
set interfaces <ae> aggregated-ether-options lacp <active|passive|on>
set interfaces <st> tunnel source <ip> destination <ip> [protocol ipip]
set interfaces <iface> vlan <id> [unit <name>] [zone <zone>] | lacp mode <active|passive|on> members <iface>...
set vrf <name> table <id>
set routing frr <enabled|config-file|reload-command|sync-routes> <value>
set routing bgp local-as <asn> | router-id <ipv4> | neighbor <ip> remote-as <asn> ... | network <cidr> [route-map <name>]
set routing ospf router-id <ipv4> | interface <iface> area <area> [passive] [bfd] [cost <n>]
set routing bfd enabled <true|false> | min-rx <ms> | min-tx <ms> | multiplier <n> | timers <min-rx> <min-tx> <multiplier>
set routing-options autonomous-system <asn> | router-id <ipv4> | static route <prefix> next-hop <ip> [distance <n>] [bfd]
set routing-options wan-link <name> interface <iface> gateway <ip> [probe <ip>] [interval <s>] [timeout <s>] [failure-threshold <n>] [success-threshold <n>] [priority <n>] [table <id>] [disabled]
set routing-options policy-based-route <name> [from-zone <zone>] [source-address <cidr|book>] [destination-address <cidr|book>] [protocol <proto>] [destination-port <port>] then wan-link <name> [disabled]
delete routing-options wan-link|policy-based-route <name>
set protocols bgp router-id <ipv4> | network <cidr> [route-map <name>] | group <name> type <internal|external> | import <policy> | export <policy> | neighbor <ip> peer-as <asn> ... | network <cidr>
set protocols ospf|ospf3 router-id <ipv4> | area <area> interface <iface> [passive] [metric <n>] [priority <n>] [bfd]
set protocols bfd profile <name> receive-interval <ms> transmit-interval <ms> detect-multiplier <n>
set policy-options prefix-list <name> <prefix>...
set policy-options policy-statement <name> term <term> from prefix-list|protocol|neighbor|validation-state|as-path ... then accept|reject|local-preference|community ...
set routing-instances <name> instance-type vrf | route-distinguisher <rd> | vrf-target [import|export] <target> | vrf-import|vrf-export <policy> | interface <iface> | table <id>
set suricata enabled <true|false> | eve-log <path> | block-alerts <true|false> | block-timeout <seconds> | mode <ids|ips|inline> | failure-policy <pass|drop> | inspection-timeout <ms> | verdict-socket <path> | verdict-command <path>
```

Every hierarchy supports the same `edit` / `up` / `top`, relative `set` /
`delete`, scoped `show` and `show | display set`, completion and unambiguous
abbreviations. Rendering and scoped display use the same hierarchy definitions
as command parsing. For example:

```
arca-fw# edit protocols bgp group EBGP neighbor 192.0.2.2
[edit protocols bgp group EBGP neighbor 192.0.2.2]
arca-fw# set description upstream
arca-fw# delete
arca-fw# up
[edit protocols bgp group EBGP]
arca-fw# edit security nat pool p1
[edit security nat pool p1]
arca-fw# set address 198.51.100.11
arca-fw# show | display set
set address 198.51.100.11
arca-fw# top
```

For interfaces, zone assignments are rendered under
`security zones security-zone <zone> interfaces <iface>` by
`show configuration | display set`; the scoped output in
`edit interfaces <iface>` emits the equivalent relative `set zone <zone>`
command so it can be reapplied at that level.

`match` accepts `protocol`, `destination-port`, `application`,
`application-set`, `source-address`, `source-address-book`,
`destination-address` and `destination-address-book`. `source-address` and
`destination-address` accept a literal IP/CIDR, a global named address, an
address set, a legacy address book, `any`, or a bracketed list such as
`[ office-a office-b ]`. Built-in applications such as `arca-https` can be
used without a definition. `match` and `then` are edited independently:
setting one does not replace the other. Deleting a specific `match` field
clears only that field; deleting `match` clears all match criteria; deleting
`then` clears the action and log flags. `description`, `scheduler-name` and
`then log session-init` / `then log session-close` are independently editable.

`interfaces` is the canonical zone keyword; the legacy `interface` alias
produces the same configuration. Keywords and commands accept unambiguous
prefix abbreviations only; ambiguous abbreviations such as `int` (matching both
`interface` and `interfaces`) are rejected.

Policies are evaluated in configuration order within each from-zone/to-zone
pair. `insert` moves a policy relative to another policy in the same pair.
Deactivated policies remain in the configuration with status `inactive` and
are skipped during policy matching and data-plane rendering.

## Display, compare and load

```
arca-fw# show configuration | display set
arca-fw# show | compare
arca-fw# run show security policies
```

- `show configuration | display set` renders the candidate (configuration mode)
  or active configuration (operational mode) as `set`/`deactivate` lines.
- In configuration mode, `show` and `show | display set` are scoped to the
  current `[edit ...]` subtree. `show | display set` emits relative commands;
  reapplying them at the same hierarchy level produces no diff.
- `show | compare` shows the diff between candidate and committed configuration.
- In configuration mode, `show security policies` displays the candidate table
  (including `STATUS`), while `run show security policies` displays the active
  operational table.
- `show security policies diagnostics` (or `show security policy-diagnostics`)
  reports `inactive`, `shadowed`, `unused`, `used` and `active` policies with
  the shadowing policy and reason.

`show` and `run show` output can be filtered by chaining pipes:

```
show security policies | match allow | except allow-http\s | count
```

`match <regex>` keeps matching lines, `except <regex>` removes matching lines
and `count` replaces the output with `Count: <n>`.

`load` reads set-format lines from a local file or terminal and sends them to
the daemon:

- `load set <file>` and `load set terminal` apply the commands on top of the
  existing candidate (existing unrelated settings and policy order are
  preserved; new policies are appended).
- `load merge <file>` also applies the commands on top of the existing
  candidate.
- `load override <file>` replaces the entire candidate with the file contents.

`load ... terminal` reads lines until a line containing `EOF` or `.` (or
end-of-input). Lines are applied atomically: if any input line has an error,
the candidate is left unchanged. In an edit context, relative load lines are
prefixed with the current context before being applied. The output of
`show configuration | display set` can be loaded back and preserves policy
order, activation state and decisions.

## PKI and certificate management (v0.48)

```
set security pki ca <name> certificate <file> [crl <file>] [warn-days <n>]
set security pki local <name> certificate <file> private-key <file> [ca <name>] [crl <file>] [warn-days <n>] [service <web|rest|vpn|management|auth>]
delete security pki ca|local <name>
show security pki
```

See [pki.md](pki.md) for chain/CRL validation, expiration alerts and renewal
handling for management services and VPNs.

## QoS and traffic control (v0.47)

```
set class-of-service line-rate <kbps>
set class-of-service default-forwarding-class <name>
set class-of-service forwarding-class <name> [queue <0-7>] [priority <0-7>] [dscp <0-63>] [rate <kbps>] [burst <bytes>] [police-rate <kbps>] [police-burst <bytes>] [queue-limit <bytes>]
set class-of-service classifier <name> [protocol <any|tcp|udp|icmp|icmpv6>] [destination-port <port>] [source-address <cidr>] [destination-address <cidr>] [dscp <0-63>] forwarding-class <name>
delete class-of-service ...
show class-of-service
show security qos
```

See [qos.md](qos.md) for marking, policing, shaping and scheduling behavior.

## Junos-style CLI consistency (v0.48.4)

- `edit <path>`, `up`, `top`, separate `[edit ...]` prompt lines, `?`/Tab
  completion and unambiguous abbreviations work on shared and SRX hierarchies.
- `rollback load <N>` loads revision N into the candidate only (alias of
  `rollback N`; `rollback N` remains candidate-only in arca-firewall).
- `commit confirmed [minutes]` defaults to 10 minutes when omitted.
- `show configuration | display set` output can be loaded back with
  `load override`; policy order and active state, QoS and DHCP settings are
  preserved. See [cli-consistency.md](cli-consistency.md) for behavior and
  differences from arca-router.

## DHCP and IPv6 services (v0.46)

```
set system services dhcp server <name> interface <iface> pool <start>-<end> gateway <ip> [dns <ip>] [netmask <ip>] [lease-time <s>] [server-id <ip>]
set system services dhcp relay <name> interface <iface> server <ip> [address <ip>] [option82 <on|off>]
set system services dhcp client <name> interface <iface> [hostname <name>] [renew-time <s>]
set system services dhcpv6-pd client <name> interface <iface> [prefix-length <n>] [renew-time <s>]
set system services router-advertisement <iface> [pd-client <name>] [prefix-length <n>] [lifetime <s>] [valid-lifetime <s>] [preferred-lifetime <s>] [managed] [other-config]
delete system services ...
show system dhcp
show system router-advertisement
```

See [dhcp.md](dhcp.md) for roles, renewal behavior and RA prefix derivation.

## Commit, rollback and locks

The candidate configuration, shared CLI/NETCONF lock, `commit check`, `commit`,
`commit confirmed <minutes>`, `rollback`, automatic rollback on disconnect and
daemon restart behave as in previous releases.

`commit check detail` validates the candidate and prints a read-only impact
analysis before apply:

- policy changes: added, removed, modified and reordered policies;
- representative test flows derived from committed/candidate policies with
  committed vs candidate action and winning rule, highlighting decision changes;
- active sessions whose candidate decision would deny the session or match a
  different rule;
- management-access probes derived from committed `to-zone local` permit
  policies and candidate `management allowed-source` changes, with a clear
  `Management access: WARNING potential loss of management access` flag.

Policy regression tests (v0.45) are configured as named flows with an expected
decision and run against the candidate by `commit check detail`:

```
arca-fw# set security regression-test https-ok from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 expect permit description allow web
arca-fw# set security regression-test http-denied from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 80 expect deny
arca-fw# commit check detail
```

The report lists each test name, expected and actual decisions and matching
rule; mismatches also show the tested flow and description and make
`commit check detail` fail without changing the candidate, committed
configuration or running state. Normal `commit` and plain `commit check` do not
run the regression tests.

`commit check detail` does not commit or modify the candidate or block a normal
commit. The plain `commit check` output and behavior are unchanged.

`commit and-quit` commits and
leaves configuration mode only when the commit succeeds; a failed commit keeps
the session in configuration mode with its candidate and lock intact. `load`
and edit commands require the shared configuration lock when another session
holds it. `exit` in configuration mode releases the lock.

`request system configuration rescue save` (admin) writes a checksummed
mode-0600 rescue bundle to `--rescue` (default
`/var/lib/arca-firewall/rescue.json`). `rollback rescue` (operator, shared lock)
verifies and stages it as the candidate without applying; review with
`show | compare` and commit (admin) to restore management access. Secret fields
are redacted in CLI `show configuration`, `| display set/json/xml` and compare
output.

## Legacy shorthand

The short-form commands documented in earlier releases (`set zone`,
`set interface ... zone ...`, `set address-book`, `set application`,
`set application-set`, `set policy ... match ... then ...`, `set nat`,
`set ipsec`, `set suricata`, `set management`, `set flow`, and their `delete`
forms) remain supported and produce the same configuration model as the SRX
hierarchy.

## Differences from Junos SRX

- Address-book entries are flat address/CIDR values for legacy books; global
  named addresses, DNS names and address sets are supported under
  `security address-book global`.
- Policy order is stored as a single ordered list; first-match is applied
  within each zone pair.
- `load set` and `load merge` apply set lines on top of the current candidate;
  `load override` replaces the candidate. Files and `load ... terminal` input
  are read on the CLI host.
- `edit`, `up`, `top`, Tab completion, `?` and line editing are implemented in
  the `arcafwctl` client; the daemon receives complete configuration commands
  and the current context for scoped `show` output.
- Inactive policies are still syntax/validation checked at commit time; they
  are skipped when matching flows and when rendering VPP/nftables rules.
