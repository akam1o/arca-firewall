# Address books, DNS names, schedules and policy diagnostics

English | [日本語](policies.ja.md)

This guide covers the objects a security policy can refer to besides literal
prefixes and ports: named addresses, address sets, DNS names, built-in
applications and schedules. It also covers the policy description and log
options and the commands that explain how policies are evaluated.

These objects are Experimental (L2): they are covered by unit tests, and the
release gate sends no traffic through policies that reference them. See the
[feature matrix](feature-matrix.md).

## Global address book

```
set security address-book global address office-a 192.0.2.0/24
set security address-book global address office-b 198.51.100.0/24
set security address-book global address web dns-name app.example.com
set security address-book global address-set office address office-a
set security address-book global address-set office address office-b
```

Policies refer to the names in `source-address` and `destination-address`:

```
set security policies from-zone trust to-zone untrust policy allow-office match protocol tcp destination-port 443 source-address [ office-a office-b ]
set security policies from-zone trust to-zone untrust policy allow-office then permit
set security policies from-zone trust to-zone untrust policy allow-web match application arca-https destination-address web
set security policies from-zone trust to-zone untrust policy allow-web then permit
set security policies from-zone trust to-zone untrust policy allow-any match protocol tcp destination-port 443 source-address any
```

- A single value is a literal IP address or prefix, a named address, an
  address set, or an address book defined with
  `set security address-book <name> address <ip-or-cidr>`. A bracketed list
  `[ name1 name2 ]` matches the union of the named members.
- `source-address any` and `destination-address any` remove the address
  constraint.
- A named address holds any number of prefixes and DNS names. An address set
  holds named addresses, other address sets and address books. A set that
  contains itself, directly or indirectly, is rejected.
- A name can be used for only one of a named address, an address set and an
  address book. A policy that refers to an undefined name is rejected at
  commit.

Remove a single entry or a whole object. Each line below is a separate
example. Removing the last entry of a named address removes the address, and a
commit is rejected while a policy or an address set still refers to a removed
name:

```
delete security address-book global address-set office address office-b
delete security address-book global address office-b address 198.51.100.0/24
delete security address-book global address web dns-name app.example.com
delete security address-book global address office-a
```

`show security address-book` lists the named addresses, the address sets and
the address books. A DNS name is shown with the addresses it currently resolves
to, or `(unresolved)`.

## DNS names

- The daemon resolves each `dns-name` with the system resolver of the firewall
  host and uses every IPv4 and IPv6 address in the answer. The firewall host
  therefore needs a working resolver configuration.
- Names are resolved when the daemon starts and when a configuration is
  committed, and again every 5 seconds. The DNS TTL is not used. Rules are
  applied again only when the set of addresses changes.
- When a lookup fails or returns no address, the previous addresses stay in
  use and the daemon logs `dns lookup <name> failed: <error>`. A name that has
  never resolved contributes no address; a policy whose only address constraint
  is such a name matches no traffic.
- The resolved addresses are written into the rules as literal addresses, both
  for transit traffic in VPP and for `to-zone local` traffic in nftables. The
  firewall does not observe the DNS answers that clients receive, so a client
  that gets a different address from its own resolver is not matched.
- The VPP plugin removes the sessions of a rule that changes, so a change in
  the resolved addresses can end established transit sessions of that policy.

## Built-in applications

These applications exist without being defined:

| Application | Protocol | Port |
| --- | --- | --- |
| `arca-https` | tcp | 443 |
| `arca-http` | tcp | 80 |
| `arca-ssh` | tcp | 22 |
| `arca-dns` | udp | 53 |
| `arca-icmp` | icmp | - |

An application defined in the configuration with one of these names replaces
the built-in definition. Built-in applications can be members of an application
set.

`match application any` in a policy or a NAT rule matches every protocol and
port. `any` is not an application definition and cannot be a member of an
application set. Where the configuration defines an application or an
application set named `any`, that definition is used. It cannot be deleted
while a policy or a NAT rule refers to it, because the reference would then
match every protocol and port.

`match dynamic-application` matches on the application that the firewall
identifies from the first bytes of a flow. It is Experimental and is not in
release 1.2.0. With it, `match application junos-defaults` stands for the
default ports of the applications named, and `junos-defaults` cannot be the
name of an application or an application set; see
[application identification](application-identification.md).

## Schedules and policy fields

```
set security schedules work daily start-time 09:00 end-time 17:00 days mon tue wed thu fri
set security schedules night start-time 22:00 end-time 06:00
set security policies from-zone trust to-zone untrust policy allow-office description allow office hours
set security policies from-zone trust to-zone untrust policy allow-office scheduler-name work
set security policies from-zone trust to-zone untrust policy allow-office then log session-init
set security policies from-zone trust to-zone untrust policy allow-office then log session-close
```

- A schedule is one daily window, `start-time` to `end-time` in `HH:MM`, with
  an optional list of days: `sun` to `sat`, `weekdays` or `weekend`. Without
  `days` the window applies every day. The start time is included and the end
  time is not.
- Times are in the local time zone of the firewall host, with a resolution of
  one minute.
- When `end-time` is earlier than `start-time` the window runs past midnight.
  The day filter is applied to the current day, not to the day the window
  started: `start-time 22:00 end-time 06:00 days fri` is active on Friday from
  00:00 to 06:00 and from 22:00 to 24:00.
- A policy with `scheduler-name` is in effect only inside the window. Outside
  it the policy is left out of the VPP and nftables rules, so the next matching
  policy or the default deny applies. The daemon checks schedules every
  5 seconds. When the window closes, the VPP plugin also removes the transit
  sessions that the policy created. A policy that refers to an undefined
  schedule is rejected at commit.
- With `then log session-init` or `then log session-close`, the daemon writes
  a `session-init` or `session-close` log line naming the rule when a session
  that matched the policy is created or closed.
- `description`, `scheduler-name` and the two log options are set and deleted
  independently:

```
delete security policies from-zone trust to-zone untrust policy allow-office description
delete security policies from-zone trust to-zone untrust policy allow-office scheduler-name
delete security policies from-zone trust to-zone untrust policy allow-office then log session-close
delete security schedules night
```

## Policy diagnostics

```
arca-fw> show security policies diagnostics
arca-fw> show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 203.0.113.10 destination-port 443
```

`show security policies diagnostics` (alias `show security policy-diagnostics`)
prints one row per policy with the columns `POLICY`, `FROM`, `TO`, `STATUS`,
`SHADOWED-BY`, `HITS` and `REASON`. In configuration mode it evaluates the
candidate configuration.

| Status | Meaning |
| --- | --- |
| `inactive` | The policy is disabled with `deactivate` |
| `shadowed` | An earlier policy of the same zone pair covers every match criterion; `SHADOWED-BY` names it |
| `unused` | Not shadowed, and the hit counter is 0 |
| `used` | Not shadowed, and the hit counter is above 0 |

- A policy is shadowed when an earlier, enabled policy matches at least the
  same protocols and ports, source addresses and destination addresses. Names
  and DNS names are compared by the addresses they currently resolve to. An
  earlier policy with a schedule shadows only policies with the same schedule.
- `HITS` is the rule counter read from the data plane.
- When the policy's schedule is currently outside its window, `REASON` ends
  with `schedule <name> currently inactive`.

`show security policy-match` evaluates one flow against the policies of a zone
pair and prints the action, the rule that applies, and every rule that matches.
Policies that are deactivated or outside their schedule are skipped. It
evaluates the configuration only; no packet is sent.
`show security match-policies` makes the same evaluation with the argument
names of Junos (`source-ip`, `destination-ip`, `source-port`,
`destination-port` and `protocol`).

Where policies match on `dynamic-application`, an earlier policy shadows a
later one only when it also covers its applications, and both commands take
`dynamic-application <application>` for the decision once the flow is
identified; see
[application identification](application-identification.md#show-commands).

## Limitations

- DNS names follow the firewall host's resolver with a 5-second refresh, not
  the TTL of each record and not the answers seen by clients. Wildcard names
  are not supported.
- The DNS lookup runs inside the daemon's 5-second maintenance cycle. A slow
  resolver delays other CLI and API requests until the lookup returns.
- A schedule is one daily window with a day filter. There are no calendar
  dates and no multiple windows in one schedule.
- A schedule change takes up to 5 seconds to reach the data plane.
- Shadowing is computed from the configuration and the current DNS results, so
  the result can change when a DNS answer changes.
