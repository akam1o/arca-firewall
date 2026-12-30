# Address books, DNS, schedules and policy diagnostics (v0.14)

English | [日本語](policies.ja.md)

v0.14 extends the SRX-style policy model with global named addresses, DNS
names, address sets, schedules, built-in applications, policy metadata/log
flags and shadowed/unused rule diagnostics.

## Global address book

```
set security address-book global address office-a 192.0.2.0/24
set security address-book global address office-b 198.51.100.0/24
set security address-book global address web dns-name app.example.com
set security address-book global address-set office address office-a
set security address-book global address-set office address office-b
delete security address-book global address office-b 198.51.100.0/24
delete security address-book global address-set office address office-b
```

Policies reference named addresses, address sets or legacy address books
directly:

```
set security policies from-zone trust to-zone untrust policy allow-office match protocol tcp destination-port 443 source-address [ office-a office-b ]
set security policies from-zone trust to-zone untrust policy allow-office then permit
set security policies from-zone trust to-zone untrust policy allow-web match application arca-https source-address web
set security policies from-zone trust to-zone untrust policy allow-web then permit
set security policies from-zone trust to-zone untrust policy allow-any match protocol tcp destination-port 443 source-address any
```

- A single value may be a literal IP/CIDR, a named address, an address set or
  a legacy address book. A bracketed list `[ name1 name2 ]` selects the union
  of its named members.
- `source-address any` / `destination-address any` clears the address
  constraint.
- `address-set` members may reference named addresses, other address sets or
  legacy address books; recursive sets are rejected.
- `dns-name` entries are resolved through the daemon host resolver (IPv4 and
  IPv6 addresses). The daemon refreshes DNS results periodically (every 5
  seconds in the service monitor loop) and reapplies the data plane when
  resolved addresses change. A failed lookup keeps the previous resolution.
- Resolved addresses are rendered into VPP rules and Linux nftables management
  sets as concrete CIDRs.

## Built-in applications

The following applications are always available without a user definition:

| Application | Protocol | Port |
| --- | --- | --- |
| `arca-https` | tcp | 443 |
| `arca-http` | tcp | 80 |
| `arca-ssh` | tcp | 22 |
| `arca-dns` | udp | 53 |
| `arca-icmp` | icmp | - |

User-defined applications with the same name take precedence. Built-in
applications can also be members of application sets.

## Schedules and policy fields

```
set security schedules work daily start-time 09:00 end-time 17:00 days mon tue wed thu fri
set security policies from-zone trust to-zone untrust policy allow-office description allow office hours
set security policies from-zone trust to-zone untrust policy allow-office scheduler-name work
set security policies from-zone trust to-zone untrust policy allow-office then permit
set security policies from-zone trust to-zone untrust policy allow-office then log session-init
set security policies from-zone trust to-zone untrust policy allow-office then log session-close
```

- Schedules use local time with minute granularity. `days` accepts weekday
  names (`mon`, `tue`, `wed`, `thu`, `fri`, `sat`, `sun`), `weekdays` and
  `weekend`; omitting `days` applies every day. Overnight windows where the end
  time is earlier than the start time are allowed.
- A policy with `scheduler-name` is active only inside the schedule window.
  Schedule state transitions trigger a data-plane reapply (checked periodically
  by the daemon monitor loop), and scheduled-off policies are omitted from VPP
  and nftables rules.
- `description`, `scheduler-name`, `then log session-init` and
  `then log session-close` are edited and deleted independently. When a
  session event matches a policy with the corresponding log flag, the daemon
  logs an explicit `session-init` / `session-close` line in addition to the
  existing session start/close log.
- `show configuration | display set` round-trips all of these fields.

## Policy diagnostics

```
show security policies diagnostics
show security policy-diagnostics
```

Diagnostics classify each policy:

- `inactive`: deactivated with `deactivate`
- `shadowed`: an earlier active policy in the same zone pair covers all of
  its match criteria (shadowed-by column identifies the earlier policy)
- `unused`: not shadowed and no traffic hits recorded
- `used`: not shadowed and at least one hit recorded
- `active`: active and not shadowed (when hit counters are unavailable)

Shadowing analysis is conservative: it compares protocol/port, resolved source
and destination address constraints (including named addresses, sets and DNS)
and schedules. An earlier policy with a different schedule is not treated as
covering a later policy.

## Limitations

- DNS names are resolved by the daemon host; DNS-based policy updates have the
  monitor refresh interval granularity, not per-query TTL precision.
- Schedules have daily windows and weekday filters only (no one-off calendar
  dates or multiple time ranges per schedule).
- Address sets are flat named unions; nested sets are supported but cycles are
  rejected.
- Shadowed/unused diagnostics are based on the current configuration and hit
  counters; dynamic DNS changes can change shadowing relationships over time.
