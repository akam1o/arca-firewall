# Screens and zone protection

English | [日本語](dos.ja.md)

Zone protection and screens limit the traffic that arrives from a zone. Zone
protection sets a session limit, rate limits and a source address check for one
zone. A screen profile adds a land check and rate limits for TCP SYN packets,
UDP packets and new flows, and can be bound to several zones. The VPP plugin
`arca_fw` applies both.

Screens and zone protection are Experimental. The release tests send no traffic
through either. The support status is listed in the
[feature matrix](feature-matrix.md).

Every rate limit counts a zone as a whole and is kept separately in each of the
64 shards of the session table. No limit tracks a single source or destination.
See [How the rate limits are counted](#how-the-rate-limits-are-counted).

## Zone protection

Configure zone protection under
`security zones security-zone <zone> protection`:

```
set security zones security-zone trust protection max-sessions 1000
set security zones security-zone trust protection session-rate 100
set security zones security-zone trust protection session-burst 200
set security zones security-zone trust protection packet-rate 10000
set security zones security-zone trust protection packet-burst 20000
set security zones security-zone trust protection anti-spoof
set security zones security-zone trust protection allowed-source 192.0.2.0/24
```

| Keyword | Meaning |
| --- | --- |
| `max-sessions <n>` | Limit of concurrent sessions that were started from the zone. A new flow above the limit is dropped. Existing sessions continue. |
| `session-rate <n>` | Rate limit, per second, of new sessions started from the zone. |
| `session-burst <n>` | Size of the token bucket of `session-rate`. Requires `session-rate`. Default: the rate. |
| `packet-rate <n>` | Rate limit, per second, of packets from the zone that belong to no session. Packets of existing sessions are not counted. |
| `packet-burst <n>` | Size of the token bucket of `packet-rate`. Requires `packet-rate`. Default: the rate. |
| `anti-spoof` | Drops every packet from the zone whose source address is in none of the `allowed-source` prefixes. This includes packets of existing sessions. Requires at least one `allowed-source`. |
| `allowed-source <prefix>` | Source prefix that `anti-spoof` accepts: an IPv4 or IPv6 address or CIDR, or the name of an address-book entry or address set. Repeat the keyword to add more. Without `anti-spoof` it has no effect. |

- The numeric keywords take a value from 1 to 100000000.
- `anti-spoof` compares a packet with the prefixes of its own address family.
  When the zone lists only IPv4 prefixes, every IPv6 packet from the zone is
  dropped, and the reverse.
- The prefixes are not learned from interface addresses or routes. List every
  prefix that sends from the zone. The plugin accepts at most 128 prefixes for
  a zone.
- `delete security zones security-zone <zone> protection` removes the
  protection of the zone.
  `delete security zones security-zone <zone> protection <keyword>` removes
  one keyword, and `delete ... protection allowed-source <prefix>` one
  prefix.

SRX difference: Junos SRX has no `protection` statement under a security zone.
On SRX, session limits are screen options (`limit-session`) that count per
source or destination address. Here the limits count the zone as a whole.

## Screens

Define a screen profile under `security screen ids-option <name>` and bind it
to a zone with `security zones security-zone <zone> screen <profile>`:

```
set security screen ids-option edge-screen tcp syn-flood attack-threshold 100
set security screen ids-option edge-screen tcp land
set security screen ids-option edge-screen icmp ip-sweep threshold 5000
set security screen ids-option edge-screen udp flood threshold 200
set security zones security-zone trust screen edge-screen
set security zones security-zone untrust screen edge-screen
```

- A zone has one screen profile. One profile can be bound to several zones,
  and each zone counts its limits on its own.
- `delete security screen ids-option <name> <option>` removes one option.
  Removing the last option removes the profile.
- `delete security screen ids-option <name>` removes the profile. It is
  refused with `screen profile "<name>" is in use by zone "<zone>"` while a
  zone is bound to the profile.
- `delete security zones security-zone <zone> screen` removes the binding.

### What a screen enforces

The plugin enforces four options. It checks them for packets that arrive from
a zone bound to the profile and belong to no session. A screen never drops a
packet of an existing session.

| Option | Effect in the data plane |
| --- | --- |
| `tcp land` | Drops a TCP packet whose source and destination addresses are equal and whose source and destination ports are equal. |
| `tcp syn-flood attack-threshold <n>` | Rate limit of `<n>` per second on TCP packets with the SYN flag, SYN-ACK included. |
| `udp flood threshold <n>` | Rate limit of `<n>` per second on UDP packets. |
| `icmp ip-sweep threshold <n>` | Rate limit of `<n>` per second on packets of every protocol, not only ICMP. |

- The thresholds take a value from 1 to 100000000.
- The limits count all sources and destinations of the zone together. There
  is no per-source or per-destination tracking, no SYN proxy or SYN cookie, and
  no detection of one source probing many addresses.
- A TCP SYN or UDP packet is counted against its own limit and then against
  the `ip-sweep` limit. `ip-sweep threshold` therefore caps the rate of all
  new flows from the zone. Set it above the expected rate of new flows.
- A packet that the `ip-sweep` limit drops has already used a token of the SYN
  or UDP limit.
- The checks apply to IPv4 and IPv6.

SRX difference: on Junos, `syn-flood attack-threshold` starts SYN proxying for
a destination, `udp flood threshold` counts packets to one destination, and
`ip-sweep threshold` is an interval in microseconds within which one source
sends ICMP to ten addresses. Here all three are packet rates in packets per
second for a zone and a shard. On Junos, `tcp land` matches a SYN packet with
equal source and destination addresses. Here it also requires equal ports and
does not look at the TCP flags.

### Options that commit refuses

The parser accepts further options. The plugin does not act on them, so
`commit check`, `commit` and `commit confirmed` refuse a configuration that
contains one:

```
security screen ids-option <name> <option> is not enforced by the data plane; delete it
```

| Refused | Shown by `show security screen` as |
| --- | --- |
| `tcp syn-flood` without `attack-threshold` | `tcp syn-flood (not enforced: no attack-threshold)` |
| `tcp syn-flood` with `source-threshold`, `destination-threshold` or `timeout` | `tcp syn-flood attack-threshold <n> (source-threshold, destination-threshold, timeout not enforced)`, naming the keywords that are set |
| `icmp ip-sweep` without `threshold` | `icmp ip-sweep (not enforced: no threshold)` |
| `udp flood` without `threshold` | `udp flood (not enforced: no threshold)` |
| `tcp winnuke`, `tcp tcp-sync`, `icmp ping-of-death`, `icmp fragment`, `icmp large`, `ip source-route-option`, `ip tear-drop`, `ip unknown-protocol`, `ip spoofing` | The option followed by `(not enforced)` |

- When a configuration contains several such options, the error lists all of
  them, separated by `; `.
- A stored configuration that already contains such an option still loads and
  is applied. The option has no effect on traffic. At startup the daemon logs
  `warning: stored configuration: <message>` for each one, and the next commit
  is refused until the option is deleted.

## Order of checks

The plugin checks a packet received on an interface of a zone in this order:

1. `anti-spoof`.
2. Session lookup. A packet of an existing session skips the remaining
   checks.
3. `packet-rate`.
4. The screen of the zone: `tcp land`, then the SYN or UDP limit, then the
   `ip-sweep` limit.
5. Destination NAT, route lookup and security policy. A packet that no policy
   permits is dropped here.
6. `max-sessions`, then `session-rate`. A packet that passes creates the
   session.

- `packet-rate` and the screen also count packets that a policy denies
  afterwards. `max-sessions` and `session-rate` count only flows that a policy
  permits.
- For routed IPv6 packets the screen is checked after the route lookup,
  directly before the policy. ICMPv6 error messages (types 1 to 4) pass
  without the screen.
- Bridged packets go through the same checks in the same order.
- A session counts against the zone from which it was started. `max-sessions`
  compares with the number of such sessions in the whole zone, IPv4 and IPv6
  together.

## How the rate limits are counted

- `session-rate`, `packet-rate` and the three screen thresholds are token
  buckets. A new session or a packet takes one token. Once per second the
  bucket receives as many tokens as the rate, up to the burst. The burst of a
  screen threshold equals the threshold.
- The plugin keeps a separate bucket in each of the 64 shards of the session
  table. A hash of addresses, protocol and ports assigns a packet to a shard,
  so the packets of one flow use one bucket. Traffic that is spread over many
  flows can reach up to 64 times the configured rate for the zone as a whole.
  `max-sessions` is the exception: it is one count for the zone.
- IPv4 and IPv6 share the buckets and the counters of a zone.
- A commit updates the configuration of the plugin. A zone that stays in the
  configuration keeps its drop counters, and a bucket keeps its tokens when
  the commit does not change its rate, burst or threshold. A new zone starts
  with full buckets and counters at 0, and a changed limit with a full
  bucket. Release 1.1.0 and earlier filled every bucket and set every
  counter to 0 at each commit.
- When the plugin loads the whole configuration, which happens when the
  daemon starts and after a restart of VPP, it fills every bucket to its
  burst and sets the drop counters of every zone to 0.

## Status

```
arca-fw> show security zones protection
ZONE     MAX-SESSIONS  SESSION-RATE  SESSION-BURST  PACKET-RATE  PACKET-BURST  ANTI-SPOOF  ALLOWED       SESSION-DROPS  RATE-DROPS  PACKET-DROPS  SPOOF-DROPS
trust    1000          100           200            10000        20000         on          192.0.2.0/24  0              12          0             3
untrust  0             0             0              0            0             off         -             0              0           0             0
```

- The table lists every zone. `0` means that a limit is not set. `ALLOWED`
  shows the prefixes that `anti-spoof` accepts, with address-book names
  resolved, and `-` when `anti-spoof` is off.
- In configuration mode the settings are those of the candidate
  configuration. The counters always come from the plugin.
- `show security zones` prints the same table. On SRX that command lists the
  zones with their interfaces.

| Column | Counts |
| --- | --- |
| `SESSION-DROPS` | New flows dropped by `max-sessions` |
| `RATE-DROPS` | New flows dropped by `session-rate` |
| `PACKET-DROPS` | Packets dropped by `packet-rate` |
| `SPOOF-DROPS` | Packets dropped by `anti-spoof` |

```
arca-fw> show security screen
PROFILE      ZONES          OPTIONS
edge-screen  trust,untrust  tcp syn-flood attack-threshold 100, tcp land, icmp ip-sweep threshold 5000, udp flood threshold 200
```

- `show security screen` takes no argument and shows no counters. SRX has
  `show security screen ids-option <name>` and
  `show security screen statistics zone <zone>`. arca-firewall has only this
  table.
- Packets dropped by a screen are counted per zone. Read the count as
  `zone:<zone>:screen-drops` in `show security flow drop-statistics`, which
  also lists the four counters above (see
  [Flow diagnostics](diagnostics.md)), or as the metric with `reason="screen"`.
- `show security flow trace` prints `Anti-spoof: dropped` when the source
  address of the described flow is outside the `allowed-source` prefixes of
  its zone.
- `show configuration | display set` prints every statement of both
  hierarchies.

Prometheus metrics:

```
arca_firewall_zone_drops_total{zone="trust",reason="session_limit"}
arca_firewall_zone_drops_total{zone="trust",reason="rate_limit"}
arca_firewall_zone_drops_total{zone="trust",reason="packet_rate"}
arca_firewall_zone_drops_total{zone="trust",reason="spoof"}
arca_firewall_zone_drops_total{zone="trust",reason="screen"}
```

The metrics of a zone restart from 0 when the daemon or VPP restarts, and
when the zone is removed and added again. A commit keeps them.

## Limitations

- No limit is per source or per destination. One host can use up the limit of
  its whole zone.
- A rate limit applies per shard, so the zone as a whole can pass up to 64
  times the configured rate.
- The buckets are refilled once per second. A whole burst can pass within one
  second.
- After a restart of the daemon or of VPP, the buckets are full again and the
  drop counters return to 0. A commit keeps both for a zone that stays, except
  the bucket of a limit that the commit changes. No test sends packets
  through this (`NOT_RUN`).
- Existing sessions are not throttled or closed by any limit. Only
  `anti-spoof` drops packets of an existing session.
- Only the VPP plugin applies zone protection and screens. The nftables rules
  that the daemon generates for `to-zone local` policies contain none of these
  limits.
- A screen has no SYN proxy, no SYN cookie and no detection of scans or
  malformed packets. The options for those are refused at commit.

## Verification

All checks of screens and zone protection on the current tree are Go tests.
They run with `go test` and need no VPP. Nothing has been run against VPP on
the current tree: the drop of a packet by a limit, by a screen or by
`anti-spoof`, the counting per shard and the order of the checks are `NOT_RUN`
at L3 and L4. The release gate contains no entry for screens or zone
protection, and no lab run is recorded for them. The description of the data
plane in this guide follows the source of the plugin (L0).

L1 tests check one package. L2 tests run the daemon against a fake data plane
and compare the configuration and the counters that it exchanges with it.

| Subject | Level | Tests |
| --- | --- | --- |
| Syntax, validation and round trip of zone protection | L1 | `TestZoneProtectionConfig` in `internal/config` |
| Syntax, binding and round trip of screens | L1 | `TestScreenProfilesZoneReuseHostInboundAndRoundTrip` in `internal/config`; `TestNATRuleSetScreenAndHostInboundXMLRoundTrip` in `internal/netconf` |
| Options that commit refuses and their labels | L1, L2 | `TestCommitAcceptsScreenOptionsTheDataPlaneEnforces`, `TestCommitRejectsEachUnenforcedScreenOptionByName`, `TestCommitReportsEveryUnenforcedScreenOptionOfEveryProfile`, `TestScreenListingMarksUnenforcedOptions` in `internal/config`; `TestCommitRejectsUnenforcedScreenOptionByName`, `TestStoredConfigurationWithUnenforcedSettingsLoadsAndWarns` in `internal/daemon` |
| Configuration lines for the plugin and parsing of its counters | L1 | `TestRenderZoneProtectionAndParseZoneCounters`, `TestRenderVPPConfigNATRuleSetsAndScreens`, `TestScreenProfileIsActiveWheneverItCarriesAnEnforcedOption`, `TestParseVPPShowRulesWithShardsLine` in `internal/dataplane` |
| Status and metrics | L2 | `TestShowZoneProtectionAndMetrics`, `TestShowSecurityScreenAndNATRuleSets`, `TestFlowTraceOptionsAndDropStatistics` in `internal/daemon` |
