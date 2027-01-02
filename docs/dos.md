# DoS protection, rate limits and source spoofing protection (v0.16)

English | [日本語](dos.ja.md)

v0.16 adds per-zone DoS thresholds, new-session/packet rate limits and source
address spoofing protection to the VPP `arca_fw` plugin.

## Configuration

Per-zone settings are configured under `security zones security-zone <zone>
protection`:

```
set security zones security-zone trust protection max-sessions 1000
set security zones security-zone trust protection session-rate 100
set security zones security-zone trust protection session-burst 200
set security zones security-zone trust protection packet-rate 10000
set security zones security-zone trust protection packet-burst 20000
set security zones security-zone trust protection anti-spoof
set security zones security-zone trust protection allowed-source 192.0.2.0/24
```

- `max-sessions <n>`: maximum concurrent sessions originating from this zone.
  New sessions beyond the limit are dropped; existing sessions continue.
- `session-rate <n>` / `session-burst <n>`: token bucket for new sessions per
  second originating from this zone. Burst defaults to the rate when omitted.
  Existing sessions bypass the bucket.
- `packet-rate <n>` / `packet-burst <n>`: token bucket for new-flow packets
  (packets that do not match an existing session) arriving from this zone.
  Established sessions bypass the bucket. Burst defaults to the rate.
- `anti-spoof` enables source spoofing protection for the zone. Packets whose
  source address is not in `allowed-source` entries are dropped before session
  lookup. `allowed-source` accepts literal IP/CIDR values or global/legacy
  address-book names; at least one allowed source is required when
  `anti-spoof` is enabled.
- `delete security zones security-zone <zone> protection [field]` removes a
  field or the whole protection configuration.

`show configuration | display set` round-trips all fields.

## Counters and display

The plugin reports per-zone counters; inspect them with:

```
show security zones protection
show security zones
```

The table shows the configured thresholds, allowed source list and counters:

- `SESSION-DROPS`: new sessions dropped by `max-sessions`
- `RATE-DROPS`: new sessions dropped by `session-rate`/`session-burst`
- `PACKET-DROPS`: new-flow packets dropped by `packet-rate`/`packet-burst`
- `SPOOF-DROPS`: packets dropped by `anti-spoof`

Prometheus metrics expose the same counters:

```
arca_firewall_zone_drops_total{zone="trust",reason="session_limit"}
arca_firewall_zone_drops_total{zone="trust",reason="rate_limit"}
arca_firewall_zone_drops_total{zone="trust",reason="packet_rate"}
arca_firewall_zone_drops_total{zone="trust",reason="spoof"}
```

## Security screens (v0.27.1)

Reusable screen profiles are configured under `security screen ids-option` and
bound to one or more zones:

```
set security screen ids-option edge-screen tcp syn-flood attack-threshold 100
set security screen ids-option edge-screen tcp land
set security screen ids-option edge-screen icmp ip-sweep threshold 5000
set security screen ids-option edge-screen udp flood threshold 200
set security zones security-zone trust screen edge-screen
set security zones security-zone untrust screen edge-screen
```

- The data plane enforces four options: `tcp land`, `tcp syn-flood
  attack-threshold <n>`, `udp flood threshold <n>` and `icmp ip-sweep
  threshold <n>`. See [What a screen enforces](#what-a-screen-enforces) for
  their exact meaning, which differs from Junos SRX.
- The parser also accepts `tcp syn-flood` without `attack-threshold` or with
  `source-threshold`, `destination-threshold` or `timeout`, `tcp winnuke`,
  `tcp tcp-sync`, `icmp ping-of-death`, `icmp ip-sweep` and `udp flood`
  without a threshold, `icmp fragment`, `icmp large`,
  `ip source-route-option`, `ip tear-drop`, `ip unknown-protocol` and
  `ip spoofing`. None of these has any effect on traffic, so a commit that
  contains one is refused with `security screen ids-option <name> <option> is
  not enforced by the data plane; delete it`. A stored configuration that
  already contains them still loads: the daemon logs each one at startup,
  `show security screen` marks it `(not enforced)`, and the next commit is
  refused until it is deleted.
- The same profile can be bound to multiple zones; each zone receives the
  profile's settings in the VPP plugin configuration (`SCREEN <zone>
  <profile> <syn-flood> <ip-sweep> <udp-flood> <flags> <active>`). Deleting a
  profile that is still bound to a zone is rejected.
- `show security screen` lists profiles, bound zones and options, and
  Prometheus exposes
  `arca_firewall_zone_drops_total{zone="<zone>",reason="screen"}`.
- `delete security screen ids-option <name> [option]` removes a profile or an
  option; `delete security zones security-zone <zone> screen` unbinds it.

### What a screen enforces

A screen is checked for packets that arrive from a zone it is bound to and do
not belong to an established session. Packets of established sessions are
never dropped by a screen.

| Option | Effect in the data plane |
| --- | --- |
| `tcp land` | Drops a TCP packet whose source and destination addresses are equal and whose source and destination ports are equal. |
| `tcp syn-flood attack-threshold <n>` | Rate limit of `<n>` per second on TCP packets with the SYN flag. |
| `udp flood threshold <n>` | Rate limit of `<n>` per second on UDP packets. |
| `icmp ip-sweep threshold <n>` | Rate limit of `<n>` per second on packets of every protocol, not only ICMP. |

- The limits count all sources and destinations of the zone together. There
  is no per-source or per-destination tracking, no SYN proxy or SYN cookie, and
  no detection of one source probing many addresses.
- A TCP SYN or UDP packet is counted against its own limit and then against
  the `ip-sweep` limit, so `ip-sweep threshold` caps the rate of all new flows
  from the zone and must be set above the expected new-flow rate.
- Each limit is a token bucket refilled once per second with a burst equal to
  the threshold. The bucket is kept separately in each of the 64 partitions of
  the session table, and a packet is assigned to a partition by a hash of its
  addresses, protocol and ports. Packets of one flow share one bucket; traffic
  spread over many flows can therefore reach up to 64 times the threshold for
  the zone as a whole.
- Dropped packets are counted per zone (`reason="screen"`).

SRX difference: on Junos, `syn-flood attack-threshold` starts SYN proxying for
a destination, `udp flood threshold` counts packets to one destination, and
`ip-sweep threshold` is an interval in microseconds within which one source
sends ICMP to ten addresses. Here all three are plain per-zone packet rates in
packets per second.

## Behavior and limitations

- All checks are applied in the VPP transit data plane per source zone; the
  Linux management plane (`to-zone local`) keeps its existing management
  allowlist behavior.
- Existing sessions are not expired or throttled by these thresholds; only
  new-flow packets/sessions are subject to rate limits and anti-spoof checks.
- Rate counters use second-granularity token buckets (`arca_now` seconds).
- Zone thresholds apply independently to IPv4 and IPv6 packets using the same
  zone counters.
- Source spoofing protection validates source prefixes configured in
  `allowed-source`; it does not learn connected subnets automatically.
- Screen enforcement covers TCP land and the SYN-flood, UDP-flood and IP-sweep
  rate limits described under
  [What a screen enforces](#what-a-screen-enforces). Ping-of-death, WinNuke,
  TCP sync, ICMP fragment/large, IP source-route, tear-drop, unknown-protocol
  and spoofing, and the SYN-flood source/destination thresholds and timeout,
  are not enforced and cannot be committed.
