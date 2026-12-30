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
