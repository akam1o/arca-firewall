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
set security screen ids-option edge-screen tcp syn-flood attack-threshold 100 timeout 60
set security screen ids-option edge-screen tcp land
set security screen ids-option edge-screen icmp ping-of-death
set security screen ids-option edge-screen icmp ip-sweep threshold 50
set security screen ids-option edge-screen udp flood threshold 200
set security screen ids-option edge-screen ip source-route-option
set security zones security-zone trust screen edge-screen
set security zones security-zone untrust screen edge-screen
```

- Supported options include `tcp syn-flood` (optional `attack-threshold`,
  `source-threshold`, `destination-threshold`, `timeout`), `tcp land`,
  `tcp winnuke`, `tcp tcp-sync`, `icmp ping-of-death`, `icmp ip-sweep
  [threshold <n>]`, `icmp fragment`, `icmp large`, `udp flood [threshold <n>]`,
  `ip source-route-option`, `ip tear-drop`, `ip unknown-protocol` and
  `ip spoofing`.
- The same profile can be bound to multiple zones; each zone receives the
  profile's settings in the VPP plugin configuration (`SCREEN <zone>
  <profile> <syn-flood> <ip-sweep> <udp-flood> <flags> <active>`). Deleting a
  profile that is still bound to a zone is rejected.
- The VPP plugin enforces TCP land, SYN-flood, UDP-flood and IP-sweep
  thresholds with per-zone counters; `show security screen` lists profiles,
  bound zones and options, and Prometheus exposes
  `arca_firewall_zone_drops_total{zone="<zone>",reason="screen"}`.
- `delete security screen ids-option <name> [option]` removes a profile or an
  option; `delete security zones security-zone <zone> screen` unbinds it.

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
- Screen profiles store and render all listed options; v0.27.1 VPP plugin
  enforcement covers TCP land, SYN-flood, UDP-flood and IP-sweep thresholds.
  Ping-of-death, WinNuke, TCP sync, ICMP fragment/large, IP source-route,
  tear-drop, unknown-protocol and spoofing flags are accepted for configuration
  compatibility and reserved for future packet-level enforcement.
