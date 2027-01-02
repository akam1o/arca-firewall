# NAT pools, twice NAT and hairpin NAT (v0.20)

English | [日本語](nat.ja.md)

**v0.49.2 (Experimental):** [Live checks](vpp-binary-api.md) on Debian 12/13 exercised TCP and UDP DNAT from `198.51.100.40:41004` to `192.0.2.2:41005`. The permit policy matched the translated destination. A separate SNAT rule translated `192.0.1.2` to `192.0.1.9` for port 41006. These checks exclude pools, twice NAT and hairpin NAT.

v0.20 extends IPv4 NAT with named SNAT address pools, combined source and
destination translation (twice NAT), and hairpin NAT for internal clients
reaching internal servers through a public address.

## NAT pools

```
set security nat pool web-pool address 198.51.100.1
set security nat pool web-pool address 198.51.100.2
set security nat pool web-pool port-range 40000-40100
set security nat snat snat-pool from-zone trust to-zone untrust protocol tcp destination-port 443 translate source-pool web-pool
delete security nat pool web-pool address 198.51.100.2
delete security nat pool web-pool
```

- A pool contains up to 16 IPv4 addresses and an optional default port range.
- An SNAT rule uses `translate source-pool <name>` instead of `translate source
  <ip>`. A rule `port-range` overrides the pool default range.
- New sessions select the first pool address that has a free translated port.
  When all pool addresses/ports are exhausted, the new flow is dropped and the
  NAT translation failure counter is incremented; existing sessions are
  preserved.
- `show security nat` displays `pool:<name>` for pool translations and
  `show security nat` / Prometheus report NAT translation failures.

## Source port translation

Source NAT (`snat`, `twice`, `hairpin` and `source` rule-set rules) shares one
translated address between many flows, so it always translates the source
port. The port is taken from the first range that is configured:

1. the rule's `port-range`;
2. for a pool rule, the pool's `port-range`;
3. otherwise 1024-65535.

The original source port is therefore not preserved, including when no
`port-range` is configured. `show security nat` prints the range in effect
(for example `source 198.51.100.1:1024-65535`). Static NAT maps addresses one
to one and does not translate ports.

## Twice NAT

```
set security nat twice twice-web from-zone trust to-zone untrust protocol tcp destination-port 8080 destination-address 203.0.113.10 translate source 192.0.2.1 translate destination 10.0.0.20 translate-port 80
```

- A `twice` rule matches original source/destination and translates both the
  destination (before policy evaluation, like DNAT) and the source (after
  policy permits, like SNAT).
- Policy lookup sees the original source and the translated destination/port.
- Reverse packets are translated back using the same session entry, providing
  bidirectional translation.
- The destination translation port is `translate-port` (or unchanged if not
  set); the translated source port is taken from the rule's `port-range`, or
  from 1024-65535 when none is configured.

## Hairpin NAT

```
set security nat hairpin hairpin-web from-zone trust to-zone trust protocol tcp destination-port 443 destination-address 198.51.100.10 translate source 192.0.2.1 translate destination 10.0.0.30 translate-port 443
set security policies from-zone trust to-zone trust policy allow-hairpin match protocol tcp destination-port 443 destination-address 10.0.0.30
set security policies from-zone trust to-zone trust policy allow-hairpin then permit
```

- `hairpin` uses the same bidirectional translation behavior as `twice`; it is
  typically used when the source and destination zones are the same (for
  example trust-to-trust) and an internal client connects to the firewall's
  external/public address.
- The packet is destination-translated before policy evaluation and
  source-translated after policy permit, so the internal server's reply returns
  through the firewall and is translated back for the client.
- Routing/neighbor resolution to the translated internal address must be
  configured on the firewall (for example a route via the internal interface
  and, on VPP, the corresponding adjacency/neighbor entry).

## Packet tracing and display

- `show security packet-trace` / `show security flow trace` predict
  `snat-pool`, `twice` and `hairpin` translations alongside policy decisions.
- `show configuration | display set` round-trips pools and all NAT rule kinds.

## NAT rule sets (v0.27.1)

NAT rules can also be grouped into ordered rule-sets under
`security nat source`, `destination` and `static`:

```
set security nat source pool web-pool address 198.51.100.1
set security nat source rule-set rs1 from zone trust
set security nat source rule-set rs1 to zone untrust
set security nat source rule-set rs1 rule broad match source-address 192.0.2.0/24 protocol tcp destination-port 443
set security nat source rule-set rs1 rule broad then source-nat pool web-pool
set security nat source rule-set rs1 rule narrow match source-address 192.0.2.10/32 protocol tcp destination-port 443
set security nat source rule-set rs1 rule narrow then source-nat address 198.51.100.9

set security nat destination pool in-pool address 192.0.2.20
set security nat destination rule-set ds1 from zone untrust
set security nat destination rule-set ds1 to zone trust
set security nat destination rule-set ds1 rule first match destination-address 198.51.100.10 destination-port 443
set security nat destination rule-set ds1 rule first then destination-nat pool in-pool

set security nat static rule-set ss1 from zone untrust
set security nat static rule-set ss1 to zone trust
set security nat static rule-set ss1 rule first match destination-address 203.0.113.10
set security nat static rule-set ss1 rule first then static-nat prefix 192.0.2.40
```

- `source` rule-set rules use `then source-nat pool <pool>` or
  `then source-nat address <ip>` (optional `port-range <start>-<end>`; see
  [Source port translation](#source-port-translation)).
- `destination` rule-set rules use `then destination-nat pool <pool>` or
  `then destination-nat address <ip>` (optional `port <port>`). Destination
  pools reuse the existing `security nat pool` model; the first pool address
  is used for single-address VPP DNAT translation.
- `static` rule-set rules match `destination-address <external-ip>` and use
  `then static-nat prefix <internal-ip>`. The rule-set `from zone` is the
  external zone and `to zone` is the internal zone; if `to zone` is omitted
  and only one other zone exists, it is inferred.
- Rules are evaluated in rule-set order and in rule order within each
  rule-set. The order is preserved by `show configuration | display set`,
  `show security packet-trace`, `show security nat` and the VPP plugin
  configuration. The first matching rule in a rule-set wins.
- `set security nat source pool ...` and `set security nat destination pool ...`
  are accepted as aliases for `set security nat pool ...`.
- `delete security nat <source|destination|static> rule-set <rs> [rule <name> [match ...|then] | from|to zone <zone>]`
  removes a rule-set, a rule or selected fields.

## Limitations

- NAT pools are IPv4-only. Destination NAT pools use the first pool address for DNAT translation.
- Twice/hairpin rules use a single source translation address (not a pool).
- Hairpin routing and ARP/neighbor setup for the translated internal address are
  environment responsibilities; the plugin performs translation, not routing.
- Existing sessions keep their allocated pool address/port until expiry even if
  the pool is edited; removed NAT rules still invalidate related sessions on
  config reload.
