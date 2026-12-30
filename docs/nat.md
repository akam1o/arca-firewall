# NAT pools, twice NAT and hairpin NAT (v0.20)

English | [日本語](nat.ja.md)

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
- New sessions select the first pool address that has a free translated port
  (or the same source port when no port range is configured). When all pool
  addresses/ports are exhausted, the new flow is dropped and the NAT translation
  failure counter is incremented; existing sessions are preserved.
- `show security nat` displays `pool:<name>` for pool translations and
  `show security nat` / Prometheus report NAT translation failures.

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
  set); an optional source `port-range` selects the translated source port.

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

## Limitations

- NAT pools are IPv4-only; DNAT destination pools are not implemented.
- Twice/hairpin rules use a single source translation address (not a pool).
- Hairpin routing and ARP/neighbor setup for the translated internal address are
  environment responsibilities; the plugin performs translation, not routing.
- Existing sessions keep their allocated pool address/port until expiry even if
  the pool is edited; removed NAT rules still invalidate related sessions on
  config reload.
