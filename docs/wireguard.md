# WireGuard VPN (v0.35)

English | [日本語](wireguard.ja.md)

v0.35 adds WireGuard interfaces and peers applied through the VPP WireGuard
plugin, with per-client access control through zone policies, split/full tunnel
guidance and credential revocation.

## Configuration

```
set security zones security-zone vpn
set security zones security-zone trust
set security zones security-zone untrust
set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 zone untrust

set security policies from-zone vpn to-zone trust policy allow-client1 \
    match source-address 10.8.0.2/32 protocol tcp destination-port 443
set security policies from-zone vpn to-zone trust policy allow-client1 then permit
set security policies from-zone vpn to-zone trust policy deny-client2 \
    match source-address 10.8.0.3/32 protocol tcp destination-port 443
set security policies from-zone vpn to-zone trust policy deny-client2 then deny

set security wireguard interface wg0 listen-port 51820 \
    private-key <base64-private-key> source-address 198.51.100.1 \
    address 10.8.0.1/24 zone vpn mtu 1420
set security wireguard peer wg0 client1 public-key <base64-public-key> \
    endpoint 192.0.2.10 port 51820 allowed-ip 10.8.0.2/32 keepalive 25
set security wireguard peer wg0 client2 public-key <base64-public-key> \
    endpoint 192.0.2.11 port 51820 allowed-ip 10.8.0.3/32
```

- `security wireguard interface <name>` creates a VPP WireGuard interface.
  `listen-port` is the UDP port (default 51820), `private-key` is a 32-byte
  base64 key, `source-address` is the outer IPv4 source address, `address` is
  the inner IPv4 CIDR, and `zone` assigns the interface to a zone. `mtu` is
  optional; `disabled` keeps the configuration without applying it.
- `security wireguard peer <iface> <peer>` adds a peer with a 32-byte base64
  `public-key`, IPv4 `endpoint` and UDP `port` (default 51820), one or more
  IPv4 `allowed-ip` prefixes, optional `preshared-key` and
  `persistent-keepalive` (`keepalive` alias). Peers are stored per interface.
- `revoked` and `disabled` retain the peer in configuration/audit output but
  exclude it from the active VPP configuration. `delete security wireguard
  interface <name> [peer <peer>]` removes entries.
- `show configuration | display set` and NETCONF XML round-trip the WireGuard
  configuration. Human and `show security wireguard` output never prints
  private or preshared keys.

## Per-client access controls

The WireGuard interface belongs to a zone (for example `vpn`). Each peer is
identified by its inner source address (`allowed-ip`), so normal zone-pair
policies with `source-address <client-ip>/32` provide per-client permit/deny
decisions. In the example, `client1` can reach the protected HTTPS service while
`client2` is denied. Use separate WireGuard interfaces and zones when clients
need different zone-level policy sets.

## Split and full tunnels

- **Split tunnel:** configure the client's `AllowedIPs` to the protected
  networks (for example `10.10.0.0/24`) and the server peer's `allowed-ip` to the
  client's inner address (`10.8.0.2/32`). Only traffic to those networks enters
  the tunnel.
- **Full tunnel:** configure the client's `AllowedIPs = 0.0.0.0/0` (and an IPv6
  equivalent when used). On the server, permit `vpn -> untrust` policy for the
  client source address and configure SNAT/DNAT as required for internet egress.
  The server still uses `allowed-ip <client-address>/32` to authenticate/route
  the client's inner address.

## VPP mapping and revocation

On commit (and after VPP restart recovery) the daemon:

1. creates the interface with `wireguard create listen-port <port> private-key
   <key> src <source-address>`, renames it to the configured name when VPP
   assigns another `wgN` name, sets MTU/address and brings it up;
2. adds each active peer with `wireguard peer add <iface> [preshared-key <psk>]
   public-key <pub> endpoint <ip> allowed-ip <cidr>... dst-port <port>
   [persistent-keepalive <n>]`;
3. installs an `ip route add <allowed-ip> via <iface>` route for each peer
   prefix;
4. renders `IFACE <iface> <zone>` for the plugin so zone policies apply.

Unchanged interfaces are not recreated. When a peer is added, changed, revoked
or disabled, the interface is recreated without revoked peers and their routes
are removed; this drops the revoked peer's WireGuard session immediately. The
same happens when an interface is deleted or disabled. `show security
wireguard` displays interfaces, peers, allowed IPs and `active`/`revoked`/
`disabled` states; metrics export `arca_firewall_wireguard_interfaces` and
`arca_firewall_wireguard_peers`.

## Handling of keys

- The interface private key and peer preshared keys are masked as `********`
  in `show`, `show | display set`, `show | compare`, the audit log, REST/web
  output and support bundles, and in any error the daemon reports for a failed
  VPP command.
- The daemon configures VPP through `vppctl`, and both keys are arguments of
  the commands shown above. While such a command runs, a local user who can
  list processes can read the key from the process table. Restrict shell
  access to the firewall host accordingly.
- VPP writes every CLI command, including these, to its CLI log when
  `unix { log <file> }` is configured in `startup.conf`. Keep that file
  readable by root only, or leave the option out.
- `vppctl show wireguard interface` prints the private key in clear.

## Limitations

- VPP WireGuard in this integration uses IPv4 outer endpoints and IPv4 inner
  addresses/prefixes only; IPv6 WireGuard endpoints are not supported.
- Peers require a configured endpoint IPv4 address and UDP port. Dynamic
  endpoint learning without a configured endpoint is not exposed.
- One inner address CIDR is configured per WireGuard interface. Use additional
  WireGuard interfaces for additional inner subnets.
- Client configuration files are not generated by the daemon; configure the
  client with the peer's public key, endpoint, `AllowedIPs` and optional
  preshared key/keepalive.
