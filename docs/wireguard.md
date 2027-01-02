# WireGuard VPN

English | [日本語](wireguard.ja.md)

arca-firewall creates WireGuard interfaces and peers in VPP with the VPP
WireGuard plugin. A WireGuard interface belongs to a zone, so the normal zone
policies decide what each peer reaches. Endpoints and inner prefixes are IPv4.

WireGuard is Experimental. The release tests send no traffic through a
WireGuard tunnel. The support status is listed in the
[feature matrix](feature-matrix.md).

Junos SRX has no WireGuard. The `security wireguard` hierarchy exists only in
arca-firewall.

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

The daemon does not generate keys. Create them with a WireGuard tool and enter
them in base64.

### Interface

`set security wireguard interface <name>` defines an interface. The name must
not be the name of an interface under `interfaces`.

| Keyword | Meaning |
| --- | --- |
| `listen-port <port>` | UDP port on which the interface listens. 1-65535, default 51820. |
| `private-key <key>` | Private key of the interface: 32 bytes in base64, with or without padding. Required. |
| `source-address <ip>` | IPv4 address that the firewall uses as the outer source address. Required. |
| `address <cidr>` | Inner IPv4 prefix of the interface. Required. The host bits are discarded: `10.8.0.1/24` is stored as `10.8.0.0/24`, and VPP assigns `10.8.0.0/24` to the interface. |
| `zone <zone>` | Zone of the interface. It has to be a configured zone other than `local`. Required. |
| `mtu <bytes>` | Packet MTU of the interface, 68-65535. Without it the VPP default applies. |
| `disabled` | Keeps the interface in the configuration and does not create it in VPP. `enabled true` clears it. |

### Peer

`set security wireguard peer <interface> <peer>` defines a peer of an
interface that already exists in the configuration.

| Keyword | Meaning |
| --- | --- |
| `public-key <key>` | Public key of the peer: 32 bytes in base64. Required. |
| `endpoint <ip>` | IPv4 address of the peer. Required. |
| `port <port>` | UDP port of the peer. 1-65535, default 51820. Alias: `dst-port`. |
| `allowed-ip <cidr>` | Inner IPv4 prefix of the peer. At least one is required. Repeat the keyword to add more. |
| `preshared-key <key>` | Optional preshared key: 32 bytes in base64. |
| `keepalive <seconds>` | Interval of keepalive packets, 0-65535. No keepalive is sent with 0 or without the keyword. Alias: `persistent-keepalive`. |
| `revoked`, `disabled` | Keeps the peer in the configuration and removes it from VPP. |

- Among the peers of one interface that are neither revoked nor disabled,
  each public key and each `allowed-ip` prefix can be used once.
- `set security wireguard interface <interface> peer <peer> ...` is an alias
  of the peer statement. `show | display set` prints the
  `peer <interface> <peer>` form.
- `delete security wireguard interface <name>` removes an interface with its
  peers. `delete security wireguard peer <interface> <peer>` and
  `delete security wireguard interface <interface> peer <peer>` remove one
  peer.
- No statement clears `revoked` or `disabled` on a peer or removes a single
  `allowed-ip`. Delete the peer and define it again.
- Commit refuses an active WireGuard interface when VPP has not loaded
  `wireguard_plugin.so`. See [System capabilities](capabilities.md).

## Per-client access control

The WireGuard interface belongs to a zone, `vpn` in the example. A peer is
identified by its inner source address (`allowed-ip`), so a zone policy with
`source-address <client-ip>/32` permits or denies one client. In the example,
`client1` reaches the HTTPS service and `client2` is denied. Use separate
WireGuard interfaces and zones when groups of clients need different sets of
policies.

## Split and full tunnels

- Split tunnel: on the client, set `AllowedIPs` to the protected networks, for
  example `10.10.0.0/24`. On the firewall, set `allowed-ip` of the peer to the
  inner address of the client (`10.8.0.2/32`). Only traffic to those networks
  enters the tunnel.
- Full tunnel: on the client, set `AllowedIPs = 0.0.0.0/0`. On the firewall,
  keep `allowed-ip <client-address>/32`, permit the client from `vpn` to
  `untrust` and add source NAT for Internet access as needed.

## How the configuration is applied

For each interface that is not disabled, the daemon runs `vppctl` commands in
this order:

1. It creates the interface
   (`wireguard create listen-port <port> private-key <key> src <source-address>`)
   and renames it when VPP returns a name other than the configured one.
2. It sets the MTU when one is configured, assigns the inner prefix and brings
   the interface up.
3. For each peer that is neither revoked nor disabled, it adds the peer
   (`wireguard peer add <interface> [preshared-key <key>] public-key <key> endpoint <ip> allowed-ip <cidr>... dst-port <port> [persistent-keepalive <seconds>]`)
   and a route for each of its prefixes
   (`ip route add <cidr> via <interface>`).

The plugin configuration binds the interface to its zone.

On commit, the daemon compares each interface and its active peers with the
previous configuration. An interface without a change is left untouched. When
the interface or any of its active peers changed, the daemon deletes the
interface with its routes (`wireguard delete <interface>`) and creates it
again, so every peer of that interface loses its session and has to complete a
new handshake. An interface that was deleted or disabled is removed from VPP
with its routes. An interface that is missing in VPP, for example after a VPP
restart, is created again.

## Revocation

To revoke a client, set `revoked` or `disabled` on its peer, or delete the
peer, and commit. The interface is created again without that peer and
without its routes, which ends the session of the revoked peer. The other
peers of the interface also negotiate again.

## Handling of keys

- The private key of an interface and the preshared key of a peer are shown as
  `********` in `show | display set`, `show | compare`, the audit log, the web
  UI, REST responses and the support bundle. `show configuration` and
  `show security wireguard` leave them out. NETCONF and gNMI return an empty
  value. Errors that the daemon reports for a failed VPP command do not
  contain the keys.
- The daemon configures VPP through `vppctl`, and both keys are arguments of
  the commands shown above. While such a command runs, a local user who can
  list processes can read the key from `/proc/<pid>/cmdline`. Restrict shell
  access to the firewall host.
- VPP writes every CLI command, including these, to its CLI log when
  `unix { log <file> }` is set in `startup.conf`. Keep that file readable by
  root only, or leave the option out.
- `vppctl show wireguard interface` prints the private key in clear text.

## Status

```
arca-fw> show security wireguard
WireGuard interface wg0: zone=vpn listen-port=51820 source=198.51.100.1 address=10.8.0.0/24 mtu=1420 state=up peers=1
  PEER     ENDPOINT    PORT   ALLOWED-IPS  KEEPALIVE  STATE
  client1  192.0.2.10  51820  10.8.0.2/32  25         active
  client2  192.0.2.11  51820  10.8.0.3/32  0          revoked
WireGuard active: interfaces=1 peers=1
```

- The output shows the active configuration, not the state in VPP. `state` is
  `up` or `disabled` for an interface and `active`, `revoked` or `disabled`
  for a peer. `peers` counts the peers that are neither revoked nor disabled.
  `mtu=0` means that no MTU is configured.
- The command does not show whether a handshake completed. Use
  `vppctl show wireguard peer` for that.
- Without a WireGuard interface the command prints `WireGuard: disabled`.
- Metrics: `arca_firewall_wireguard_interfaces` is the number of interfaces
  that are not disabled and `arca_firewall_wireguard_peers` the number of
  their active peers.
- `show configuration | display set` and NETCONF XML carry every WireGuard
  statement.

## Limitations

- Outer endpoints, the inner prefix of the interface and `allowed-ip` are
  IPv4 only.
- A peer needs a configured endpoint address and port. A peer whose address
  is not known in advance cannot be defined.
- An interface has one inner prefix, and its host bits are discarded. Use
  further interfaces for further inner subnets.
- A change to an interface or to one of its peers interrupts every peer of
  that interface.
- The plugin has no rule for the encrypted UDP packets of a tunnel like the
  one that exempts IKE and ESP of an IPsec profile from zone policy. No test
  has sent traffic through a tunnel, so it is not established which zone
  policies those packets need.
- The daemon generates neither keys nor client configuration files. Configure
  the client with the public key of the firewall, its endpoint, `AllowedIPs`
  and, when used, the preshared key and keepalive.

## Verification

All checks of WireGuard on the current tree are Go tests. They run with
`go test` and need no VPP. Nothing has been run against VPP on the current
tree: interface creation in VPP, the handshake, traffic through a tunnel and
the effect of a revocation on a live session are `NOT_RUN` at L3 and L4. The
release gate contains no WireGuard entry, and no lab run is recorded for
WireGuard.

L1 tests check one package. L2 tests run the daemon or the VPP driver against
a fake data plane or a stand-in `vppctl` and compare the commands that would
be sent.

| Subject | Level | Tests |
| --- | --- | --- |
| Syntax, validation and round trip | L1 | `TestWireGuardConfigPerClientPoliciesSplitFullAndRoundTrip`, `TestWireGuardAndRemoteAccessValidation` in `internal/config`; `TestVPNConfigXMLRoundTrip` in `internal/netconf` |
| Commands sent to VPP | L2 | `TestWireGuardReconcilePeerRevocationAndWithdraw`, `TestWireGuardRenderInterfaceZone` in `internal/dataplane` |
| Revocation | L1, L2 | `TestWireGuardAndIKERevocationExcludesEffectiveConfig` in `internal/config`; `TestWireGuardReconcilePeerRevocationAndWithdraw` in `internal/dataplane`; `TestVPNDaemonStatusAndRevocation` in `internal/daemon` |
| Status and metrics | L2 | `TestVPNDaemonStatusAndRevocation` in `internal/daemon` |
| Masking of keys | L1, L2 | `TestRedactedCloneClearsSecretsAndPreservesStructure` in `internal/config`; `TestRedactSecretsCoversEverySecretStatement`, `TestRedactSecretsAbbreviatedKeywordsAndCommandText`, `TestSecretStatementsAreMaskedInAuditAndDisplaySet` in `internal/daemon`; `TestSecretArgumentsReachVppctlUnchanged`, `TestVPPRefusalEchoingSecretIsScrubbed` in `internal/dataplane` |
