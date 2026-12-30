# Site-to-site IPsec VPN (v0.8, updated v0.21 and v0.28.1)

English | [日本語](ipsec.ja.md)

v0.8 adds IPv4 IKEv2 site-to-site IPsec VPN profiles applied through the VPP
IKEv2 and IPsec plugins. v0.21 adds IPv6 endpoints and traffic selectors,
certificate (RSA signature) authentication, NAT traversal (NAT-T), ESP over
UDP, and multiple traffic-selector pairs per profile. v0.28.1 adds separate
`security ike` (`proposal`, `policy`, `gateway`) and `security ipsec`
(`proposal`, `policy`, `vpn`) hierarchies so proposals and policies can be
reused across sites and VPNs can bind to an interfaces-managed tunnel such as
`st0.0`. The legacy `security ipsec profile` / `set ipsec profile` syntax
remains supported.

## Separate IKE and IPsec hierarchy (v0.28.1)

Define IKE and ESP proposals/policies once, bind each remote peer to an IKE
gateway, and bind each VPN to a tunnel interface and traffic selectors:

```
set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2
set interfaces st0 unit 0 zone untrust

set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15 lifetime-seconds 28800
set security ike policy ike_pol proposals ike_prop pre-shared-key <pre-shared-key>
set security ike gateway site_b_gw ike-policy ike_pol local-interface host-ens20 local-address 192.0.2.1 remote-address 198.51.100.2 initiator

set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-gcm-256 authentication-algorithm none lifetime-seconds 3600
set security ipsec policy ipsec_pol proposals esp_prop perfect-forward-secrecy keys group15
set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 198.51.100.0/24 initiate
```

(Use documentation addresses as shown; replace with your site addressing.)

- `security ike proposal <name>` supports `encryption-algorithm`
  (`aes-256-cbc`, `aes-192-cbc`, `aes-128-cbc`, `aes-256-gcm`,
  `aes-128-gcm`), `hash-algorithm` (`sha-256`, `sha-384`, `sha-512`, `sha-1`,
  `none`), `dh-group` (`group14`, `group15`, `group16`, `group19`, `group20`,
  `group21`, `group2`, `group5`) and `lifetime-seconds` (60..86400).
- `security ike policy <name>` references one or more `proposals`, and sets
  `pre-shared-key <key>` (or `pre-shared-key ascii-text <key>`), or
  `auth-method rsa-sig certificate <peer-cert-file>` (using the global
  `set security ipsec local-key`).
- `security ike gateway <name>` binds `ike-policy`, `local-interface`,
  `local-address` / `remote-address` (or `address`), optional identities,
  `nat-traversal false`, `udp-encapsulation` and `initiator`. If the gateway
  omits local/remote addresses, they are resolved from the bound tunnel
  interface's `tunnel source` / `tunnel destination`; when both are present they
  must match.
- `security ipsec proposal <name>` sets `protocol esp`, encryption and
  authentication algorithms, and lifetime. `security ipsec policy <name>`
  references one or more proposals and optional
  `perfect-forward-secrecy keys <group>`.
- `security ipsec vpn <name>` binds `bind-interface st0.0` (st<N> or st<N>.0),
  `ike gateway <gateway>`, `ike ipsec-policy <policy>`, one or more
  `traffic-selector local <cidr> remote <cidr>` pairs, optional `zone`,
  `protocol`/`port-range` narrowing and `initiate`. The zone is taken from the
  tunnel interface's unit zone when `zone` is omitted. Binding the same tunnel
  interface to two VPNs is rejected.
- Proposals and policies are reusable: multiple gateways can reference the same
  IKE policy/proposal and multiple VPNs can reference the same IPsec
  policy/proposal. VPN names must not collide with legacy profile names.
- The effective VPN is converted to the same VPP IKEv2/IPsec profile model as
  legacy profiles, using the bound tunnel interface (`st0.0` uses the logical
  `st0` interface created by `interfaces st0 tunnel ...`). Removing a VPN
  withdraws its profile and remote-subnet routes but leaves an
  interfaces-managed `st0` interface in place.
- `arcafwctl show security ike [proposals|policies|gateways]` lists the IKE
  hierarchy; `show security ipsec` lists effective legacy and VPN profiles with
  their tunnel interface. `show configuration | display set` and NETCONF XML
  round-trip the new hierarchy.

## Legacy profile configuration

Configure an IPsec profile on each firewall and assign its tunnel interface to a
zone. Traffic entering/leaving the tunnel is evaluated by the normal zone
policies (including stateful sessions), so permit rules for the protected
subnets are still required.

IPv4 PSK example:

```
arca-fw# set ipsec profile site_b zone untrust interface host-ens20 \
    local-address 10.10.2.1 remote-address 10.10.2.2 \
    local-subnet 10.10.1.0/24 remote-subnet 10.20.1.0/24 \
    pre-shared-key <pre-shared-key> initiator
arca-fw# set ipsec profile site_a zone untrust interface host-ens20 \
    local-address 10.10.2.2 remote-address 10.10.2.1 \
    local-subnet 10.20.1.0/24 remote-subnet 10.10.1.0/24 \
    pre-shared-key <pre-shared-key>
arca-fw# commit check
arca-fw# commit
```

IPv6 with multiple traffic selectors, NAT-T and ESP over UDP:

```
arca-fw# set security ipsec profile site6 zone untrust interface host-ens20 \
    local-address 2001:db8:1::1 remote-address 2001:db8:2::1 \
    local-subnet 2001:db8:10::/64 remote-subnet 2001:db8:20::/64 \
    local-subnet 2001:db8:11::/64 remote-subnet 2001:db8:21::/64 \
    pre-shared-key <pre-shared-key> initiator \
    nat-traversal true udp-encap
```

Certificate authentication (RSA signature):

```
arca-fw# set ipsec local-key /etc/arca-firewall/ipsec/local.key
arca-fw# set security ipsec profile site_cert zone untrust interface host-ens20 \
    local-address 198.51.100.1 remote-address 203.0.113.2 \
    local-subnet 10.10.1.0/24 remote-subnet 10.20.1.0/24 \
    auth-method rsa-sig certificate /etc/arca-firewall/ipsec/peer.pem
```

`local-key` is the PEM private key used by VPP to sign IKEv2 AUTH payloads;
`certificate` is the peer's PEM X.509 certificate whose public key is used to
verify the peer's signature. Both files must be readable by VPP.

Profile fields:

| Field | Meaning |
| --- | --- |
| `name` | Profile name (letters, digits, underscore; max 48 chars) |
| `zone` | Zone assigned to the tunnel interface `ipsec-<name>` |
| `interface` | VPP interface whose address is used as the local IKE endpoint |
| `local-address` / `remote-address` | IPv4 or IPv6 WAN endpoints (same family) |
| `local-id` / `remote-id` | Optional IKE identities (default: endpoint addresses; IPv4, IPv6 or FQDN) |
| `local-subnet` / `remote-subnet` | IPv4 or IPv6 traffic selectors (CIDRs); repeat both keywords to configure multiple pairs |
| `pre-shared-key` | IKEv2 PSK (8-128 chars, no whitespace); default `auth-method psk` |
| `auth-method` | `psk` or `rsa-sig` |
| `certificate` | Peer PEM certificate for `rsa-sig` authentication |
| `local-key` | Alias for `set ipsec local-key <file>` (global local private key) |
| `nat-traversal` | `true` (default, VPP NAT-T enabled) or `false` (emit `disable natt`) |
| `udp-encap` | Force ESP over UDP 4500 (useful behind NAT when required) |
| `initiator` | Set on one side to initiate the IKEv2 SA |
| `protocol` / `port-range` | Optional traffic-selector narrowing (`any`, `tcp`, `udp`, `icmp`) |

The profile name is restricted to letters, digits and underscores because the
VPP IKEv2 CLI token parser does not accept hyphens.

`set ipsec profile` can be used with the keywords above in any order. Use
`delete ipsec profile <name>` to remove a profile and its tunnel/route, and
`delete ipsec local-key` to remove the global local key path.

## IPv6 and multiple traffic selectors

- Endpoints must be both IPv4 or both IPv6. Each `local-subnet`/`remote-subnet`
  pair must use the same address family, and all pairs in a profile must use the
  same family. Outer endpoints and inner selectors may use different families
  (IPv4-in-IPv6 and IPv6-in-IPv4 are handled by the IPIP tunnel and VPP).
- Repeat `local-subnet`/`remote-subnet` pairs to configure multiple traffic
  selectors in one profile. Each remote selector is installed as a route via
  the tunnel interface.
- VPP 26.10 IKEv2 profiles hold one local and one remote traffic-selector range.
  For multiple pairs, arca-firewall negotiates the smallest covering CIDR for
  each side and routes only the configured remote selectors through the tunnel;
  zone policies still filter the protected traffic. Use separate profiles if
  peers require exact per-pair TS negotiation.

## NAT traversal

- NAT-T is enabled by default in VPP IKEv2. Use `nat-traversal false` (or the
  `disable-natt` flag) to disable it.
- With NAT-T active, IKE and ESP use UDP 4500. `udp-encap` forces ESP over UDP
  even when NAT-T detection is not triggered.
- The `arca_fw` plugin bypasses locally terminated IKE/ESP-in-UDP traffic
  matching configured endpoint pairs (UDP 4500 and protocol 50) for both IPv4
  and IPv6 after the inner packet has already been evaluated by zone policy.

## VPP mapping

For each effective profile (legacy or derived from `security ipsec vpn`) the
daemon:

1. sets the global local key (`set ikev2 local key <file>`) when configured;
2. for legacy profiles creates an IPIP tunnel (`create ipip tunnel src <local>
   dst <remote>`) and renames it to `ipsec-<profile>`; VPN profiles use their
   bound tunnel interface (for example `st0` for `bind-interface st0.0`);
3. assigns a deterministic tunnel address (`169.254.0.0/16` for IPv4 inner
   selectors or `fd00::/8` for IPv6 inner selectors) to enable input on the
   tunnel interface;
4. adds `IFACE ipsec-<profile> <zone>` to the `arca_fw` plugin configuration;
5. configures the VPP IKEv2 profile (PSK or RSA signature/certificate, local/
   remote IDs, traffic selectors, responder interface/address, tunnel
   interface, optional `disable natt` and `udp-encap`) and initiates the SA
   when `initiator` is set;
6. adds a route for each `remote-subnet` via the tunnel interface.

Fixed transforms:

- IKE: AES-CBC-256, HMAC-SHA2-256-128, DH group modp-2048
- ESP: AES-CBC-256, HMAC-SHA2-256-128

The package depends on `vpp-crypto-engines`, which provides the synchronous
crypto handlers required by VPP IPsec. Restart VPP after installing/upgrading
the crypto engine package.

## Status and operations

- `arcafwctl show security ike` lists IKE proposals, policies and gateways;
  `arcafwctl show security ipsec` lists effective profiles (legacy and VPN,
  including auth, NAT-T state, traffic selectors and tunnel interface) and
  active IKEv2 SAs.
- `arcafwctl show security ipsec sa` returns the IKEv2 SA status (the VPP 26.10
  detailed SA formatter is not used because it can crash on partial SAs).
- Prometheus metrics include `arca_firewall_ipsec_profiles`.
- Configuration changes are reconciled on commit: unchanged profiles keep their
  IKEv2 SAs; changed/removed profiles are torn down and recreated. When the
  tunnel/SA is down the remote-subnet route becomes a drop (no cleartext
  fallback), so protected traffic is blocked rather than leaking.
- `show configuration | display set` round-trips all new IPsec fields, and
  NETCONF XML exposes the same fields (including repeated traffic selectors).

## Plugin handling

- Locally generated IKEv2 requests carry the VPP locally-originated flag and
  bypass transit policy.
- IKEv2 responses reuse the incoming buffer/RX interface; the plugin bypasses
  same-interface IKE UDP 500/4500 traffic in postrouting (IPv4 and IPv6).
- Outbound encrypted ESP packets (IP protocol 50) and ESP-in-UDP (UDP 4500)
  matching a configured local endpoint pair bypass transit policy after the
  inner packet has already been evaluated by zone policy (IPv4 and IPv6).

## Verification (v0.28.1 additions)

- Config tests cover parsing, validation, reuse of proposals/policies across
  gateways/VPNs, st0.0 binding, effective profile derivation, RenderSet and
  NETCONF XML round-trip, scoped show and delete operations.
- Dataplane tests cover VPP IKEv2 commands for proposal transforms, tunnel
  binding to st0, route installation only via the tunnel (no WAN fallback) and
  VPN withdrawal leaving the interfaces-managed st0 in place.
- Daemon tests cover `show security ike`, `show security ipsec` and effective
  profile metrics; CLI tests cover completion and context validation.

## Verification (v0.21)

- Automated tests cover IPv6 endpoints/selectors, certificate auth rendering,
  NAT-T disable, `udp-encap`, multiple selector pairs, `RenderSet` round-trip,
  NETCONF XML round-trip, VPP reconcile commands (IPv6 IPIP tunnel/address,
  `set ikev2 local key`, `auth rsa-sig cert-file`, `disable natt`, `udp-encap`,
  per-selector routes) and covering-prefix calculation.
- The VPP plugin changes (IPv6/IPv4 local endpoint pairs, UDP 4500/ESP bypass)
  are built against VPP 26.10 headers.

## Known limitations

- IPsec is site-to-site IKEv2 only; IKEv2 client/road-warrior profiles are not
  implemented.
- Transforms are configurable through IKE/IPsec proposals, but the VPP 26.10
  IKEv2 profile CLI does not expose per-profile SA lifetimes or PFS group
  selection in this integration; those values are stored and rendered for
  configuration compatibility while VPP uses its defaults.
- Certificate authentication uses a single global local private key and a
  configured peer certificate (public key) per profile; CA chains, CRL/OCSP and
  multiple local keys are not implemented. IKEv2 AUTH uses RSA signatures and
  sends no certificate chain.
- NAT-T uses UDP 4500; a custom `ipsec-over-udp` port is not configurable.
- Multiple traffic selectors use a covering CIDR in the VPP IKEv2 profile as
  described above; VPP 26.10 does not support multiple TS entries in one
  profile.
- Local IPsec endpoint pairs bypass transit policy, but transit ESP is filtered
  by zone policy (`protocol esp`). See [management.md](management.md) for ESP
  filtering and tunnel-failure verification.
- IPsec SAs are not synchronized by HA. Configuration profiles are synced to
  the standby; after failover IKEv2 re-negotiates the SA with the peer.
