# IPsec VPN and IKEv2 remote access (v0.8, updated v0.35)

English | [日本語](ipsec.ja.md)

v0.8 adds IPv4 IKEv2 site-to-site IPsec VPN profiles applied through the VPP
IKEv2 and IPsec plugins. v0.21 adds IPv6 endpoints and traffic selectors,
certificate (RSA signature) authentication, NAT traversal (NAT-T), ESP over
UDP, and multiple traffic-selector pairs per profile. v0.28.1 adds separate
`security ike` (`proposal`, `policy`, `gateway`) and `security ipsec`
(`proposal`, `policy`, `vpn`) hierarchies so proposals and policies can be
reused across sites and VPNs can bind to an interfaces-managed tunnel such as
`st0.0`. The legacy `security ipsec profile` / `set ipsec profile` syntax
remains supported. v0.35 adds IKEv2 remote-access client profiles; see also
[WireGuard VPN](wireguard.md).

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
set security ipsec policy ipsec_pol proposals esp_prop
set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 198.51.100.0/24 initiate
```

(Use documentation addresses as shown; replace with your site addressing.)

- `security ike proposal <name>` supports `encryption-algorithm`
  (`aes-256-cbc`, `aes-192-cbc`, `aes-128-cbc`, `aes-256-gcm`,
  `aes-128-gcm`), `hash-algorithm` (`sha-256`, `sha-384`, `sha-512`, `sha-1`,
  `none`), `dh-group` (`group14`, `group15`, `group16`, `group19`, `group20`,
  `group21`, `group2`, `group5`) and `lifetime-seconds`. VPP IKEv2 has no IKE
  SA lifetime, so a commit accepts only the default of 28800 seconds; delete
  any other value.
- `security ike policy <name>` references one proposal (`proposals <name>`),
  and sets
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
  authentication algorithms, and `lifetime-seconds` (60..86400, default 3600),
  which is applied as the lifetime of the ESP child SAs (see
  [SA lifetime and rekeying](#sa-lifetime-and-rekeying)).
  `security ipsec policy <name>` references one proposal.
- A VPP IKEv2 profile offers one IKE and one ESP transform set and has no DH
  group for child SAs. A commit therefore refuses an IKE or IPsec policy with
  more than one proposal and an IPsec policy with
  `perfect-forward-secrecy keys <group>`, naming the statement to delete. The
  syntax is still parsed, so a stored configuration that contains these
  statements loads, is reported in the daemon log at startup and can be
  edited; it cannot be committed again until they are removed. SRX difference:
  Junos negotiates several proposals and PFS groups; here each policy carries
  exactly one transform set and child SAs are rekeyed without a new DH
  exchange.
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

## IKEv2 remote access (v0.35)

```
set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-256 dh-group group14
set security ike policy ike_pol proposals ike_prop pre-shared-key <shared-secret>
set security ike gateway ra_gw ike-policy ike_pol local-interface host-eth2 local-address 198.51.100.1
set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-256-gcm authentication-algorithm none
set security ipsec policy esp_pol proposals esp_prop
set security ike remote-access client1 gateway ra_gw ipsec-policy esp_pol \
    remote-address 192.0.2.50 client-id client1.example.com \
    client-address 10.9.0.2/32 local-subnet 10.10.0.0/24 zone vpn
```

- `security ike remote-access <name>` defines one remote-access client. It
  references an `ike gateway` (local interface, local address, transforms,
  NAT-T/UDP settings and IKE policy), an `ipsec-policy` (ESP transforms), the
  client public `remote-address` (or the gateway's remote-address), optional
  `client-id` (defaults to the client inner IP), required `client-address`
  (inner CIDR) and `local-subnet` (protected network), and a tunnel `zone`.
  `pre-shared-key <key>` optionally overrides the IKE policy PSK per client.
- Each active client becomes an effective IPsec profile named `ra_<name>` with
  tunnel interface `ipsec-ra_<name>`, remote IKE ID `client-id`, and traffic
  selectors `local-subnet <-> client-address`. The tunnel interface is assigned
  to the configured zone, so zone policies provide per-client access control.
  The derived profile is validated with the same rules as legacy/VPN profiles
  (unique endpoint pair, key/auth, selector families).
- **Split tunnel:** set `local-subnet` to the protected internal prefix (for
  example `10.10.0.0/24`) and permit `vpn -> trust` policies for the client.
  **Full tunnel:** set `local-subnet 0.0.0.0/0` (or `::/0`) and configure
  `vpn -> untrust` policy plus SNAT/DNAT for internet egress as needed.
- **Revocation:** `revoked` or `disabled` retains the entry for audit/status
  but excludes it from `EffectiveIPsecProfiles`. On the next commit the daemon
  removes its VPP IKEv2 profile, remote-subnet route and tunnel interface; VPP
  tears down the associated SAs when the tunnel interface is deleted. Removing
  the entry with `delete security ike remote-access <name>` has the same effect.
- `show security ike remote-access` lists clients and states;
  `show security ipsec` includes `ra_<name>` effective profiles;
  `show configuration | display set` and NETCONF XML round-trip the hierarchy.
  Human/API/audit output masks PSKs.
- VPP 26.10 IKEv2 responder profiles used here require a known client public
  endpoint to create the fixed per-client IPIP tunnel and zone binding.
  Dynamic-endpoint road-warrior clients should use [WireGuard](wireguard.md);
  CA-chain/CRL/OCSP certificate revocation remains out of scope.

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

## SA lifetime and rekeying

For a profile derived from `security ipsec vpn` or `security ike
remote-access`, the IPsec proposal's `lifetime-seconds` is sent to VPP as
`ikev2 profile set <profile> sa-lifetime <seconds> 10 30 0`:

- the ESP child SA lifetime is `<seconds>` plus up to 10 seconds of jitter;
- a rekey that receives no answer is repeated every 30 seconds;
- there is no byte limit.

VPP starts the rekey only on the side that initiated the SA (`initiator` /
`initiate`). A responder keeps its SAs until the peer rekeys or deletes them,
so set the lifetime on the initiating side. Legacy `security ipsec profile`
entries have no proposal and no lifetime keyword; VPP's default applies to
them. The IKE SA itself has no lifetime in VPP IKEv2 and is not re-established
on a timer.

## Handling of keys

- Pre-shared keys are masked as `********` in `show`, `show | display set`,
  `show | compare`, the audit log, REST/web output and support bundles, and in
  any error the daemon reports for a failed VPP command.
- The daemon configures VPP through `vppctl`, and the pre-shared key is one of
  the command's arguments (`ikev2 profile set <profile> auth shared-key-mic
  string <key>`). While that command runs, a local user who can list processes
  can read the key from the process table. Restrict shell access to the
  firewall host accordingly.
- VPP writes every CLI command, including this one, to its CLI log when
  `unix { log <file> }` is configured in `startup.conf`. Keep that file
  readable by root only, or leave the option out.
- `vppctl show ikev2 profile` prints the key in clear.
- VPP expands `$` and `\` in CLI input before it stores the key. Use
  pre-shared keys made of letters, digits and other punctuation.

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

## Verification (v0.35 additions)

- Config tests cover IKEv2 remote-access parsing, effective profile derivation,
  split/full selectors, per-client PSK override, revocation exclusion, RenderSet
  and NETCONF XML round-trip, and validation failures.
- Dataplane tests cover remote-access VPP IKEv2 profile/tunnel/route commands and
  revocation removing profile, route and tunnel; daemon tests cover status and
  metrics. WireGuard config/dataplane/daemon tests cover interface creation,
  peers/routes, per-client policies, split/full guidance, revocation and
  withdrawal; see [wireguard.md](wireguard.md).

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

- IKEv2 remote access uses per-client profiles with a configured client public
  endpoint (fixed per-client tunnel/zone); dynamic-endpoint road warriors are
  supported through WireGuard. IKEv2 CA-chain/CRL/OCSP revocation is not
  implemented; revocation uses `revoked`/`disabled`/delete and tears down the
  profile/tunnel.
- Transforms are configurable through IKE/IPsec proposals, one transform set
  per policy. PFS for child SAs, more than one proposal per policy and an IKE
  SA lifetime cannot be expressed by a VPP 26.10 IKEv2 profile and are refused
  at commit. The ESP lifetime is applied, but only the initiating side starts
  a rekey.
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
