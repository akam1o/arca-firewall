# IPsec VPN and IKEv2 remote access

English | [日本語](ipsec.ja.md)

arca-firewall builds IKEv2 IPsec tunnels with the VPP IKEv2 and IPsec plugins.
A site-to-site VPN connects two firewalls. A remote-access entry connects one
client with a known address. Endpoints and traffic selectors can be IPv4 or
IPv6, and peers authenticate with a pre-shared key or an RSA signature.

Each tunnel has its own interface, which belongs to a zone. Traffic that
enters or leaves the tunnel is checked by the normal zone policies and
sessions, so you still need policies that permit the protected subnets.

IPsec is Experimental. The release tests establish no IPsec tunnel; they check
only that the payload of a tunnel does not cross the firewall without ESP. The
support status is listed in the
[feature matrix](feature-matrix.md). For clients whose address changes, see
[WireGuard](wireguard.md).

## Configuration

### Site-to-site VPN

Define IKE and ESP proposals and policies once, bind each peer to an IKE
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

The addresses are documentation addresses. Replace them with your own.

| Statement | Keywords |
| --- | --- |
| `security ike proposal <name>` | `encryption-algorithm` (`aes-256-cbc`, `aes-192-cbc`, `aes-128-cbc`, `aes-256-gcm`, `aes-128-gcm`; default `aes-256-cbc`), `hash-algorithm` (`sha-256`, `sha-384`, `sha-512`, `sha-1`, `none`; default `sha-256`), `dh-group` (`group14`, `group15`, `group16`, `group19`, `group20`, `group21`, `group2`, `group5`; default `group14`), `lifetime-seconds` (only 28800 is accepted at commit) |
| `security ike policy <name>` | `proposals <proposal>`, and either `pre-shared-key <key>` or `auth-method rsa-sig certificate <peer-certificate-file>` |
| `security ike gateway <name>` | `ike-policy <policy>`, `local-interface <interface>`, `local-address <ip>`, `remote-address <ip>`, `local-id <id>`, `remote-id <id>`, `nat-traversal <true\|false>`, `udp-encapsulation`, `initiator` |
| `security ipsec proposal <name>` | `protocol esp`, `encryption-algorithm` (same values as IKE), `authentication-algorithm` (`sha-256`, `sha-384`, `sha-512`, `sha-1`, `none`; default `sha-256`), `lifetime-seconds` (60-86400, default 3600) |
| `security ipsec policy <name>` | `proposals <proposal>` |
| `security ipsec vpn <name>` | `bind-interface <st<N>\|st<N>.0>`, `ike gateway <gateway>`, `ike ipsec-policy <policy>`, one or more `traffic-selector local <cidr> remote <cidr>`, `zone <zone>`, `protocol <any\|tcp\|udp\|icmp>`, `port-range <start>-<end>`, `initiate` |

- Names consist of letters, digits and underscores, up to 48 characters. The
  VPP IKEv2 CLI does not accept hyphens.
- A pre-shared key has 8 to 128 characters and no whitespace.
- When the gateway has no `local-address` or `remote-address`, the addresses
  come from `tunnel source` and `tunnel destination` of the bound interface.
  When both are set they have to match.
- When the VPN has no `zone`, the zone of the tunnel interface unit is used.
- One tunnel interface can be bound to one VPN. The pair of local and remote
  endpoint addresses has to be unique among all profiles.
- Either `initiator` on the gateway or `initiate` on the VPN makes this side
  start the IKEv2 exchange. Set it on one side only.
- Proposals and policies can be shared: several gateways can use one IKE
  policy and several VPNs can use one IPsec policy. A VPN name must not be the
  name of a legacy profile.
- `port-range` requires `protocol tcp` or `protocol udp`.
- `delete security ike <proposal|policy|gateway> <name> [keyword]` and
  `delete security ipsec <proposal|policy|vpn> <name> [keyword]` remove an
  entry or reset one keyword.

For RSA signature authentication, set the local private key once with
`set security ipsec local-key <file>` and name the certificate of the peer in
the IKE policy. See [Certificate authentication](#certificate-authentication).

### Settings that commit refuses

A VPP IKEv2 profile carries one IKE transform set and one ESP transform set.
It has no DH group for child SAs and no IKE SA lifetime. `commit check` and
`commit` therefore refuse the following and name the statement to delete:

| Setting | Message |
| --- | --- |
| IKE proposal with `lifetime-seconds` other than 28800 | `security ike proposal <name> lifetime-seconds <n> cannot be applied: VPP ikev2 has no IKE SA lifetime; delete lifetime-seconds` |
| IKE policy with more than one proposal | `security ike policy <name> has <n> proposals: VPP ikev2 offers one IKE transform set per profile; keep one proposal` |
| IPsec policy with more than one proposal | `security ipsec policy <name> has <n> proposals: VPP ikev2 offers one ESP transform set per profile; keep one proposal` |
| IPsec policy with `perfect-forward-secrecy keys <group>` | `security ipsec policy <name> perfect-forward-secrecy keys <group> cannot be applied: VPP ikev2 has no DH group for child SAs; delete perfect-forward-secrecy` |

A proposal without `lifetime-seconds` is accepted. The value 28800 is shown
for it and has no effect.

The statements are still parsed. A stored configuration that contains them
loads, the daemon logs `warning: stored configuration: <message>` at startup,
and you can edit the configuration. It cannot be committed until the
statements are removed.

Difference from Junos SRX: Junos negotiates several proposals, PFS groups and
an IKE SA lifetime. Here each policy carries exactly one transform set, child
SAs are rekeyed without a new DH exchange, and the IKE SA has no lifetime.

### Remote access

A remote-access entry defines one client:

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

| Keyword | Meaning |
| --- | --- |
| `gateway <gateway>` | IKE gateway that supplies the local interface, local address, IKE policy and NAT-T settings. It needs a `local-address`. |
| `ipsec-policy <policy>` | IPsec policy that supplies the ESP transforms and lifetime. |
| `remote-address <ip>` | Public address of the client. Required here or on the gateway. |
| `client-id <id>` | Remote IKE identity. Defaults to the inner address of the client. |
| `client-address <cidr>` | Inner address of the client. Required. |
| `local-subnet <cidr>` | Network that the client reaches through the tunnel. Required. |
| `zone <zone>` | Zone of the tunnel interface. |
| `pre-shared-key <key>` | Key for this client instead of the key of the IKE policy. Not allowed with an `rsa-sig` policy. |
| `revoked`, `disabled` | Keeps the entry but removes the client from the data plane. |

- The name has up to 45 characters. Each active client becomes a profile named
  `ra_<name>` with the tunnel interface `ipsec-ra_<name>` and the traffic
  selectors `local-subnet` and `client-address`.
- The tunnel interface belongs to the configured zone, so zone policies
  control what each client reaches.
- Split tunnel: set `local-subnet` to the internal prefix, for example
  `10.10.0.0/24`, and permit the client from `vpn` to `trust`. Full tunnel: set
  `local-subnet 0.0.0.0/0` (or `::/0`), permit `vpn` to `untrust` and add
  source NAT for Internet access as needed.
- Revocation: the commit that sets `revoked` or `disabled`, or that deletes
  the entry with `delete security ike remote-access <name>`, removes the IKEv2
  profile, the route and the tunnel interface from VPP.
- The client address has to be known in advance, because the firewall creates
  a fixed tunnel to it.

### Legacy profile syntax

One statement can define a whole tunnel. `set ipsec profile <name> ...` and
`set security ipsec profile <name> ...` are aliases of each other and remain
supported. A legacy profile has no proposals: it uses AES-CBC-256,
HMAC-SHA2-256-128 and DH group 14 (modp-2048) for IKE, AES-CBC-256 and
HMAC-SHA2-256-128 for ESP, and no configured ESP lifetime. It creates its own
tunnel interface named `ipsec-<name>`.

IPv4 with a pre-shared key:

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

IPv6 with several traffic selectors, NAT-T and ESP over UDP:

```
arca-fw# set security ipsec profile site6 zone untrust interface host-ens20 \
    local-address 2001:db8:1::1 remote-address 2001:db8:2::1 \
    local-subnet 2001:db8:10::/64 remote-subnet 2001:db8:20::/64 \
    local-subnet 2001:db8:11::/64 remote-subnet 2001:db8:21::/64 \
    pre-shared-key <pre-shared-key> initiator \
    nat-traversal true udp-encap
```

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

The keywords can be given in any order. `delete ipsec profile <name>` removes
a profile with its tunnel and routes. `delete ipsec local-key` removes the
path of the local key.

### Certificate authentication

```
arca-fw# set ipsec local-key /etc/arca-firewall/ipsec/local.key
arca-fw# set security ipsec profile site_cert zone untrust interface host-ens20 \
    local-address 198.51.100.1 remote-address 203.0.113.2 \
    local-subnet 10.10.1.0/24 remote-subnet 10.20.1.0/24 \
    auth-method rsa-sig certificate /etc/arca-firewall/ipsec/peer.pem
```

`local-key` is the PEM private key with which VPP signs the IKEv2 AUTH
payload. There is one local key for all profiles. `certificate` is the PEM
X.509 certificate of the peer; VPP verifies the signature of the peer with its
public key. VPP has to be able to read both files. `rsa-sig` requires both.

### Keyword aliases

The following short forms are accepted on input. `show | display set` prints
the names in the left column.

| Keyword | Aliases |
| --- | --- |
| IKE proposal `encryption-algorithm` | `encryption` |
| IKE proposal `hash-algorithm` | `integrity-algorithm` |
| IKE proposal `lifetime-seconds` | `lifetime` |
| IKE policy `proposals` | `proposal` |
| IKE policy `pre-shared-key` | `psk`; the key can follow `ascii-text` or `text` |
| IKE policy `auth-method` | `authentication`, `auth` |
| IKE policy `certificate` | `cert-file`, `peer-cert` |
| IKE gateway `ike-policy` | `policy` |
| IKE gateway `remote-address` | `address` |
| IKE gateway `local-interface` | `interface` |
| IKE gateway `local-id`, `remote-id` | `local-identity`, `remote-identity` |
| IKE gateway `nat-traversal` | `nat-t`; `disable-natt` and `no-nat-t` turn it off |
| IKE gateway `udp-encapsulation` | `udp-encap` |
| IPsec proposal `authentication-algorithm` | `integrity-algorithm` |
| IPsec policy `perfect-forward-secrecy` | `pfs` |
| IPsec VPN `bind-interface` | `interface` |
| IPsec VPN `ike gateway`, `ike ipsec-policy` | `gateway`, `ipsec-policy`, `policy` |
| IPsec VPN `traffic-selector local <cidr> remote <cidr>` | `local-subnet <cidr>` with `remote-subnet <cidr>` |
| IPsec VPN `initiate` | `initiator` |
| Remote access `gateway`, `ipsec-policy`, `pre-shared-key` | `ike-gateway`, `policy`, `psk` |
| Algorithm `aes-256-gcm` | `aes-gcm-256` (the same pattern for the other AES values) |

## Traffic selectors and address families

- Both endpoints are IPv4 or both are IPv6. Each `local-subnet` and
  `remote-subnet` pair uses one address family, and all pairs of a profile use
  the same family. The endpoints and the selectors can use different families:
  the IPIP tunnel carries IPv4 in IPv6 and IPv6 in IPv4.
- Repeat the pair to configure several traffic selectors in one profile. Each
  remote selector is installed as a route through the tunnel interface.
- A VPP IKEv2 profile holds one local and one remote traffic-selector range.
  For several pairs, arca-firewall negotiates the smallest CIDR that covers
  each side and routes only the configured remote selectors into the tunnel.
  Zone policies still filter the traffic. Use separate profiles when the peer
  requires an exact selector per pair.

## NAT traversal

- NAT-T is on by default in VPP IKEv2. `nat-traversal false` or `disable-natt`
  turns it off.
- With NAT-T active, IKE and ESP use UDP 4500. `udp-encapsulation` (legacy
  `udp-encap`) sends ESP over UDP even when no NAT is detected.

## How a profile is applied

For each effective profile (a legacy profile, a VPN or an active remote-access
client) the daemon runs `vppctl` commands in this order:

1. It sets the local key (`set ikev2 local key <file>`) when one is
   configured.
2. For legacy and remote-access profiles it creates an IPIP tunnel
   (`create ipip tunnel src <local> dst <remote>`) and renames it to
   `ipsec-<profile>`. A VPN uses its bound interface, for example `st0` for
   `bind-interface st0.0`.
3. It assigns an address to the tunnel interface so that VPP accepts input on
   it. The address is derived from the profile, from `169.254.0.0/16` for IPv4
   selectors or `fd00::/8` for IPv6 selectors.
4. It configures the IKEv2 profile: authentication, identities, traffic
   selectors, responder interface and address, tunnel interface, the IKE and
   ESP transforms, the ESP lifetime, and `disable natt` and `udp-encap` when
   configured. With `initiator` it then starts the exchange
   (`ikev2 initiate sa-init <profile>`).
5. It adds a route for each remote selector through the tunnel interface.

The plugin configuration binds the tunnel interface to its zone and lists the
endpoint pair of each profile.

On commit, the daemon compares the effective profiles with those of the
previous configuration. When no profile changed, the profiles in VPP are left
untouched and the SAs stay up. When any profile was added, changed or removed,
the daemon removes and creates every profile again, so all tunnels negotiate
again. Removing a VPN leaves its `st<N>` interface in place.

The routes to the remote selectors point at the tunnel interface only. There
is no route for them through the WAN interface.

The plugin does not apply zone policy to the following packets:

- Packets that VPP itself originates, such as IKEv2 requests.
- UDP packets with port 500 or 4500 that leave through the interface on which
  they arrived. These are IKEv2 responses.
- ESP (IP protocol 50) and UDP 4500 between the endpoint pair of a configured
  profile, in either direction, for IPv4 and IPv6. The inner packet has
  already been checked by zone policy. The plugin accepts up to 64 endpoint
  pairs.

The plugin drops IP-in-IP (IP protocols 4 and 41) between the endpoint pair of
a configured profile, in either direction, before it evaluates zone policy.
Inside VPP a tunnel is an IP-in-IP interface that IKEv2 protects with ESP, so
such a packet is the payload of the tunnel without ESP. Either the tunnel has
no SA and VPP is about to send in cleartext, or a host is sending unprotected
packets with the address of the peer. No zone policy can permit these packets.
They are counted under `Default transit drops` in `show security policies`.
As a consequence, a plain IP-in-IP tunnel cannot run between the two addresses
of an IPsec endpoint pair.

ESP that passes through the firewall between other hosts is ordinary transit
traffic. Filter it with a zone policy that matches `protocol esp`; see
[management](management.md).

The package depends on `vpp-crypto-engines`, which provides the crypto
handlers that VPP IPsec needs. Restart VPP after you install or upgrade that
package.

## SA lifetime and rekeying

For a VPN and for a remote-access client, `lifetime-seconds` of the IPsec
proposal is sent to VPP as
`ikev2 profile set <profile> sa-lifetime <seconds> 10 30 0`:

- The lifetime of an ESP child SA is `<seconds>` plus up to 10 seconds of
  jitter.
- A rekey that receives no answer is repeated every 30 seconds.
- There is no byte limit.

VPP starts the rekey only on the side that initiated the SA (`initiator` or
`initiate`). A responder keeps its SAs until the peer rekeys or deletes them,
so set the lifetime on the initiating side.

A legacy profile has no proposal and no lifetime keyword; VPP's default
applies to it. The IKE SA has no lifetime in VPP IKEv2 and is not
re-established on a timer.

## Handling of keys

- Pre-shared keys are shown as `********` in `show configuration`,
  `show | display set`, `show | compare`, the audit log, the web UI, REST
  responses and the support bundle. NETCONF and gNMI return an empty value.
  Errors that the daemon reports for a failed VPP command do not contain the
  key.
- The daemon configures VPP through `vppctl`, and the key is an argument of
  the command (`ikev2 profile set <profile> auth shared-key-mic string
  <key>`). While that command runs, a local user who can list processes can
  read the key from `/proc/<pid>/cmdline`. Restrict shell access to the
  firewall host.
- VPP writes every CLI command, including this one, to its CLI log when
  `unix { log <file> }` is set in `startup.conf`. Keep that file readable by
  root only, or leave the option out.
- `vppctl show ikev2 profile` prints the key in clear text.
- VPP expands macros in CLI input, which alters a key that contains `$` or
  `\` before VPP stores it. Use keys that contain neither character.

## Status

| Command | Output |
| --- | --- |
| `show security ike` | IKE proposals, policies, gateways and remote-access clients. Add `proposals`, `policies`, `gateways` or `remote-access` to show one table. |
| `show security ipsec` | The effective profiles with zone, interface, endpoints, selectors, authentication, NAT-T, role and tunnel interface, followed by `IKEv2 SAs:` and the output of `vppctl show ikev2 sa`. |
| `show security ipsec sa` | The same output as `show security ipsec`. |

- The remote-access table shows each client as `active`, `revoked` or
  `disabled`.
- Without an SA the SA part reads `No active IPsec SAs.`. When VPP cannot be
  queried it reads `IPsec status unavailable: <error>`.
- The daemon does not use the detailed SA listing of VPP 26.10, because that
  listing can crash VPP on a half-established SA.
- Metrics: `arca_firewall_ipsec_profiles` is the number of effective profiles
  and `arca_firewall_ike_remote_access_clients` the number of active clients.
- `show configuration | display set` and NETCONF XML carry every IPsec
  statement.

## Limitations

- A remote-access client needs a configured public address. Use
  [WireGuard](wireguard.md) for clients whose address changes. There is no EAP
  and no address pool.
- There is one transform set per policy, no PFS for child SAs and no IKE SA
  lifetime. Only the initiating side starts a rekey.
- Any change to an IPsec profile renegotiates all tunnels.
- Certificate authentication uses one local private key for all profiles and
  one configured peer certificate per profile. CA chains, CRL and OCSP are not
  supported, and no certificate chain is sent. To revoke a peer, delete or
  disable its entry.
- NAT-T uses UDP 4500. The port cannot be changed.
- Several traffic selectors are negotiated as one covering CIDR per side.
- SAs are not synchronised between HA nodes. The profiles are part of the
  synchronised configuration, and the new active node negotiates again after a
  failover.
- `show security ipsec sa` shows no per-SA detail.

## Verification

The release gate has one IPsec entry, `ipsec` (L4). It runs
`scripts/vpp-ipsec-plaintext.py` against a private VPP instance that has the
packaged plugin and two IP-in-IP tunnels without an SA, one with IPv4 and one
with IPv6 endpoints. For each tunnel it sends one UDP datagram that is routed
into the tunnel and one cleartext IP-in-IP packet from the address of the
peer. When the plugin configuration lacks the endpoint pair, both packets are
forwarded, which shows that the test detects a leak. When it has the endpoint
pair, neither packet is forwarded and the drop counter rises by two. The entry
negotiates no IKEv2 SA. It passed in the gate of release 1.0.0 (commit
`45cf91b`), on Debian 12 and 13 with the published packages
([state of the evidence](feature-matrix.md#state-of-the-evidence)).

IKEv2 negotiation, traffic through an established tunnel and rekeying are not
in the release gate. One lab check was made with the Debian 13 package of
`1b8b157` installed on two firewall VMs, the firewall under test as initiator,
with a pre-shared key and IPv4 endpoints (L4, a single run):

| Check | Expected | Measured |
| --- | --- | --- |
| 200 TCP connections from a host behind the firewall to a host behind the peer | 200 connected, ESP only between the firewalls | 200 connected. 800 ESP packets from the firewall on the wire, equal to the transmit counter of its tunnel interface and the receive counter of the peer's; 600 packets in the other direction. No cleartext packet of the two subnets between the firewalls or on a third host in the WAN segment |
| 20 TCP connections with no SA: profile deleted on the peer, VPP restarted on the firewall, tunnel interface down | None connected, no cleartext | 0 connected. 3 IKE packets from the firewall and nothing else on the wire |

After the VPP of the peer was restarted, the tunnel was up again 60 to 70
seconds later. Rekeying, the responder role of the firewall under test, IPv6
endpoints, certificates, NAT-T, remote access and a failover of an HA pair
have not been run (`NOT_RUN`).

All other checks of IPsec are Go tests. They run with `go test` and need no
VPP.

L1 tests check one package. L2 tests run the daemon or the VPP driver against
a fake data plane or a stand-in `vppctl` and compare the commands that would
be sent.

| Subject | Level | Tests |
| --- | --- | --- |
| Hierarchy syntax, validation, effective profiles | L1 | `TestIKEIPsecHierarchyReuseBindingAndRoundTrip`, `TestIKEIPsecHierarchyValidationFailures`, `TestProposalFieldsFallBackToDefaultsWhenOmittedOrDeleted`, `TestIPsecProfileConfig`, `TestIPsecIPv6CertificateNATAndMultipleSelectors` in `internal/config`; `TestIKEIPsecHierarchyXMLRoundTrip`, `TestConfigXMLIPsecRoundTrip` in `internal/netconf`; `TestIKEIPsecCompletionAndContexts` in `internal/cli` |
| Settings that commit refuses | L1, L2 | `TestCommitRejectsIPsecSettingsVPPCannotExpress` in `internal/config` and in `internal/daemon`; `TestStoredConfigurationWithUnenforcedSettingsLoadsAndWarns` in `internal/daemon` |
| ESP lifetime | L1, L2 | `TestEffectiveIPsecProfilesCarryTheProposalLifetime` in `internal/config`; `TestIPsecProposalLifetimeIsAppliedAsChildSALifetime`, `TestIPsecLifetimeChangeReconfiguresTheProfile`, `TestLegacyIPsecProfileWithoutLifetimeKeepsVPPDefault` in `internal/dataplane` |
| Commands sent to VPP | L2 | `TestIPsecReconcileCommands`, `TestIPsecIPv6CertNATMultipleSelectorsReconcile`, `TestRenderVPPConfigIPsecTunnelInterface`, `TestRenderVPPConfigIPsecVPNBoundToSt0`, `TestIPsecReconcileVPNBoundToSt0AndWithdraw` in `internal/dataplane` |
| Remote access and revocation | L1, L2 | `TestWireGuardAndIKERevocationExcludesEffectiveConfig`, `TestWireGuardAndRemoteAccessValidation` in `internal/config`; `TestIKERemoteAccessReconcileAndRevoke` in `internal/dataplane`; `TestVPNDaemonStatusAndRevocation` in `internal/daemon` |
| Status and metrics | L2 | `TestIKEIPsecHierarchyShowAndMetrics` in `internal/daemon` |
| Masking of keys | L1, L2 | `TestRedactedCloneClearsSecretsAndPreservesStructure` in `internal/config`; `TestRedactSecretsCoversEverySecretStatement`, `TestSecretStatementsAreMaskedInAuditAndDisplaySet` in `internal/daemon`; `TestFailedIKEv2AuthCommandDoesNotReportPreSharedKey`, `TestSecretArgumentsReachVppctlUnchanged`, `TestVPPRefusalEchoingSecretIsScrubbed` in `internal/dataplane` |

The plugin code that exempts IKE and ESP of local endpoints from zone policy
has no test in the gate.

One lab run on an earlier release is recorded in
[management](management.md). On the v0.11.0 package, a tunnel between two
firewalls carried HTTPS. After the IKE SA was deleted, the route to the remote
subnet dropped the traffic and no cleartext packet left the firewall. The run
has not been repeated since.
