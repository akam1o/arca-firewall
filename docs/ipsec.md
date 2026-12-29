# Site-to-site IPsec VPN (v0.8)

English | [日本語](ipsec.ja.md)

v0.8 adds IPv4 IKEv2 site-to-site IPsec VPN profiles applied through the VPP
IKEv2 and IPsec plugins.

## Configuration

Configure an IPsec profile on each firewall and assign its tunnel interface to a
zone. Traffic entering/leaving the tunnel is evaluated by the normal zone
policies (including stateful sessions), so permit rules for the protected
subnets are still required.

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

Profile fields:

| Field | Meaning |
| --- | --- |
| `name` | Profile name (letters, digits, underscore; max 48 chars) |
| `zone` | Zone assigned to the tunnel interface `ipsec-<name>` |
| `interface` | VPP interface whose address is used as the local IKE endpoint |
| `local-address` / `remote-address` | IPv4 WAN endpoints of the tunnel |
| `local-id` / `remote-id` | Optional IKE identities (default: endpoint addresses; IPv4 or FQDN) |
| `local-subnet` / `remote-subnet` | IPv4 traffic selectors (CIDRs) |
| `pre-shared-key` | IKEv2 PSK (8-128 chars, no whitespace) |
| `initiator` | Set on one side to initiate the IKEv2 SA |
| `protocol` / `port-range` | Optional traffic-selector narrowing (`any`, `tcp`, `udp`, `icmp`) |

The profile name is restricted to letters, digits and underscores because the
VPP IKEv2 CLI token parser does not accept hyphens.

`set ipsec profile` can be used with the keywords above in any order. Use
`delete ipsec profile <name>` to remove a profile and its tunnel/route.

## VPP mapping

For each profile the daemon:

1. creates an IPIP tunnel (`create ipip tunnel src <local> dst <remote>`) and
   renames it to `ipsec-<profile>`;
2. assigns a deterministic link-local `/32` (from `169.254.0.0/16`) to enable
   IPv4 input on the tunnel interface;
3. adds `IFACE ipsec-<profile> <zone>` to the `arca_fw` plugin configuration;
4. configures the VPP IKEv2 profile (PSK, local/remote IDs, traffic selectors,
   responder interface/address, tunnel interface) and initiates the SA when
   `initiator` is set;
5. adds a route for `remote-subnet` via the tunnel interface.

Fixed transforms in v0.8:

- IKE: AES-CBC-256, HMAC-SHA2-256-128, DH group modp-2048
- ESP: AES-CBC-256, HMAC-SHA2-256-128

The package depends on `vpp-crypto-engines`, which provides the synchronous
crypto handlers required by VPP IPsec. Restart VPP after installing/upgrading
the crypto engine package.

## Status and operations

- `arcafwctl show security ipsec` lists configured profiles and active IKEv2 SAs.
- `arcafwctl show security ipsec sa` returns the IKEv2 SA status (the VPP 26.10
  detailed SA formatter is not used because it can crash on partial SAs).
- Prometheus metrics include `arca_firewall_ipsec_profiles`.
- Configuration changes are reconciled on commit: unchanged profiles keep their
  IKEv2 SAs; changed/removed profiles are torn down and recreated.

## Plugin handling

- Locally generated IKEv2 requests carry the VPP locally-originated flag and
  bypass transit policy.
- IKEv2 responses reuse the incoming buffer/RX interface; the plugin bypasses
  same-interface IKE UDP 500/4500 traffic in postrouting.
- Outbound encrypted ESP packets (IP protocol 50) bypass transit policy after
  the inner packet has already been evaluated by zone policy.

## Verification (v0.8)

Verified on Debian 13 amd64 with VPP 26.10 and `vpp-crypto-engines`, using two
firewall VMs, a trust host and a remote LAN host:

- IKEv2 profile applied on both nodes; IKEv2 SA established between the WAN
  endpoints and `ipsec-<profile>` tunnel interfaces came up with their
  link-local addresses.
- IPv4 HTTPS and ICMP traffic from the trust host to the remote LAN host
  traversed the IPsec tunnel; ESP encrypt/decrypt counters increased on both
  nodes and zone-policy hits/sessions were recorded on both firewalls.
- Traffic without a matching policy remained denied by the zone policy.
- `arcafwctl show security ipsec` displayed the profiles and active SA.

## Known limitations

- IPsec is IPv4 site-to-site IKEv2 with pre-shared keys only; IPv6 IPsec,
  certificate/RSA authentication, and IKEv2 client/road-warrior profiles are
  not implemented.
- Transforms are fixed in v0.8 (no per-profile algorithm selection).
- NAT traversal is not explicitly configured; deploy the WAN endpoints with
  direct IPv4 reachability between the firewall nodes.
- Local IPsec ESP endpoint pairs bypass transit policy, but transit ESP is now
  filtered by zone policy (`protocol esp`). See [management.md](management.md)
  for ESP filtering and tunnel-failure verification.
- IPsec SAs are not synchronized by HA. Configuration profiles are synced to
  the standby; after failover IKEv2 re-negotiates the SA with the peer.
- Only one traffic-selector subnet pair per profile is supported.
