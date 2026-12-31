# Data plane decision: VPP

English | [日本語](feasibility.ja.md)

arca-firewall targets enterprise deployments and high forwarding performance,
consistent with the other Arca projects (such as arca-router and arca-lb).
The transit data plane is therefore based on FD.io VPP 26.10.

## Requirements that constrained the design

- Dual-stack IPv4/IPv6 stateful inspection for TCP, UDP, ICMP and ICMPv6 Echo
  across two interfaces (zone pairs), with first-match policy order.
- IPv6 Neighbor Discovery and Path MTU Discovery (ICMPv6 Packet Too Big).
- Separate management access policies for the firewall itself.
- Per-rule hit counters.
- Session inspection with original and translated endpoints, protocol, applied
  rule, expiry and decision reason.
- Removing a permit rule invalidates its existing sessions while preserving
  unrelated sessions.
- Configurable session table limit that rejects and counts untrackable flows.
- IPv4 SNAT, DNAT and static NAT, with session-level visibility of original and
  translated addresses/ports and recorded translation failures when a SNAT port
  range is exhausted.

## Why a custom VPP plugin

VPP's built-in ACL plugin provides stateless ACLs and per-interface stateful
reflection. Its stateful reflection is scoped per interface/lookup context, so it
does not directly express cross-interface zone-pair stateful policy with
independent session invalidation, session listing with applied rule/expiry, and
integrated NAT translation tracking required by the v0.1-v0.3 acceptance tests.

`arca_fw_plugin` is a small VPP plugin that implements the stateful firewall and
NAT requirements directly in the VPP graph:

- `arca-fw-prerouting` on the `ip4-unicast` feature arc (before route lookup)
  handles session lookup and destination NAT / static inbound translation.
- IPv6 uses `arca-fw-prerouting-v6` on `ip6-unicast` and `arca-fw-postrouting-v6`
  on `ip6-output` with the same stateful session table (40-byte 5-tuples) and
  policy engine; ICMPv6 error messages (types 1-4) are allowed for PMTUD and
  neighbor discovery.
- `arca-fw-postrouting` on the `ip4-output` feature arc (after route lookup,
  where both input and output interfaces are known) enforces first-match
  zone-pair policies, creates sessions, applies SNAT/static outbound
  translation, and records counters and translation failures.
- Sessions are stored in a VPP bihash keyed by the forward/reverse 5-tuples and
  expose original and translated endpoints, protocol, applied rule, expiry and
  timeout.
- Counters, NAT attempts/failures, and sessions are retrieved through CLI
  commands (`arca-fw show rules`, `arca-fw show sessions`) consumed by the Go
  daemon. Configuration is loaded atomically with `arca-fw load <file>`.

## Management plane

The management NIC stays on Linux (not owned by VPP). Policies with
`to-zone local` (for example management SSH) are enforced by a dedicated Linux
nftables table (`arca_fw_local`) and conntrack marks. Transit and NAT traffic
does not pass through Linux.

## IPsec

v0.8 introduced IPv4 site-to-site IKEv2 VPN profiles using the VPP IKEv2 and
IPsec plugins; v0.21 added IPv6 endpoints/selectors, certificate (RSA
signature) authentication, NAT-T/ESP over UDP and multiple traffic-selector
pairs. The daemon creates an IPIP tunnel per profile, maps it to a zone in the
`arca_fw` plugin, configures IKEv2 (PSK or certificate, fixed AES-CBC-256 /
HMAC-SHA2-256-128 transforms), and routes remote selectors through the tunnel.
`vpp-crypto-engines` is required for VPP crypto handlers. See
`docs/ipsec.md` for configuration and limitations.

## NETCONF

v0.9 exposes configuration operations over NETCONF over SSH using the same
candidate/running workflow and validation/commit engine as the CLI. The XML
schema is custom (`urn:arca-firewall:config:1.0`); see `docs/netconf.md`.

## Management and ESP controls

v0.11 adds management source allowlists enforced by nftables and the NETCONF
server, zone-policy filtering for transit ESP with local IPsec endpoint bypass,
and a shared CLI/NETCONF candidate lock. See `docs/management.md`.

## Suricata and threat feeds

v0.10 tails Suricata EVE JSON alerts in the daemon and can push alert source
addresses into a VPP plugin blocklist; v0.22 adds reactive IPS mode (blocking
the triggering 5-tuple after an alert is observed, with fail-open/fail-closed
inspection failure handling) and IP/CIDR threat feeds; v0.37 adds synchronous
inline IPS (`mode inline`) with per-policy `then inspect` verdicts before
forwarding. Suricata itself is still not embedded and `mode ips` remains
EVE-log-driven; see `docs/suricata.md` and `docs/threat-feeds.md`.

## Dynamic routing

v0.25 integrates FRR for BGP/OSPF/BFD configuration generation and reload, reads
learned dynamic routes via `vtysh` and synchronizes them into the VPP FIB with
zone mapping. See `docs/routing.md`.

## Limitations

- IPv6 NAT/NAPT is not implemented; NAT rules are IPv4 only.
- `arca_fw_plugin` supports VPP worker threads with a shared spinlock for
  session/NAT/state updates (v0.12) and now uses 64 sharded session/NAT/counter
  tables (v0.29); per-shard lock-free counters/indexing remain future work. See
  `docs/performance.md`.
- VPP data interface creation and IP addressing are managed by the packaging
  setup service / HA manager (VPP host interfaces from
  `/etc/arca-firewall/vpp-ifaces.conf`). If VPP restarts, the setup service and
  daemon reapply them via systemd ordering.
- Policy changes reload the complete plugin configuration; existing sessions
  are preserved for unchanged permit rules and removed for deleted rules.
- Management plane filtering uses Linux nftables/conntrack.
- No IPv6 NAT/NAPT yet. NAT64/NPTv6/CGNAT were added in v0.36
  (`docs/nat64.md`). IPv6 site-to-site IKEv2 IPsec is supported (v0.21),
  active/standby HA in v0.7 (`docs/ha.md`), and dynamic routing integration in
  v0.25 (`docs/routing.md`).
