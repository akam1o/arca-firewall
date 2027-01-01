# Deployment examples (v0.49.1)

English | [日本語](deployment-examples.ja.md)

These deployment examples show complete `arcafwctl` configuration sets for
common topologies. Each `set ...` block can be loaded into an empty candidate
with `load set terminal`, validated with `commit check detail` and applied with
`commit confirmed`.

All examples use documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`, `2001:db8::/32`). Replace interface names, addresses and keys
with values for your environment.

## 1. Standalone routed perimeter firewall (IPv4/IPv6 + SNAT + management)

Topology:

- `eth0` (Linux management NIC, zone `mgmt`)
- `host-eth1` (VPP LAN interface, zone `trust`, `192.0.2.1/24` and `2001:db8:1::1/64`)
- `host-eth2` (VPP WAN interface, zone `untrust`, `198.51.100.1/24` and `2001:db8:2::1/64`)

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24
set interfaces host-eth1 unit 0 family inet6 address 2001:db8:1::1/64
set interfaces host-eth2 unit 0 family inet address 198.51.100.1/24
set interfaces host-eth2 unit 0 family inet6 address 2001:db8:2::1/64
set management allowed-source 192.0.2.0/24
set security zones security-zone mgmt host-inbound-traffic system-services ssh
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security address-book global address lan-v4 192.0.2.0/24
set security policies from-zone trust to-zone untrust policy allow-https match source-address lan-v4 application arca-https
set security policies from-zone trust to-zone untrust policy allow-https then permit
set security policies from-zone trust to-zone untrust policy allow-https then log session-init
set security policies from-zone trust to-zone untrust policy allow-dns match source-address lan-v4 application arca-dns
set security policies from-zone trust to-zone untrust policy allow-dns then permit
set security nat source rule-set wan-snat from zone trust
set security nat source rule-set wan-snat to zone untrust
set security nat source rule-set wan-snat rule lan-outbound match source-address 192.0.2.0/24
set security nat source rule-set wan-snat rule lan-outbound then source-nat address 198.51.100.1
```

Recommended validation and safe activation sequence:

```sh
arcafwctl configure
# load set terminal -> paste the commands above
# show | compare
# commit check detail
# commit confirmed 5
# verify SSH and outbound HTTPS, then:
# commit
# exit
arcafwctl request system configuration rescue save
```

## 2. DMZ with DNAT, static 1:1 NAT and security screen

Topology:

- `host-eth1` (`trust`), `host-eth2` (`untrust`), `host-eth3` (`dmz`), `eth0` (`mgmt`)
- Public HTTPS (`198.51.100.10:443`) translated via DNAT to DMZ web server `192.0.2.20`
- Public static 1:1 IP (`203.0.113.10`) mapped to DMZ mail/app host `192.0.2.40`
- Reusable `security screen ids-option` profile attached to `untrust`

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set security zones security-zone dmz
set security zones security-zone dmz interfaces host-eth3
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security screen ids-option edge tcp syn-flood attack-threshold 100
set security screen ids-option edge icmp ping-of-death
set security zones security-zone untrust screen edge
set security nat destination pool dmz-web address 192.0.2.20
set security nat destination rule-set inbound-web from zone untrust
set security nat destination rule-set inbound-web to zone dmz
set security nat destination rule-set inbound-web rule web-https match destination-address 198.51.100.10 destination-port 443
set security nat destination rule-set inbound-web rule web-https then destination-nat pool dmz-web
set security nat static rule-set inbound-static from zone untrust
set security nat static rule-set inbound-static to zone dmz
set security nat static rule-set inbound-static rule app-1to1 match destination-address 203.0.113.10
set security nat static rule-set inbound-static rule app-1to1 then static-nat prefix 192.0.2.40
set security policies from-zone untrust to-zone dmz policy allow-dmz-https match destination-address 192.0.2.20/32 application arca-https
set security policies from-zone untrust to-zone dmz policy allow-dmz-https then permit
set security policies from-zone trust to-zone dmz policy allow-admin-dmz match protocol tcp destination-port 443
set security policies from-zone trust to-zone dmz policy allow-admin-dmz then permit
```

Note: Destination NAT runs before policy evaluation, so the `untrust` -> `dmz`
policy matches the translated internal address `192.0.2.20/32`.

## 3. Transparent L2 bridge firewall

Topology:

- `host-eth1` (`trust`) and `host-eth2` (`untrust`) bridged in VPP bridge domain `100`
- Hosts keep their existing IP addresses and default gateway; ARP and IPv6 ND/ICMPv6 errors pass through while IPv4/IPv6 flows are filtered statefully
- Bridged traffic is not NATed; bridge members do not configure L3 addresses

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set bridge-domain br100 domain-id 100 interface host-eth1 host-eth2
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security policies from-zone trust to-zone untrust policy allow-web match application arca-https
set security policies from-zone trust to-zone untrust policy allow-web then permit
```

For multi-VLAN transparent bridging, place each VLAN in its own dot1q
subinterfaces (`host-eth1.100`/`host-eth2.100`) and separate bridge domain; see
[network.md](network.md).

## 4. Active/standby HA pair with redundant witnesses

Firewall configuration (synchronized from active to standby; includes `tcp/9443`
sync rule on `mgmt`):

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security policies from-zone mgmt to-zone local policy allow-ha-sync match source-address 192.0.2.0/24 protocol tcp destination-port 9443
set security policies from-zone mgmt to-zone local policy allow-ha-sync then permit
set security policies from-zone trust to-zone untrust policy allow-https match application arca-https
set security policies from-zone trust to-zone untrust policy allow-https then permit
```

Node-local `/etc/arca-firewall/ha.env` on node 1 (adjust `NODE_ID`, `PEER_ADDR`
and `SYNC_ADDR` on node 2):

```sh
ARCA_HA_ENABLED=true
ARCA_HA_NODE_ID=fw1
ARCA_HA_WITNESS_URLS=http://192.0.2.51:9445,http://192.0.2.52:9445,http://192.0.2.53:9445
ARCA_HA_SYNC_LISTEN=192.0.2.11:9443
ARCA_HA_PEER_SYNC_ADDR=192.0.2.12:9443
ARCA_HA_SYNC_TOKEN=replace-with-shared-secret
ARCA_HA_VIRTUAL_MAC=02:00:5e:00:01:01
```

Operational notes:

- Run three `arcafw-witness` instances on separate failure domains for 2-of-3
  quorum.
- Before upgrading a node, enable maintenance mode so the active node drains
  and releases its lease cleanly; see [ha.md](ha.md).

## 5. Site-to-site IPsec VPN and WireGuard remote access

Topology:

- Site-to-site IKEv2/IPsec tunnel bound to `st0.0` (protected traffic stays on
  the tunnel route with no cleartext WAN fallback)
- WireGuard interface `wg0` (`vpn` zone) for remote-access clients (`Experimental`
  until Debian 12/13 L4 rerun completes)

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set security zones security-zone vpn
set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 zone untrust
set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2
set interfaces st0 unit 0 zone untrust
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15 lifetime-seconds 28800
set security ike policy ike_pol proposals ike_prop pre-shared-key replace-with-strong-psk
set security ike gateway site_b_gw ike-policy ike_pol local-interface host-eth2 local-address 192.0.2.1 remote-address 198.51.100.2 initiator
set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-gcm-256 authentication-algorithm none lifetime-seconds 3600
set security ipsec policy ipsec_pol proposals esp_prop perfect-forward-secrecy keys group15
set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 203.0.113.0/24 initiate
set security wireguard interface wg0 listen-port 51820 private-key AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= source-address 198.51.100.1 address 10.8.0.1/24 zone vpn mtu 1420
set security wireguard peer wg0 laptop1 public-key AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= endpoint 203.0.113.50 port 51820 allowed-ip 10.8.0.2/32 keepalive 25
set security policies from-zone vpn to-zone trust policy allow-vpn-https match application arca-https
set security policies from-zone vpn to-zone trust policy allow-vpn-https then permit
```

See [ipsec.md](ipsec.md) and [wireguard.md](wireguard.md) for certificate
authentication, NAT-T and immediate client revocation.

## 6. Dynamic routing (BGP/FRR) and Multi-WAN failover

Topology:

- FRR BGP peering with upstream router (`198.51.100.2`, AS `65002`)
- Static ECMP route to internal subnet (`203.0.113.0/24`)
- Two WAN links (`wan1`, `wan2`) with health probes and policy-based routing

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set security zones security-zone untrust interfaces host-eth3
set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24
set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 family inet address 198.51.100.1/24
set interfaces host-eth2 unit 0 zone untrust
set interfaces host-eth3 unit 0 family inet address 203.0.113.1/24
set interfaces host-eth3 unit 0 zone untrust
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set routing frr enabled true
set routing-options autonomous-system 65001
set routing-options router-id 192.0.2.1
set routing-options static route 203.0.113.128/25 next-hop 192.0.2.2
set routing-options static route 203.0.113.128/25 next-hop 192.0.2.3
set protocols bgp group EBGP type external
set protocols bgp group EBGP neighbor 198.51.100.2 peer-as 65002
set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.2 probe 198.51.100.254 interval 2 failure-threshold 3 success-threshold 2 priority 10 table 1001
set routing-options wan-link wan2 interface host-eth3 gateway 203.0.113.2 probe 203.0.113.254 interval 2 failure-threshold 3 success-threshold 2 priority 20 table 1002
set routing-options policy-based-route web-primary from-zone trust source-address 192.0.2.0/24 protocol tcp destination-port 443 then wan-link wan1
set security policies from-zone trust to-zone untrust policy allow-outbound match application arca-https
set security policies from-zone trust to-zone untrust policy allow-outbound then permit
```

Verify learned routes and BGP sessions with `arcafwctl show route` and
`arcafwctl show bgp summary`; see [routing.md](routing.md).
