# Deployment examples

English | [日本語](deployment-examples.ja.md)

Each example is a complete configuration for one common topology. Every
`set ...` block can be loaded into an empty candidate with `load set terminal`,
checked with `commit check detail` and applied with `commit confirmed`.

All examples use documentation address ranges (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`). Replace interface names,
addresses and keys with the values of your environment.

Before you use an example, note the following:

- The examples combine Stable and Experimental features. The note under each
  example names the Experimental parts. [feature-matrix.md](feature-matrix.md)
  lists the support status of every feature.
- The data interfaces (`host-eth1`, `host-eth2`, ...) must already exist in
  VPP. `/etc/arca-firewall/vpp-ifaces.conf` creates them and assigns their
  addresses; see [install.md](install.md). Addresses set with
  `set interfaces ...` are Experimental.
- Traffic to the firewall itself is dropped unless a `to-zone local` policy
  permits it. Every example therefore permits SSH from the `mgmt` zone.

## 1. Standalone routed perimeter firewall (IPv4/IPv6 + SNAT + management)

Topology:

- `eth0` (Linux management NIC, zone `mgmt`, management network `203.0.113.0/24`)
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
set management allowed-source 203.0.113.0/24
set security zones security-zone mgmt host-inbound-traffic system-services ssh
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security address-book global address lan 192.0.2.0/24
set security address-book global address lan 2001:db8:1::/64
set security policies from-zone trust to-zone untrust policy allow-https match source-address lan application arca-https
set security policies from-zone trust to-zone untrust policy allow-https then permit
set security policies from-zone trust to-zone untrust policy allow-https then log session-init
set security policies from-zone trust to-zone untrust policy allow-dns match source-address lan application arca-dns
set security policies from-zone trust to-zone untrust policy allow-dns then permit
set security nat source rule-set wan-snat from zone trust
set security nat source rule-set wan-snat to zone untrust
set security nat source rule-set wan-snat rule lan-outbound match source-address 192.0.2.0/24
set security nat source rule-set wan-snat rule lan-outbound then source-nat address 198.51.100.1
```

Use `commit confirmed` whenever a change affects management access. If the new
configuration locks you out, the previous configuration returns when the timer
expires:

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

Notes:

- `management allowed-source` applies to every new connection to the firewall
  itself, not only to SSH. A source outside the list is dropped before any
  `to-zone local` policy is evaluated.
- Source NAT translates IPv4 only. IPv6 traffic from `2001:db8:1::/64` is
  forwarded without translation.
- Routed filtering and IPv4 source NAT are Stable. Address-book names and
  built-in applications such as `arca-https` are Experimental.

## 2. DMZ with DNAT, static 1:1 NAT and security screen

Topology:

- `host-eth1` (`trust`), `host-eth2` (`untrust`), `host-eth3` (`dmz`), `eth0` (`mgmt`)
- Public HTTPS (`198.51.100.10:443`) translated by DNAT to the DMZ web server `192.0.2.20`
- Public address `203.0.113.10` mapped 1:1 to the DMZ application host `192.0.2.40`
- Screen profile `edge` attached to `untrust`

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
set security screen ids-option edge tcp land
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
set security policies from-zone untrust to-zone dmz policy allow-dmz-app match destination-address 192.0.2.40/32 application arca-https
set security policies from-zone untrust to-zone dmz policy allow-dmz-app then permit
set security policies from-zone trust to-zone dmz policy allow-admin-dmz match protocol tcp destination-port 443
set security policies from-zone trust to-zone dmz policy allow-admin-dmz then permit
```

Notes:

- Destination NAT and static NAT translate the destination before policy
  evaluation, so the `untrust` -> `dmz` policies match the internal addresses
  `192.0.2.20/32` and `192.0.2.40/32`.
- Screens are Experimental. Only `land` and the SYN-flood, UDP-flood and
  IP-sweep thresholds are enforced. The parser accepts other screen options,
  but they have no effect, so this example does not use them. See
  [dos.md](dos.md).
- IPv4 DNAT is Stable. Static NAT is Experimental.

## 3. Transparent L2 bridge firewall

Topology:

- `host-eth1` (`trust`) and `host-eth2` (`untrust`) bridged in VPP bridge domain `100`
- Hosts keep their IP addresses and default gateway. ARP, IPv6 neighbor discovery and ICMPv6 errors pass; IPv4 and IPv6 flows are filtered statefully
- Bridge members carry no L3 address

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

Notes:

- Filtering on an untagged bridge is Stable. NAT and QoS do not apply to
  bridged traffic.
- To bridge several VLANs, give each VLAN its own dot1q subinterfaces
  (`host-eth1.100` and `host-eth2.100`) and its own bridge domain; see
  [network.md](network.md). VLAN-tagged bridge domains are not covered by the
  release tests.

## 4. Active/standby HA pair with redundant witnesses

Topology:

- Two firewalls, `fw1` (`192.0.2.11`) and `fw2` (`192.0.2.12`), on the management network `192.0.2.0/24`
- Three witness hosts (`192.0.2.51` to `192.0.2.53`), each running `arcafw-witness`

Firewall configuration. Load it on both nodes: the standby must permit the sync
port `tcp/9443` before the active node can send it committed configurations:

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

The witness and HA settings are not part of this configuration. They live in
`/etc/arca-firewall/ha.env` on each node, which `arca-firewalld.service` reads
at start. Copy `/usr/share/doc/arca-firewall/ha.env.example` and edit it. On
`fw1`:

```sh
ARCA_HA_ENABLED=1
ARCA_HA_NODE_ID=fw1
ARCA_HA_PREFERRED=active
ARCA_HA_LISTEN=192.0.2.11:9443
ARCA_HA_PEER=https://192.0.2.12:9443
ARCA_HA_WITNESS=https://192.0.2.51:9500,https://192.0.2.52:9500,https://192.0.2.53:9500
ARCA_HA_TOKEN=<output of openssl rand -hex 32>
ARCA_HA_TLS_CERT=/etc/arca-firewall/ha-cert.pem
ARCA_HA_TLS_KEY=/etc/arca-firewall/ha-key.pem
ARCA_HA_TLS_CA=/etc/arca-firewall/ha-ca.pem
```

On `fw2`, set `ARCA_HA_NODE_ID=fw2`, `ARCA_HA_PREFERRED=standby`,
`ARCA_HA_LISTEN=192.0.2.12:9443` and `ARCA_HA_PEER=https://192.0.2.11:9443`.
Keep the file readable by root only (`chmod 600`) and restart
`arca-firewalld` after you change it.

On each witness host, copy `/usr/share/doc/arca-firewall/witness.env.example`
to `/etc/arca-firewall/witness.env` and edit it. On `192.0.2.51`:

```sh
ARCA_WITNESS_LISTEN=192.0.2.51:9500
ARCA_WITNESS_TOKEN=<the value of ARCA_HA_TOKEN>
ARCA_WITNESS_TLS_CERT=/etc/arca-firewall/witness-cert.pem
ARCA_WITNESS_TLS_KEY=/etc/arca-firewall/witness-key.pem
```

Then enable the witness: `sudo systemctl enable --now arcafw-witness`.

Notes:

- Run the three witnesses in separate failure domains. A node is active only
  while it holds a lease from a majority of them (two of three).
- `arcafw-witness.service` listens on `127.0.0.1:9500` until
  `ARCA_WITNESS_LISTEN` is set, and does not start without
  `ARCA_WITNESS_TOKEN`.
- The token is mandatory: HA does not start while `ARCA_HA_TOKEN` is empty or
  an example value. Peer sync and witness requests beyond loopback need TLS.
  Each server certificate must list the address used in the URL as a subject
  alternative name, and `ARCA_HA_TLS_CA` holds the CA certificate, or the
  server certificates themselves, that the nodes verify the peer and the
  witnesses against. `ARCA_HA_INSECURE_PLAINTEXT=1` on the nodes and
  `ARCA_WITNESS_INSECURE_PLAINTEXT=1` on the witnesses allow plain HTTP for
  lab use; the token and the configuration then cross the network in clear
  text. See [ha.md](ha.md#authentication-and-tls).
- Before you upgrade a node, put it in maintenance mode so that it releases its
  lease; see [ha.md](ha.md).
- The HA pair with one witness is Stable. Redundant witnesses, maintenance mode
  and the virtual MAC address are Experimental.

## 5. Site-to-site IPsec VPN and WireGuard

Topology:

- `host-eth1` (`trust`, LAN `192.0.2.0/24`) and `host-eth2` (`untrust`, `198.51.100.1`)
- Site-to-site IKEv2/IPsec tunnel to `198.51.100.2`, bound to `st0.0` in zone `site-b`; the remote network is `203.0.113.0/24`
- WireGuard interface `wg0` (`10.8.0.1/24`, zone `vpn`) with one peer at `198.51.100.50`

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set security zones security-zone site-b
set security zones security-zone vpn
set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 zone untrust
set interfaces st0 tunnel source 198.51.100.1 destination 198.51.100.2
set interfaces st0 unit 0 zone site-b
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15 lifetime-seconds 28800
set security ike policy ike_pol proposals ike_prop pre-shared-key replace-with-strong-psk
set security ike gateway site_b_gw ike-policy ike_pol local-interface host-eth2 local-address 198.51.100.1 remote-address 198.51.100.2 initiator
set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-gcm-256 authentication-algorithm none lifetime-seconds 3600
set security ipsec policy ipsec_pol proposals esp_prop
set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 203.0.113.0/24 initiate
set security policies from-zone trust to-zone site-b policy allow-to-site-b match source-address 192.0.2.0/24 destination-address 203.0.113.0/24 application arca-https
set security policies from-zone trust to-zone site-b policy allow-to-site-b then permit
set security policies from-zone site-b to-zone trust policy allow-from-site-b match source-address 203.0.113.0/24 destination-address 192.0.2.0/24 application arca-https
set security policies from-zone site-b to-zone trust policy allow-from-site-b then permit
set security wireguard interface wg0 listen-port 51820 private-key AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= source-address 198.51.100.1 address 10.8.0.1/24 zone vpn mtu 1420
set security wireguard peer wg0 laptop1 public-key AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= endpoint 198.51.100.50 port 51820 allowed-ip 10.8.0.2/32 keepalive 25
set security policies from-zone vpn to-zone trust policy allow-vpn-https match source-address 10.8.0.2/32 application arca-https
set security policies from-zone vpn to-zone trust policy allow-vpn-https then permit
```

Notes:

- Traffic that leaves or enters a tunnel is subject to zone policies like any
  other traffic. The policies between `trust` and `site-b` and from `vpn` to
  `trust` decide what the tunnels may carry.
- IPsec and WireGuard are Experimental. The release tests send no traffic
  through either tunnel type.
- The `lifetime-seconds` of the IPsec proposal (3600 here) is the lifetime of
  the ESP child SAs; only the side that initiates the tunnel starts the rekey.
  VPP IKEv2 has no IKE SA lifetime, so `commit` accepts only the default of
  28800 in the IKE proposal. The example sets both values, because a proposal
  entered line by line without `lifetime-seconds` fails `commit check`;
  `load set` fills in the default.
- `commit` refuses `perfect-forward-secrecy` and more than one proposal per
  policy, so the example uses neither. See
  [ipsec.md](ipsec.md).
- WireGuard supports IPv4 only. Each peer needs a fixed endpoint address and
  port; a peer whose address changes cannot connect.
- The keys and the pre-shared key in this example are placeholders.

See [ipsec.md](ipsec.md) and [wireguard.md](wireguard.md) for the full syntax.

## 6. Dynamic routing with BGP (FRR) and static ECMP

Topology:

- `host-eth1` (`trust`, `192.0.2.1/25`); `host-eth2` (`198.51.100.1/24`) and `host-eth3` (`203.0.113.1/24`) in `untrust`
- eBGP sessions through FRR to two upstream routers: `198.51.100.2` (AS `65002`) and `203.0.113.2` (AS `65003`)
- Static ECMP route to the internal subnet `192.0.2.128/25` through `192.0.2.2` and `192.0.2.3`

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set security zones security-zone untrust interfaces host-eth3
set interfaces host-eth1 unit 0 family inet address 192.0.2.1/25
set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 family inet address 198.51.100.1/24
set interfaces host-eth2 unit 0 zone untrust
set interfaces host-eth3 unit 0 family inet address 203.0.113.1/24
set interfaces host-eth3 unit 0 zone untrust
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security policies from-zone untrust to-zone local policy allow-bgp-a match source-address 198.51.100.2/32 protocol tcp destination-port 179
set security policies from-zone untrust to-zone local policy allow-bgp-a then permit
set security policies from-zone untrust to-zone local policy allow-bgp-b match source-address 203.0.113.2/32 protocol tcp destination-port 179
set security policies from-zone untrust to-zone local policy allow-bgp-b then permit
set routing frr enabled true
set routing-options autonomous-system 65001
set routing-options router-id 192.0.2.1
set routing-options static route 192.0.2.128/25 next-hop 192.0.2.2
set routing-options static route 192.0.2.128/25 next-hop 192.0.2.3
set protocols bgp group EBGP type external
set protocols bgp group EBGP neighbor 198.51.100.2 peer-as 65002
set protocols bgp group EBGP neighbor 203.0.113.2 peer-as 65003
set security policies from-zone trust to-zone untrust policy allow-outbound match application arca-https
set security policies from-zone trust to-zone untrust policy allow-outbound then permit
```

Check learned routes and BGP sessions with `arcafwctl show route` and
`arcafwctl show bgp summary`.

Notes:

- FRR is a separate package and must be installed. BGP through FRR, static
  routes and ECMP are Experimental.
- The `allow-bgp-a` and `allow-bgp-b` policies permit BGP sessions that the
  upstream routers open. Sessions that the firewall opens need no policy.
- In an HA pair, learned routes are not synchronised between the nodes.
- This example uses two BGP upstreams for redundancy instead of Multi-WAN
  failover (`routing-options wan-link`) and policy-based routing. Both rely on
  per-link VPP route tables that arca-firewall does not create, and neither is
  verified against VPP. The plugin drops a packet that policy-based routing
  sends to a table that does not exist.

See [routing.md](routing.md) for route policies and advertised prefixes.
