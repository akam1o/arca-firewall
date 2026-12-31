# DHCP and IPv6 addressing (v0.46, updated v0.48.1 and v0.48.5)

English | [日本語](dhcp.ja.md)

arca-firewall configures DHCPv4 server, relay and client roles, DHCPv6 prefix
delegation clients, and IPv6 router advertisements under `system services`.
The control-plane runtime validates leases, renewals and delegated prefixes,
and generates router advertisement payloads from the currently delegated
prefixes.

## Configuration

### DHCPv4 server

```
set system services dhcp server lan interface eth1 \
  pool 192.0.2.100-192.0.2.200 gateway 192.0.2.1 dns 192.0.2.53 \
  lease-time 3600 server-id 192.0.2.1
```

- `interface` selects the serving interface.
- `pool` is an inclusive IPv4 `start-end` range; the pool and gateway must be
  in the same subnet under `netmask` (default `255.255.255.0`).
- `gateway`, `dns`, `lease-time` and `server-id` are returned in OFFER/ACK
  replies. `server-id` defaults to the gateway.
- The server supports DISCOVER/OFFER, REQUEST/ACK/NAK, renewal (ciaddr or
  requested IP for an existing lease), RELEASE and DECLINE.

### DHCPv4 relay

```
set system services dhcp relay branch interface eth2 server 192.0.2.10 address 192.0.2.2
```

The relay sets `giaddr`, increments hops, inserts option 82 (circuit ID =
interface, remote ID = client hardware address) by default, and strips option
82 when returning a server reply whose `giaddr` matches the relay address.
Use `option82 off` to disable option 82 insertion.

### DHCPv4 client

```
set system services dhcp client uplink interface eth0 hostname wan0 renew-time 1800
```

The client performs DISCOVER/OFFER/REQUEST/ACK allocation and renews at T1
(option 58, or `renew-time` when configured) using a REQUEST with `ciaddr`.

### DHCPv6 prefix delegation client

```
set system services dhcpv6-pd client wan-pd interface eth0 prefix-length 56 renew-time 1800
```

The client sends Solicit, handles Advertise, sends Request, stores delegated
prefixes from Reply (IA_PD/IAPREFIX lifetimes and T1), and renews with Renew.
`prefix-length` is the requested delegation size (default `/64`).

### LAN router advertisements from delegated prefixes

```
set system services router-advertisement eth1 pd-client wan-pd \
  prefix-length 64 lifetime 1800 valid-lifetime 3600 preferred-lifetime 1800 \
  managed other-config
```

The RA builder derives each advertised prefix by masking the delegated prefix
to the LAN `prefix-length` (which must be at least as long as the delegation,
for example `/56` delegated -> `/64` LAN). When the PD client renews and
receives a different delegated prefix, the next generated RA contains the new
prefix and lifetimes. `managed` and `other-config` set the RA M/O flags.

## Validation and status

`commit check`/`commit` validate service names, interfaces, IPv4 pools,
gateways/subnet masks, relay addresses, lifetimes and `pd-client` references.

```
arca-fw> show system dhcp
arca-fw> show system router-advertisement
```

- `show system dhcp` lists DHCPv4 servers with pool/lease counters and active
  leases, relays, clients and DHCPv6-PD clients with delegated prefixes.
- `show system router-advertisement` lists each RA interface, its bound PD
  client, flags/lifetimes and the currently derived prefix options.

The configuration is also preserved through set/human rendering, JSON and
NETCONF XML round-trips.

## Live-network validation and lease persistence (v0.48.1)

- DHCPv4 leases and DHCPv6-PD delegated prefixes are persisted in the daemon
  state file (`dhcp.server_leases` / `dhcp.pd_prefixes`) and restored on
  startup for unchanged server/PD configurations. Expired leases are ignored;
  restored leases can be renewed and restored PD prefixes continue to drive LAN
  router advertisements after restart.
- `scripts/dhcp-ipv6-live-validation.sh` performs a self-contained Linux
  network-namespace smoke test when root, `ip`, `dnsmasq` and `dhclient` are
  available: it acquires and renews a DHCPv4 lease and observes the IPv6 LAN
  prefix advertised by router advertisements. It prints `SKIP` when the lab
  prerequisites are missing, so host-independent validation is unaffected.
- Tests cover runtime snapshot/restore, lease expiry filtering, renewal after
  restore, PD prefix/RA continuity across daemon restart and persisted
  `show system dhcp` output.

## End-to-end responder tests (v0.48.5)

- `internal/dhcp.UDP4Responder` serves real UDP DHCPv4 messages by invoking a
  handler and sending replies back to the sender. The daemon end-to-end test
  starts arca-firewall itself as the responding server and a separate UDP client
  performs DISCOVER/OFFER/REQUEST/ACK and renewal; a second relay responder
  forwards the client request to the server UDP socket and delivers the reply
  through the engine relay (`giaddr`/option 82), then verifies lease persistence
  across an engine restart and DHCPv6-PD/RA prefix updates.
- The live namespace script remains available for lab hosts with real
  `dnsmasq`/`dhclient` tools. NAT connectivity after dynamic WAN address
  acquisition still requires a VPP lab and is covered by configuration/policy
  tests rather than a host-independent forwarding test.

## Test coverage and limitations

- `internal/dhcp` tests verify DHCPv4 lease allocation and renewal directly and
  through the relay (giaddr, option 82, server reply delivery), pool exhaustion
  and reallocation after expiry, plus DHCPv6-PD Solicit/Advertise/Request/Reply,
  renewal and RA prefix changes.
- `internal/daemon` tests verify `show system dhcp`, `show system
  router-advertisement` and RA updates after a PD renewal through the daemon
  runtime.
- VPP DHCP snooping/relay offload is not implemented; DHCP and RA are handled
  in the Go control-plane runtime. Host UDP port 67/68 packet I/O and raw
  ICMPv6 RA emission on VPP interfaces are not bound in this host-independent
  validation environment; use a lab network to verify on-wire exchange.
