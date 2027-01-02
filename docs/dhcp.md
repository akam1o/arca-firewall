# DHCP and IPv6 addressing

English | [日本語](dhcp.ja.md)

> **Status: Experimental (L2). These services are not served on a real
> network.** arca-firewall accepts, validates and commits the DHCPv4 server,
> relay and client, DHCPv6 prefix delegation (PD) client and router
> advertisement (RA) configuration described here, and shows it with
> `show system dhcp` and `show system router-advertisement`. The message
> handling exists as a Go model in `internal/dhcp`, and its lease state has a
> place in the daemon state file. The daemon does not open a DHCP port
> (UDP 67, 68, 546 or 547) and does not send router advertisements, and the VPP
> plugin does not handle DHCP or RA either. No client on a real network
> receives an address, a prefix or an RA from arca-firewall, and the firewall
> does not obtain its own address through the configured DHCP client. Use an
> external DHCP server, DHCP relay and RA daemon in production.

Support status for every feature is listed in the
[feature matrix](feature-matrix.md).

## Configuration

All statements live under `system services`. They take effect only inside the
model: a commit stores them and makes them visible in the `show` commands.

### DHCPv4 server

```
set system services dhcp server lan interface eth1 pool 192.0.2.100-192.0.2.200 gateway 192.0.2.1 dns 192.0.2.53 lease-time 3600 server-id 192.0.2.1
```

| Keyword | Default | Meaning |
| --- | --- | --- |
| `interface` | (required) | Interface the server entry belongs to |
| `pool` | (required) | Inclusive IPv4 range written as `start-end` |
| `gateway` | (required) | Router address returned to clients |
| `dns` | none | IPv4 DNS server address returned to clients |
| `netmask` | `255.255.255.0` | Subnet mask returned to clients |
| `lease-time` | `86400` | Lease time in seconds (1–31536000) |
| `server-id` | the gateway address | DHCP server identifier |

### DHCPv4 relay

```
set system services dhcp relay branch interface eth2 server 192.0.2.10 address 192.0.2.2
set system services dhcp relay branch option82 off
```

| Keyword | Default | Meaning |
| --- | --- | --- |
| `interface` | (required) | Client-facing interface |
| `server` | (required) | IPv4 address of the DHCP server |
| `address` | none | Relay agent address placed in `giaddr` |
| `option82` | `on` | Insert relay agent information (option 82) |

### DHCPv4 client

```
set system services dhcp client uplink interface eth0 hostname wan0 renew-time 1800
```

| Keyword | Default | Meaning |
| --- | --- | --- |
| `interface` | (required) | Interface the client entry belongs to |
| `hostname` | none | Host name to send |
| `renew-time` | none | Renewal time in seconds (1–31536000) |

The client entry is stored and displayed only. The daemon creates no client
state for it, so no address is requested or configured on the interface.

### DHCPv6 prefix delegation client

```
set system services dhcpv6-pd client wan-pd interface eth0 prefix-length 56 renew-time 1800
```

| Keyword | Default | Meaning |
| --- | --- | --- |
| `interface` | (required) | Interface the client entry belongs to |
| `prefix-length` | `64` | Requested delegation size (1–128) |
| `renew-time` | none | Renewal time in seconds (1–31536000) |

### Router advertisements

```
set system services router-advertisement eth1 pd-client wan-pd prefix-length 64 lifetime 1800 valid-lifetime 3600 preferred-lifetime 1800 managed other-config
```

| Keyword | Default | Meaning |
| --- | --- | --- |
| `pd-client` | none | PD client whose delegated prefixes are advertised |
| `prefix-length` | `64` | Length of the advertised LAN prefix (1–128) |
| `lifetime` | `1800` | Router lifetime in seconds (0–9000) |
| `valid-lifetime` | `1800` | Prefix valid lifetime in seconds |
| `preferred-lifetime` | `900` | Prefix preferred lifetime in seconds |
| `managed` | off | Set the M flag |
| `other-config` | off | Set the O flag |

### Removing entries

```
delete system services dhcp server lan
delete system services dhcp relay branch
delete system services dhcp client uplink
delete system services dhcpv6-pd client wan-pd
delete system services router-advertisement eth1
```

The configuration is also available in JSON and NETCONF XML, and
`show configuration | display set` renders it back in the form shown above.

## Validation

`commit check` and `commit` reject:

- a server without `interface`, `pool` or `gateway`, a pool that is not an
  IPv4 `start-end` range, or a pool and gateway that are not in the same
  subnet under `netmask`;
- a relay without `interface` or `server`, or with a non-IPv4 `server` or
  `address`;
- lease, renewal and lifetime values outside the ranges in the tables above;
- a `preferred-lifetime` longer than the `valid-lifetime`;
- a `pd-client` that names no configured DHCPv6-PD client.

## Model behaviour

`internal/dhcp` implements the protocol logic below. It runs only when a caller
hands it a decoded message. In the daemon nothing does, so none of this happens
on the wire.

- **Server**: answers DISCOVER with OFFER and REQUEST with ACK or NAK, renews
  an existing lease, and handles RELEASE and DECLINE. Replies carry the lease
  time, T1 (half the lease), T2 (seven eighths of the lease), subnet mask,
  router, DNS server and server identifier.
- **Relay**: sets `giaddr`, increments the hop count and, unless `option82 off`
  is set, inserts option 82 with the interface name as circuit ID and the
  client hardware address as remote ID. A server reply is delivered only when
  its `giaddr` equals the relay address, and option 82 is removed first.
- **DHCPv6-PD client**: builds Solicit, Request and Renew messages and stores
  the delegated prefixes with their lifetimes from Advertise and Reply.
- **Router advertisements**: each advertised prefix is the delegated prefix
  masked to the LAN `prefix-length`, which must be at least as long as the
  delegation (for example a delegated `/56` gives a `/64`). The prefix option
  has the on-link and autonomous flags set, and the hop limit is 64.

## Status

```
arca-fw> show system dhcp
arca-fw> show system router-advertisement
```

- `show system dhcp` prints `DHCP services: disabled` when nothing is
  configured. Otherwise it lists the DHCPv4 servers (interface, pool, gateway,
  DNS, lease time and the allocation, renewal, ACK and NAK counters, followed
  by one line per lease), the relays, the DHCPv4 clients and the DHCPv6-PD
  clients with their delegated prefixes.
- `show system router-advertisement` prints `Router advertisements: disabled`
  when nothing is configured. Otherwise it lists each RA interface with its PD
  client, prefix length, lifetimes, flags and the derived prefixes.

Because no packets reach the model, the counters stay at zero and no leases or
delegated prefixes are listed on a running system.

## State persistence

The model's DHCPv4 leases and delegated prefixes are part of the daemon state
file, `/var/lib/arca-firewall/state.json`, under `dhcp.server_leases` and
`dhcp.pd_prefixes`. On start the daemon restores them: expired leases, leases
outside the pool and duplicates are skipped, and state is kept across a commit
only for a server or PD client whose configuration did not change. On a running
system these entries are empty, because nothing creates a lease.

## Limitations

- The daemon binds no DHCP socket and sends no router advertisement. No
  address, prefix or RA reaches a client, with any option or flag.
- The DHCPv4 client entry is configuration and display only.
- The VPP plugin has no DHCP relay, DHCP snooping or RA function.
- The release gate entry `dhcp` runs the Go model against sockets that the
  test opens itself. It does not show that arca-firewall serves DHCP.
- The `dhcp` keyword of `host-inbound-traffic system-services` is unrelated to
  these services. It only keeps UDP 67 and 68 eligible for a `to-zone local`
  permit policy, for a DHCP server that is run separately on the firewall host.
