# FRR integration, BGP, OSPF and BFD (v0.25)

English | [日本語](routing.ja.md)

v0.25 integrates FRR (Free Range Routing) as the dynamic routing control plane.
arca-firewall renders the FRR configuration for BGP, OSPF and BFD, reloads FRR
on commit, reads learned routes from `vtysh`, and synchronizes them into the
VPP FIB so zone policies apply to the interface/zone of the active route.

## Configuration

```
arca-fw# set routing frr enabled true
arca-fw# set routing frr config-file /etc/frr/frr.conf
arca-fw# set routing frr reload-command /usr/lib/frr/frr-reload.py
arca-fw# set routing frr sync-routes true

arca-fw# set routing bfd enabled true
arca-fw# set routing bfd timers 300 300 3

arca-fw# set routing bgp local-as 65001
arca-fw# set routing bgp router-id 192.0.2.1
arca-fw# set routing bgp neighbor 203.0.113.2 remote-as 65002 \
    description uplink password <password> update-source eth2 bfd \
    route-map-in RM-IN route-map-out RM-OUT
arca-fw# set routing bgp network 10.10.1.0/24 route-map RM-NET

arca-fw# set routing ospf router-id 192.0.2.1
arca-fw# set routing ospf interface eth2 area 0.0.0.0 bfd cost 10
arca-fw# commit check
arca-fw# commit
```

Commands:

| Command | Meaning |
| --- | --- |
| `set routing frr enabled <true\|false>` | Enable/disable daemon-managed FRR config and route sync |
| `set routing frr config-file <path>` | FRR config file written by the daemon (default `/etc/frr/frr.conf`) |
| `set routing frr reload-command <path>` | Reload script run as `<path> --reload <config-file>` (default `/usr/lib/frr/frr-reload.py`) |
| `set routing frr sync-routes <true\|false>` | Synchronize learned BGP/OSPF/ISIS routes into the VPP FIB (default true) |
| `set routing bgp local-as <asn>` | Local BGP AS number |
| `set routing bgp router-id <ipv4>` | BGP router ID |
| `set routing bgp neighbor <ip> remote-as <asn> [description <text>] [password <pw>] [update-source <iface>] [bfd] [route-map-in <name>] [route-map-out <name>]` | BGP neighbor |
| `set routing bgp network <cidr> [route-map <name>]` | Network advertised by BGP |
| `set routing ospf router-id <ipv4>` | OSPF router ID |
| `set routing ospf interface <iface> area <area> [passive] [bfd] [cost <n>]` | OSPF interface (must be zone-assigned) |
| `set routing bfd enabled <true\|false>` | Enable BFD profile |
| `set routing bfd timers <min-rx> <min-tx> <multiplier>` | BFD timers in ms and detect multiplier (also `min-rx`, `min-tx`, `multiplier`) |
| `delete routing [frr [enabled]\|bgp [neighbor <ip>\|network <cidr>]\|ospf [interface <iface>]\|bfd]` | Remove routing configuration |

Validation checks absolute FRR/reload paths, AS numbers, IPv4 router IDs,
neighbor addresses/duplicates, BGP prefixes, OSPF interfaces assigned to zones,
OSPF areas/costs, BFD timers/multiplier, and that BFD-using neighbors/OSPF
interfaces have `routing bfd enabled true`. BGP passwords are masked in
`show configuration` (and redacted in audit logs/Web views).

## FRR configuration rendering and reload

On commit (or rollback/restore) the daemon writes the generated FRR config
atomically (mode 0600) and runs the reload command only when the file content
changes:

```
frr defaults traditional
hostname fw1
log syslog informational
service integrated-vtysh-config
!
bfd
 profile arca
  transmit-interval 300
  receive-interval 300
  detect-multiplier 3
 !
!
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor 203.0.113.2 remote-as 65002
 neighbor 203.0.113.2 update-source eth2
 neighbor 203.0.113.2 bfd profile arca
!
router ospf
 ospf router-id 192.0.2.1
!
interface eth2
 ip ospf area 0.0.0.0
 ip ospf cost 10
 ip ospf bfd
!
```

If writing or reloading FRR fails, the commit fails and the previous
configuration (including the previous FRR config) is restored by the same
fail-safe apply path. When FRR is disabled, the daemon writes a minimal FRR
config and reloads it to withdraw managed routing configuration; route sync
stops and previously managed routes are removed from the VPP FIB.

FRR is not bundled (`Suggests: frr` in the Debian package). Install FRR and
make sure the configured reload script exists and is executable by the daemon.
The generated config uses FRR interface names matching the firewall
`interfaces` map (for VPP integration, use the interface names visible to FRR,
for example through FRR's VPP plugin or Linux/VPP mapping).

## Route learning, withdrawal and zone policy

The daemon monitor loop calls `Engine.PollRouting` every second (when FRR is
enabled):

1. Runs `vtysh -c "show ip route json"` and `vtysh -c "show ipv6 route json"`.
2. Parses selected dynamic routes (`bgp`, `ospf`, `ospf6`, `isis`); connected,
   kernel and static routes are ignored. Active next-hop/interface and metric
   are recorded.
3. Maps the route's outgoing interface to its firewall zone using
   `interfaces`.
4. Compares with the in-memory route table and logs/counts learned, changed and
   withdrawn routes (`routing learned|changed|withdrawn ...`).
5. Synchronizes the complete managed route set to the VPP FIB via
   `vppctl ip route del/add <prefix> via <interface>`. Only prefixes previously
   managed by arca-firewall are removed on withdrawal; IPsec/static routes are
   untouched.

Because the VPP route points to the interface of the active route, VPP's
interface zone and the normal zone-pair policy decide forwarding after a route
change. For example, if a prefix moves from an `untrust` interface to a
`backup` interface, the `trust -> backup` policy applies instead of
`trust -> untrust`. Convergence after failure is verified by route withdrawal
or next-hop/interface change in FRR output updating the VPP route and zone
mapping.

## Status and metrics

- `arcafwctl show security routing` shows FRR/BGP/OSPF/BFD configuration, route
  sync state, last routing error, learned route count/change count and a route
  table with prefix, protocol, next-hop, interface, zone and metric.
- `arcafwctl show system status` includes `Routing: enabled|disabled
  (routes=N changes=M)` and routing errors when configured.
- Prometheus metrics:
  - `arca_firewall_routing_enabled`
  - `arca_firewall_routing_healthy`
  - `arca_firewall_routes{protocol="bgp|ospf|ospf6|isis"}`
  - `arca_firewall_route_changes_total`
- `show configuration | display set` and NETCONF XML round-trip the routing
  configuration.

## Verification (v0.25)

- Config tests cover FRR/BGP/OSPF/BFD parsing, defaults, validation failures,
  password masking, RenderSet round-trip and delete commands.
- NETCONF XML round-trip test covers routing config.
- Routing tests cover FRR config rendering, `show ip route json`/IPv6 parsing
  (selected routes, active next-hop, connected-route filtering), route table
  learned/changed/withdrawn transitions and protocol counts.
- Dataplane tests cover FRR config writing/reload skip on unchanged content,
  vtysh route reads, and VPP route add/change/delete synchronization.
- Engine tests cover route learning, route change/convergence to a backup zone,
  correct zone policy selection after the route change, withdrawal, error
  reporting/metrics, and routing logs.

## Limitations

- FRR runs as an external process; arca-firewall generates its config and
  reloads it via the configured `frr-reload.py`-compatible command. It does not
  embed FRR or manage FRR daemons/unit lifecycle.
- Route synchronization installs `ip route ... via <interface>` in VPP using
  the outgoing interface only; next-hop IP is stored and shown but not passed to
  VPP. Ensure the VPP interface/adjacency (ARP/ND/neighbor) for the next-hop is
  configured.
- Only BGP, OSPF/OSPFv3 and IS-IS dynamic routes are synchronized; connected,
  static, kernel and blackhole routes are not.
- Route maps/prefix lists are referenced by name in generated FRR config but
  are not themselves defined by arca-firewall config (manage them in FRR or
  extend config separately).
- BFD global profile timers are applied to BGP neighbors via `bfd profile
  arca`; OSPF interface BFD uses FRR defaults/profile support depending on the
  FRR version.
- Route table and change counters are in-memory; they are re-learned from FRR
  after daemon restart and are not HA-synchronized (each node runs FRR).
- FRR config and route sync are applied by the daemon process; permissions on
  `/etc/frr` and `frr-reload.py` must allow the daemon user.
