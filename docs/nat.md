# NAT: source, destination and static NAT, rule-sets, pools, twice NAT and hairpin NAT

English | [日本語](nat.ja.md)

The firewall plugin translates IPv4 addresses and ports of routed traffic:
source NAT, destination NAT, static one-to-one NAT, and the combination of
source and destination NAT in one rule (twice NAT and hairpin NAT). The
support status of each feature is defined in the
[feature matrix](feature-matrix.md):

| Feature | Status |
| --- | --- |
| IPv4 source NAT and destination NAT | Stable |
| Source NAT to the address of the output interface (`source-nat interface`) | Experimental |
| Static NAT, NAT pools, twice NAT, hairpin NAT | Experimental |
| IPv6 NAT (NAT66, NAPT66) | Not supported |

NAT64, NPTv6 and CGNAT are described in
[NAT64, NPTv6 and CGNAT](nat64.md).

## How a packet is translated

The first packet of a flow passes these steps. Later packets and replies use
the session that the first packet created.

1. Destination translation, before the policy lookup. The plugin walks the
   NAT rules in order and applies the first destination, static, twice or
   hairpin rule that matches. Only the ingress zone is known at this point.
2. Route lookup and policy lookup. The policy sees the original source
   address and the translated destination address and port. Write the policy
   for the translated destination.
3. Source translation, after the policy permits the flow. CGNAT rules are
   checked first. Then the plugin walks the NAT rules in order and applies
   the first source, static, twice or hairpin rule that matches.
4. Replies are translated back from the session.

- All NAT rules form one ordered list. `show security nat` prints it in
  evaluation order. The rules of a rule-set stay together, in the order in
  which you created them. A new rule-set or named rule goes to the end of the
  list. There is no `insert` command for NAT rules: to move a rule, delete it
  and enter it again.
- The order of two rules matters only when one packet can match both. That
  takes two source rules of the same zone pair, two destination rules of the
  same `from` zone, two static rules of the same external zone, a static rule
  and a destination rule from its external zone, or a static rule and a
  source rule from its internal zone to its external zone. Twice and hairpin
  rules count as a source rule and as a destination rule. Other rules never
  meet: the configuration text may list them in another order than
  `show security nat` does, and `show | compare` does not show that as a
  change.
- NAT handles TCP, UDP and ICMP. For ICMP only the addresses are translated;
  the identifier is not changed.
- A rule cannot use `protocol icmpv6` or `protocol esp`.
- NAT applies to routed traffic between two zones. It does not apply to
  bridged traffic or to traffic for the firewall itself (`local` cannot be a
  NAT zone).
- A commit that removes a rule closes the sessions that used it. A commit
  that changes its match, its translation, its pool addresses or its port
  range does the same. `show system events` shows the close reason
  `nat-removed` or `nat-changed`.
- When an IPv4 address is removed from an interface, the sessions that a
  `source-nat interface` rule translated to that address are closed. The
  close reason is `nat-address-removed`.

## Source NAT

```
set security nat pool web-pool address 198.51.100.1
set security nat source rule-set internet from zone trust
set security nat source rule-set internet to zone untrust
set security nat source rule-set internet rule host match source-address 192.0.2.10/32 protocol tcp destination-port 443
set security nat source rule-set internet rule host then source-nat address 198.51.100.9
set security nat source rule-set internet rule lan match source-address 192.0.2.0/24
set security nat source rule-set internet rule lan then source-nat pool web-pool
```

Syntax:

```
set security nat source rule-set <name> from zone <zone>
set security nat source rule-set <name> to zone <zone>
set security nat source rule-set <name> rule <rule> match <condition> ...
set security nat source rule-set <name> rule <rule> then source-nat address <ip> [port-range <start>-<end>]
set security nat source rule-set <name> rule <rule> then source-nat pool <pool> [port-range <start>-<end>]
set security nat source rule-set <name> rule <rule> then source-nat interface [port-range <start>-<end>]
```

| `match` condition | Meaning |
| --- | --- |
| `source-address <cidr\|name>` | Source IPv4 address, prefix or address-book name |
| `destination-address <cidr\|name>` | Destination IPv4 address, prefix or address-book name |
| `source-address-book <name>`, `destination-address-book <name>` | Address book, named explicitly |
| `protocol <tcp\|udp\|icmp\|any>` | Protocol. The default is `any`. `tcp` and `udp` need `destination-port` |
| `destination-port <port>` | Destination port, 1-65535 |
| `application <name>` | An application or application-set, instead of `protocol` and `destination-port` |

- A rule matches when the flow enters through `from zone`, leaves through
  `to zone` and meets every condition. A rule without conditions matches
  every flow between the two zones.
- `from zone` is required. When `to zone` is missing and the configuration
  has exactly one other zone, that zone is used.
- `source-nat address` takes one IPv4 address. `source-nat pool` takes a
  [NAT pool](#nat-pools). `source-nat interface` takes the address of the
  output interface; see
  [Source NAT to the interface address](#source-nat-to-the-interface-address).
- A rule has one of the three. Entering another one replaces the one that
  was set. The management APIs refuse a rule that carries more than one.
- TCP and UDP source ports are always translated; see
  [Source port translation](#source-port-translation).
- Put the narrower rule first. In the example, `host` must come before `lan`,
  because `lan` also matches `192.0.2.10`.
- The firewall does not answer ARP for a translated address (there is no
  proxy ARP). Route the address to the firewall on the neighbouring router,
  or use an address that the firewall owns.

## Source NAT to the interface address

```
set security nat source rule-set internet from zone trust
set security nat source rule-set internet to zone untrust
set security nat source rule-set internet rule lan match source-address 192.0.2.0/24
set security nat source rule-set internet rule lan then source-nat interface
```

`source-nat interface` translates the source address to the IPv4 address of
the interface that the packet leaves through. The firewall owns that
address, so the neighbouring router needs no route for it.

Which address is used:

- The plugin uses the address that VPP has on the output interface when the
  first packet of the flow is forwarded. The route lookup chooses the output
  interface. When `to zone` has several interfaces, each flow gets the
  address of the interface it leaves through.
- When the interface has more than one IPv4 address, the numerically lowest
  address is used: `192.0.2.1` before `192.0.2.9`. The prefix lengths and
  the order in which the addresses were added do not matter.
- The addresses are those of VPP, whatever set them: `set interfaces`,
  `vpp-ifaces.conf` or `vppctl`. An address that is deleted from the
  configuration stays in VPP until VPP restarts
  ([Interfaces](network.md#limitations)), and the rule keeps using it until
  then.
- `port-range` works as with `source-nat address`; see
  [Source port translation](#source-port-translation).

When the interface has no address:

- The packet is dropped. It is not forwarded with its original source
  address.
- The drop is counted in `NAT translation failures` and in
  `Packets dropped without an interface address` of `show security nat`;
  see [Show commands](#show-commands).
- An unnumbered interface counts as an interface without an address. The
  plugin does not use the address that the interface borrows.
- The DHCP client ([DHCP](dhcp.md)) does not set an address in VPP, so an
  interface that relies on it has no address for this rule.
- IPv6 packets are not translated by NAT rules and are not affected.

When addresses, routes or interfaces change:

- The plugin follows the addresses of VPP as they change. No commit and no
  restart is needed.
- A session keeps the address it was created with. An address that is
  added, also a lower one, is used by new sessions only.
- When an address is removed from an interface, the sessions that were
  translated to it through a `source-nat interface` rule are closed with the
  reason `nat-address-removed`. The next packet of such a flow is handled as
  the first packet of a new flow and gets the address that is current then,
  or is dropped when the interface has none.
- Setting an interface down and up does not change its addresses. The
  sessions stay, and nothing is forwarded while the interface is down.
- When a route changes, new sessions use the address of the new output
  interface. Sessions that exist keep their translated address.
- Moving an interface to another routing instance removes its addresses for
  a moment ([VRFs](network.md#vrfs)). The sessions that were translated to
  them are closed.

Where the statement is accepted:

- In the rules of a `source` rule-set only. The named `snat`, `twice` and
  `hairpin` rules take an address, and the word `interface` is refused
  there. The management APIs refuse the field on every other kind of rule.
- With HA, both nodes must have the same addresses on their data
  interfaces, as an HA pair needs in any case: a synchronised session keeps
  the translated address of the node that created it. Sessions that were
  received from the peer are not closed when an address is removed.
  `source-nat interface` has not been tested with an HA pair.

## Destination NAT

```
set security nat destination rule-set inbound from zone untrust
set security nat destination rule-set inbound to zone trust
set security nat destination rule-set inbound rule web match destination-address 198.51.100.10 protocol tcp destination-port 443
set security nat destination rule-set inbound rule web then destination-nat address 192.0.2.20 port 8443
set security policies from-zone untrust to-zone trust policy allow-web match protocol tcp destination-port 8443 destination-address 192.0.2.20
set security policies from-zone untrust to-zone trust policy allow-web then permit
```

Syntax:

```
set security nat destination rule-set <name> from zone <zone>
set security nat destination rule-set <name> to zone <zone>
set security nat destination rule-set <name> rule <rule> match <condition> ...
set security nat destination rule-set <name> rule <rule> then destination-nat address <ip> [port <port>]
set security nat destination rule-set <name> rule <rule> then destination-nat pool <pool> [port <port>]
```

- The `match` conditions are those of [source NAT](#source-nat). They are
  compared with the packet before translation.
- A destination rule matches on the ingress zone only. `to zone` must name a
  zone, but it is not compared with the zone that the packet leaves through.
- Without `port`, the destination port is not changed.
- `destination-nat pool` uses the first address of the pool. The other
  addresses and the pool's port range are not used.
- The policy must permit the translated destination address and port, as in
  the example.

## Static NAT

```
set security nat static rule-set servers from zone untrust
set security nat static rule-set servers to zone trust
set security nat static rule-set servers rule mail match destination-address 203.0.113.10
set security nat static rule-set servers rule mail then static-nat prefix 192.0.2.40
```

Syntax:

```
set security nat static rule-set <name> from zone <zone>
set security nat static rule-set <name> to zone <zone>
set security nat static rule-set <name> rule <rule> match destination-address <external-ip>
set security nat static rule-set <name> rule <rule> then static-nat prefix <internal-ip>
```

- A static rule maps one external IPv4 address to one internal IPv4 address
  in both directions. `from zone` is the external zone and `to zone` is the
  internal zone.
- A flow that enters through the external zone for the external address gets
  the internal address as its destination. A flow from the internal address
  that goes from the internal zone to the external zone gets the external
  address as its source.
- Ports are not translated.
- Both addresses are single addresses. `static-nat prefix` accepts a `/32`
  suffix and removes it; other prefix lengths are rejected.
- `destination-address` is the only `match` condition. A static rule cannot
  be limited to a protocol or a port.

## NAT pools

```
set security nat pool web-pool address 198.51.100.1
set security nat pool web-pool address 198.51.100.2
set security nat pool web-pool port-range 40000-40100
delete security nat pool web-pool address 198.51.100.2
```

Syntax: `set security nat pool <name> address <ip>` and
`set security nat pool <name> port-range <start>-<end>`.

- A pool holds 1 to 16 single IPv4 addresses and an optional port range.
  Ranges and prefixes are not accepted as pool addresses.
- The addresses are kept in text order, not in the order of entry and not in
  numeric order: `198.51.100.10` comes before `198.51.100.9`.
- Source NAT tries the addresses in that order and uses the first one that
  has a free port in the range. For ICMP it always uses the first address.
- Destination NAT uses the first address only.
- Source and destination rules share one set of pool names.
  `set security nat source pool ...` and
  `set security nat destination pool ...` are accepted and create the same
  pool as `set security nat pool ...`.
- `delete security nat pool <name> address <ip>` removes one address.
  Removing the last address removes the pool.
  `delete security nat pool <name>` removes the pool. A commit fails while a
  rule still refers to a pool that does not exist.

## Source port translation

Source NAT shares one translated address between many flows, so it always
translates the TCP or UDP source port. This applies to rules of a `source`
rule-set and to `snat`, `twice` and `hairpin` rules. The port is taken from
the first range that is configured:

1. the rule's `port-range`;
2. for a pool rule, the pool's `port-range`;
3. otherwise 1024-65535.

- The original source port is not preserved, also when no `port-range` is
  configured. `show security nat` prints the range in effect, for example
  `source 198.51.100.1:1024-65535`.
- A port of a translated address is used by one session at a time for each
  protocol, whatever the destination. One address with the default range
  carries at most 64512 TCP sessions and 64512 UDP sessions.
- When no port is free, the new flow is dropped and counted as a NAT
  translation failure. Existing sessions are not affected. With a pool, this
  happens when every address of the pool is full.
- Static NAT and destination NAT do not change the source port.

## Named rules

Source, destination and static NAT can also be written as one statement per
rule. Twice NAT and hairpin NAT exist in this form only.

```
set security nat snat out-web from-zone trust to-zone untrust protocol tcp destination-port 443 translate source 198.51.100.1
set security nat snat out-pool from-zone trust to-zone untrust protocol udp destination-port 53 translate source-pool web-pool port-range 50000-50999
set security nat dnat in-api from-zone untrust to-zone trust protocol tcp destination-port 443 destination-address 198.51.100.11 translate destination 192.0.2.21 translate-port 8443
set security nat static dns internal-zone trust external-zone untrust internal-address 192.0.2.53 external-address 203.0.113.53
```

| Statement | Fields |
| --- | --- |
| `set security nat snat <name>` | `from-zone`, `to-zone`, match fields, `translate source <ip>` or `translate source-pool <pool>`, optional `port-range <start>-<end>` |
| `set security nat dnat <name>` | `from-zone`, `to-zone`, match fields, `translate destination <ip>`, optional `translate-port <port>` |
| `set security nat static <name>` | `internal-zone`, `external-zone`, `internal-address`, `external-address` |
| `set security nat twice <name>`, `set security nat hairpin <name>` | `from-zone`, `to-zone`, match fields, `translate source <ip>`, `translate destination <ip>`, optional `translate-port <port>` and `port-range <start>-<end>` |

- The match fields are `source-address`, `destination-address`,
  `source-address-book`, `destination-address-book`, `protocol`,
  `destination-port` and `application`, with the meaning given under
  [Source NAT](#source-nat).
- A named rule behaves like the rule-set rule of the same kind. Named rules
  and rule-sets are stored as entered; one form is not converted into the
  other. A named `dnat` rule cannot use a pool.
- Entering a statement with an existing name changes the given fields of
  that rule.
- `set nat ...` without `security` is accepted as an alias.
- `show configuration | display set` lists the named rules and the rule-sets
  in evaluation order, and a configuration that is loaded from the output
  evaluates them in that order.
- `show configuration` writes the named rules of a kind and the rule-sets of
  a kind as one block each. Where that would change the rule a packet
  matches, it writes the NAT rules in evaluation order, in more than one
  block for a level, after a comment that says so. The output loads back
  with the same evaluation order.
- The management APIs take the rule list in any order. They can put a rule
  of one rule-set between the rules of another rule-set that matches the
  same traffic. The CLI cannot express that order, because a rule that is
  loaded goes after the last rule of its rule-set. `show configuration` and
  `show configuration | display set` then print a `## Warning` comment,
  loading their output puts the rules of each rule-set together, and a
  commit from `configure private` is refused.
- `delete security nat <snat|dnat|static|twice|hairpin> <name>` removes a
  named rule.

## Twice NAT

```
set security nat twice twice-web from-zone trust to-zone untrust protocol tcp destination-port 8080 destination-address 203.0.113.10 translate source 192.0.2.1 translate destination 10.0.0.20 translate-port 80
```

- A `twice` rule matches the original source and destination. It translates
  the destination before the policy lookup, like destination NAT, and the
  source after the policy permits the flow, like source NAT.
- The policy sees the original source and the translated destination and
  port.
- Without `translate-port`, the destination port is not changed. The source
  port is taken from the rule's `port-range`, or from 1024-65535.
- The source translation uses one address. A pool is not accepted.
- The destination part matches on the ingress zone only. The source part is
  applied only when the flow also leaves through `to-zone`.

## Hairpin NAT

```
set security nat hairpin hairpin-web from-zone trust to-zone trust protocol tcp destination-port 443 destination-address 198.51.100.10 translate source 192.0.2.1 translate destination 10.0.0.30 translate-port 443
set security policies from-zone trust to-zone trust policy allow-hairpin match protocol tcp destination-port 443 destination-address 10.0.0.30
set security policies from-zone trust to-zone trust policy allow-hairpin then permit
```

- Use a `hairpin` rule when an internal client reaches an internal server
  through the server's public address, so that both are in the same zone.
- A `hairpin` rule is processed exactly like a `twice` rule. The
  configuration does not check that `from-zone` and `to-zone` are equal.
- The source translation makes the server answer to the firewall, which
  translates the reply back for the client.
- A policy from the zone to itself must permit the translated destination,
  as in the example.
- The plugin translates; it does not route. The firewall needs a route and a
  neighbour entry for the translated internal address.

## Deleting rule-set configuration

```
delete security nat source rule-set internet rule lan match source-address
delete security nat source rule-set internet rule lan then
delete security nat source rule-set internet rule lan
delete security nat source rule-set internet to zone untrust
delete security nat source rule-set internet
```

- The same forms exist for `destination` and `static` rule-sets.
- `match` without a field name clears every condition of the rule.
- Deleting `protocol`, `destination-port` or `application` clears all three
  and sets the protocol back to `any`.
- `then` clears the translation. The rule then fails validation until you
  set a new translation.
- Deleting a rule-set deletes its rules.

## Show commands

```
arca-fw> show security nat
NAT RULE  TYPE    ZONES            MATCH                                      TRANSLATION                       ATTEMPTS
host      snat    trust->untrust   tcp/443 src 192.0.2.10/32                  source 198.51.100.9:1024-65535    12
lan       snat    trust->untrust   any src 192.0.2.0/24                       source pool:web-pool:40000-40100  340
web       dnat    untrust->trust   tcp/443 dst 198.51.100.10                  destination 192.0.2.20:8443       25
mail      static  untrust<->trust  untrust:203.0.113.10 <-> trust:192.0.2.40  203.0.113.10 <-> 192.0.2.40       3
NAT translation failures: 0 (conntrack insert_failed)
```

| Column | Meaning |
| --- | --- |
| `TYPE` | `snat`, `dnat`, `static`, `twice` or `hairpin`. Rules of a `source` rule-set show `snat`, rules of a `destination` rule-set show `dnat` |
| `ZONES` | `from->to`, or `external<->internal` for static NAT |
| `MATCH` | Protocol and destination port, or the application, then the address conditions |
| `TRANSLATION` | The translated address or `pool:<name>`, with the source port range in effect or the destination port |
| `ATTEMPTS` | New flows that matched the rule. The counter starts again from 0 when the rule changes or VPP restarts |

- The last line is the number of new flows that were dropped because no
  translation could be allocated. The text in parentheses is a fixed label.
- `ATTEMPTS` is kept by rule name. Rules with the same name in different
  rule-sets show the same value, and a rule that matches an application-set
  shows the count of one member only. Give each rule a name of its own.
- A twice or hairpin rule counts in `ATTEMPTS` when its destination part
  matches.

When a rule uses `source-nat interface`, the output continues with the
address that a new session gets on each interface of the `to zone` of those
rules:

```
arca-fw> show security nat
NAT RULE  TYPE  ZONES           MATCH                 TRANSLATION                  ATTEMPTS
lan       snat  trust->untrust  any src 192.0.2.0/24  source interface:1024-65535  18
NAT translation failures: 0 (conntrack insert_failed)

Source NAT interface addresses:
INTERFACE  ZONE     ADDRESS
host-eth2  untrust  198.51.100.3
host-eth3  untrust  none (packets are dropped)
Packets dropped without an interface address: 0
```

- `ADDRESS` is read from the plugin when the command runs. It is the address
  in use, which can differ from the configuration.
- `Packets dropped without an interface address` counts the packets that a
  `source-nat interface` rule dropped because the output interface had no
  address. These packets are also counted as translation failures. The
  counter starts again from 0 when VPP restarts.

Other commands:

| Command | Shows |
| --- | --- |
| `show security flow session` | Live sessions with the translated source and destination |
| `show security flow trace ...`, `show security packet-trace ...` | The predicted NAT rule and translated addresses for a flow; see [Flow diagnostics](diagnostics.md). The prediction names the first pool address and no source port. For `source-nat interface` it names the address in operational mode when the `to zone` has one interface and the plugin reports its address, and `interface` otherwise |
| `show security flow drop-statistics` | `nat-translation-failures` |
| `show system alarms` | `nat-ports` at 80% and 95% use of the fullest source port range; see [Data plane health](dataplane-health.md) |
| `show configuration \| display set` | Pools, rule-sets and named rules as `set` statements |

The daemon reads the failure counter every second and writes
`NAT translation failure: <n> new failure(s)` to its log when the counter
has grown. The Prometheus series is
`arca_firewall_nat_translation_failures_total`.

## Limitations

- IPv4 only. IPv6 packets are not translated by these rules.
- The plugin holds 256 NAT entries. A rule uses one entry, or one entry for
  each member when it matches an application-set. The daemon does not check
  this limit; the plugin rejects a configuration that exceeds it.
- No NAT on bridged paths and none for traffic to the firewall itself.
- There are no application-layer gateways. Addresses inside the payload,
  such as in FTP or SIP, are not translated.
- The ICMP identifier is not translated. Two internal hosts that use the same
  identifier towards the same destination through one translated address
  cannot be told apart.
- Pools hold at most 16 addresses. Destination NAT uses the first address of
  a pool only, without load balancing.
- Twice and hairpin rules use one source address and exist as named rules
  only.
- There is no proxy ARP for translated addresses.
- `source-nat interface` exists in the rules of a `source` rule-set only and
  drops the packets that leave through an interface without an IPv4 address
  of its own, such as an unnumbered interface.
- Source ports are allocated without regard to the ports that the firewall
  itself uses on the translated address. When a rule translates to an
  address of the firewall, with `source-nat interface` or with
  `source-nat address`, set a `port-range` that leaves out the ports of the
  firewall's own services on that address.
- NAT rules cannot be reordered with `insert`.
- With HA, the translated addresses and ports are part of the synchronised
  session; see [High availability](ha.md).

### Differences from Junos SRX

- `source-nat interface` has the syntax and the meaning of SRX: the source
  becomes the address of the egress interface. Where the interface has
  several IPv4 addresses, arca-firewall uses the numerically lowest one,
  which is also the default primary address of an interface on Junos. The
  `primary` and `preferred` statements of Junos do not exist.
- `source-nat off` is not supported.
- Source NAT with a single address is written as `then source-nat address
  <ip>`; SRX needs a pool for this.
- Pools are defined as `security nat pool <name> address <ip>`, one address
  per statement, and are shared between source and destination NAT. SRX
  defines `security nat source pool` and `security nat destination pool`
  separately and accepts ranges and prefixes.
- Source NAT always translates the port. There is no `port no-translation`,
  no `address-persistent` and no `overflow-pool`.
- `match` takes `protocol`, `destination-port` and `application` directly. A
  rule has one source and one destination condition, not a list.
- Static NAT maps single addresses. Prefix-to-prefix mapping is not
  supported.
- A rule-set has one `from zone` and one `to zone`. `from interface`,
  `from routing-instance` and their `to` forms are not supported.
- There is no `proxy-arp` configuration.
- The named `snat`, `dnat`, `static`, `twice` and `hairpin` statements do not
  exist on SRX.

## Verification

The levels are defined in the [feature matrix](feature-matrix.md). The gate
entries below were last run in the gate of release 1.0.0 (commit `d8abdc3`),
with the published packages ([state of the evidence](feature-matrix.md#state-of-the-evidence)).

| Check | Level | Covers |
| --- | --- | --- |
| `TestNATRuleSetsOrderingRenderAndTrace`, `TestNATRuleSetStaticInfersToZoneAndRejectsBadPools`, `TestNATPoolsTwiceAndHairpinConfig`, `TestPolicyFirstMatchAndNATTranslationEquivalence` (`internal/config`) | L1 | Parsing, validation, rule order, rendering and the flow prediction for rule-sets, pools, twice and hairpin rules |
| `TestNATRuleSetAndScreenCompletion` (`internal/cli`), `TestNATRuleSetScreenAndHostInboundXMLRoundTrip` (`internal/netconf`) | L1 | Completion of the rule-set hierarchy and the NETCONF XML round trip |
| `TestSourceNATWithoutPortRangeTranslatesIntoTheDefaultRange`, `TestStaticAndDestinationNATCarryNoSourcePortRange`, `TestDefaultSourcePortRangeIsNotWrittenIntoTheConfiguration`, `TestNATListingShowsTheEffectiveSourcePortRange` (`internal/dataplane`) | L1 | The source port range that the daemon writes for the plugin and shows in `show security nat` |
| `TestRenderVPPConfigAddressBookAppSetAndNAT`, `TestRenderVPPConfigNATRuleSetsAndScreens`, `TestRenderNATPoolsTwiceHairpin`, `TestTraceFlowPoolTwiceHairpin` (`internal/dataplane`) | L2 | The NAT lines written for the plugin, for every rule kind |
| `TestShowSecurityScreenAndNATRuleSets` (`internal/daemon`) | L2 | `show security nat` with a stand-in data plane |
| `TestVPPNATRulesLive` (`internal/dataplane`), run by `scripts/vpp-api-traffic.sh` in the release gate | L4 | TCP and UDP through VPP: destination NAT from `198.51.100.40:41004` to `192.0.2.2:41005`, with the policy matching the translated destination, and source NAT from `192.0.1.2` to `192.0.1.9`. Passed on v0.50.0, on `ffcb7d1` and on `d8abdc3`, Debian 12 and 13 |
| `TestSourceNATInterfaceSetRenderAndRoundTrip`, `TestSourceNATInterfaceKeepsItsPortRange`, `TestSourceNATInterfacePoolAndAddressReplaceEachOther`, `TestDeleteSourceNATInterface`, `TestSourceNATInterfaceIsRejectedWhereItHasNoMeaning`, `TestSourceNATRequiresATranslation`, `TestTraceOfSourceNATInterfaceNamesNoAddress` (`internal/config`); `TestSourceNATOffersInterfacePoolAndAddress` (`internal/cli`); `TestSourceNATInterfaceXMLRoundTrip` (`internal/netconf`) | L1 | `source-nat interface`: the statement, its display and round trip, replacement of `interface`, `pool` and `address` by each other, refusal outside a source rule-set, completion, the flow prediction and the NETCONF XML round trip |
| `TestParseVPPShowNATInterfaceAndSourceNATInterfaces`, `TestParseVPPShowNATInterfaceRejectsWhatIsNotAnAnswer` and the `SNAT_IFACE` cases of `snat_port_range_test.go` (`internal/dataplane`); `TestSourceNATInterfaceThroughTheCLI`, `TestSourceNATInterfaceCommitRejectsARuleOutsideARuleSet`, `TestTraceOfSourceNATInterface`, `TestShowSecurityNATListsTheInterfaceAddresses` (`internal/daemon`) | L2 | `source-nat interface`: the line written for the plugin, the answer of the plugin, and commit, trace and `show security nat` with a stand-in data plane |
| `scripts/junos-cli-live.py`, steps 5 to 7; in the release gate as `junos-cli` from release 1.1.0 | L3, L4 | `source-nat interface` with UDP and TCP through VPP, in the [lab run](#lab-run-of-source-nat-interface) below. Passed on `d19b239` on Debian 13, with 0 and with 2 workers, outside the gate. Passed in the gate of release 1.1.0 on `63c1882`, on Debian 12 and 13 with 2 workers; the logs are in the `lab-logs.tar.gz` attached to the release |
| Release gate entries `ha` and `ips` | L4 | `ha`: source NAT of a UDP session that is synchronised to the standby. `ips`: destination NAT. Passed on v0.50.0, on `ffcb7d1` and on `d8abdc3` |

- The default source port range (1024-65535 when no `port-range` is
  configured) was introduced after the v0.50.0 run. One lab check outside the
  gate, on the installed Debian 13 package of `03b90c1`, sent 1,000 UDP flows
  through a rule without `port-range`: the server received them from the
  translated address with the source ports 1024 to 2023, 1,000 replies
  returned, and no translation failed.
- Port exhaustion is tested with a range of two ports and four UDP flows.
  A larger range, exhaustion under load and the log message have not been run
  with traffic.
- Static NAT, pools, twice NAT and hairpin NAT have no test with traffic
  (L3 and L4 `NOT_RUN`).

### Lab run of `source-nat interface`

Commit `d19b239`, run on 2027-01-01, levels L3 and L4. The run is not part
of the release gate. The environment, the command and steps 1 to 4 are in
[CLI](cli.md#lab-run-of-the-junos-style-commands): one Debian 13 VM, a VPP
instance of its own with the plugin built from the commit, and the daemon
driven over its CLI socket. Traffic is IPv4, routed, from `192.0.1.2` in zone
`trust` to `192.0.2.2` in zone `untrust`. Each UDP check sends one datagram
per flow, without retransmission. "Received" counts the datagrams at the
receiving socket and, separately, the frames on the interface of the
receiving namespace whatever their addresses; the two were equal in every
check. The rule is
`set security nat source rule-set out rule r1 then source-nat interface`,
with `match source-address 192.0.1.0/24`.

The results were the same with 0 and with 2 workers.

| Step | Change | Expected | Measured |
| --- | --- | --- | --- |
| 5 | `host-edge2` has 192.0.2.1/24 | The source becomes 192.0.2.1 | UDP: 16 sent, 16 received from 192.0.2.1, 16 answered. TCP: 4 of 4 connections, which the server saw from 192.0.2.1. IPv6 UDP: 4 sent, 4 received from the original source, 4 answered. `show security nat` listed `host-edge2 untrust 192.0.2.1` and 0 dropped packets; the trace showed `source=192.0.2.1`; 0 translation failures |
| 6a | 192.0.2.9/24 added in VPP | The lowest address stays in use | 4 sent, 4 received from 192.0.2.1 |
| 6b | 192.0.2.1/24 removed in VPP | Its sessions close; new sessions use 192.0.2.9 | 24 sessions from 192.0.2.1 before, 0 after, 24 closed with `nat-address-removed`. The 16 flows of step 5 again: 16 sent, 16 received from 192.0.2.9, 16 answered. 4 new flows: 4 received from 192.0.2.9 |
| 6c | `set interfaces host-edge2 unit 0 family inet address 192.0.2.5/24`, commit | New sessions use 192.0.2.5; established sessions keep 192.0.2.9 | 4 new flows: 4 received from 192.0.2.5. The 16 established flows: 16 received from 192.0.2.9, 16 answered. No session was closed. The trace showed `source=192.0.2.5` |
| 6d | A VLAN unit `host-edge2.7` with 198.51.100.1/24 in zone `untrust` and a static route to 203.0.113.0/24 through it; then the route moved to `host-edge2` | The address is that of the interface the packet leaves through | To 203.0.113.5: 4 sent, 4 received from 198.51.100.1. To 192.0.2.2: 4 received from 192.0.2.5. The trace showed `source=interface`, because the zone has two interfaces. After the route moved: 4 received from 192.0.2.5 |
| 6e | `host-edge2` set down and up in VPP | The address and the sessions stay | Down: 4 sent, 0 received. Up: the same 4 flows, 4 received from 192.0.2.5; the 16 established flows, 16 received from 192.0.2.9. No session was closed for its address |
| 7a | `delete interfaces host-edge2 unit 0 family inet address 192.0.2.5/24`, commit | The address stays in VPP ([limitation](network.md#limitations)) | The plugin still reported 192.0.2.5 |
| 7b | Both addresses removed in VPP | No address | `show security nat` listed `host-edge2 untrust none (packets are dropped)`. 8 sent, 0 received; there was no route either |
| 7c | `host-edge2` made unnumbered to a loopback with 192.0.2.1/24, and a host route to 192.0.2.2 through `host-edge2` | The packet has a route and is dropped, not forwarded with its original source | 8 sent, 0 received and 0 frames on the interface of the receiver. The counter of packets dropped without an address rose by 8, the translation failures by 8. IPv6: 2 sent, 2 received |
| 7d | Control: the rule changed to `then source-nat address 192.0.2.77` | The same path forwards | 8 sent, 8 received from 192.0.2.77, 8 answered |
| 7e | The rule changed back to `then source-nat interface` | Dropped again | 8 sent, 0 received; the counter rose by 8 |
| 7f | Unnumbered removed, 192.0.2.1/24 configured again | Forwarding resumes without a restart | 8 sent, 8 received from 192.0.2.1, 8 answered. The VPP process was the same one, and the data plane was in sync |

The daemon of `d19b239` was also run once with the plugin of the previous
commit, `322690c`, which is the state after an upgrade until VPP restarts.
The commit of a configuration with the rule failed with
`apply failed: vpp arca-fw update failed: ERR line 5: unknown/invalid directive SNAT_IFACE (previous configuration restored)`.

`NOT_RUN` for `source-nat interface`:

- The release gate, the installed package with its systemd services, and
  Debian 12.
- An HA pair: the handover of such a session and the addresses after a
  promotion.
- ICMP, and more than 24 concurrent sessions at an address change.
- Physical NICs (L5) and the TRex load of the gate.

#### Measurement before and after the plugin change

The plugin of `322690c` and the plugin of `d19b239` were measured under the
same conditions on the same VM, with `scripts/tcp-baseline.go` through the
same VPP instance and veth interfaces as above: one TCP stream for 5 seconds,
then new connections for 5 seconds from 8 clients. Each run started a new VPP
and checked from the session table that the source was the expected one. The
measurement script is not in the repository, and the last 10 runs of each
case with 2 workers used a copy of `tcp-baseline.go` that also reports the
slow connections. The plugin was built from the
work tree before the commit; the build from `d19b239` has the same SHA-256, so
it is the same binary. All 60 runs ended with exit code 0 and 0 translation
failures. The figures compare the two plugins; they are not a throughput of
the product, for which see [Performance](performance.md).

| Plugin | Rule | Workers | Runs | Stream in Mbps: median (lowest to highest) | Connections per second: median (lowest to highest) | Connections completed: median | p99 of the connect time in ms: median |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `322690c` | `source-nat address 192.0.2.77` | 0 | 5 | 2117.34 (2034.47 to 2348.12) | 4200.64 (4181.59 to 4225.51) | 21012 | 10.178 |
| `d19b239` | `source-nat address 192.0.2.77` | 0 | 5 | 2140.03 (2025.35 to 2250.46) | 4216.79 (4183.89 to 4224.93) | 21105 | 9.936 |
| `d19b239` | `source-nat interface` | 0 | 5 | 2211.27 (2063.79 to 2363.47) | 4209.23 (4188.85 to 4237.53) | 21059 | 9.771 |
| `322690c` | `source-nat address 192.0.2.77` | 2 | 15 | 3277.00 (2247.35 to 4137.73) | 3717.50 (3451.85 to 4185.97) | 20624 | 9.520 |
| `d19b239` | `source-nat address 192.0.2.77` | 2 | 15 | 3282.03 (2493.75 to 4068.97) | 3639.59 (3401.67 to 4155.69) | 20516 | 9.474 |
| `d19b239` | `source-nat interface` | 2 | 15 | 3248.81 (2539.94 to 3922.64) | 3525.66 (3356.08 to 4097.24) | 20505 | 9.365 |

- With 0 workers the medians of the new plugin are within 5% of the old one
  and not lower.
- With 2 workers the median of the connections per second is 2.1% lower with
  an address rule and 5.2% lower with an interface rule, and the number of
  connections completed in the 5 seconds is 0.5% and 0.6% lower. The runs of
  one case differ by about 20% of the median for the connections per second
  and by 40% to 60% for the stream, and the ranges of the three cases
  overlap. The measurement shows no difference beyond that spread and cannot
  exclude a smaller one.
- In the last 10 runs of each case with 2 workers, 1 to 12 connections of a
  run took about one second, which is one retransmitted SYN. The old plugin
  shows this too (medians 4.5, 6.5 and 5 connections a run), and it lowers
  the connections per second more than the number of connections completed.
- The packets of an established session do not read the interface address. A
  new session reads one word and takes no additional lock.
