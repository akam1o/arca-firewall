# NAT64, NPTv6 and CGNAT

English | [日本語](nat64.ja.md)

This guide covers three translations that are configured apart from the NAT
rules in the [NAT guide](nat.md): NAT64 between IPv6 clients and IPv4
servers, NPTv6 between two IPv6 prefixes, and CGNAT, which gives each inside
IPv4 address a fixed block of ports on a shared outside address. The support
status is defined in the [feature matrix](feature-matrix.md):

| Feature | Status |
| --- | --- |
| NAT64 | Experimental |
| NPTv6 | Experimental |
| CGNAT | Experimental |
| IPv6 NAT (NAT66, NAPT66) | Not supported |

NAT64 and NPTv6 are done by the VPP plugins `nat64` and `npt66`. The daemon
only configures them through `vppctl`. CGNAT is done by the firewall plugin.
None of the three has been tested with traffic; see
[Verification](#verification).

## Required VPP plugins

- `security nat64` needs the VPP plugin `nat64_plugin.so`. `security nptv6`
  needs the VPP command `set npt66 binding`, which the `npt66` plugin
  provides.
- `commit check` and `commit` reject a configuration whose plugin is missing,
  for example
  `missing dependencies: security nat64: nat64_plugin.so not loaded`.
  `show system capabilities` shows the state of both; see
  [System capabilities](capabilities.md).
- VPP does not load the `npt66` plugin by default. Enable it in the `plugins`
  section of the VPP startup configuration and restart VPP.
- CGNAT needs no additional plugin.

## NAT64

```
set security zones security-zone inside
set security zones security-zone outside
set interfaces host-eth1 unit 0 zone inside
set interfaces host-eth2 unit 0 zone outside
set security nat64 prefix 64:ff9b::/96
set security nat64 pool 203.0.113.10-203.0.113.12
set security nat64 inside-interface host-eth1
set security nat64 outside-interface host-eth2
set security nat64 static-bib web ipv6 2001:db8:64::10 ipv6-port 80 ipv4 192.0.2.10 ipv4-port 8080 protocol tcp
set security nat64 dns64
```

Syntax:

```
set security nat64 prefix <ipv6-prefix>
set security nat64 pool <ipv4-address>[-<ipv4-address>]
set security nat64 inside-interface <interface>
set security nat64 outside-interface <interface>
set security nat64 static-bib <name> ipv6 <address> ipv6-port <port> ipv4 <address> ipv4-port <port> protocol <tcp|udp|icmp>
set security nat64 dns64
```

| Statement | Meaning |
| --- | --- |
| `prefix` | The NAT64 IPv6 prefix. The length must be 32, 40, 48, 56, 64 or 96. The first `nat64` statement creates the section with the prefix `64:ff9b::/96` |
| `pool` | One IPv4 address, or an inclusive range, that VPP uses as the translated source. Repeat the statement for more ranges. The commit does not check that a pool exists |
| `inside-interface` | The interface on the IPv6 side. Required |
| `outside-interface` | The interface on the IPv4 side. Required, and different from the inside interface |
| `static-bib` | A static binding between an IPv6 address and port and an IPv4 address and port, so that an IPv4 host can open a connection to the IPv6 host. `protocol` is required. Ports are 0-65535 |
| `dns64` | Display only; see below |

- Both interfaces must have a zone in the configuration. The names are
  passed to VPP as written, so use the VPP interface names; see
  [Interfaces](network.md).
- Enter all fields of a `static-bib` in one statement. A statement with an
  existing name replaces the whole entry.
- On commit, the daemon runs `nat64 add prefix`, `nat64 add pool address`,
  `nat64 add static bib` and `set interface nat64 in <inside> out <outside>`
  in VPP. The commit fails when VPP rejects one of them.
- When any `nat64` statement changes, the daemon removes every NAT64 object
  that it configured from VPP and adds the new set again.
- `dns64` has no effect on forwarding and does not start a DNS service.
  `show security nat64` prints it as `DNS64: enabled (prefix <prefix>)`.
  Run a DNS64 resolver elsewhere and configure it with the same prefix. With
  `64:ff9b::/96`, the resolver returns `64:ff9b::c000:20a` for `192.0.2.10`.
- Add routes so that the IPv6 clients send the NAT64 prefix to the firewall
  and the pool addresses return to it.
- The firewall plugin does not take part in the translation. How zone
  policies, sessions and HA behave for packets that VPP translates between
  IPv6 and IPv4 has not been tested.

Delete forms:

```
delete security nat64 pool 203.0.113.10-203.0.113.12
delete security nat64 static-bib web
delete security nat64 dns64
delete security nat64
```

- `delete security nat64 pool` takes the address or range exactly as it was
  entered.
- `delete security nat64` removes the whole section.
- Do not delete the prefix alone: after `delete security nat64 prefix` the
  commit fails with `nat64: prefix is required`. To change the prefix, enter
  `set security nat64 prefix` with the new value.

## NPTv6

```
set security zones security-zone site
set interfaces host-eth3 unit 0 zone site
set security nptv6 binding site interface host-eth3 internal fd00:1::/48 external 2001:db8:1::/48
```

Syntax:

```
set security nptv6 binding <name> interface <interface> internal <ipv6-prefix> external <ipv6-prefix>
delete security nptv6 binding <name>
```

- A binding maps one internal IPv6 prefix to one external IPv6 prefix on one
  interface. An interface can have one binding.
- Both prefixes must be IPv6 prefixes with a length of 1 to 64, and they must
  differ. The commit does not check that the two lengths are equal.
- The interface must have a zone in the configuration. The name is passed to
  VPP as written.
- A statement with an existing name changes the fields that it names.
- On commit, the daemon runs
  `set npt66 binding interface <interface> internal <prefix> external <prefix>`
  in VPP. When any binding changes, it removes all bindings that it
  configured and adds the new set again.
- VPP translates the prefix without state. The firewall plugin does not take
  part, and the interaction with zone policies has not been tested.

## CGNAT

```
set security cgnat rule cgn1 inside-prefix 10.0.0.0/30 outside-pool 203.0.113.10-203.0.113.11 block-size 64 from-zone inside to-zone outside
```

Syntax:

```
set security cgnat rule <name> inside-prefix <ipv4-prefix> outside-pool <ipv4-address>[-<ipv4-address>] block-size <ports> [from-zone <zone>] [to-zone <zone>]
delete security cgnat rule <name>
```

| Field | Meaning |
| --- | --- |
| `inside-prefix` | The IPv4 prefix of the inside hosts |
| `outside-pool` | One outside IPv4 address or an inclusive range |
| `block-size` | The number of ports that each inside address receives, 1-64512 |
| `from-zone`, `to-zone` | Optional. Without `from-zone` the rule matches every ingress zone; without `to-zone` it matches every egress zone |

- CGNAT is a source translation for routed IPv4 traffic. The plugin applies
  it after the policy permits a new flow, and before the source NAT rules of
  the [NAT guide](nat.md). A flow that matches a CGNAT rule is not compared
  with those rules.
- A rule matches on the zones and on the source address only. The
  destination, the protocol and the port are not compared.
- Rules are evaluated in the order of their names. The first rule that
  matches is used. Overlapping inside prefixes are not rejected.
- A statement with an existing name changes the fields that it names.
- The plugin holds 128 CGNAT rules. The daemon does not check this limit; the
  plugin rejects a configuration that exceeds it.

### Port blocks

The ports 1024-65535 of each outside address are divided into blocks of
`block-size` ports, which gives `64512 / block-size` blocks per address,
rounded down. The inside addresses are numbered from the first address of
`inside-prefix`, starting at 0. With `N` outside addresses, inside address
number `i` receives outside address number `i mod N` and block number
`i div N` on that address. For the example above:

| Inside address | Outside address | Ports |
| --- | --- | --- |
| `10.0.0.0` | `203.0.113.10` | 1024-1087 |
| `10.0.0.1` | `203.0.113.11` | 1024-1087 |
| `10.0.0.2` | `203.0.113.10` | 1088-1151 |
| `10.0.0.3` | `203.0.113.11` | 1088-1151 |

- The mapping follows from the configuration alone. Blocks are not assigned
  on demand and are not released when a host is idle.
- For TCP and UDP, the plugin keeps the original source port when it lies in
  the block and is free. Otherwise it uses the lowest free port of the block.
- For other protocols, including ICMP, only the source address is translated.
  The ICMP identifier is not changed and is not limited to the block.
- When every port of the block is in use, the new flow is dropped and counted
  as a NAT translation failure. Existing sessions are not affected.
- When the prefix holds more addresses than there are blocks, the addresses
  beyond the last block have no mapping: every new flow from them is dropped
  and counted as a NAT translation failure. The commit does not check this.
  `show security cgnat` prints the number of inside addresses that are served
  as `capacity`.
- Every load of the plugin configuration closes the sessions that a CGNAT
  rule translated. This happens on every commit, also when the commit does
  not change the rule, and when the state of a WAN link changes.
  `show system events` shows the close reason `nat-removed`. Whether an
  established TCP connection continues afterwards has not been tested.
- With HA, both nodes compute the same blocks from the configuration. No
  block state is synchronised.

## Show commands

```
arca-fw> show security nat64
NAT64: enabled
Prefix: 64:ff9b::/96
Inside interface: host-eth1
Outside interface: host-eth2
DNS64: enabled (prefix 64:ff9b::/96)
POOL-START    POOL-END
203.0.113.10  203.0.113.12
STATIC-BIB  IPV6             IPV6-PORT  IPV4        IPV4-PORT  PROTOCOL
web         2001:db8:64::10  80         192.0.2.10  8080       tcp

arca-fw> show security nptv6
BINDING  INTERFACE  INTERNAL     EXTERNAL
site     host-eth3  fd00:1::/48  2001:db8:1::/48

arca-fw> show security cgnat
RULE  INSIDE-PREFIX  OUTSIDE-POOL               BLOCK-SIZE  BLOCKS/IP  TOTAL-BLOCKS       ZONES
cgn1  10.0.0.0/30    203.0.113.10-203.0.113.11  64          1008       2016 (capacity=4)  inside->outside
```

- The three commands print the committed configuration. They do not read
  state from VPP: no NAT64 sessions, no NPTv6 counters and no CGNAT block
  usage. Without configuration they print `NAT64: disabled`,
  `NPTv6: disabled` and `CGNAT: disabled`.
- `BLOCKS/IP` is the number of blocks on one outside address. `TOTAL-BLOCKS`
  is that number multiplied by the number of outside addresses. `capacity`
  is the smaller of `TOTAL-BLOCKS` and the number of addresses in
  `inside-prefix`. `ZONES` shows `any` for a zone that is not configured.

| Command | Shows |
| --- | --- |
| `show security flow session` | Live sessions; a CGNAT session shows the translated source address and port |
| `show security nat` | The last line counts new flows that were dropped because no translation could be allocated, including CGNAT. CGNAT rules are not listed |
| `show security flow drop-statistics` | `nat-translation-failures` |
| `show system alarms` | `nat-ports` at 80% and 95% use of the fullest port range, which includes CGNAT blocks; see [Data plane health](dataplane-health.md) |
| `show system capabilities` | Whether the `nat64` plugin and the `set npt66 binding` command are available |
| `show configuration \| display set` | The `nat64`, `nptv6` and `cgnat` statements |

The Prometheus series are `arca_firewall_nat64_enabled` (0 or 1),
`arca_firewall_nptv6_bindings` and `arca_firewall_cgnat_rules` (numbers of
configured entries). The JSON configuration and NETCONF XML carry the same
data as `nat64`, `nptv6_bindings` and `cgnat_rules`.

## Limitations

- No traffic test exists for NAT64, NPTv6 or CGNAT.
- `dns64` is display only. The daemon does not serve DNS.
- NAT64 and NPTv6 depend on VPP plugins that are not part of the firewall
  plugin. Their sessions and counters are visible in `vppctl` only.
- NAT64 has one prefix, one inside interface and one outside interface.
- NPTv6 has one binding per interface.
- CGNAT is IPv4 only and applies to routed traffic only. Port blocks are
  fixed; there is no dynamic block allocation and no log of block
  assignments.
- A CGNAT rule cannot be limited to a destination, a protocol or a port.
- `show security flow trace` does not predict a CGNAT translation.
- Every commit and every change of a WAN link state closes the CGNAT
  sessions.
- IPv6-to-IPv6 address and port translation (NAT66, NAPT66) is not supported.
  The NAT rules of the [NAT guide](nat.md) are IPv4 only.

### Differences from Junos SRX

- SRX configures NAT64 with static NAT and source NAT rule-sets that match
  the NAT64 prefix. Here it is the separate hierarchy `security nat64`, with
  one inside and one outside interface instead of zones.
- SRX configures NPTv6 as a static NAT rule with `nptv6-prefix`. Here it is
  `security nptv6 binding`, bound to an interface.
- SRX configures deterministic NAT as a source pool with
  `port deterministic block-size` and `host address`. Here it is
  `security cgnat rule`, and the rule is evaluated before all source NAT
  rules.
- There is no port block allocation (PBA) with dynamic blocks and no syslog
  record of block assignments.
- `show security nat64`, `show security nptv6` and `show security cgnat` do
  not exist on SRX.

## Verification

The levels are defined in the [feature matrix](feature-matrix.md). Nothing
beyond the Go tests has been run on the current tree, and no recorded result
with VPP exists for these features.

| Check | Level | Covers |
| --- | --- | --- |
| `TestNAT64NPTv6CGNATConfigRoundTripAndDNS64`, `TestTransitionConfigValidationAndDelete` (`internal/config`) | L1 | Parsing, validation and delete forms, the `set` and JSON round trip, and the port block arithmetic as a Go function. The plugin implements the same arithmetic separately in C |
| `TestTransitionConfigXMLRoundTrip` (`internal/netconf`) | L1 | The NETCONF XML round trip |
| `TestNAT64NPTv6ReconcileAndWithdraw` (`internal/dataplane`) | L2 | The `vppctl` commands that add and remove NAT64 and NPTv6 objects, with a stand-in for `vppctl` |
| `TestRenderVPPConfigCGNAT` (`internal/dataplane`) | L2 | The CGNAT line written for the plugin |
| `TestTransitionDaemonStatusAndMetrics`, `TestSystemCapabilities` (`internal/daemon`) | L2 | The three show commands, the metrics and the capability row for a missing `nat64` plugin, with a stand-in data plane |
| `scripts/management-live.py` | L3 | A commit with `security nat64` is rejected while `nat64_plugin.so` is not loaded in a real VPP. No recorded run; `NOT_RUN` on the current tree |

- NAT64 and NPTv6 have never been configured in a real VPP by a test, and no
  packet has been translated by them in a test (L3 and L4 `NOT_RUN`).
- The CGNAT code in the plugin has no test: block selection, port selection,
  exhaustion and the session close on commit are known from the source only
  (L3 and L4 `NOT_RUN`).
