# QoS

English | [日本語](qos.ja.md)

QoS sorts routed IPv4 and IPv6 packets into forwarding classes. For each
class, the firewall can rewrite the DSCP value, drop the packets that exceed
a rate, and count the packets. The VPP plugin does this work; the daemon
checks the configuration and reads the counters. The support status is
defined in the [feature matrix](feature-matrix.md):

| Feature | Status |
| --- | --- |
| QoS classification and class counters | Experimental |
| Queue-based shaping and scheduling | Not supported |
| QoS on bridged paths | Not supported |

There are no queues. A packet above the rate of its class is dropped, not
delayed, and no class is sent before another. Only the class counters have
been tested with traffic. DSCP rewriting and rate limits have not; see
[Verification](#verification).

## How a packet is handled

The plugin handles every IPv4 and IPv6 packet that arrives on a routed
interface, in this order:

1. It compares the packet with the classifiers. The first classifier that
   matches selects the forwarding class. A packet that matches no classifier
   belongs to the default class.
2. When the class has a `dscp` value, the plugin writes it into the packet.
3. When the class has a rate limit, the plugin drops the packet if the limit
   is exceeded.
4. It counts the packet in the class.

- This happens before the session lookup, the security policy and NAT. A
  packet that the policy denies afterwards is still counted and still uses
  the rate of its class. Classifiers see the addresses before NAT.
- Each packet is classified on its own, in both directions, also when it
  belongs to an existing session. The replies of a connection are compared
  with the classifiers as separate packets, with their own addresses and
  ports.
- QoS is active when the `class-of-service` section is not empty. It applies
  to all routed interfaces; you cannot bind a class or a classifier to an
  interface or a zone.
- Bridged packets are not classified.

## Forwarding classes

```
set class-of-service forwarding-class voice dscp 46
set class-of-service forwarding-class bulk dscp 10 police-rate 20000 police-burst 250000
```

Syntax:

```
set class-of-service forwarding-class <name> [dscp <0-63>] [rate <kbps>] [burst <bytes>] [police-rate <kbps>] [police-burst <bytes>] [queue <0-7>] [priority <0-7>] [queue-limit <bytes>]
set class-of-service line-rate <kbps>
```

| Option | Meaning |
| --- | --- |
| `dscp` | The DSCP value written into every packet of the class, 0-63. Without it, the packet keeps its DSCP value |
| `rate`, `burst` | A rate limit in kbps (0-100000000) and its bucket size in bytes (1-1000000000). `rate 0`, the default, means no limit. `burst` defaults to 1500 when `rate` is set |
| `police-rate`, `police-burst` | A second rate limit of the same kind, with the same ranges and defaults |
| `queue`, `priority`, `queue-limit` | Accepted and displayed. They have no effect; see [Options without effect](#options-without-effect) |

- A statement with an existing name changes the fields that it names.
- For IPv4, the plugin rewrites the DSCP bits, keeps the ECN bits and
  recomputes the header checksum. For IPv6, it rewrites the traffic class and
  sets the ECN bits to 0.
- The plugin holds 32 classes, including the default class that the daemon
  adds, and it keeps the first 31 characters of a class name. The daemon
  checks neither limit. The plugin rejects a configuration with more than 32
  classes. Use names of at most 31 characters.

### Rate limits

`rate` and `police-rate` work in the same way. Each one is a token bucket
that drops packets:

- The bucket holds at most `burst` bytes (`police-burst` for `police-rate`).
  It starts full and refills at the configured rate. 1 kbps is 125 bytes per
  second.
- A packet passes when the bucket holds at least as many bytes as the packet
  is long. Its length is then taken from the bucket. Otherwise the packet is
  dropped and counted in `drops`. The length is that of the IP packet,
  without the Ethernet header.
- A packet that is longer than the bucket size never passes. Set `burst` and
  `police-burst` to at least the largest packet of the class. With the
  default of 1500, a packet of 1500 bytes passes only when the bucket is
  full.
- When a class has both limits, the plugin checks `police-rate` first and
  `rate` second. A packet that passes the first bucket and is dropped by the
  second has still used tokens of the first.
- A class has one bucket for each limit. All VPP workers, all interfaces and
  both directions share it, so the limit applies to the sum of all packets
  of the class.
- `burst` without `rate` and `police-burst` without `police-rate` are stored
  and have no effect.
- Every load of the plugin configuration fills the buckets and sets the class
  counters to 0. This happens on every commit and when the state of a WAN
  link changes.

### Options without effect

The plugin has no queues and no scheduler. The following options are checked
for their range, stored, displayed and passed to the plugin, but nothing
reads them:

| Option | Range | Default |
| --- | --- | --- |
| `line-rate <kbps>` | 1-100000000 | 1000000 |
| `queue <number>` | 0-7 | 0 |
| `priority <level>` | 0-7 | 0 |
| `queue-limit <bytes>` | 1-1000000000 | 65536 |

## Classifiers

```
set class-of-service classifier backup protocol tcp destination-port 873 destination-address 198.51.100.0/24 forwarding-class bulk
set class-of-service classifier sip protocol udp destination-port 5060 forwarding-class voice
```

Syntax:

```
set class-of-service classifier <name> [protocol <any|tcp|udp|icmp|icmpv6>] [destination-port <port>] [source-address <prefix>] [destination-address <prefix>] [dscp <0-63>] forwarding-class <name>
```

| Field | Meaning |
| --- | --- |
| `protocol` | `any` (default), `tcp`, `udp`, `icmp` or `icmpv6` |
| `destination-port` | One port, 1-65535. 0, the default, matches every port. Allowed with `tcp`, `udp` and `any` |
| `source-address`, `destination-address` | One IPv4 or IPv6 prefix each. An address without a length is a host prefix. An IPv4 prefix matches no IPv6 packet, and the reverse |
| `dscp` | The DSCP value that the packet arrives with, 0-63 |
| `forwarding-class` | The class for matching packets. Required. The class must exist at commit |

- A packet matches a classifier when it matches every field that the
  classifier names. A classifier with no match field matches every packet.
- Classifiers are compared in the order of their names, not in the order in
  which you enter them. The first match is used. In the example, `backup` is
  compared before `sip`.
- With `protocol any`, a `destination-port` is compared with the destination
  port of TCP and UDP packets and with the identifier field of ICMP packets.
  Name the protocol when you match a port.
- A classifier cannot match the source port, a port range, an interface, a
  zone or an application.
- A statement with an existing name changes the fields that it names.
- The plugin holds 128 classifiers. The daemon does not check this limit;
  the plugin rejects a configuration that exceeds it.

## Default class

```
set class-of-service forwarding-class other police-rate 100000 police-burst 1000000
set class-of-service default-forwarding-class other
```

Syntax:

```
set class-of-service default-forwarding-class <name>
```

- Packets that match no classifier belong to the default class.
- Without `default-forwarding-class`, the default class is `best-effort`.
  When you have not defined a class with that name, the daemon adds one to
  the plugin configuration. It keeps the DSCP value and has no rate limit.
- A class that you name with `default-forwarding-class` must exist at commit.
- The default class has counters like every other class.

## Deleting class-of-service configuration

```
delete class-of-service classifier backup
delete class-of-service default-forwarding-class
delete class-of-service forwarding-class other
delete class-of-service line-rate
```

- `delete class-of-service forwarding-class <name>` and
  `delete class-of-service classifier <name>` remove the whole statement. You
  cannot delete one field. To clear a field, delete the statement and enter
  it again.
- `delete class-of-service line-rate` sets the default of 1000000 kbps.
- You can delete a class that a classifier or `default-forwarding-class`
  still names. The commit then fails until you remove or change the
  reference.
- The section is empty when it holds no class, no classifier, no default
  class and the default line rate. QoS is then disabled, and
  `show class-of-service` prints `Class of service: disabled`.

## Show commands

```
arca-fw> show class-of-service
Class of service:
  line-rate: 1000000 kbps
  default-forwarding-class: best-effort
  forwarding classes: 2
    bulk queue=0 priority=0 dscp=10 police-rate=20000kbps police-burst=250000 queue-limit=65536
    voice queue=0 priority=0 dscp=46 queue-limit=65536
  classifiers: 2
    backup protocol=tcp destination-port=873 destination-address=198.51.100.0/24 forwarding-class=bulk
    sip protocol=udp destination-port=5060 forwarding-class=voice
  VPP class counters:
    best-effort packets=1204 bytes=963200 drops=0
    bulk packets=5310 bytes=7646400 drops=42
    voice packets=260 bytes=52000 drops=0
```

| Part | Meaning |
| --- | --- |
| `line-rate`, `default-forwarding-class` | The committed values. Without `default-forwarding-class` the line shows `best-effort` |
| `forwarding classes` | The committed classes. `dscp=preserve` means that the class has no `dscp` value. `rate` and `police-rate` appear only when they are set |
| `classifiers` | The committed classifiers, in the order in which the plugin compares them |
| `VPP class counters` | The counters that VPP holds at the time of the command, for every installed class including the added default class. `packets` and `bytes` count the packets that passed the rate limits. `drops` counts the packets that either rate limit dropped |

- `show security qos` prints the same output. In configuration mode, use
  `run show class-of-service`.
- The command prints the committed configuration, not the candidate.
- The daemon reads the counters through the
  [VPP Binary API](vpp-binary-api.md). When that fails, it runs
  `vppctl arca-fw show qos`. `VPP class counters: unavailable` means that
  both reads failed. `VPP class counters: no installed classes` means that
  VPP returned an empty list.
- The counters start at 0 after every load of the plugin configuration; see
  [Rate limits](#rate-limits).
- There are no Prometheus metrics for QoS, and `show security flow trace`
  does not show the class of a packet.

## Limitations

- There is no queue-based shaping and no scheduling. A rate limit drops
  packets; it does not delay them. `line-rate`, `queue`, `priority` and
  `queue-limit` have no effect.
- QoS does not apply to bridged traffic. The class counters do not count
  bridged packets.
- Classes and classifiers apply to all routed interfaces. There is no
  setting for one interface, one zone or one direction.
- Packets are classified one at a time. A class is not stored in the
  session.
- DSCP rewriting sets the ECN bits of IPv6 packets to 0.
- A rate limit counts all packets that reach the class, including packets
  that the security policy denies afterwards.
- Counters and buckets restart on every commit and on every change of a WAN
  link state.
- With HA, each node keeps its own buckets and counters. They are not
  synchronised.
- The refill of the token buckets changed after v0.50.0: `police-rate` and
  `rate` use separate clocks, and the refill is no longer limited to `burst`
  bytes per second. No test sends traffic above a rate, so the changed
  refill has not been checked with traffic.

### Differences from Junos SRX

- SRX defines forwarding classes under `class-of-service forwarding-classes`
  and maps them to queues. Schedulers, scheduler maps, rewrite rules and
  classifiers are separate objects that you attach to interfaces. Here, one
  `forwarding-class` statement holds the marking and the rate limits, and
  nothing is attached to an interface.
- An SRX classifier under `class-of-service classifiers` maps code points to
  a forwarding class and a loss priority. Matching on addresses, protocol
  and port needs a firewall filter. Here, a classifier matches these fields
  directly, and there is no loss priority.
- SRX rewrites DSCP when the packet leaves an interface. Here, the plugin
  rewrites it when the packet arrives, before the security policy.
- SRX polices with policers in firewall filters. Here, `rate` and
  `police-rate` are part of the forwarding class.
- SRX has schedulers with transmit rates, priorities and buffer sizes. Here,
  `queue`, `priority`, `queue-limit` and `line-rate` are accepted for
  compatibility of the syntax and have no effect.
- `show class-of-service` has its own output format. The class counters
  count arriving packets over all interfaces. They are not the per-interface
  queue counters of `show interfaces queue`.

## Verification

The levels are defined in the [feature matrix](feature-matrix.md). The gate
entry below was last run in the gate of release 1.0.0 (commit `d8abdc3`),
with the published packages ([state of the evidence](feature-matrix.md#state-of-the-evidence)).

| Check | Level | Covers |
| --- | --- | --- |
| `TestClassOfServiceConfigParseRenderValidate` (`internal/config`) | L1 | Parsing of every option, ranges, references to classes, `display set` output and its replay, delete |
| `TestConfigXMLQoSRoundTrip` (`internal/netconf`) | L1 | NETCONF XML round trip of the section |
| `TestRenderVPPConfigQoS` (`internal/dataplane`) | L2 | The plugin configuration lines for classes and classifiers |
| `TestQoSRejectsPartialCLI`, `TestVPPRPCReaderQoSMatchesCLI`, `TestVPPBinaryMonitorQoSMatchesCLI` (`internal/dataplane`) | L2 | Parsing of `arca-fw show qos`, rejection of an incomplete answer, and the comparison of Binary API counters with the CLI output, against stand-ins |
| `TestQoSOperationalCounters` and the class-of-service status test in `internal/daemon/qos_test.go` | L2 | `show class-of-service` and `show security qos` with a stand-in for VPP: configuration lines, counters, `unavailable`, `no installed classes`, candidate changes not shown, `disabled` after delete |
| `scripts/vpp-api-smoke.sh` (CI package job) | L3 | VPP with the packaged plugin and one class: the Binary API counter dump equals `arca-fw show qos`. No packets. Passed in the CI run of `d8abdc3`, on Debian 12 and 13 |
| Release gate entry `routed`: `scripts/vpp-api-traffic.sh` with `TestQoSConfigLive` and `TestQoSCommandLive` | L4 | A default class without marking and without rate limit counts the 16 UDP packets of the entry, IPv4 and IPv6: `packets=16 bytes=736 drops=0`, read through the Binary API and printed by both show commands. Passed on v0.50.0, on `ffcb7d1` and on `d8abdc3`, Debian 12 and 13 |
| `scripts/qos-live-validation.sh` | L4 | A lab helper outside the gate. It checks that `vppctl arca-fw show qos` answers and can capture one packet, send pings and run `iperf3`. It prints what it measures and does not compare a DSCP value or a rate with the configuration. No run is recorded: `NOT_RUN` |

- No test sends traffic above a configured rate. The drops of `rate` and
  `police-rate` and the `drops` counter have not been checked on VPP, and the
  plugin has no unit test for the token bucket.
- No test checks a rewritten DSCP value in a forwarded packet.
- No test sends traffic that matches a classifier. The gate uses the default
  class only.
- The plugin with the token-bucket refill that changed after v0.50.0 was
  loaded by the lab entries on `ffcb7d1` and on `d8abdc3`, which configure no
  rate. L4 is
  `NOT_RUN` for the refill.
