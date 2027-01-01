# QoS and traffic control (v0.47, updated v0.48.2 and v0.48.6)

English | [日本語](qos.ja.md)

arca-firewall configures class-of-service classification, DSCP marking,
policing and shaping. The Go QoS engine evaluates the configuration against
packet streams, classifies and remarks packets, enforces token-bucket policing
and per-class shaping, and schedules classes by priority to report per-class
throughput, latency, drops and egress DSCP values under congestion.

## Configuration

```
set class-of-service line-rate 1000
set class-of-service default-forwarding-class best-effort
set class-of-service forwarding-class best-effort queue 0 priority 0 dscp 10 rate 200 burst 8000 queue-limit 6000
set class-of-service forwarding-class voice queue 1 priority 7 dscp 46
set class-of-service classifier bulk-tcp protocol tcp destination-port 443 forwarding-class best-effort
set class-of-service classifier voice-udp protocol udp destination-port 5060 forwarding-class voice
```

- `line-rate <kbps>` is the shared egress serialization rate (default
  `1000000` kbps).
- `default-forwarding-class <name>` selects the class for unmatched packets
  (default implicit `best-effort` with queue 0, priority 0, no marking or
  limits).
- `forwarding-class <name>`:
  - `queue <0-7>` and `priority <0-7>` select the queue and scheduling
    priority (higher priority wins when classes are ready together).
  - `dscp <0-63>` marks egress packets in the class; if omitted the incoming
    DSCP is preserved.
  - `rate <kbps> [burst <bytes>]` enables per-class shaping; `queue-limit
    <bytes>` bounds queued bytes (default `65536`).
  - `police-rate <kbps> [police-burst <bytes>]` enables ingress token-bucket
    policing; excess packets are dropped with reason `police`.
- `classifier <name>` matches in sorted-name order using optional `protocol
  <any|tcp|udp|icmp|icmpv6>`, `destination-port <port>`, `source-address
  <cidr>`, `destination-address <cidr>`, `dscp <0-63>` and assigns
  `forwarding-class <name>`.

Use `delete class-of-service ...` to remove classifiers, forwarding classes or
reset line rate/default class. `commit check`/`commit` validate names,
ranges, CIDR addresses, protocol/port combinations and forwarding-class
references. Configuration round-trips through set/human rendering, JSON and
NETCONF XML.

## Behavior

- **Classification and marking**: first matching classifier wins; the class
  DSCP marking is applied to the egress packet (or incoming DSCP is preserved).
- **Policing**: per-class token bucket with capacity `police-burst` bytes,
  refilled at `police-rate` kbps; packets without enough tokens are dropped.
- **Shaping**: per-class queue drained at `rate` kbps (capped by line rate);
  packets exceeding `queue-limit` are tail-dropped with reason `queue`.
- **Scheduling**: when multiple classes are ready, the higher priority class is
  transmitted first; lower-priority traffic queues and its latency increases.
- **Reports**: `qos.Engine.Process` returns per-packet results (class, input
  and output DSCP, drop reason, departure and latency) and per-class reports
  (packets in/out, policer/queue drops, bytes, average/max latency,
  throughput and DSCP counts).

## Status

```
arca-fw> show class-of-service
arca-fw> show security qos
```

Both commands print the configured line rate, default class, forwarding
classes (queue, priority, marking, shaper, policer, queue limit) and
classifiers. `Engine.RunQoSSimulation` runs packets against the active
configuration without changing runtime state.

In v0.49.2 (Experimental) both commands append live VPP counters by class. In configuration mode use `run show security qos`.

```text
  VPP class counters:
    gold packets=16 bytes=736 drops=0
```

`packets` and `bytes` count traffic that passed VPP QoS, including traffic later denied by firewall policy. `drops` counts class rate-limit and policing drops. These totals cover installed classes, including implicit defaults, and differ in scope from SRX per-interface transmit queue statistics. Configuration and counters are separate snapshots.

If the Binary API is unavailable, the daemon tries `vppctl arca-fw show qos`. `unavailable` indicates both reads failed. `no installed classes` means VPP returned an empty list. See the [Debian 12/13 live traffic checks](vpp-binary-api.md).

## Live QoS measurements and support boundaries (v0.48.6)

### VPP vs Go engine support

| Capability | VPP `arca_fw` plugin | Go QoS engine |
| --- | --- | --- |
| IPv4/IPv6 routed classification | Yes (prerouting hooks) | Yes |
| DSCP marking on matched classes | Yes (IPv4 TOS/IPv6 traffic class, IPv4 checksum updated) | Yes |
| Unmatched traffic DSCP preservation | Yes (default class has no marking) | Yes |
| Policing (`police-rate`/`police-burst`) | Yes (token bucket drop) | Yes |
| Rate limiting (`rate`/`burst`) | Yes (token bucket drop; not queue-based shaping) | Yes (queue + shaper) |
| Queue-based shaping/priority scheduling | **No** (drops above rate; no VPP queue scheduling) | Yes (queue-limit tail drop, priority, latency) |
| Bridged/L2 QoS | **No** (QoS hooks are routed IPv4/IPv6 prerouting only) | N/A |
| Per-class packets/bytes/drops | `vppctl arca-fw show qos` | `qos.Report.Classes` |

- `scripts/qos-live-validation.sh` optionally runs `iperf3` against
  `ARCA_QOS_IPERF_SERVER` and reports throughput, captures receiver DSCP with
  `tcpdump` on `ARCA_QOS_IFACE`, and sends DSCP-marked ping probes when
  `ARCA_QOS_PING_TARGET` is set; missing VPP/lab tools report `SKIP`.
- Tests verify unmarked IPv4 and IPv6 traffic: matched classes receive the
  configured DSCP (including IPv4/IPv6 CIDR classifiers) and unmatched traffic
  preserves its original DSCP (0 or pre-marked). Existing congestion tests
  measure per-class throughput, drops and latency for the Go queue model.

## Parallel QoS (v0.48.14)

- VPP `qos_apply` separates classification from rate control: classification
  reads immutable configuration without a global QoS lock (reload holds all
  shard locks), DSCP rewriting is local, and each forwarding class has its own
  `qos_class_locks[idx]` spinlock protecting token buckets and counters.
  Aggregate per-class rates are preserved across workers because the token
  bucket is shared per class; unrelated classes no longer contend on one global
  lock.
- `vppctl arca-fw show qos` snapshots counters per class under its class lock.
- Tests cover concurrent Go engine classification/processing and verify
  unrelated class throughput/drops are unaffected by another class's shaping;
  plugin source-hook tests verify per-class locks and absence of global QoS
  locking in `qos_apply`.

## Test coverage and limitations

- `internal/qos` tests verify under congestion: bulk shaping near the configured
  rate, queue tail drops, priority scheduling keeping voice latency low,
  token-bucket policing and refill after time, classifier matching and egress
  DSCP marking/preservation.
- `internal/config`, `internal/daemon` and `internal/netconf` tests verify
  parsing, validation, rendering/round-trip, NETCONF XML, status commands and
  daemon simulation results.
- QoS classification, DSCP marking, per-class token-bucket policing/rate
  limiting and statistics are implemented in both the Go control-plane QoS
  engine and the VPP `arca_fw` plugin. `RenderVPPConfig` emits `QOS_LINE`,
  `QOS_DEFAULT`, `QOS_CLASS` and `QOS_CLASSIFIER`; the plugin classifies IPv4/IPv6
  packets, rewrites the IPv4 TOS/IPv6 traffic-class DSCP bits (updating the IPv4
  checksum), applies token-bucket rate/police limits and reports per-class
  packets/bytes/drops via `vppctl arca-fw show qos`.
- `scripts/qos-live-validation.sh` verifies live VPP QoS status and optionally
  captures receiver-side DSCP values with `tcpdump` and sends DSCP-marked ping
  probes; it prints `SKIP` when VPP/lab prerequisites are absent.
- VPP plugin enforcement uses rate-limit/token-bucket drops rather than
  hardware queue scheduling; Go engine tests additionally model queueing,
  priority scheduling, latency and queue-limit tail drops under congestion.
  Host-independent validation uses source-hook checks for the C plugin and full
  Go simulation tests; live traffic measurement requires a VPP lab.
