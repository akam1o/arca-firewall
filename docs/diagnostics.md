# Flow diagnostics

English | [日本語](diagnostics.ja.md)

This guide covers the commands for finding out why transit traffic is dropped: drop counters, per-worker counters, flow traceoptions, policy and flow prediction, and packet capture. The support status is listed in the [feature matrix](feature-matrix.md).

| Command | Purpose |
|---|---|
| `show security flow drop-statistics` | Drop counters of the VPP data plane |
| `vppctl arca-fw show datapath` | Per-worker packet and lock counters, straight from the plugin |
| `set security flow traceoptions …`, `show security flow traceoptions` | Record session start and close events for a limited time |
| `show security policy-match …` | Which policy a flow matches |
| `show security match-policies …` | The same lookup with the argument names of Junos |
| `show security flow trace …` | Predicted policy and NAT result, compared with the live session |
| `show security flow session …`, `show system events` | Live sessions and recent session events |
| `capture …` | Packet capture on a Linux interface |

The `show` commands need the `read-only` role when RBAC is enabled. Changing traceoptions needs `operator` for the edit and `admin` for `commit`. `capture` needs `admin`.

## Drop counters

```text
arca-fw> show security flow drop-statistics
Flow drop statistics:
  default-drops: 5
  session-limit-drops: 0
  nat-translation-failures: 0
  zone-drops: 10
    zone:trust:packet-drops: 0
    zone:trust:rate-drops: 2
    zone:trust:screen-drops: 0
    zone:trust:session-limit-drops: 0
    zone:trust:spoof-drops: 0
    zone:untrust:packet-drops: 0
    zone:untrust:rate-drops: 0
    zone:untrust:screen-drops: 1
    zone:untrust:session-limit-drops: 0
    zone:untrust:spoof-drops: 0
  suricata-inline-drops: 0
  suricata-verdict-timeouts: 0 failures: 0
  workers: 2 shards: 64 packets: 100 lock-acquisitions: 110 lock-waits: 3 inline-drops: 4 queue-drops: 1
    worker 1 packets: 60
    worker 2 packets: 40
```

| Field | Meaning |
|---|---|
| `default-drops` | Packets dropped because no policy matched the zone pair, or because the ingress or egress interface belongs to no zone. |
| `session-limit-drops` | New flows dropped because `security flow session-limit` was reached. |
| `nat-translation-failures` | New flows dropped because a NAT translation could not be allocated, for example when the port range is exhausted. |
| `zone-drops` | Number of per-zone counter lines that follow. It is not a packet count. |
| `zone:<zone>:session-limit-drops` | Packets dropped by the zone's session limit. |
| `zone:<zone>:rate-drops` | Packets dropped by the zone's new-session rate limit. |
| `zone:<zone>:packet-drops` | Packets dropped by the zone's packet rate limit. |
| `zone:<zone>:spoof-drops` | Packets dropped by source spoofing protection. |
| `zone:<zone>:screen-drops` | Packets dropped by a screen attached to the zone. |
| `suricata-inline-drops` | Verdict requests that the daemon's inline IPS evaluator answered with drop. |
| `suricata-verdict-timeouts`, `failures` | Verdict requests that timed out or failed in the daemon. |
| `workers` line | Totals from `vppctl arca-fw show datapath`; see the next section. The line is absent when the plugin does not answer. |

The five zone counters are listed for every zone that the plugin knows, including counters that are 0. The zone limits and screens are described in [DoS protection](dos.md).

The counters are totals since VPP started. To find the counter that belongs to a failing flow, read the output, reproduce the traffic and read it again.

Not included in this output:

- Packets denied by an explicit `deny` policy. They are counted as hits of that policy; see `show security policies detail`.
- Packets to the firewall itself (`to-zone local`). Linux nftables handles them; the default drop is exported as the metric `arca_firewall_management_default_drops_total`.
- Packets that VPP drops before or after the firewall plugin, for example for a missing route. Use `vppctl show errors`.

## Per-worker counters

```text
$ sudo vppctl arca-fw show datapath
DATAPATH workers=2 shards=64 packets=100 lock_acquisitions=110 lock_waits=3 lock_wait_us=42 inline_checks=10 inline_allows=6 inline_drops=4 inline_failures=0 inline_timeouts=0 inline_queue_drops=1 flow_block_drops=0
WORKER 1 packets=60
WORKER 2 packets=40
```

| Field | Meaning |
|---|---|
| `workers` | VPP worker threads. 0 means that the main thread forwards. |
| `shards` | Session table shards. Always 64. |
| `packets` | Packets processed by the firewall nodes, all threads. |
| `lock_acquisitions` | Shard locks taken. |
| `lock_waits`, `lock_wait_us` | Lock acquisitions that had to wait, and the total wait in microseconds. |
| `inline_checks`, `inline_allows`, `inline_drops` | Inline IPS verdicts requested, allowed and dropped. |
| `inline_failures`, `inline_timeouts` | Verdict requests that failed or timed out; the `suricata failure-policy` action was applied. |
| `inline_queue_drops` | Verdict requests that found the verdict queue full. |
| `flow_block_drops` | Packets dropped because their flow is on the flow block list (`vppctl arca-fw show flow-blocks`). |
| `WORKER <index> packets=<n>` | Packets per VPP thread index. Index 0 is the main thread. Threads with no packets are not listed. |

`show security flow drop-statistics` shows `workers`, `shards`, `packets`, `lock-acquisitions`, `lock-waits`, `inline-drops` and `queue-drops` from this output, followed by one `worker <index> packets: <n>` line per thread.

Use the per-worker lines to check that traffic is spread over the workers. A single busy worker with idle peers points to RSS or queue placement on the interface, not to the firewall policy. A high `lock_waits` relative to `lock_acquisitions` indicates contention between workers on the same session shard.

## Flow traceoptions

Flow traceoptions record session start and close events to a file for a limited time. They are part of the configuration and take effect on `commit`.

```text
set security flow traceoptions file <path> [match <regex>] [records <n>] [duration <seconds>] [max-size <bytes>]
delete security flow traceoptions
show security flow traceoptions
```

| Option | Default | Range | Meaning |
|---|---|---|---|
| `file` | none, required | Absolute path without whitespace, directly in `/var/log/arca-firewall` | File that receives the records, for example `/var/log/arca-firewall/flow-trace.log`. `commit` refuses a file in another directory or in a subdirectory, and a path that is a symbolic link or a directory. |
| `match` | none (all events) | One token, Go RE2 syntax | Only records that match the regular expression are kept. |
| `records` | 100 | 1 to 10000 | Maximum number of records. |
| `duration` | 60 | 1 to 86400 | Seconds during which events are recorded. |
| `max-size` | 65536 | 1024 to 10485760 | Maximum total size of the records in bytes. |

The short form `set flow traceoptions …` is accepted as an alias.

Enable, read and disable:

```text
arca-fw# set security flow traceoptions file /var/log/arca-firewall/flow-trace.log match 198\.51\.100\.10 records 200 duration 120
arca-fw# commit
arca-fw# run show security flow traceoptions
Flow traceoptions:
  file: /var/log/arca-firewall/flow-trace.log
  match: 198\.51\.100\.10
  records: 200
  duration: 120s
  max-size: 65536
  captured: records=2 bytes=263 truncated=false
2026-12-30T00:00:00Z START proto=tcp source=192.0.2.10:40000 destination=198.51.100.10:443 rule=trust/untrust/allow-web reason=
2026-12-30T00:00:00Z CLOSE proto=tcp source=192.0.2.10:40000 destination=198.51.100.10:443 rule=trust/untrust/allow-web reason=timeout
arca-fw# delete security flow traceoptions
arca-fw# commit
```

Without traceoptions the show command prints `Flow traceoptions: disabled`.

Behaviour:

- A record is `<UTC time, RFC 3339> <START|CLOSE> proto=<p> source=<ip>:<port> destination=<ip>:<port> rule=<from-zone>/<to-zone>/<policy> reason=<close reason>`. The regular expression is applied to the part after the time.
- The recording window starts when the options take effect and lasts `duration` seconds. Afterwards nothing is recorded until the options change. To record again with the same options, delete them, commit, set them and commit again. A daemon restart also starts a new window.
- When `records` or `max-size` is reached, recording stops and `truncated=true` is shown.
- The records are kept in the daemon's memory and the file is rewritten in full on each new record, with mode 0600. The file is created with the first record. The records in memory are lost when the daemon restarts or the options change; the file keeps its last content until the next record overwrites it.
- Events are read from the plugin once per second.
- The systemd unit creates `/var/log/arca-firewall` with mode 0750. A stored configuration whose trace file is in another directory still loads; the daemon logs a warning at startup and refuses the next commit until the path is corrected or the traceoptions are deleted.

Traceoptions record sessions, not packets. A packet that is dropped before a session exists (default deny, a screen, a zone limit) produces no record.

The daemon also writes every session start and close to its log (`journalctl -u arca-firewalld`), and `show system events` lists the most recent 200 events.

## Policy and flow prediction

These commands evaluate the configuration; they do not send or capture packets. In configure mode they evaluate the candidate configuration, in operational mode the active one.

```text
show security policy-match from-zone <zone> to-zone <zone> protocol <tcp|udp|icmp|icmpv6> source <ip> destination <ip> [destination-port <port>]
show security match-policies from-zone <zone> to-zone <zone> source-ip <ip> destination-ip <ip> [source-port <port>] [destination-port <port>] protocol <tcp|udp|icmp|icmp6|6|17|1|58>
show security flow trace [in-interface <name>] [from-zone <zone>] to-zone <zone> protocol <tcp|udp|icmp|icmpv6|esp|any> source <ip> [source-port <port>] destination <ip> [destination-port <port>]
```

- `destination-port` is required for `tcp` and `udp`.
- `show security match-policies` makes the same decision as `show security policy-match` and prints the same format. The arguments can be in any order. `source-port` is checked to be 1 to 65535 and is not used in the decision. Ports are ignored for ICMP and ICMPv6. `source-ip` and `destination-ip` are one address each, of the same address family.
- `show security flow trace` needs `from-zone` or `in-interface`. `show security packet-trace` is an alias with the same arguments.

```text
arca-fw> show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
Flow: from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
Action: permit
Applied rule: trust/untrust/allow-web
Reason: first-match: rule #1 in trust->untrust matched first; source any; destination any; protocol tcp destination-port 443
Matching rules:
 * 1. trust/untrust/allow-web (permit): source any; destination any; protocol tcp destination-port 443
```

When no policy matches, the output is `Action: deny`, `Applied rule: (none)` and `Reason: default deny: no matching rule in from-zone trust to-zone untrust`.

```text
arca-fw> show security flow trace from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
Trace: in-interface=- from-zone=trust to-zone=untrust protocol=tcp source=192.0.2.10 destination=198.51.100.10:443
Anti-spoof: ok
Predicted action: permit
Applied rule: trust/untrust/allow-web
Reason: first-match: rule #1 in trust->untrust matched first; source any; destination any; protocol tcp destination-port 443
NAT prediction: rule=snat1 kind=snat source=198.51.100.1 destination=198.51.100.10:443
Observed session: rule=trust/untrust/allow-web translated-source=198.51.100.1:40000 translated-destination=- expires=120s packets=10 bytes=1000
Observed match: yes
```

| Line | Values |
|---|---|
| `Anti-spoof` | `ok`, or `dropped` when source spoofing protection would drop the packet. |
| `Predicted action`, `Applied rule`, `Reason` | Same evaluation as `show security policy-match`. |
| `NAT prediction` | The NAT rule and the translated addresses, or `none`. |
| `Observed session` | The live session with the same protocol, source and destination (and ports, when given), or `(none)`. |
| `Observed match` | `yes`, `no active session`, or `no (observed session differs from prediction)`. |

More on policy evaluation is in [policies](policies.md).

## Packet capture

```text
capture interface <linux-interface> [protocol <any|tcp|udp|icmp|icmpv6|esp>] [source <cidr>] [destination <cidr>] [port <port>] [max-packets <n>] [max-bytes <n>] [snaplen <n>] [duration <seconds>] [file <name>]
capture zone <zone> …
```

| Option | Default | Range |
|---|---|---|
| `max-packets` | 1000 | 1 to 100000 |
| `max-bytes` | 1048576 | 64 to 104857600 |
| `snaplen` | 128 | 64 to 65535 |
| `duration` | 10 | 1 to 300 seconds |
| `file` | `capture-<unix time>.pcap` | Letters, digits, `_`, `.` and `-`; `.pcap` is appended when missing |

The daemon runs `tcpdump` on the Linux interface. While the capture runs, `tcpdump` writes to a file that the daemon opened in a private temporary directory with mode 0700; the directory is removed afterwards. The result is written to `/var/lib/arca-firewall/captures/` with mode 0600. `capture zone` works when the zone has exactly one interface; the VPP interface name is translated to the Linux interface through `/etc/arca-firewall/vpp-ifaces.conf`. The command returns when a limit is reached:

```text
arca-fw> capture interface eth1 protocol tcp destination 198.51.100.10/32 port 443 duration 20 file web
capture written to /var/lib/arca-firewall/captures/web.pcap (packets=12 bytes=1536)
```

` truncated=true` is appended inside the parentheses when the capture stopped at `max-packets` or `max-bytes`. Every capture is written to the audit log. `tcpdump` is not a dependency of the package (it is only suggested); install it before use. More on captures and support bundles is in [telemetry](telemetry.md).

## Troubleshooting a dropped flow

Take the flow's zones, protocol, addresses and destination port, then:

1. Predict the result.

   ```text
   arca-fw> show security flow trace from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
   ```

   | Result | Meaning | Next step |
   |---|---|---|
   | `Predicted action: deny` | The policy denies the flow, or no policy matches. | Correct the policy. `Reason` names the rule or the default deny. |
   | `Anti-spoof: dropped` | Source spoofing protection rejects the source address on that zone. | Check the zone's addresses and routes; see [DoS protection](dos.md). |
   | `Observed match: yes` | A session exists and matches the prediction: the firewall forwards the flow. | Check the return path, routing and the peer; continue with step 5. |
   | `Observed match: no (…)` | A session exists, but its rule or translation differs from the prediction. | Compare the `Observed session` line with the prediction, and check the zones given in the command. |
   | `Observed match: no active session` | The flow is permitted but no session exists. | Continue with step 2. |

2. Find the counter that increases. Run `show security flow drop-statistics`, reproduce the traffic, run it again.

   | Counter | Next step |
   |---|---|
   | `default-drops` | The packet arrives on a different interface or zone than assumed. Check `show interfaces terse` and the zone of the ingress interface, and repeat step 1 with `in-interface`. |
   | `session-limit-drops` | `show system alarms`, `show security flow session summary`; see [data-plane health](dataplane-health.md). |
   | `nat-translation-failures` | `show security nat`, `show system alarms`; see [NAT](nat.md). |
   | `zone:<zone>:…` | `show security zones` for zone limits, `show security screen` for screens. |
   | `suricata-inline-drops`, `suricata-verdict-timeouts`, `failures`, `queue-drops` | `show security suricata`; see [Suricata integration](suricata.md). |
   | None | Continue with step 3. |

3. Check that the packets reach the firewall. `packets` in `sudo vppctl arca-fw show datapath` must increase while the traffic runs. When it does not, the packets do not reach the plugin: check the interface state with `show interfaces terse` and VPP's own counters with `sudo vppctl show errors`.

4. Look at the session history. `show system events` lists recent session starts and closes with the close reason. For a longer observation, enable traceoptions with `match` set to an address of the flow, reproduce the traffic and read `show security flow traceoptions`.

5. Capture on both sides. Capture on the ingress and on the egress Linux interface and compare:

   ```text
   arca-fw> capture interface eth1 protocol tcp destination 198.51.100.10/32 port 443 duration 20 file in
   arca-fw> capture interface eth2 protocol tcp destination 198.51.100.10/32 port 443 duration 20 file out
   ```

   A packet in `in.pcap` that is missing in `out.pcap` was dropped by the firewall host. A packet in both was forwarded; the cause is on the return path or at the peer.

For traffic to the firewall itself (`to-zone local`), steps 2 to 4 do not apply, because Linux nftables filters it. Read the rule counters with `sudo nft list table inet arca_fw_local`; see [management](management.md).

## Related metrics

The daemon's Prometheus endpoint (`http://127.0.0.1:9101/metrics` in the package) exports the same counters:

| Metric | Source |
|---|---|
| `arca_firewall_default_drops_total` | `default-drops` |
| `arca_firewall_session_limit_drops_total` | `session-limit-drops` |
| `arca_firewall_nat_translation_failures_total` | `nat-translation-failures` |
| `arca_firewall_zone_drops_total{zone,reason}` | `zone:<zone>:<reason>` |
| `arca_firewall_policy_hits_total{rule,from_zone,to_zone,action}` | Policy hit counters |
| `arca_firewall_policy_decisions_total{action}` | Policy hits summed by action |
| `arca_firewall_management_default_drops_total` | Default drop of `to-zone local` in nftables |
| `arca_firewall_vpp_workers`, `arca_firewall_vpp_session_shards` | `workers`, `shards` |
| `arca_firewall_vpp_packets_total` | `packets` |
| `arca_firewall_vpp_worker_packets_total{worker}` | `WORKER <index> packets` |
| `arca_firewall_vpp_lock_acquisitions_total`, `arca_firewall_vpp_lock_waits_total`, `arca_firewall_vpp_lock_wait_seconds_total` | `lock_acquisitions`, `lock_waits`, `lock_wait_us` |
| `arca_firewall_vpp_inline_checks_total`, `arca_firewall_vpp_inline_allows_total`, `arca_firewall_vpp_inline_drops_total`, `arca_firewall_vpp_inline_queue_drops_total` | `inline_checks`, `inline_allows`, `inline_drops`, `inline_queue_drops` |

## Limitations

- Differences from Junos SRX: flow traceoptions take `match`, `records`, `duration` and `max-size` instead of `flag` and `packet-filter`, and they record session events, not the processing of each packet. `show security match-policies` accepts the zone, address, port and protocol arguments of SRX only, and prints the format of `show security policy-match`.
- There is no per-packet trace through the firewall nodes. `show security flow trace` and `show security packet-trace` are predictions from the configuration plus a lookup of the live session. For a packet-level view of VPP use VPP's own `vppctl trace add` and `vppctl show trace`.
- Dropped packets are only counted. No command shows the addresses of a dropped packet; use a capture for that.
- Flow traceoptions record session events only, are limited to one window per change of the options, and lose their in-memory records on a daemon restart. An error while writing the file is shown as `file-error` in `show security flow traceoptions`; it is not logged and raises no alarm.
- The plugin keeps a bounded number of pending session events. When more sessions start and close within one second than the buffer holds, the oldest events are lost before the daemon reads them.
- `capture` needs a Linux interface. Traffic on an interface that has no Linux counterpart cannot be captured with it.
- The counters start again from 0 when VPP restarts. There is no command that clears them.
- The release gate verifies on Debian 12 and Debian 13, with real traffic through a VPP instance with two workers, that the plugin's worker, shard, packet, drop and session counters read through the Binary API equal those read through `vppctl` (L4, `routed` and `bridged` entries). `show security flow drop-statistics`, traceoptions and `capture` themselves are not run by the gate; they are covered by unit tests with simulated counters and events.
