# Data-plane health

English | [日本語](dataplane-health.ja.md)

Two operational commands report the internal state of the firewall plugin in VPP. `show security dataplane consistency` audits the session, NAT port and IPS tables. `show system alarms` reports resources that are close to their limit. Both are specific to arca-firewall; Junos SRX has no equivalent, and `show system alarms` reports only the four resources below, not chassis or system alarms. The support status is listed in the [feature matrix](feature-matrix.md).

## Commands

```text
show security dataplane consistency
show system alarms
```

Both commands need the `read-only` role when RBAC is enabled and change nothing. Each call runs `vppctl arca-fw show consistency` once and is stopped after one second. When VPP does not answer, or answers in another format, both return:

```text
error: VPP consistency snapshot unavailable
```

## Consistency audit

```text
arca-fw> show security dataplane consistency
Configuration generation: 7 (in-sync)
Session index: ok errors=0
NAT port ownership: ok errors=0
IPS queue: ok errors=0
HA sync: disabled
Sessions: 16/20
NAT claims: 3 peak=3/1000
IPS peak: buffers=64/64 queue=2/64
```

| Line | Content |
|---|---|
| `Configuration generation` | Number of plugin configurations loaded since VPP started, followed by the state of the loaded configuration. |
| `Session index` | Result of the session table audit. |
| `NAT port ownership` | Result of the source NAT port audit. |
| `IPS queue` | Result of the inline IPS audit. |
| `HA sync` | State of session synchronization with the HA peer. |
| `Sessions` | Active sessions and `security flow session-limit`. |
| `NAT claims` | Source NAT ports in use, then the fullest port range as used/size. |
| `IPS peak` | Packets held for an IPS verdict on the busiest forwarding worker out of 64, and pending verdict requests on the busiest verdict worker out of 64. |

The values are those at the moment of the command. `peak` means the busiest range or worker at that moment, not a maximum over time.

Configuration generation states:

| State | Meaning |
|---|---|
| `in-sync` | The fingerprint of the loaded plugin configuration equals the one the daemon renders from the active configuration. |
| `drift` | The fingerprints differ. See [configuration drift](configuration-drift.md). |
| `unloaded` | The generation is 0: the plugin has not loaded a configuration since VPP started. |

The generation increases by one on every successful load, including a reload of identical content, and starts again from 0 when VPP restarts.

The three audits check the following:

| Audit | Checks |
|---|---|
| `Session index` | In all 64 session shards: the occupancy bitmap agrees with the slots, every session is found in the lookup table under each of its keys (original and translated, both directions), the per-shard counts and free lists add up, and the lookup table and the global session counter hold no extra or missing entries. |
| `NAT port ownership` | Every session that owns a source NAT port has a reservation, the number of reservations equals the number of owners, and no address, VRF, protocol and port combination is owned twice. A session received from the HA peer whose IPv4 TCP or UDP source translation could not reserve its port also counts as one error. |
| `IPS queue` | For each forwarding worker: held packets belong to that worker, are at most 2048 bytes each and 262144 bytes in total, and held plus dispatched packets do not exceed 64. For each of the four verdict workers: every queue slot is in a valid state and in the queue of the right worker, and the worker thread runs when inline inspection is configured. |

For `NAT claims`, a port range is the port range of a source NAT or twice NAT rule, a CGNAT port block, or all 65536 ports of an address, counted per translated address, VRF and protocol. Without any claim the line shows `peak=0/65536`.

`HA sync` states:

| State | Meaning |
|---|---|
| `disabled` | HA is not enabled. |
| `no-peer` | The node is active and has no peer address. |
| `full-sync-pending` | The node is active and has not yet sent the full session table to the peer. |
| `never` | No synchronization has succeeded since the daemon started. |
| `current` | The last successful exchange is newer than the standby timeout (`ARCA_HA_STANDBY_TIMEOUT_MS`, default 3000 ms). On the active node this is the last acknowledgement from the peer; on the standby node the last update applied. |
| `stale` | The last successful exchange is older than that timeout. |

The HA settings are described in [HA](ha.md).

## When an audit reports inconsistent

`inconsistent errors=<n>` means that `<n>` of the checks above failed: the plugin's tables contradict each other. Possible effects are sessions that no longer match packets, source NAT ports that are never released or are handed out twice, and held IPS packets that are never resumed. The audit only reports; it repairs nothing.

1. Run the command again. A `NAT port ownership` error caused by a session received from the HA peer goes away when that session ends. A count that stays or grows is a defect in the plugin.
2. Record the evidence: the command output, `show security flow session summary`, `show security flow drop-statistics`, and a support bundle (`arcafwctl support-bundle <file>`, see [telemetry](telemetry.md)).
3. With [HA](ha.md), move traffic to the peer first and run the same command there.
4. Restart VPP in a maintenance window (`systemctl restart vpp`; the packaged units restart `arca-firewalld` with it). The plugin tables are rebuilt empty and the daemon applies the configuration again. All sessions and NAT bindings on the node are lost.
5. Report the defect with the recorded evidence.

There is no command that repairs a single table.

## Resource alarms

```text
arca-fw> show system alarms
WARNING sessions 16/20 (80%)
CRITICAL ips-buffers 64/64 (100%)
```

Each line is `<level> <resource> <used>/<limit> (<percent>%)`. The percentage is `used × 100 / limit`, rounded down.

| Resource | Used | Limit |
|---|---|---|
| `sessions` | Active sessions | `security flow session-limit` (default 100000) |
| `nat-ports` | Ports in use in the fullest source NAT port range | Size of that range |
| `ips-buffers` | Held and dispatched packets on the busiest forwarding worker | 64 |
| `ips-queue` | Pending verdict requests on the busiest verdict worker | 64 |

| Level | Condition |
|---|---|
| `WARNING` | 80% or more, below 95% |
| `CRITICAL` | 95% or more |

Below 80% a resource prints no line. When no resource reaches 80% the output is:

```text
No active resource alarms
```

Alarms are evaluated when the command runs, from the same snapshot as the consistency audit. An alarm clears by itself: it is absent from the next output once usage is below 80%. Alarms cannot be acknowledged or cleared by hand, and no history is kept.

When the plugin has not loaded a configuration, the command returns `error: no active VPP configuration`.

What to do:

| Resource | At the limit | Action |
|---|---|---|
| `sessions` | New flows are dropped and counted as `session-limit-drops`. | Find the sources with `show security flow session top-talkers`; raise `security flow session-limit` when it is below 100000, or limit sources with [zone protection](dos.md). |
| `nat-ports` | New translations fail and are counted as `nat-translation-failures`. | Add addresses to the pool or widen the port range; see [NAT](nat.md). |
| `ips-buffers` | A further packet that waits for a verdict on that worker is not held, so it is not delivered when the verdict arrives. It is counted in `drops=` on the `IPS_BUFFER` line of `vppctl arca-fw show inline`. | Check that the IPS evaluator answers in time; see [Suricata integration](suricata.md). |
| `ips-queue` | A new verdict request on that verdict worker is not queued. The packet gets the `suricata failure-policy` action (`pass` or `drop`) at once and is counted as `queue-drops`. | Same as `ips-buffers`. |

## Related metrics

The alarm state itself is not exported. The daemon's Prometheus endpoint (`http://127.0.0.1:9101/metrics` in the package) exposes these related series:

| Metric | Type | Use |
|---|---|---|
| `arca_firewall_sessions_active` | gauge | Numerator of the `sessions` alarm. |
| `arca_firewall_sessions_limit` | gauge | Denominator of the `sessions` alarm. |
| `arca_firewall_session_limit_drops_total` | counter | Flows dropped because the session table was full. |
| `arca_firewall_nat_translation_failures_total` | counter | Translations that failed, including port exhaustion. |
| `arca_firewall_vpp_inline_queue_drops_total` | counter | Packets that could not be queued for an IPS verdict. |
| `arca_firewall_vpp_inline_checks_total`, `arca_firewall_vpp_inline_allows_total`, `arca_firewall_vpp_inline_drops_total` | counter | Inline IPS verdict activity. |
| `arca_firewall_ha_active` | gauge | 1 on the active HA node. |
| `arca_firewall_logical_system_sessions_active`, `arca_firewall_logical_system_sessions_maximum`, `arca_firewall_logical_system_sessions_reserved` | gauge | Sessions of each system and its `flow-session` limits, with the label `logical_system` (`root` for the root system). Exported when the data plane reports them. See [logical systems](logical-systems.md). |
| `arca_firewall_logical_system_drops_total` | counter | Packets dropped for each system, with the labels `logical_system` and `reason`: `maximum`, `full_or_reserved` or `isolation`. |

A session alarm can be reproduced in a monitoring system with `arca_firewall_sessions_active / arca_firewall_sessions_limit >= 0.8`.

## Verification

The release gate runs its `alarms` entry on Debian 12 and Debian 13 against a private VPP 26.10 instance with the packaged plugin and two workers (L3 for the commands, L4 for the IPS part). It imports sessions until the `sessions` and `nat-ports` alarms read `WARNING … 16/20 (80%)`, then `CRITICAL … 19/20 (95%)`, then `No active resource alarms` after the sessions are removed; it imports conflicting sessions and requires `Session index: inconsistent` and `NAT port ownership: inconsistent`; and it holds real UDP packets for an IPS verdict until the IPS alarms read 52/64, 64/64 and 0/64. The `routed` entry requires `Configuration generation: 1 (in-sync)` after a load. The procedure is described in [release validation](release-validation.md).

## Limitations

- Nothing is evaluated in the background. There is no alarm notification, SNMP trap, syslog message or metric for an alarm or for an audit error; a monitoring system must run the commands or use the metrics above.
- NAT port usage and IPS buffer and queue usage have no metric.
- The audit runs with all VPP workers stopped at the barrier, so forwarding pauses for the duration of the scan of all session slots. Avoid running it in a tight loop.
- The alarm thresholds (80% and 95%) and the IPS limits (64 packets per forwarding worker, 64 requests per verdict worker) are fixed.
- The plugin's session table is sized for 100000 sessions, and `commit` refuses a larger `security flow session-limit`. A larger value stored by an earlier release still loads; the table cannot hold that many sessions, and the `sessions` alarm then reads lower than the real fill level until the value is corrected.
- `nat-ports` reports only the fullest range. Other ranges can be close to their limit without a line of their own.
- The audit covers the plugin's own tables. It does not check VPP interfaces, routes, IPsec or WireGuard state, the nftables table for `to-zone local`, or Linux conntrack.
- An `inconsistent` result produced by a real defect, as opposed to the conflicting sessions the gate imports, has not been reproduced in a test.
