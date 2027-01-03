# Suricata integration

English | [日本語](suricata.ja.md)

arca-firewall works with a Suricata sensor in two ways. It reads the alerts
that Suricata writes to its EVE JSON log and can block the reported source
address or flow in the VPP data plane. In a separate inline mode it holds the
first packet of a new flow until an external command returns a verdict.

arca-firewall does not embed Suricata and does not mirror traffic to it. You
run the sensor yourself on a mirror port, a TAP or its own capture interface.
The package does not install Suricata.

Blocking from EVE alerts and inline verdicts are both Experimental. The
support status is listed in the [feature matrix](feature-matrix.md).

## Modes

| Mode | What the firewall does | Source of the decision |
| --- | --- | --- |
| `ids` (default) | Logs and counts alerts. Forwarding does not change. | Suricata EVE alerts |
| `ips` | Blocks the 5-tuple of each alert for `block-timeout` seconds. The packet that caused the alert has already been forwarded. | Suricata EVE alerts |
| `inline` | Holds the first packet of each new flow that matches a policy with `then permit inspect`, then forwards or drops it. | `verdict-command` |

The EVE log is read in every mode. `block-alerts true` adds a block on the
source address of each alert in every mode.

## Configuration

Configure the integration in the top-level `suricata` hierarchy:

```
arca-fw# set suricata enabled true
arca-fw# set suricata eve-log /var/log/suricata/eve.json
arca-fw# set suricata mode ips
arca-fw# set suricata failure-policy drop
arca-fw# set suricata block-alerts false
arca-fw# set suricata block-timeout 300
arca-fw# set suricata inspection-timeout 1000
arca-fw# set suricata verdict-socket /run/arca-firewall/suricata-verdict.sock
arca-fw# set suricata verdict-command /usr/local/bin/arca-verdict
arca-fw# commit
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Turns on EVE log reading and, in `inline` mode, the verdict server. |
| `eve-log` | `/var/log/suricata/eve.json` | Absolute path of the Suricata EVE JSON log. |
| `mode` | `ids` | `ids`, `ips` or `inline`. See [Modes](#modes). |
| `block-alerts` | `false` | Blocks the source address of each alert for `block-timeout` seconds. Applies in every mode. |
| `block-timeout` | `300` | Lifetime of source and flow blocks in seconds (1-86400). |
| `failure-policy` | `drop` | `drop` or `pass`. Decides what happens to traffic when inspection is unavailable, fails or times out. Has no effect in `ids` mode. |
| `inspection-timeout` | `1000` | Time allowed for one inline verdict in milliseconds (10-60000). It is also the longest time a first packet is held. Used in `inline` mode only. |
| `verdict-socket` | `/run/arca-firewall/suricata-verdict.sock` | Absolute path of the Unix socket on which the daemon answers verdict requests from the plugin. Used in `inline` mode only. |
| `verdict-command` | empty | Absolute path of the command that returns inline verdicts. Required in `inline` mode and not used in the other modes. |

`delete suricata` resets the whole hierarchy to the defaults.
`delete suricata <setting>` resets one setting.

The following aliases are accepted on input. The configuration stores the
names in the left column.

| Keyword or value | Aliases |
| --- | --- |
| `failure-policy` | `fail-policy` |
| `mode ids` | `detect`, `alert` |
| `mode ips` | `prevent`, `reactive` |
| `mode inline` | `sync`, `synchronous`, `inline-ips` |
| `failure-policy drop` | `fail-closed`, `closed` |
| `failure-policy pass` | `fail-open`, `open` |

The same settings are available in JSON (the `suricata` object) and in NETCONF
XML (`<suricata enabled="..." eve-log="..." block-alerts="..." block-timeout="..." mode="..." failure-policy="..." inspection-timeout="..." verdict-socket="..." verdict-command="..."/>`).

### Per-policy inspection

Inline mode inspects only the policies that you mark:

```
arca-fw# set suricata enabled true
arca-fw# set suricata mode inline
arca-fw# set suricata failure-policy drop
arca-fw# set suricata inspection-timeout 1000
arca-fw# set suricata verdict-socket /run/arca-firewall/suricata-verdict.sock
arca-fw# set suricata verdict-command /usr/local/bin/arca-verdict
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web then permit inspect
arca-fw# commit
```

- `then permit inspect` sets the action and the mark together. `then inspect`
  adds the mark to a policy that already permits.
- `inspect` is valid on permit policies only. `then deny` removes the mark.
- `delete security policies from-zone <a> to-zone <b> policy <p> then inspect`
  removes the mark and keeps the action.
- In `ids` and `ips` mode the mark is stored but has no effect. The plugin
  receives the list of inspected policies in `inline` mode only.

### Requirements for `verdict-command`

The daemon runs `verdict-command` as root for each inspected flow. `commit
check` and `commit` therefore refuse `mode inline` unless the command meets all
of these conditions:

- It is set, and the path is absolute, without whitespace and without `.` or
  `..` components.
- It is a regular, executable file. A symbolic link is refused; configure the
  file that the link points to.
- It is owned by root and is not writable by group or others.
- Every directory from the file up to `/` is owned by root and is not writable
  by group or others. A directory with the sticky bit is accepted.

The check runs at commit. It is not repeated before each execution, so a
change to the file or its directories after the commit is not detected until
the next commit.

## EVE log reading

When `enabled` is `true`, the daemon polls `eve-log` every 500 ms.

- It starts at the end of the file when the file first becomes available.
  Events already in the file are not replayed.
- It processes only events with `event_type` `alert` or `drop`.
- It waits for the rest of an incomplete line.
- It starts again from the beginning when the file is replaced or truncated.
- It reads at most 8 MiB per poll.

Each alert is written to the daemon log as `suricata alert signature=...
sid=... severity=... category=... src=... dst=... action=...`, counted in the
metrics and kept in memory for `show security suricata`. The daemon keeps the
last 200 alerts.

The log is treated as unavailable when it does not exist, is not a regular
file or cannot be opened or read. See
[Inspection failure policy](#inspection-failure-policy).

## IDS mode

`mode ids` logs and counts alerts. It installs no flow blocks and never drops
traffic because the EVE log is unavailable.

With `block-alerts true`, the daemon adds the source address of each alert to
the source block table of the plugin for `block-timeout` seconds. The address
can be IPv4 or IPv6. The plugin drops every packet from a blocked source before
session lookup, so packets of established sessions are dropped too. This
applies to routed and bridged traffic.

## IPS mode

`mode ips` blocks after the fact. Suricata sees a packet on its own capture
path, writes an alert, and the daemon reads it on the next poll. The packet
that caused the alert has already been forwarded.

For each alert the daemon adds the 5-tuple (protocol, source and destination
address, source and destination port) to the flow block table of the plugin
for `block-timeout` seconds. Ports are compared for TCP and UDP only. An alert
whose `proto` field is not `tcp`, `udp`, `icmp` or `icmpv6` (or the protocol
number 6, 17, 1 or 58) installs no flow block.

- The plugin checks the table before session lookup on routed and bridged
  paths, for IPv4 and IPv6. A match in either direction of the flow is
  dropped, including packets of an established session. Each drop increments
  `flow_block_drops`.
- A repeated alert for the same flow or source renews the expiry. The daemon
  removes expired blocks once per second.
- `block-alerts true` blocks the source address as well.
- The tables hold up to 1,024 flow blocks and 4,096 source prefixes. The
  source table is shared with threat feed entries. An update that exceeds a
  limit fails, the daemon logs the error and the table in the plugin keeps
  its previous content.
- The daemon replaces a whole table through the VPP Binary API. When an update
  fails, `show security suricata` prints `Block sync pending: sources=<bool>
  flows=<bool>` and the daemon tries again once per second. The counts in
  `show security suricata` are the entries that the daemon wants installed,
  not the entries that the plugin holds. If the Binary API is not available,
  the daemon clears the table and adds the entries one by one with `vppctl`;
  existing blocks are missing while that runs.
- Leaving `ips` mode removes all flow blocks.

The time from the timestamp of the EVE alert to the applied block is recorded
and shown as `Reactive blocking latency` in `show security suricata`.

## Inline mode

`mode inline` decides on a new flow before its first packet is forwarded. The
decision comes from `verdict-command`, not from the EVE log. The command
receives the 5-tuple, the zones and the policy name. It does not receive the
packet payload. To base the verdict on Suricata, supply a command that asks
your sensor.

### First packet

The plugin applies the following steps to a packet that has no session and
matches a policy with `inspect`. This covers routed and bridged traffic, IPv4
and IPv6. Packets of established sessions and packets that match other
policies skip these steps.

1. The plugin looks up the flow in its verdict cache. A cached allow forwards
   the packet and creates the session. A cached drop discards the packet.
2. Without a cached verdict, the plugin places a request in the verdict queue,
   keeps a copy of the packet in the hold buffer of the VPP worker that
   received it, and discards the original. No session is created. One request
   is queued per flow; further packets of the same flow are held as separate
   copies.
3. One of four verdict threads sends the request to the daemon over
   `verdict-socket` and stores the answer in the cache. Socket I/O does not
   run on a VPP worker.
4. The `arca-ips-resume` node on the worker that holds the copy polls once per
   millisecond. On allow it passes the copy back to the node that received the
   packet, which forwards it once and creates the session. On drop it frees
   the copy.

For IPv4 destination NAT, the request carries the translated destination
address and port.

A cached verdict is reused for `inspection-timeout` rounded down to seconds,
with a minimum of two seconds. After that, a packet of a flow that still has no
session causes a new request.

### Verdict request

The plugin sends one line per flow to the socket, and the daemon answers
`ALLOW` or `DROP`:

```
CHECK <family> <proto> <src> <sport> <dst> <dport> <from-zone> <to-zone> <rule-key>
```

The daemon runs `verdict-command` once per request and writes one JSON object
and a newline to its standard input:

```json
{"family":"ipv4","proto":"tcp","src":"192.0.2.10","src_port":40000,"dst":"198.51.100.20","dst_port":443,"from_zone":"trust","to_zone":"untrust","rule":"trust|untrust|allow-web"}
```

The first word that the command writes to standard output is the verdict. Case
is ignored.

| Output | Verdict |
| --- | --- |
| `allow`, `pass`, `ok` | Allow |
| `drop`, `deny`, `block` | Drop |
| Anything else, no output, or a non-zero exit status | Failure; the failure policy applies |

The command runs in its own process group. When `inspection-timeout` expires,
the daemon kills the group and applies the failure policy.

The daemon answers `ALLOW` without running the command when the rule in the
request is not a policy with `inspect` in the active configuration. It answers
`DROP` to a malformed request. The socket has mode 0660.

### Timeouts, failures and limits

`failure-policy` decides the outcome when no verdict arrives. The default is
`drop`.

| Event | With `drop` | With `pass` | Counters in `vppctl arca-fw show inline` |
| --- | --- | --- | --- |
| The command fails or prints an unknown word | The daemon answers `DROP`; the copy is freed | The daemon answers `ALLOW`; the copy is forwarded | `drops` or `allows`, `IPS_BUFFER denied` or `resumed`; the daemon counts `failures` |
| The plugin cannot connect to, write to or read from the socket, or the answer is not a verdict | The flow is dropped | The flow is allowed | `failures`, `timeouts` on a timeout, then `drops` or `allows` |
| No verdict within `inspection-timeout` after the packet was held, for example because the command runs too long | The copy is freed | The copy is forwarded | `IPS_BUFFER expired`; with `pass` also `resumed`; the daemon counts `failures` and `timeouts` when it stopped the command |
| The verdict queue is full (256 requests, 64 per verdict thread) | The packet is dropped | The packet is forwarded without a verdict | `failures`, `queue_drops`, then `drops` or `allows` |
| The verdict threads did not start | The packet is dropped | The packet is forwarded without a verdict | `failures`, then `drops` or `allows` |
| The hold buffer of the worker is full (64 packets or 262,144 bytes), the packet is longer than 2,048 bytes, or the copy cannot be allocated | The packet is dropped | The packet is dropped | `IPS_BUFFER drops` |

The last row does not depend on the failure policy: a first packet that cannot
be held is lost, and the sender has to retransmit it.

The plugin applies `inspection-timeout` as one deadline for queueing, the
socket exchange and the hold. An answer that arrives after the deadline is not
cached.

The daemon always writes the failure policy into the plugin configuration. The
plugin on its own treats a configuration without that line as `pass`.

### Configuration changes

Each reload of the plugin configuration invalidates the verdict cache and the
queued requests and frees every held copy (`IPS_BUFFER cleared`). An answer to
a request from before the reload is ignored. The daemon restarts the verdict
server when `verdict-socket` or `inspection-timeout` changes and stops it when
the mode is no longer `inline`.

## Inspection failure policy

In `ips` and `inline` mode the daemon treats an unavailable EVE log as failed
inspection.

- It logs `suricata inspection unavailable: <reason>`, and `suricata
  inspection available` on recovery, and increments
  `arca_firewall_suricata_inspection_failures_total`.
- With `failure-policy drop`, the daemon sets the inspection gate of the
  plugin (`arca-fw inspection drop`). The plugin then drops every packet that
  it processes: routed and bridged, IPv4 and IPv6, packets of established
  sessions and packets of policies without `inspect`. The gate is removed when
  the log is readable again.
- With `failure-policy pass`, forwarding continues.
- `ids` mode never sets the gate.

The default is `drop`. The configuration stores the value, so a configuration
that was saved with `failure-policy pass` keeps passing traffic until you
change it with `set suricata failure-policy drop`. `show security suricata`
prints the policy in effect.

Availability means that the file can be read. A readable file can remain after
the sensor has stopped, so the gate does not detect a stopped or stalled
Suricata process.

In `inline` mode the EVE log is still read. If you use inline verdicts without
a sensor that writes the log, set `eve-log` to a readable file or set
`failure-policy pass`; otherwise the gate drops all traffic.

## Status and counters

`show security suricata` prints the daemon's view:

| Line | Content |
| --- | --- |
| `Suricata`, `Mode`, `Failure policy` | Configuration in effect |
| `Inspection` | `available` or `unavailable (<reason>)`, and the number of failures |
| `EVE log`, `Block alerts` | Path, and source blocking with its timeout |
| `Blocked sources`, `Blocked flows` | Number of blocks that the daemon wants installed |
| `Block sync pending` | Printed while a table update is waiting for a retry |
| `Reactive blocking latency` | Last, maximum and average delay from alert timestamp to block, and the number of samples |
| `Inline verdict socket`, `Inspection timeout`, `Evaluator`, `Verdict command`, `Inspected policies` | Inline mode only |
| `Inline verdicts` | `requests`, `allow`, `drop`, `failures`, `timeouts` as counted by the daemon |
| `Inline verdict latency` | Last and maximum time to evaluate one request |

The alert table and the lists of blocked sources and flows with their expiry
follow. `show system status` adds one `Suricata:` line with the mode, the
inspection state and the alert and block counts.

The plugin has its own counters:

| Command | Content |
| --- | --- |
| `vppctl arca-fw show inline` | `INLINE` (socket, timeout, failure policy, `checks`, `allows`, `drops`, `failures`, `timeouts`), `INLINE_QUEUE` (`pending`, `queue_drops`) and `IPS_BUFFER` (`held`, `bytes`, `resumed`, `denied`, `expired`, `cleared`, `drops`) |
| `vppctl arca-fw show datapath` | The `inline_*` counters and `flow_block_drops` |
| `vppctl arca-fw show blocks` | Source block table |
| `vppctl arca-fw show flow-blocks` | Flow block table |
| `vppctl arca-fw show inspection` | `INSPECTION drop` while the gate is set, otherwise `INSPECTION pass` |

Prometheus metrics:

| Metric | Content |
| --- | --- |
| `arca_firewall_suricata_alerts_total{signature,category,severity}` | Alerts read from the EVE log |
| `arca_firewall_suricata_blocked_sources`, `arca_firewall_suricata_blocked_flows` | Current blocks |
| `arca_firewall_suricata_blocks_total`, `arca_firewall_suricata_flow_blocks_total` | Blocks added |
| `arca_firewall_suricata_inspection_healthy`, `arca_firewall_suricata_inspection_failures_total` | EVE log availability |
| `arca_firewall_suricata_mode{mode}` | Configured mode |
| `arca_firewall_suricata_block_latency_last_ms`, `arca_firewall_suricata_block_latency_max_ms`, `arca_firewall_suricata_block_latency_count_total` | Delay from alert timestamp to block |
| `arca_firewall_suricata_verdict_requests_total`, `arca_firewall_suricata_verdict_allows_total`, `arca_firewall_suricata_verdict_drops_total`, `arca_firewall_suricata_verdict_failures_total`, `arca_firewall_suricata_verdict_timeouts_total` | Verdicts answered by the daemon |
| `arca_firewall_suricata_verdict_latency_last_ms`, `arca_firewall_suricata_verdict_latency_max_ms` | Time to evaluate one request |
| `arca_firewall_suricata_verdict_server_up` | 1 while the verdict socket is listening |
| `arca_firewall_vpp_inline_checks_total`, `arca_firewall_vpp_inline_allows_total`, `arca_firewall_vpp_inline_drops_total`, `arca_firewall_vpp_inline_queue_drops_total` | Plugin counters from `arca-fw show datapath` |

The plugin counters `failures`, `timeouts` and `IPS_BUFFER` are not exported
as metrics. Read them with `vppctl arca-fw show inline`.

## Limitations

- arca-firewall does not pass packets or payload to Suricata. In `ips` mode
  the sensor needs its own copy of the traffic. In `inline` mode the verdict
  is keyed by 5-tuple and policy and comes from `verdict-command`; no adapter
  for Suricata is included.
- In `ips` mode the delay before a block is the time Suricata needs to write
  the alert plus up to 500 ms of polling. Packets forwarded during that time
  are not recalled.
- Inspection health is the readability of the EVE log, not a heartbeat of the
  Suricata process.
- Alerts cannot be filtered by signature or severity. Every alert blocks.
- Source and flow blocks, the verdict cache and held packets exist in memory
  only. They are not kept across a restart of the daemon or of VPP and are not
  synchronised to the HA peer.
- In `inline` mode, inspected flows that hash to the same verdict thread wait
  behind a slow command. The command runs once per new flow, so its run time
  limits the rate of new inspected flows.
- Difference from Junos SRX: SRX configures its built-in IDP under `security
  idp` and enables it per policy with `then permit application-services idp`.
  Here the sensor is external, the settings are under the top-level `suricata`
  hierarchy and a policy is marked with `then permit inspect`.

## Verification

The tests in the first table run with `go test` and need no VPP. The lab
scripts need a host with VPP 26.10, and for some modes Suricata. Of the lab
runs, only the gate entry `ips` has been repeated after v0.50.0; the others
are `NOT_RUN` since the release named with them.

### Unit and model tests

L1 tests check one package. L2 tests run the daemon or the VPP driver against
a fake data plane or a stand-in `vppctl`.

| Subject | Level | Tests |
| --- | --- | --- |
| Settings, aliases, defaults, `then inspect` | L1 | `TestSuricataIPSAndThreatFeedConfig`, `TestSynchronousInlineIPSSuricataAndPolicyConfig`, `TestInspectionFailurePolicyDefaultsToDrop`, `TestInspectionFailurePolicyPassHasToBeConfigured`, `TestStoredInspectionFailurePolicyIsKept` in `internal/config`; `TestConfigXMLSuricataIPSAndThreatFeedRoundTrip` in `internal/netconf` |
| `verdict-command` file checks | L1 | `TestCheckCommandFileAcceptsRootOwnedExecutable`, `TestCheckCommandFileRejections`, `TestCheckCommandFileStickyDirectoryNeedsTrustedEntryBelow` and the other `TestCheckCommandFile*` tests in `internal/config`; `TestCommitRejectsVerdictCommandThatOthersCanReplace`, `TestCommitCheckDetectsMissingEvaluatorAndCommandVerdicts` in `internal/daemon` |
| EVE log reading | L1 | `TestWatcherTailsEVELog`, `TestWatcherReplacementAfterOutage` in `internal/suricata` |
| Verdict socket and command | L1 | `TestVerdictRequestParseFormat`, `TestVerdictServerAllowDropAndMalformed`, `TestCommandEvaluatorVerdictsAndErrors`, `TestCommandEvaluatorDeadlineKillsHelperProcessGroup` in `internal/suricata` |
| Alerts, blocks, expiry and the inspection gate | L2 | `TestSuricataAlertsBlockAndExpire`, `TestSuricataIDSvsIPSAndInspectionFailurePolicy`, `TestBlockRetry`, `TestInspectionRetry`, `TestSuricataBlockingAndVerdictTimingMetrics` in `internal/daemon` |
| Inline verdicts, timeout and failure policy in the daemon | L2 | `TestSynchronousInlineIPSPerPolicyVerdictsAndMetrics`, `TestSynchronousInlineIPSTimeoutAndFailurePolicy`, `TestInlineIPSWithoutFailurePolicyDropsWhenInspectionFails` in `internal/daemon` |
| Plugin configuration and block tables written by the daemon | L2 | `TestRenderVPPConfigSynchronousInlineIPS`, `TestInlineIPSFailsClosedUnlessPassIsConfigured`, `TestSetBlockedSourcesCIDRFlowBlocksAndInspectionPolicy`, `TestFlowValidationBeforeClear`, `TestBlockValidationBeforeClear` in `internal/dataplane` |

No Go test executes the plugin. The first-packet hold, the verdict queue and
cache and the hold-buffer limits are exercised by the lab scripts only.

### Lab scripts

| Script | Level | What it checks |
| --- | --- | --- |
| `scripts/vpp-ips-live-validation.sh --isolated` | L4 | A private VPP instance and a test verdict adapter. The 16 combinations of IPv4 and IPv6, routed and bridged, one UDP datagram and a first TCP SYN, allow and deny. `scripts/check-ips-delivery.py` requires sent 1, received 1, dropped 0 for allow and sent 1, received 0, dropped 1 for deny. This is the `ips` entry of the release gate. |
| `scripts/vpp-ips-live-validation.sh --engine` | L4 | The daemon's verdict server and `verdict-command` (`scripts/vpp-ips-command.py`) behind a private VPP instance: allow, deny, command error and timeout. With `VPP_TEST_SURICATA` set it also checks the inspection gate when the EVE log disappears and returns. |
| `scripts/vpp-ips-live-validation.sh --sensor` | L4 | A real Suricata that captures live traffic. Flow blocks after an alert and their expiry, routed and bridged. Not part of the release gate. |
| `scripts/suricata-live-validation.sh` | L3 | A Suricata installation without VPP or the daemon: the rule test (`suricata -T`), with `--pcap` a replay that has to produce the EVE alert, with `--adapter` one request to a verdict command. Prints `SKIP` when Suricata is not installed. |

Without a mode option, `scripts/vpp-ips-live-validation.sh` checks a running
VPP. `ARCA_VPP_IPS_TEST_CMD` has to print a JSON array with one row for each
of the 16 combinations, for example
`{"family":"ipv4","mode":"routed","packet":"udp","verdict":"allow","sent":1,"received":1,"dropped":0}`.
The script prints `SKIP` when `vppctl`, the API socket or the test command is
missing.

### Recorded lab runs

The release gate last ran in full on v0.50.0. Its `ips` entry passed on
Debian 12 and Debian 13 with a test verdict adapter and no sensor, then and
again in the lab on commit `1b8b157` with packages built in the lab
([state of the evidence](feature-matrix.md#state-of-the-evidence)).

The following results were measured during the development of v0.49.2, with
VPP `26.10.0-58~g939f95e2d`, on Debian 12 with 0, 1, 2 and 4 VPP workers and
on Debian 13 with 0, 1 and 2 workers (seven configurations).

- First-packet hold (`--isolated` with `VPP_TEST_IPS_LIFECYCLE=1
  VPP_TEST_IPS_FAILURE=1`): all 16 cases passed in every configuration. Per
  path the plugin reported 4 resumed, 4 denied and 0 held. A reload during a
  hold cleared the held packet and the late allow was ignored. With 64 packets
  held, the next one was dropped. All 64 were freed on expiry.
- Failure policy (same run): with `pass`, 70 timeouts and 56 socket
  disconnects each delivered the packet once. With `drop`, the same 126 cases
  delivered nothing. 112 explicit denials delivered nothing under either
  policy.
- IPv4 destination NAT (same run): for `198.51.100.40:41004` translated to
  `192.0.2.2:41005`, an allowed UDP datagram and an allowed SYN were delivered
  and the denied ones were not. A burst of 32 datagrams of one flow produced
  one request.
- Daemon verdicts (`--engine`): each run made 16 requests, of which 4 were
  allowed and 12 dropped (4 denials, 4 command errors, 4 timeouts at 150 ms).
  The plugin reported 4 resumed, 8 denied and 4 expired. Uninspected packets
  passed without a request.
- EVE log availability (`--engine` with Suricata 7.0.10): with
  `failure-policy drop`, 28 of 28 packets arrived before the log was removed,
  0 of 28 after, and 28 of 28 after it returned. This included packets of
  policies without `inspect`.
- Flow blocks (`--sensor` with Suricata 7.0.10): 28 UDP packets caused 28
  alerts, and all 28 arrived because blocking follows the alert. With the
  blocks installed, 0 of 28 matching packets and 28 of 28 packets to another
  port arrived. After the three-second expiry, 28 of 28 arrived.

Not covered by any run: a real sensor behind `verdict-command`, a stopped
Suricata process, TCP in `ips` mode, sustained load, and HA failover while
packets are held.
