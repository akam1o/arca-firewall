# Suricata EVE JSON integration (v0.10, updated v0.22, v0.37, v0.44 and v0.48.3)

English | [日本語](suricata.ja.md)

**v0.49.2 IPS first-packet delivery: Experimental.** The original VPP worker holds a buffer chain copy and dispatches it back to the inspecting node on allow. Sustained load and failover: NOT_RUN.

### Live reactive IPS (L4 PASS, Experimental)

```sh
sudo env VPP_TEST_WORKERS=2 VPP_TEST_SURICATA=/usr/bin/suricata bash scripts/vpp-ips-live-validation.sh --sensor ./arca_fw_plugin.so ./af.test ./daemon.test
```

`0fc36aa` plus working changes, VPP `26.10.0-58~g939f95e2d`, plugin SHA-256 `e46d99946981eda6f9e4d5e4b22a8e0d4ad9fe2595ac6b8fb7e6ab567dabee41`. Suricata 7.0.10 captured live on `peer2/eth0`. On Debian 12 (0/1/2/4 workers) and 13 (0/1/2), routed and untagged bridged IPv4/IPv6 UDP triggered 28 EVE alerts (SID 9900002). All 28 triggering packets arrived. After the engine applied the flow blocks, 0/28 matching packets and 28/28 alternate-port controls arrived. After three-second expiry, 28/28 matching packets arrived. CLI and Binary API agreed on four sessions per run.

The prior plugin `2b8d917e` parsed `block-flow` as `block` and left the table empty. Check `arca-fw show flow-blocks` and `flow_block_drops` in `arca-fw show datapath` (two per run, separate from default-policy drops). The daemon accepts EVE timestamps such as `+0000` and measures through the VPP reply. The lab calls `PollOnce` and `ExpireSuricataBlocks` explicitly, so its timings include test scheduling. Live TCP, sensor process failure and inline payload verdicts remain untested.

#### Retrying failed block updates

`Block sync pending: sources=false flows=true` in `show security suricata` indicates an outstanding flow table update. Counts reflect the daemon's desired state. The monitor (normally once per second) removes expired entries before retrying only the failed tables. [API 2.4.0](vpp-binary-api.md) preserves existing blocks on validation failure. Additions and removals can be delayed until retry. The legacy clear-and-add CLI path can also temporarily lose existing blocks.

Add `VPP_TEST_BLOCK_RETRY=1` to `sudo env` above to send an invalid second entry once on addition and once on expiry. API 2.4.0 (`4464a957`) passed all seven routed and bridged configurations (L4). Rejections reported zero applied. Delivery was 0/28 for existing blocks before retry, 0/28 for matching packets after enforcement and 28/28 each for triggers, alternate ports and post-expiry traffic. Tests invoke the monitor function directly and do not measure retry delay. Source retries passed `go test ./internal/daemon -run TestBlockRetry` (L2).

### Daemon verdict integration (L4 PASS, Experimental)

```sh
sudo env VPP_TEST_WORKERS=2 bash scripts/vpp-ips-live-validation.sh --engine ./arca_fw_plugin.so ./af.test ./daemon.test
```

Use the [traffic lab binaries](vpp-binary-api.md) and `scripts/vpp-ips-command.py`. One daemon test process commits `then permit inspect` and `failure-policy drop` through the CLI. A second reads the saved configuration and runs the production Unix socket server and command evaluator. The lab loads the rendered configuration unchanged into private VPP. Host management is mocked. A Python command checks flow JSON and simulates decisions.

`0fc36aa` plus working changes, VPP `26.10.0-58~g939f95e2d`, plugin `2b8d917e`, Debian 12 (0/1/2/4 workers) and 13 (0/1/2). Each routed and untagged bridged run used IPv4/IPv6 UDP and initial SYN. `show security suricata` reported 16 requests: 4 allowed and 12 dropped (4 explicit denials, 4 command errors, 4 timeouts at 150 ms). VPP resumed 4, denied 8 and expired 4, with none held. Two uninspected UDP packets passed without requests. CLI and Binary API agreed on six sessions. All 252 attempts matched expectations.

### EVE availability and recovery (L4 PASS)

Add `VPP_TEST_SURICATA=/usr/bin/suricata` to the `sudo env` command above. The same seven configurations used Suricata 7.0.10 extracted into temporary directories with `VPP_TEST_SURICATA_LIB` pointing to their library directory. The test captures one delivered IPv4 UDP datagram, runs Suricata offline on its PCAP and checks that the replacement EVE file produces exactly one alert (SID 9900001) despite an incomplete line in the old file.

With `failure-policy drop`, an unavailable EVE file triggers global inspection blocking, including uninspected policies. The test injects one failed VPP write. The next watcher poll retries without counting another outage. Across 14 routed and bridged runs, IPv4/IPv6 UDP delivery was 28/28 before removal, 0/28 after the retry and 28/28 after recovery. The test calls `PollOnce` directly. A readable regular file can remain after a sensor stops; file availability alone does not establish process health.

### Adapter tests

Each of four socket workers owns 64 request slots and 256 cache entries (64 buckets of four). Forwarding workers reserve slots atomically and retry contention on a later poll. Only the socket thread retires published slots; it waits on a semaphore. Generation checks exclude stale replies after reload. In-flight slots remain occupied until reply or timeout. `INLINE_QUEUE pending` includes requests awaiting replies. Slow replies can delay other flows on that worker; a full queue invokes the configured failure policy.

**Queue validation (L4 PASS):** Same command and seven configurations below, plugin SHA-256 `98ccdac2cf2d806c67cdc03c3bbab0ab3e1d1d7059bd1ac9cf3b02d22dabffd8`. On Debian 13 with two VPP workers, 32 same-flow IPv4 UDP datagrams produced four concurrent requests before (`32297bb3`) and one after. All seven runs on both paths observed one request for the burst and four concurrent requests for four flows assigned to different workers. Denials delivered zero packets. A new request queued before the previous generation's allow arrived was denied independently. All 140 delivery cases including DNAT passed. Throughput and latency under skewed load remain unmeasured.

**IPv4 DNAT follow-up (L4 PASS):** The worker saves the public destination, port, shard, PBR table and NAT name before freeing the provisional session. The adapter sees the translated destination. The same command below on all seven configurations with plugin SHA-256 `32297bb3ef50aaa28eb3b41d3cad011ba6d085ae3ad068f0d3816ba4ddd3b3f9` repeated the 16 cases and both lifecycle tests, plus four routed DNAT cases per run. For `198.51.100.40:41004` → `192.0.2.2:41005`, allowed UDP received one reply from the public endpoint and one allowed SYN completed a connection and graceful close. Neither denied probe arrived. CLI and API showed only the allowed UDP mapping among DNAT flows, with zero NAT failures. Concurrent reuse of the same mapping was not tested.

L4 PASS: `0fc36aa` plus working changes, VPP `26.10.0-58~g939f95e2d`, plugin SHA-256 `3fe87e63664c9e5b6c5c9f9ff2c6c48c8687c4bc48434a8ba8c0f46b908d878d`. Use the [traffic lab binaries](vpp-binary-api.md) and run from the repository:

```sh
sudo env VPP_TEST_WORKERS=2 VPP_TEST_IPS_LIFECYCLE=1 VPP_TEST_IPS_FAILURE=1 bash scripts/vpp-ips-live-validation.sh --isolated ./arca_fw_plugin.so ./af.test ./daemon.test
```

**Failure policy (L4 PASS, Experimental):** `0fc36aa` plus working changes, plugin SHA-256 `2b8d917e27bedbbe56afad280850c78746c0144af03d18286d3cb2f96a5ddff2`. With `9f31c1ca`, a routed IPv4 UDP timeout on Debian 13 with two workers dropped the first packet even with `pass`. The fix applies the timeout decision once to the retained copy. `IPS_BUFFER expired` includes both policies; a timeout forwarded under `pass` also increments `resumed`. The retention limit now follows `inspection-timeout` down to 10 ms.

Across all seven configurations, the adapter exercised routed and bridged IPv4/IPv6 UDP and initial TCP SYN at 120 ms, plus IPv4 UDP timeouts at 50 ms. With `pass`, 70 timeouts and 56 disconnects each delivered once. With `drop`, the same 126 cases delivered nothing. All 112 explicit denials across both policies delivered nothing. The 364 checks cover plugin policy updates via `arca-fw update`; a real Suricata outage and overload are untested.

**Deadline regression (L4 PASS):** Queueing, connection, write and partial reads share the packet retention deadline. Expired results cannot populate the verdict cache. On Debian 13 with two VPP workers, plugin `98ccdac2` reused a late allow for the next IPv4 UDP datagram after 300 ms of queueing and 300 ms of reply delay exceeded the 500 ms hold limit. With `9f31c1cacd8e78a6ebeb3228ec3393cb28943f0582dc2ceca2877c5685fdbdac` and the command above, all seven configurations passed both routed and bridged checks. A late allow and a partial reply each led to a fresh request and zero deliveries on denial (28 checks). The adapter used `INLINE_FAILURE drop`; pass-on-failure was not tested.

With a delayed Unix socket adapter and a test rule appended to the rendered configuration, Debian 12 (0/1/2/4 workers) and 13 (0/1/2) passed all 16 cases each. Routed and untagged bridged IPv4/IPv6 each delivered allowed UDP and first SYN once and denied both without delivery. Per path `arca-fw show inline` reported 4 resumed, 4 denied, 0 held; CLI and Binary API snapshots matched. The report derives loss from sends minus receipts. On 4 and 2 workers respectively, routed and bridged IPv4 UDP also passed update during hold (1 cleared, stale allow ignored), overflow (64 held, 1 dropped), and expiry (64 reclaimed, 0 bytes left).

For `scripts/vpp-ips-live-validation.sh`, `ARCA_VPP_IPS_TEST_CMD` must print a JSON array. Example row: `{"family":"ipv4","mode":"routed","packet":"udp","verdict":"allow","sent":1,"received":1,"dropped":0}`. Measure each of the 16 combinations of `ipv4/ipv6` × `routed/bridged` × `udp/syn` × `allow/deny` once. Denied packets require zero received and one dropped. Test reclamation and expiry separately.

v0.10 integrates Suricata alerts into arca-firewall by tailing Suricata's EVE
JSON log (`eve.json`) and optionally blocking the alert source address in the
VPP data plane for a configurable time. v0.22 adds reactive IPS mode (blocking
the triggering flow after an EVE alert) and an inspection failure policy with
notification. v0.37 adds a synchronous inline IPS mode alongside reactive EVE
blocking: the VPP plugin holds new flows matching inspect-enabled policies and
asks the daemon for a per-flow verdict before forwarding the triggering packet.

## Configuration

Suricata integration is configured in the firewall configuration:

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
| `enabled` | `false` | Enable EVE JSON ingestion and inline verdict handling |
| `eve-log` | `/var/log/suricata/eve.json` | Absolute path to Suricata EVE JSON log |
| `block-alerts` | `false` | Automatically block the alert source IP (in IDS and reactive IPS modes) |
| `block-timeout` | `300` | Source/flow block lifetime in seconds (1-86400) |
| `mode` | `ids` | `ids` logs alerts; `ips` (v0.22) reactively blocks the triggering 5-tuple after an EVE alert; `inline` (v0.37, aliases `sync`, `synchronous`, `inline-ips`) holds new flows for synchronous verdicts |
| `failure-policy` | `drop` | `drop` (fail closed) or `pass` (fail open) when inspection is unavailable, times out, or fails in `ips`/`inline` mode |
| `inspection-timeout` | `1000` | Synchronous verdict timeout in milliseconds (10-60000) |
| `verdict-socket` | `/run/arca-firewall/suricata-verdict.sock` | Absolute Unix socket path where the daemon accepts plugin verdict requests in `inline` mode |
| `verdict-command` | empty | Required absolute path to an external synchronous verdict helper in `inline` mode (JSON on stdin, `allow`/`pass` or `drop`/`deny` on stdout); `commit check` rejects an evaluator that is missing, not executable, or replaceable by a user other than root |

The failure policy is fail closed unless `pass` is configured. `show security
suricata` prints the policy in effect. The configuration stores the value
explicitly, so a configuration saved with `failure-policy pass` keeps passing
traffic on inspection failure until it is changed with `set suricata
failure-policy drop`.

`delete suricata` resets the whole section to defaults; individual fields can be
reset with `delete suricata <enabled|eve-log|block-alerts|block-timeout|mode|failure-policy|inspection-timeout|verdict-socket|verdict-command>`.

The same settings are available in JSON (`suricata` object) and NETCONF XML
(`<suricata enabled="..." eve-log="..." block-alerts="..." block-timeout="..." mode="..." failure-policy="..." inspection-timeout="..." verdict-socket="..." verdict-command="..."/>`).

Suricata is not bundled with the package (`Suggests: suricata`). Configure
Suricata to write EVE JSON alerts to the configured path. The daemon tails the
file from its end when it first becomes available (existing historical events
are not replayed), handles partial lines, and resets to the beginning if the
file is truncated/rotated.

## Alert ingestion and blocking

- Only EVE events with `event_type` `alert` or `drop` are processed.
- Parsed fields include timestamp, signature, signature ID, category, severity,
  action, source/destination IP and port, protocol, flow ID and input
  interface.
- Alerts are logged (`suricata alert ...`), kept in memory (last 200) for
  `show security suricata`, and counted in Prometheus metrics.
- `mode ids` (default): alerts are logged and counted. With `block-alerts true`,
  the alert source IP (IPv4 or IPv6) is added to the VPP `arca_fw` plugin
  dynamic blocklist for `block-timeout` seconds. This is the v0.10 IDS
  behavior; the same traffic continues unless blocked.
- `mode ips`: in addition to logging, the alert's 5-tuple (protocol, source/
  destination IP and ports) is added to the plugin flow blocklist for
  `block-timeout` seconds, so the triggering flow and subsequent packets
  matching that flow are dropped in IPv4/IPv6 prerouting. `block-alerts true`
  can still be combined to block the whole source IP as well.
- Repeated alerts refresh the expiry. Expired blocks are removed automatically.
- The plugin drops packets matching the blocklist in IPv4/IPv6 prerouting,
  before session lookup. Existing sessions from a blocked source/flow are also
  dropped while the block is active.

## Synchronous inline IPS (v0.37)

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

- `mode inline` is offered alongside the v0.22 reactive `mode ips`; `ids` and
  reactive `ips` behavior are unchanged.
- Per-policy inspection is enabled with `then inspect` (or
  `then permit inspect`) and is only valid on permit policies. `delete ... then
  inspect` clears it. Inactive policies are not inspected. Policies without
  `inspect` continue to forward normally without a verdict request.
- `RenderVPPConfig` emits `INLINE_SOCKET <path>`, `INLINE_TIMEOUT_MS <ms>`,
  `INLINE_FAILURE <pass|drop>` and `INSPECT_RULE <rule-key>` for inspected
  permit policies. On a new flow matching an inspected rule, the `arca_fw`
  plugin (IPv4/IPv6 routed postrouting and L2 bridge paths) sends a line request
  to the daemon's Unix socket and waits up to the configured timeout before
  creating the session/forwarding the triggering packet:

  `CHECK <family> <proto> <src> <sport> <dst> <dport> <from-zone> <to-zone> <rule-key>`

  The daemon responds `ALLOW` or `DROP`; the plugin drops the packet and does
  not create a session on `DROP`.
- The daemon enforces that the matched rule is an active inspected permit
  policy. Verdict evaluation uses the injected `VerdictEvaluator` when set,
  otherwise `verdict-command` (invoked with the flow as a JSON object on stdin;
  stdout must start with `allow`/`pass` or `drop`/`deny`). Without an evaluator
  or command, inline inspection allows by default.
- Timeouts and evaluator/command failures use `failure-policy`: `pass` allows
  the flow, `drop` drops it. Plugin-side socket connect/write/read failures and
  timeouts use the same policy sent via `INLINE_FAILURE`. A missing/unreadable
  EVE log in `inline` mode also applies the existing inspection drop gate when
  `failure-policy drop` is configured.
- Daemon verdict counters are exposed in `show security suricata` and
  Prometheus (`arca_firewall_suricata_verdict_requests_total`,
  `..._allows_total`, `..._drops_total`, `..._failures_total`,
  `..._timeouts_total`, `..._server_up`); the plugin exposes `vppctl arca-fw
  show inline` with checks/allows/drops/failures/timeouts.
- `verdict-command` is the integration point for a synchronous Suricata
  verdict adapter; arca-firewall still does not embed Suricata or mirror VPP
  traffic.

## Evaluator validation and live Suricata coverage (v0.44)

- `commit check` and `commit`/`commit confirmed` reject `suricata mode inline`
  when no evaluator is available: an empty `verdict-command`, a nonexistent
  command path, or a non-executable file fails validation. Because the daemon
  runs the command as root for every inspected flow, the command must also be
  an absolute path to a regular file that is owned by root and not writable by
  group or others, reached only through root-owned directories that group and
  others cannot write (a sticky directory is accepted). A symbolic link is
  refused; configure the file it points to. With an injected
  `VerdictEvaluator` in tests, the command path check is skipped but config
  validation still requires `verdict-command` to be set.
- Tests verify real `verdict-command` execution through the daemon Unix verdict
  socket (allow/drop), command timeout with `failure-policy drop` and `pass`,
  evaluator failure counters and status (`Evaluator: command <path>`), in
  addition to the v0.37 injected-evaluator timeout/failure tests.
- `scripts/suricata-live-validation.sh` validates a live Suricata installation
  (`-T` rule test) and, when given `--pcap`/`ARCA_SURICATA_PCAP`, replays traffic
  and checks for an EVE `ARCA LIVE TEST 443` alert. If Suricata is not installed
  the script reports `SKIP` without failing host-independent validation.
- Coverage is intentionally separate:
  - **New-flow decisions before forwarding** (`mode inline`): arca-firewall's
    VPP plugin holds the triggering packet and calls the daemon verdict server;
    the verdict comes from `verdict-command`/injected evaluator. Covered by
    daemon/config tests and plugin source-hook tests; live VPP forwarding needs
    the VPP lab and a verdict adapter.
  - **Packet and stream inspection**: Suricata itself inspects mirrored/TAP or
    captured traffic and emits EVE alerts/drops; arca-firewall does not embed
    Suricata or mirror VPP traffic. Covered by the live script above and EVE
    watcher/reactive IPS tests; live Suricata was not available on the local
    validation host for this release.

## Live inspection coverage and timing (v0.48.3)

- Reactive blocking timing: when an alert is applied in `ips` mode (flow block)
  or with `block-alerts true` (source block), the daemon records the delay from
  the EVE alert timestamp to block application. `show security suricata` prints
  last/max/average/count (`Reactive blocking latency`), and Prometheus exposes
  `arca_firewall_suricata_block_latency_last_ms`,
  `..._block_latency_max_ms` and `..._block_latency_count_total`.
- Synchronous new-flow timing: each inline verdict records evaluation latency
  (`Inline verdict latency: last/max` and
  `arca_firewall_suricata_verdict_latency_last_ms`/`..._max_ms`), in addition to
  allow/drop/failure/timeout counters. Failure/timeout behavior continues to
  follow `failure-policy pass|drop` and is verified by tests for both policies.
- `scripts/suricata-live-validation.sh` now:
  - measures PCAP replay time and verifies the EVE alert timestamp for
    `ARCA LIVE TEST 443`;
  - accepts `--adapter` / `ARCA_SURICATA_VERDICT_ADAPTER` to run a live
    synchronous verdict-command adapter with a JSON flow request, checks the
    allow/drop/deny output (`ARCA_SURICATA_ADAPTER_EXPECT`) and reports adapter
    response latency;
  - reports `SKIP` when Suricata or the adapter is unavailable.
- Coverage remains deliberately separated:
  - **New-flow decisions before forwarding** (`mode inline`): VPP plugin holds
    the triggering packet and calls the daemon verdict server; verdict timing and
    failure policy are verified by daemon tests and the live adapter check.
  - **Packet content and stream inspection**: Suricata itself inspects
    mirrored/TAP/captured traffic and emits EVE alerts/drops; arca-firewall does
    not embed Suricata or mirror VPP traffic. Verified by the live Suricata
    replay/timestamp check and EVE watcher/reactive IPS tests. Live Suricata is
    not installed on the host-independent validation host.

## Async verdict isolation from forwarding workers (v0.48.9)

- The VPP plugin no longer performs synchronous verdict socket I/O in the
  forwarding packet path or while holding shard locks. New inspected flows call
  `inline_verdict_async`, which checks a bounded verdict cache and submits a
  request to a bounded pending queue (`ARCA_VERDICT_QUEUE_MAX` 256) processed by
  a dedicated pthread verdict worker.
- Forwarding workers check slot versions around reads without taking a verdict mutex.
  While a verdict is pending, the flow is held (no session is created and
  triggering packets are not forwarded); after the worker caches allow/drop,
  subsequent packets use the cached verdict. Established sessions and traffic
  not matching inspected rules are unaffected by verdict delays or outages.
- Failure policy applies on evaluator delay/timeout, outage and queue
  saturation: `failure-policy drop` drops (including saturation) and `pass`
  allows on failure/outage/saturation; saturation increments
  `inline_queue_drops` and is shown by `vppctl arca-fw show inline` as
  `INLINE_QUEUE pending=<n> queue_drops=<n>`.
- Configuration reload increments a verdict generation, clears the verdict
  cache and pending queue, and discards in-flight worker results from the old
  generation so stale verdicts cannot resume forwarding after a config change.
- `internal/suricata.AsyncVerdictQueue` provides a Go model of the bounded
  queue/cache with tests for delayed evaluation, outage, timeout, saturation and
  concurrent unrelated flows; plugin source-hook tests verify the async worker,
  queue/cache bounds, generation reset and that packet paths no longer call the
  blocking verdict helper.

## First-packet buffering for IPS (v0.48.11)

- `internal/suricata.FirstPacketBuffer` models bounded first-packet buffering
  for inspected flows awaiting an async verdict: packet count and byte usage
  are bounded (defaults 64 packets / 256 KiB, configurable wait timeout), allow
  releases each held UDP datagram or TCP SYN exactly once, drop discards it,
  and saturation/timeout/configuration-change paths reclaim buffered packets.
- Tests cover exactly-once allow delivery, never-delivered deny, buffer
  saturation drop/reclamation, timeout expiry and clear on configuration change.
- VPP plugin source adds bounded buffer constants/hooks
  (`ARCA_IPS_BUFFER_MAX_PACKETS`, `ARCA_IPS_BUFFER_MAX_BYTES`,
  `ips_buffer_account`, `ips_buffer_clear`) and clears buffered state on reload.

## Parallel IPS verdicts (v0.48.12)

- In the v0.49.2 Go model, capacity and `QueueDepth` include waiting and in-flight requests in the current generation. A duplicate remains pending during evaluation. A distinct flow at capacity gets the failure policy. A pre-reload reply cannot release the new generation's slot for the same flow.
- `0fc36aa` plus working changes, macOS arm64, L2 PASS: `go test -race -count=100 -timeout=45s -run 'TestAsyncVerdictQueue|TestFirstPacketPipelineResumption' ./internal/suricata`. Tests wait for evaluation to start before checking saturation, duplicates and generation changes. This run covers the Go model only.
- `AsyncVerdictQueue` supports multiple verdict workers
  (`NewAsyncVerdictQueueWithWorkers`), indexes pending requests by flow key to
  suppress duplicate submissions, and keeps cache lookups separate from worker
  execution. `Submit` never blocks on external I/O.
- Tests verify concurrent worker execution, duplicate-flow suppression (each
  flow evaluated once), immediate non-blocking submission under delayed
  verdicts, and worker startup failure (`workers <= 0`) saturating into the
  failure policy without blocking forwarding callers.
- VPP plugin source starts `ARCA_VERDICT_WORKERS` (4) verdict pthreads sharing
  the bounded queue/cache; source-hook tests verify worker creation.

## First-packet buffering and forwarding resumption (v0.48.17)

- `FirstPacketPipeline` combines the async verdict queue with the bounded
  first-packet buffer: pending flows hold their first UDP datagram/TCP SYN,
  allowed verdicts resume forwarding exactly once without retransmission,
  denied verdicts drop without forwarding, cached allows forward subsequent
  packets immediately, and saturation/timeout/config reload reclaim buffered
  packets.
- `AsyncVerdictQueue.Reset` advances the verdict generation, clears cache and
  pending requests, and discards in-flight worker results from the previous
  generation; `FirstPacketPipeline.Reload` calls it with `FirstPacketBuffer.Clear`
  so stale verdicts cannot resume forwarding after configuration changes.
- Tests cover exactly-once UDP/TCP SYN allow, never-delivered deny, cached
  forwarding, pending non-resumption, reload buffer reclamation and stale
  in-flight verdict invalidation. The VPP plugin retains bounded buffer hooks
  and verdict generation reset on reload.

## Indexed verdict processing and worker failure policy (v0.48.20)

- VPP plugin cached verdicts and in-flight requests are indexed by flow-key
  hash buckets (`ARCA_VERDICT_BUCKETS` 256, `verdict_key_hash`,
  `verdict_cache_buckets`, `verdict_pending_buckets`) with linked-list chains
  and duplicate suppression; cache/pending entries are unlinked on reuse/reload.
- If verdict worker startup fails (`verdict_thread_started == 0`),
  `inline_verdict_async` applies the configured failure policy directly
  (`drop` drops, `pass` allows) and increments checks/failures/drops/allows; it
  never falls back to synchronous socket I/O on forwarding workers.
- Tests verify indexed verdict/worker-failure source hooks and that a Go queue
  with zero workers never invokes the evaluator synchronously and saturates into
  failure policy.

## VPP first-packet buffering integration (v0.48.23)

- All four routed/bridged IPv4/IPv6 inspection paths call
  `ips_first_packet_gate`, which uses the async verdict cache/queue and bounded
  first-packet buffer accounting (`ips_buffer_store`,
  `ips_buffer_release_allowed`, `ips_buffer_reclaim`, `ips_buffer_resumed`).
  Allowed cached verdicts resume the held packet on the original worker exactly
  once; denied/pending packets are not forwarded.
- Go pipeline tests cover routed/bridged IPv4/IPv6 UDP datagram and initial TCP
  SYN allow/deny combinations (exactly-once delivery or never-delivered),
  saturation/timeout reclamation and reload stale-verdict invalidation.
- Live L4 VPP buffer retention/reinjection validation remains lab-gated; source
  hook tests verify the gate across all four paths and bounded buffer hooks.

## First-packet buffering live integration status (v0.48.25)

- The VPP gate distinguishes pending (`-1`), explicit deny (`0`) and allow (`>0`):
  denied packets are dropped without buffering/forwarding, pending packets are
  retained in bounded per-worker slots (`arca_ips_held_t`, 64 packets / 256 KiB /
  2 KiB per packet, timeout from `inline_timeout_ms`) with timestamps, and reload
  clears slots with a new verdict generation.
- `ips_buffer_release_allowed` matches the held flow and releases it once;
  `ips_buffer_reclaim_expired_locked` reclaims timed-out slots; saturation and
  reload counters are tracked.
- Go pipeline tests cover routed/bridged IPv4/IPv6 UDP/TCP SYN allow-once and
  deny-none, saturation, timeout and reload stale-verdict invalidation.
- **Support status: Experimental.** Live VPP L4 validation (actual buffer
  retention/reinjection on the original worker, exactly-once delivery without
  retransmission, reclamation on saturation/timeout/config changes across
  routed and bridged IPv4/IPv6) is **NOT_RUN** locally and requires the
  Debian/VPP lab with `scripts/vpp-ips-live-validation.sh`. Source-hook and Go
  model tests are not evidence of live forwarding.

## Inspection failure handling

In `ips` mode the daemon monitors whether the configured EVE log can be opened,
stat'ed and read. A missing/unreadable log is reported as inspection
unavailable:

- The daemon logs `suricata inspection unavailable: <reason>` (and
  `suricata inspection available` on recovery), increments
  `arca_firewall_suricata_inspection_failures_total`, and shows the state in
  `show security suricata` / `show system status` and Prometheus metrics.
- `failure-policy pass` keeps normal forwarding when inspection is
  unavailable (fail open).
- `failure-policy drop` (default) installs the VPP plugin inspection drop gate
  (`arca-fw inspection drop`), dropping all transit IPv4/IPv6 traffic until the
  log becomes readable again (fail closed). IDS mode never applies the drop
  gate.

## Status and metrics

- `arcafwctl show security suricata` displays mode, failure policy, inspection
  health, configuration, recent alerts, blocked sources and blocked flows.
- `arcafwctl show system status` includes Suricata mode/inspection and
  alert/block/flow counts when enabled.
- VPP CLI: `vppctl arca-fw show blocks`, `vppctl arca-fw show flow-blocks` and
  `vppctl arca-fw show inspection` show the plugin state.
- Prometheus metrics:
  - `arca_firewall_suricata_alerts_total{signature="...",category="...",severity="..."}`
  - `arca_firewall_suricata_blocked_sources`
  - `arca_firewall_suricata_blocks_total`
  - `arca_firewall_suricata_blocked_flows`
  - `arca_firewall_suricata_flow_blocks_total`
  - `arca_firewall_suricata_inspection_healthy`
  - `arca_firewall_suricata_inspection_failures_total`
  - `arca_firewall_suricata_mode{mode="ids|ips|inline"}`
  - `arca_firewall_suricata_verdict_requests_total`
  - `arca_firewall_suricata_verdict_allows_total`
  - `arca_firewall_suricata_verdict_drops_total`
  - `arca_firewall_suricata_verdict_failures_total`
  - `arca_firewall_suricata_verdict_timeouts_total`
  - `arca_firewall_suricata_verdict_server_up`

## Verification (v0.22)

- Automated tests verify IDS mode logs and passes traffic without adding flow
  blocks, IPS mode blocks the triggering flow, `block-alerts` source blocking
  still works, inspection health changes toggle the drop gate only in IPS mode
  with `failure-policy drop`, and flow blocks expire.
- Watcher tests verify EVE log availability is reported to the engine.
- Plugin changes (CIDR-aware source blocks, flow blocklist, inspection drop
  gate) are built against VPP 26.10 headers.
- v0.37 tests verify inline mode config/validation/round-trip, verdict
  protocol parsing, Unix socket allow/drop/malformed handling, command
  evaluator allow/drop/error/timeout behavior, VPP config/plugin hooks for
  `INLINE_*`/`INSPECT_RULE`, per-policy verdict routing, allow/drop counters,
  timeout/evaluator failure with `failure-policy pass|drop`, and verdict
  server shutdown when leaving inline mode.

## Known limitations

- `mode ips` remains EVE-log-driven and reactive: Suricata must inspect traffic
  via a mirror/TAP or its own capture setup, and arca-firewall does not embed
  Suricata or mirror VPP traffic to it.
- `mode ips` blocks the triggering 5-tuple (and optionally the source IP) after
  the EVE alert is observed, rather than holding the packet for synchronous
  verdicts. Detection latency is bounded by Suricata's alert output and the
  daemon's 500 ms EVE polling interval.
- `mode inline` holds new inspected flows synchronously, but the verdict comes
  from `verdict-command` or an injected evaluator; a real Suricata verdict
  adapter must be supplied externally. The plugin's socket request runs while
  the shard lock is held and blocks the packet path up to `inspection-timeout`;
  no verdict cache or separate VPP worker node is implemented. Verdict state is
  not persisted or HA-synchronized.
- Inspection health is based on EVE log availability/readability, not a
  Suricata process heartbeat; a running Suricata with a readable but stalled log
  is considered available.
- Blocks are in-memory only and are not persisted across daemon/VPP restarts or
  synchronized over HA.
- The plugin source blocklist supports IPv4/IPv6 addresses and CIDRs up to 4096
  entries; additional blocks fail with an error logged by the daemon. Flow
  blocks are limited to 1024 entries.
- Blocking is source/flow based; per-signature or per-severity filtering is not
  implemented.
