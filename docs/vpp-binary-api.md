# VPP Binary API

English | [日本語](vpp-binary-api.ja.md)

## v0.49.3 candidate (Experimental)

L4 default change check (436f3b3 CI DEB plugins with the updated startup script): add `VPP_TEST_WORKERS=4 VPP_TEST_RELOAD=1 VPP_TEST_RELOAD_NAT=1` to the header check below. With no override both systems showed `tpacket2_hdr` and delivered 294/294 (Debian 12) and 283/283 (13) across 20 updates each. Explicit `v2` and `default` also matched expected headers with full delivery. IPS first-packet tests passed 16/16 per OS.

New AF_PACKET ports default to [V2](network.md). In the comparisons below, collected since v0.49.2 development, “default” in tables and test arguments refers to VPP's own default (V3 on 26.10).

### TRex STL load from a separate VM (L4)

Totals over three trials per mode per row, excluding warmup. Commit times are medians of trial means. **V2 passed 12/12; V3 failed delivery in 12/12.** V2 commits exceeded 25 ms at both rates.

| Condition | Sent per mode | V3 missing | V2 missing | Commit ms V3 / V2 |
|---|---:|---:|---:|---:|
| Steady 128k | 1,920,000 | 470,913 | 0 | — |
| Steady 256k | 3,840,000 | 875,333 | 0 | — |
| Commit 128k | 1,920,000 | 457,372 | 0 | 23.944 / 25.246 |
| Commit 256k | 3,840,000 | 1,008,758 | 0 | 28.500 / 30.896 |

V3 ingress, egress and session totals matched offered counts, but its output interface reported 2,803,596 `tx frame not ready` events (V2: zero). TRex also reported 493 `ierrors` at 256k with commits on V3. These observations do not explain every one of the 2,812,376 missing packets. V2 also logged `tx sendto temporary failure`; verify reception independently.

Run on Linux Bash 5. Capture stdout and stderr in `{trex,tc}-{128000,256000}-{default,v2}-{1,2,3}.log` and run `python3 scripts/vpp-trex-summary.py trex tc`. Use `tc` with `--commit`. This matrix exits 1 because it includes delivery failures.

`0fc36aa` plus working changes, plugin `d0ac4079` below, VPP `26.10.0-58~g939f95e2d`. Proxmox: Debian 13.8 running Cisco TRex 3.08 (archive SHA-256 `d2ac73627906c4ce01127c1c6954464fab373463966ea9592509446e74972b5f`), Debian 12.15 running VPP with four workers. Six vCPUs and 8 GiB each. TRex `--software`, AF_PACKET virtual ports, one TX core. IPv4 UDP, 64 B including FCS, source ports 20000–28191. After 8,192 warmup packets send a fixed five-second packet count in one direction. Require at least 95% of target, equal TRex TX/RX, zero TRex port errors and matching VPP ingress, egress, sessions and rule hits. Hardware lossless limits, sustained load and p99 were not measured here.

**Reproduction**: use two dedicated bridges with no uplinks. Connect unused, unaddressed `ens21` and `ens22` on both VMs to the respective bridges. MACs: `02:49:02:00:01:XX` and `02:49:02:00:02:XX` (`XX=01` for VPP, `02` for TRex). The script checks MACs and moves the ports into private namespaces. Use noninteractive sudo. Stage `vpp-trex-lab.sh` in both private directories, `arca_fw_plugin.so` and `daemon.test` on the DUT, and `vpp-trex-generator.sh`, `vpp-trex-stl.py`, extracted `v3.08/` and Python 3.11 on the generator. The generator needs free huge pages. Check port return after each run and remove lab NICs, bridges and staging files when done.

```sh
go test -c -o daemon.test ./internal/daemon
python3 scripts/vpp-trex-run.py user@dut /tmp/dut user@gen /tmp/gen v2 --pps 128000 --python bin/python3.11
```

Run `default` / `v2` and `128000` / `256000` three times each. Adding `--commit` forwards UDP 10001 on `filler1` with 512 rules while changing another rule 20 times. Ingress counts bracket the commits and a separate process verifies saved state. The steady test uses one rule and UDP 41000, so the difference between tests cannot isolate commit cost.

**Supplemental same-VM test**: build on Linux with `gcc -O2 -Wall -Wextra -Werror -static scripts/vpp-active.c -o active` and add `VPP_TEST_GENERATOR=./active VPP_TEST_BATCH=128` to the active commit test below. The C helper checks the same sequences and endpoints as Python. All 12 trials across both systems generated the target load. Two V2 trials missed packets (537 on Debian 12, 114 on 13). Session counts excluding warmup matched received counts in both. Traffic generation and paths differ from the separate-VM TRex test. Additional instrumentation is needed to locate the loss.

### Higher traffic rates (L3/L4)

Build `d0ac4079` below, six vCPUs and 8 GiB per VM, four workers. Add `VPP_TEST_BATCH=32`, `64` or `128` (packets per millisecond) to the active commit test with `VPP_TEST_RELOAD_ACTIVE=1`. Alternate `VPP_TEST_AF_PACKET=default` and `v2` three times each. Additional SNAT traffic at 1,000 pps. Medians shown as V3 / V2. CPU covers all VPP threads during traffic from `/proc/PID/stat`, including polling (100% per core).

| Debian / target pps | UDP p99 ms | CPU % | Mean commit ms |
|---|---:|---:|---:|
|12 / 32k|14.633 / 4.811|403.25 / 402.81|24.992 / 25.165|
|12 / 64k|12.848 / 4.972|404.81 / 403.40|25.355 / 26.393|
|13 / 32k|12.312 / 4.047|402.45 / 403.76|21.673 / 22.893|
|13 / 64k|10.426 / 3.030|401.11 / 403.21|24.881 / 25.264|

All 1,623,586 packets arrived across 24 trials at 32k and 64k. At 128k, 7/12 trials generated under 95% of target. V2 missed 426 of 162,816 on Debian 12 and 718 of 172,416 on Debian 13 (the former also underproduced). Only 4/12 passed. Loss location and peak throughput remain unresolved.

### Four-worker follow-up: persistence and AF_PACKET

Same `0fc36aa` plus working changes, both systems below, VPP 26.10, plugin `d0ac407968d66658527095171453ee162c88dcbab07f1dfe27b57ebc4a0a039a`. Alternated indented state JSON and compact JSON encoded to a temporary file three times each with the `VPP_TEST_RELOAD_ACTIVE=1` commit command. Operator configuration formatting and rename remain unchanged. 24 trials, 480 commits, 572,631 delivered, zero loss. Separate process reload, 8,192 sessions and live API checks passed (L3/L4). Medians of 20-commit trial means on tmpfs; full 100-revision history and disk latency remain untested.

| Debian / receive | Commit before → after (ms) | UDP p99 after (ms) |
|---|---:|---:|
|12 / V3|33.134 → 24.046|15.002|
|12 / V2|33.541 → 24.071|1.079|
|13 / V3|30.369 → 21.859|12.098|
|13 / V2|30.177 → 22.424|1.473|

Add `VPP_TEST_IFACES_SCRIPT=./packaging/scripts/arca-firewall-vpp-ifaces.sh VPP_TEST_PACKET_TRACE=1` to reload tests. With `VPP_TEST_AF_PACKET` unset, `v2` and `default`, expect V2, V2 and V3 headers respectively. Earlier concurrent API and startup tests triggered OOM kills of resident VPP on both VMs. After automatic recovery, serial reruns passed. Actual systemd launch: NOT_RUN.

### Isolating latency during reloads

`0fc36aa` plus working changes, Debian 12.15 / 13.8 amd64, six vCPUs each, VPP `26.10.0-58~g939f95e2d`. Normal build `b0d296e3f9b1b92ee5adc14c11f1e639880133bea482748892891e41914e70ca`, diagnostic builds before `2cec7bde` and after `5c35c8ba` the rule statistics change. Both VMs ran the 8,192-flow plus one SNAT flow workload below concurrently. Across 72 trials and 1,440 commits, all 1,643,750 packets arrived. All trials verified changed policy, saved configuration, NAT contention and reuse, and CLI / Binary API agreement over real sockets (L3/L4).

Normal build, alternating default and V2 three times each per configuration. Medians of trial mean commit time and UDP p99 across the 8,192 flows (ms). Delivery totals: default 525,451, V2 509,339. The 5 ms UDP p99 target passed on 0/8 default and 8/8 V2 configurations. Four-worker commits exceeded 25 ms in both modes.

| Debian / workers | Commit default / V2 | UDP p99 default / V2 |
|---|---:|---:|
|12 / 0|19.096 / 19.594|12.885 / 3.583|
|12 / 1|19.159 / 19.214|8.544 / 0.839|
|12 / 2|22.105 / 21.458|8.538 / 0.938|
|12 / 4|31.881 / 31.934|12.905 / 1.451|
|13 / 0|18.687 / 19.280|12.190 / 2.223|
|13 / 1|19.444 / 20.030|10.572 / 0.954|
|13 / 2|21.078 / 20.958|11.668 / 1.023|
|13 / 4|27.647 / 29.134|12.408 / 1.681|

Diagnostic builds, four workers, medians over 120 observations per row across both systems (µs). Hold spans acquisition completion to release entry. CLI includes process startup. `show rules` held the barrier in 240/240 reads before and 0/240 after. On the modified default run, 67,601 of 85,459 packets over 5 ms overlapped neither update synchronization nor counter reads. V2 p99 medians were already below 1.6 ms on both systems before the change. Receive mode accounted for the largest difference under this workload. Physical NICs, peak throughput and sustained load: NOT_RUN.

| Build / receive | Prepare | Barrier wait | Hold | Release | Rule read | CLI |
|---|---:|---:|---:|---:|---:|---:|
|Before / default|2441.47|1.10|1093.63|2.26|648.90|3089.89|
|After / default|2563.80|1.01|1102.55|2.17|725.78|3332.81|
|Before / V2|2540.61|1.02|1098.35|2.31|661.29|3376.83|
|After / V2|2366.95|0.97|1086.01|2.20|720.62|3503.37|

Only `arca-fw show rules` opts out of the implicit VPP worker barrier among the `show` commands. With the configuration lock held, it gathers counters one shard lock at a time. During traffic the totals span different sampling instants. Compare CLI and API snapshots for exact equality after traffic stops. Other `show` commands retain their implicit barrier. Routed `VPP_TEST_WRITES=1` runs check all nine replies.

```sh
cmake -S vpp-plugin -B build-trace -DCMAKE_C_FLAGS=-DARCA_FW_RELOAD_TRACE
cmake --build build-trace --target arca_fw_plugin
sudo env VPP_TEST_RELOAD=1 VPP_TEST_COMMIT=1 VPP_TEST_RELOAD_ACTIVE=1 VPP_TEST_RELOAD_TRACE=1 VPP_TEST_WORKERS=4 VPP_TEST_AF_PACKET=default VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh build-trace/vpp_plugins/arca_fw_plugin.so ./af.test
```

Only diagnostic builds write `CLOCK_MONOTONIC` timestamps to VPP stderr. The test requires 20 matched updates and counter reads. `trace_ns` fields: barrier requested, update entry, before/after acquisition, before/after release, barrier held during counter read, `show rules` entry/exit, `vppctl` call start/end. With zero workers `apply_us` measures application work. For UDP over 5 ms the test counts overlaps between send-to-receive intervals and updates (before acquisition through release) or rule reads. Overlap alone cannot establish causality.

Omit `VPP_TEST_RELOAD_TRACE` for normal builds. `VPP_TEST_PACKET_TRACE=1` verifies the first UDP header. V3 receives blocks; V2 receives individual frames.

### Selective session pruning and counter migration (L3/L4)

`0fc36aa` plus working changes, Debian 12.15 / 13.8 amd64, six vCPUs each, VPP `26.10.0-58~g939f95e2d`. Built with `cmake --build build --target arca_fw_plugin`. Before `bab1bc4f`, after `d92bd0affb9229743be5d09b4fad931a09e0129d5b741d24c4ec70319c9416c8`.

`update` uses per-shard reverse bitmaps for rule keys and NAT names. It checks sessions in buckets for changed or removed keys, plus unresolved references. Full keys determine which sessions and NAT ports to release immediately. The index adds 3,815,936 bytes at default capacity. The shard lock protects normal creation and deletion; the VPP barrier protects reloads. `load` still checks all occupied sessions.

The loader plans counter moves and resets before the barrier and preserves unchanged counters in place. It checks live registration of six features, enables missing features and verifies the result. Candidate checks, counter moves and feature checks still run inside the barrier.

```sh
sudo env VPP_TEST_WORKERS=4 VPP_TEST_RELOAD=1 VPP_TEST_COMMIT=1 VPP_TEST_RELOAD_ACTIVE=1 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
sudo env VPP_TEST_WORKERS=4 VPP_TEST_RELOAD=1 VPP_TEST_RELOAD_IMPORT=1 VPP_TEST_RELOAD_NAT=1 bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

Same 8,192-flow workload as below, running both VMs concurrently and alternating builds three times each per configuration. Medians of per-trial mean commit time and send-to-receive p99 for the active flows and separate SNAT flow (ms). Traffic during CLI checks is included. Barrier duration was not measured separately.

| Debian / workers | Commit before → after | UDP p99 before → after | SNAT p99 before → after |
|---|---:|---:|---:|
|12 / 0|20.188 → 18.764|12.465 → 10.656|12.147 → 10.337|
|12 / 1|20.998 → 19.461|9.869 → 10.462|9.819 → 11.243|
|12 / 2|22.690 → 21.970|11.530 → 11.485|10.981 → 10.812|
|12 / 4|33.245 → 31.590|14.169 → 15.352|12.494 → 11.946|
|13 / 0|19.610 → 18.254|12.258 → 12.142|12.213 → 11.710|
|13 / 1|20.487 → 19.331|10.727 → 11.556|10.785 → 11.228|
|13 / 2|22.018 → 20.605|10.536 → 11.074|11.112 → 10.565|
|13 / 4|30.862 → 30.189|12.256 → 12.328|12.359 → 12.588|

Across 48 trials and 960 commits, all 536,520 packets before and 526,628 after arrived. Changed policy delivery was 480/480 permits and 0/480 denies. Every run verified saved configuration, unchanged counters, NAT contention and reuse, and CLI vs live Binary API agreement on 8,194 sessions (PASS). Six of eight configurations met the 25 ms commit target; none met 5 ms UDP p99. Debian 13 with two workers also passed external feature disable/repair, interface recreation, HA overwrite with unknown rule, selective pruning of colliding `filler19` and `filler86`, and counter reset after deletion and re-addition. Equivalent v0.48.10 comparison, new connection performance and sustained load: NOT_RUN.

Both systems also passed these functional checks, the verdict and API regressions below and VLAN isolation (`VPP_TEST_VLAN=1`) with four workers on the new build. The zero-worker `PAIR` retest below measured handoff / failback of 67.093 / 69.595 ms on Debian 12 and 74.812 / 69.788 ms on 13, with one intentional drop and 33 round trips each.

### Verdict handoff, reload and HA switchover (L3/L4)

`0fc36aa` plus working changes, Debian 12.15 / 13.8 amd64, six vCPUs each, VPP `26.10.0-58~g939f95e2d`. `cmake --build build --target arca_fw_plugin`, before `c05d070c`, after `bab1bc4fae372e91acb3cec9dc69aff0d9faf58497b3da20663e38f7ac7322ca`.

```sh
sudo env VPP_TEST_WORKERS=4 VPP_TEST_IPS_LIFECYCLE=1 VPP_TEST_IPS_FAILURE=1 VPP_TEST_IPS_SKEW=1 bash scripts/vpp-ips-live-validation.sh --isolated ./arca_fw_plugin.so ./af.test ./daemon.test
sudo env VPP_TEST_WORKERS=4 VPP_TEST_WRITES=1 VPP_TEST_RESTART=1 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
sudo env VPP_TEST_PAIR=1 bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

`FAILURE` and `SKEW` ran separately. Four workers on both systems passed routed and bridged IPv4/IPv6 first delivery, reclamation, generation changes, failure policies, live API leases, blocks, session deltas, NAT and reconnect. With 65 flows targeting one socket thread, the old build held 63 instead of 64 on both routed runs (FAIL). Both paths on the new build held 64, rejected one overflow and left zero pending or delivered after reload (PASS). Verdict latency improvement is unmeasured.

The 8,192-flow test below ran with four workers, alternating builds three times each. `update` takes a VPP barrier after parsing and indexing. Session scans and feature registration still pause forwarding without taking all shard locks. Lease updates use a single atomic store. Medians of trial means for commit and trial p99 for traffic (ms):

| Debian | Commit | UDP p99 | SNAT p99 | Delivered (zero loss) |
|---|---:|---:|---:|---:|
|12|36.715 → 33.783|12.703 → 12.580|12.543 → 12.464|81,803 → 79,050|
|13|33.811 → 30.611|11.693 → 12.839|11.978 → 12.615|78,183 → 75,769|

`PAIR` transfers one IPv4 UDP SNAT session via CLI between two private VPP processes per VM (zero workers, shared virtual links). Manual lease handoff and failback from fence command to first round trip took 63.387 / 61.877 ms on Debian 12 and 66.998 / 65.193 ms on 13, including a 50 ms dual-fence check. Each direction verified one intentional drop, 33 round trips on the same translated port and zero old-session packet increment. Witness election, host failure, TCP teardown and matched v0.48.10 comparison: NOT_RUN.

### Commits with traffic across 8,192 flows (L4 PASS)

```sh
sudo env VPP_TEST_RELOAD=1 VPP_TEST_COMMIT=1 VPP_TEST_RELOAD_ACTIVE=1 VPP_TEST_WORKERS=2 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

`0fc36aa` plus working changes, amd64, VPP `26.10.0-58~g939f95e2d`, plugin `c05d070c`. Same tmpfs and host mocks as the daemon test below. `vpp-active.py` requires a hard file descriptor limit of at least 10,000. IPv4 UDP traffic established 8,192 sessions across 509 destination ports. The sender cycled through them at a target of 16,000 pps aggregate alongside a separate 1,000 pps SNAT flow. Each 20-commit trial covered every flow at least twice and verified sequence numbers, both ports, per-session packet counts and rule hits. Cells show medians of three trials in ms, using per-trial mean commit time and send-to-receive p99.

| Debian / workers | Commit | 8,192 flows p99 | SNAT p99 |
|---|---:|---:|---:|
|12 / 0|19.513|12.196|12.024|
|12 / 1|21.247|11.127|11.065|
|12 / 2|22.693|11.320|10.808|
|12 / 4|31.214|12.941|12.136|
|13 / 0|20.002|10.702|10.857|
|13 / 1|21.285|10.818|10.508|
|13 / 2|26.411|11.498|11.736|

Excluding warmup, all 438,096 packets across 8,192 flows and 27,379 SNAT packets arrived. Changed-policy delivery was 210/210 permits and 0/210 denies. All 21 trials matched saved and applied configurations and confirmed 8,194 sessions via CLI and Binary API after port reuse. These short virtual NIC runs do not measure physical NIC performance, sustained load or peak throughput.

### Commits with 8,192 resident sessions (L4 PASS)

```sh
sudo env VPP_TEST_RELOAD=1 VPP_TEST_COMMIT=1 VPP_TEST_RELOAD_RESIDENT=1 VPP_TEST_WORKERS=2 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

`0fc36aa` plus working changes, amd64, VPP `26.10.0-58~g939f95e2d`. Before `48299d83`, after `c05d070c8f7f65d41c250ce604ee02907503773587600ae171d81b84c826c210`. The loader sorts rule and NAT indexes in the inactive bank and flags changes before locking all shards. Session pruning still locks all shards but uses binary search, selecting the first configured entry for repeated names.

The daemon test below added 8,192 imported sessions across 509 rules. A separate IPv4 UDP SNAT flow carried continuous traffic. After 20 commits each trial verified every imported source port and rule key. Cells show medians of per-trial mean commit time and UDP p99 in ms, alternating before and after builds three times each.

| Debian / workers | Commit before → after | UDP p99 before → after |
|---|---:|---:|
|12 / 0|31.951 → 19.316|22.980 → 11.268|
|12 / 1|32.860 → 19.521|23.894 → 11.097|
|12 / 2|36.193 → 20.953|24.100 → 11.601|
|12 / 4|44.128 → 30.120|25.434 → 11.993|
|13 / 0|33.686 → 19.636|23.692 → 10.662|
|13 / 1|35.536 → 21.104|23.576 → 11.459|
|13 / 2|41.647 → 26.209|29.742 → 10.750|

Delivery was 32,768/32,768 before and 26,821/26,821 after. Changed policy probes delivered 420/420 permits and 0/420 denies. All 42 trials verified saved configuration and matched CLI and Binary API after port contention and reuse (8,194 sessions, one intentional NAT failure). Separate `VPP_TEST_RELOAD_IMPORT=1` runs below at the largest tested worker count on each OS checked repeated keys, NAT change and removal, and rule removal on full load.

### Live traffic during daemon commits (L4 PASS, Experimental)

```sh
sudo env VPP_TEST_RELOAD=1 VPP_TEST_COMMIT=1 VPP_TEST_WORKERS=2 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

`0fc36aa` plus working changes, amd64, VPP `26.10.0-58~g939f95e2d`, plugin `48299d83`. The test process runs `Engine.Execute`, `VPPDataPlane.Apply` and private VPP `load` / `update`. Host management, routing commands and ancillary synchronization are mocked. Configuration uses private tmpfs. Timings exclude CLI client transport and persistent disk writes.

After loading 512 rules and two SNAT entries, the test changes an unrelated rule 20 times while sending established IPv4 UDP at a target of 1,000 packets/s. After every commit it checks one probe against the changed rule and verifies its hit count. Cells show medians of three trials per configuration (ms). Commit time is the per-trial mean from calling `commit` after candidate editing until return. UDP p99 spans the entire trial including policy checks.

| Debian / workers | Commit | UDP p99 |
|---|---:|---:|
|12 / 0|18.556|11.329|
|12 / 1|19.226|10.600|
|12 / 2|20.885|11.428|
|12 / 4|28.419|10.218|
|13 / 0|18.465|9.986|
|13 / 1|20.422|10.678|
|13 / 2|25.111|11.812|

Across 420 updates, delivery was 26,539/26,539 established packets, 210/210 allowed probes and 0/210 denied probes. Every trial retained one original rule hit and one NAT attempt. A second process rendered the saved configuration and matched the final applied file. Post-measurement port conflict and reuse checks used direct `update`. Equivalent v0.48.10 comparison and Debian 13 with four workers: NOT_RUN.

### Reload scanning occupied sessions only (L4 PASS)

```sh
sudo env VPP_TEST_RELOAD=1 VPP_TEST_RELOAD_NAT=1 VPP_TEST_RELOAD_IMPORT=1 VPP_TEST_WORKERS=2 bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

`0fc36aa` plus working changes, amd64, VPP `26.10.0-58~g939f95e2d`. Plugin `6906eaff` → `48299d832cac4a4e93c5b656c6c579acc915673d2a5c7dbb77f5b472c37c8541`. Each shard lock protects the free list and occupancy bitmap together. Full imports reset both. Reload keeps the global and zone counts maintained on creation, zone changes and removal. It still locks all shards.

Each run imported 8,192 sessions, changed one rule and verified the 4,096 survivors by source port. After resetting the table, the 512-rule, 20-update workload below ran with one IPv4 UDP SNAT flow. Cells are medians of three runs in ms. Update time is the per-run mean from `vppctl` launch to reply; p99 measures send to receive.

| Debian / workers | Update before → after | UDP p99 before → after |
|---|---:|---:|
|12 / 0|6.375 → 4.886|14.249 → 13.775|
|12 / 1|6.360 → 5.266|11.651 → 10.359|
|12 / 2|6.675 → 5.093|13.109 → 10.406|
|12 / 4|6.269 → 5.138|11.160 → 11.345|
|13 / 0|5.838 → 4.126|9.441 → 9.226|
|13 / 1|5.407 → 4.221|10.535 → 9.600|
|13 / 2|5.262 → 4.431|11.961 → 11.654|

Measured delivery: 6,765/6,765 before, 6,243/6,243 after. All 42 runs retained one rule hit and one NAT attempt. After measurement, a competing claim failed and the owner still delivered. Changing its rule removed only that session, allowing a different flow to reuse the port while an unrelated session survived. CLI and Binary API both reported two sessions and one intentional NAT failure.

### UDP during configuration updates (L4, Experimental)

```sh
sudo env VPP_TEST_RELOAD=1 VPP_TEST_WORKERS=2 bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

`0fc36aa` plus working changes, VPP `26.10.0-58~g939f95e2d`, amd64. The main thread builds inactive rule, index, NAT, PBR and CGNAT arrays and computes counter remapping once. It switches references under the configuration and shard locks, retaining the old arrays for session validation until the next update. Session scans and IPS cleanup still stop all shards.

Twenty alternating `arca-fw update` calls reordered 512 rules and two NAT entries, with 10 ms after each call. Target rate: 1,000 IPv4 UDP packets/s. One run per condition. Send-to-receive p99 in ms without NAT; column labels include plugin SHA-256 prefixes.

| Debian / workers | v0.48.10 `889620b0` | Before `4464a957` | After `6906eaff` |
|---|---:|---:|---:|
|12 / 0|47.53|40.48|13.17|
|12 / 1|47.11|37.56|12.05|
|12 / 2|44.25|37.75|12.48|
|12 / 4|45.87|40.96|12.66|
|13 / 0|45.25|38.36|7.91|
|13 / 1|45.54|37.57|11.06|
|13 / 2|47.03|39.97|11.69|

Baseline `7153855` required a declaration for the missing L2 header, `tos` for `type_of_service` and a CMake output path on VPP 26.10. Use `VPP_TEST_LEGACY=1` there because it has no API. Baseline SNAT timed out at warmup. Before and after builds also ran with `VPP_TEST_RELOAD_NAT=1`, preserving one rule hit and one NAT attempt, rejecting a competing port claim and delivering the original flow. All 35 measured runs combined: 24,055 sent and received, zero loss. CLI and Binary API matched in all 28 non-legacy runs. Full daemon commits, IPv6 and sustained load are outside this test.

### Atomic flow block replacement (API 2.4.0, L3 PASS)

`arca_fw_replace_flows` accepts up to 1,024 five-tuples. Go deduplicates and sorts by the 38-byte wire representation. VPP validates a private copy before publishing the array and count under the `block_lock` write lock. An empty array clears the table. Go checks `retval` and `applied`. Connection failures and lost replies do not trigger CLI replay. A connected older plugin missing this RPC uses the non-atomic clear-and-add CLI sequence.

`0fc36aa` plus working changes, VPP `26.10.0-58~g939f95e2d`, plugin SHA-256 `4464a957e56c49e017d5624523f5d2f543e84b8e1622bacc725ff0cba4ebde29`. Run `TestVPPBlocksLive` in the lab below with `VPP_TEST_WRITES=1 VPP_TEST_RESTART=1`. After installing 1,024 entries and rejecting 1,025 in Go, the CLI still returned 1,024. Inserting the same 100 entries into an empty table took 78.605 ms via CLI and 0.292 ms via connected API on Debian 12 (4 workers), and 90.042 ms and 0.147 ms on Debian 13 (2 workers). Single samples only. See [Suricata](suricata.md) for traffic tests.

### Routed UDP and TCP through VPP (L4)

Build the plugin and `af.test` as below. On a Debian test VM with `iproute2`, `ethtool`, Python 3 and the AF_PACKET plugin from `vpp-plugin-core`, run the following. GCC is unnecessary on the test target.

```sh
go test -c -o daemon.test ./internal/daemon
sudo env VPP_TEST_DAEMON=./daemon.test VPP_TEST_WORKERS=2 VPP_TEST_WRITES=1 VPP_TEST_RESTART=1 \
  bash scripts/vpp-api-traffic.sh build/vpp_plugins/arca_fw_plugin.so ./af.test
```

The script creates private network, PID and mount namespaces, starts a separate VPP and routes traffic between two veth peers. Exiting tears down the lab. `ETHTOOL` and `VPP_PLUGIN_DIR` override discovery. The test uses generated bindings for writes, checks ingress QoS after each packet and compares the final snapshots with CLI. Only run trusted artifacts as root.

Each family sends eight single UDP datagrams. Permit, unblock, lease renewal and standalone mode must deliver exactly once; source blocking, zero lease, natural expiry and default deny must deliver none. The 250 ms observation window checks duplicates. The API drop field counts policy, limit and NAT drops, excluding fencing and source blocks. The datapath packet field counts processing stages, so use ingress QoS for the input count.

**L4 PASS** (`0fc36aa` plus working changes, amd64, VPP `26.10.0-58~g939f95e2d`). Both systems loaded the same API 2.3.0 plugin built on Debian 13.8 (SHA-256 `6e55541a41a801d8d9c3491290360e1b7f339de66bf7edf796748e234829e5d3`).

| OS | vCPUs | UDP workers passed | Repeated writes passed | Read recovery passed |
|---|---:|---|---|---|
| Debian 12.15 | 6 | 0/1/2/4 | 0/1/2/4 | 0/1/2/4 |
| Debian 13.8 | 4 | 0/1/2 | 0/1/2 | 0/1/2 |

Each configuration matched expectations: 16 sent, 8 delivered, 8 suppressed, no duplicates. QoS recorded 16 packets and 736 bytes; default deny counted 2. API and CLI agreed on IPv4 (4 packets, 158 bytes) and IPv6 (4 packets, 238 bytes).

`VPP_TEST_WRITES=1` performs 100 lease renewals, 100 four-host replacements and [HA delta checks](ha.md). `VPP_TEST_RESTART=1` keeps the same reader alive across a clean restart of the private VPP. Expected and observed: one reconnect after the stale connection broke, sessions 2 → 0, QoS classes 1 → 0. Forwarding recovery after restart was not tested.

`TestVPPSessionDeltaLive` observed 0/1/0 deliveries to UDP port 41001 before sync, after sync and after deletion for each IP family (L4). Per configuration totals: 22 sent, 10 delivered, 12 suppressed, zero duplicates, QoS 22 packets/994 bytes, 6 default denies. L3 passed for 129 batched additions and deletions, preservation of two unrelated sessions, repeat deletion, VRF/PBR, a NAT conflict reporting 1/2 applied and reuse after release. With two existing sessions and no concurrent traffic, 100 upsert/delete pairs took 136.37–167.32 ms via CLI and 3.10–3.59 ms via connected API on Debian 12, versus 153.29–179.78 ms and 3.03–6.18 ms on Debian 13 (one trial per configuration).

The totals above cover UDP. With `VPP_TEST_WRITES=1`, `scripts/vpp-api-tcp.py` also checks TCP port 41002 (L4 PASS: Debian 12.15 with 4 workers, 13.8 with 2). For both IP families, captures at both ends showed one SYN sent per attempt and 0/1/0 received before sync, after sync and after `DEL`. Only the synced connection exchanged data in both directions. Four denied SYNs added four drops. Linux `TCP_REPAIR` closes sockets silently to preserve the session until explicit deletion.

The same command also checks client and server resets on fresh synced connections. On Debian 13 the original prerouting cleanup removed the session before output authorization: 4 RSTs sent, 0 delivered, 4 extra drops. After moving cleanup to postrouting (plugin SHA-256 `011997e8f40d539836451c7f09c75453229c3c70c16812d0e973e69df67cc585`), both TCP configurations passed: 4 sent, 4 delivered exactly once, 4 peer `ECONNRESET` results, zero extra drops, sessions 3 → 2 each time.

That build retransmitted the second FIN and failed to establish translated TCP on Debian 13. The next build tracks acknowledgments of both FIN sequence numbers before releasing the session and applies RFC 1624 checksum updates to rewritten TCP/UDP tuples. With both FINs seen, the idle timeout is capped at 30 seconds. HA snapshots do not carry FIN progress.

**L4 PASS** using the command above on both TCP configurations (plugin SHA-256 `7d8d0774ebd4ee2a866650bcff0829346730aeb2d46761c33a888784db0c397b`). Per VM: six graceful closes (IPv4, IPv6 and IPv4 SNAT, either initiator), data after half-close, 12 FINs delivered once, six final ACKs observed at both ends, six resets delivered once, zero additional drops. Each close returned the session count from three to two. A UDP request and reply crossed IPv4 SNAT once each. Tests inject translated sessions via HA; NAT rule selection, DNAT, packet loss and failover during teardown: NOT_RUN.

`TestVPPNATRulesLive` separately tests [configured IPv4 rules](nat.md) with both `VPP_TEST_DAEMON` and `VPP_TEST_WRITES=1`, on the same build and TCP configurations. Four fresh flows per VM (DNAT/SNAT × TCP/UDP) matched one policy and one NAT rule each, with zero extra drops or NAT failures (L4 PASS). The test checks UDP tuples through GoVPP before deleting them and verifies TCP teardown from server FIN through final ACK. Both VMs retained two unrelated sessions.

Unlisted combinations: NOT_RUN. The Debian 13 VM lacks a fifth core for four workers plus the main thread. Worker distribution, HA pair failover and IPS reinjection are outside this test.

With `VPP_TEST_DAEMON`, the daemon command engine configures zones, UDP policy and QoS, runs `commit check` and `commit`, saves configuration and renders VPP input. The test mocks host configuration and the script loads the rendered file into the private VPP. A second process reloads saved configuration and runs `show class-of-service` and `show security qos`. Both returned `gold packets=16 bytes=736 drops=0` before the delta test in every configuration without CLI read fallback (L4 PASS). This excludes an external CLI connection to a running daemon.

### Untagged transparent bridge (L4)

Add `VPP_TEST_BRIDGE=1` to the `sudo env` command above. This requires `VPP_TEST_DAEMON` and `tc` with flower support. The daemon engine commits bridge domain 100. A second process reloads the saved configuration and calls `reconcileBridgeDomains` on the private VPP. The peers use static neighbors and direct host routes. A peer egress filter excludes unsolicited IPv6 reports to `ff02::16` from the unicast test. Routed NAT, HA delta and QoS command checks run separately.

**PASS** on Debian 12.15 (0/1/2/4 workers) and 13.8 (0/1/2), same `7d8d0774` plugin above. Per run across both IP families: 16 UDP sends, 8 delivered once, 8 suppressed, including source blocks, fencing, lease expiry and default deny. Six initial TCP SYNs: four delivered once with data and FIN or RST, two denied. CLI and API agreed: four default drops, two UDP sessions (IPv4 4 packets/200 bytes, IPv6 4/280), zero QoS packets. VLANs, neighbor discovery and IPS: NOT_RUN.

### 802.1Q bridge isolation (L4)

Add `VPP_TEST_VLAN=1` to the routed `sudo env` command above. It selects bridge mode and requires Linux 802.1Q support plus `scripts/vpp-api-vlan.py` and `scripts/vpp-api-tcp.py`. The engine commits four subinterfaces. The test reloads the saved configuration, calls production `reconcileInterfaces` against private VPP and checks both member lists. Linux peers share two trunks, use static neighbors and distinct subnets. VLAN 100 permits UDP and TCP on 41000 and VLAN 200 on 41001. Both ports are tried on each VLAN over IPv4 and IPv6. Packet sockets monitor all four VLAN interfaces, including positive checks on the expected path.

For each VLAN and address family, the TCP test sends one denied SYN and establishes four allowed connections. Each side initiates one graceful close and one reset. The helper verifies a single SYN per attempt, bidirectional data, the final ACK or peer reset, and the absence of matching segments on the opposite VLAN. The test compares captured frame counts against VPP packet deltas and checks that the session count returns to its previous value after each close.

**L4 PASS** (`0fc36aa` plus working changes, same `7d8d0774` plugin and seven worker configurations as the untagged lab). Per run: eight UDP requests, four delivered with one reply each and four denied; 20 initial TCP SYNs, 16 delivered once and four denied. Eight graceful closes and eight resets completed. No matching frames appeared on the other VLAN. CLI and API agreed on 172 packets, eight drops and four remaining UDP sessions. Overlapping subnets, multicast and IPS: NOT_RUN.

### Earlier socket-only checks (L3)

The NOT_RUN entries below describe those individual runs.

API 2.2.0 adds `arca_fw_replace_blocks` for the combined Suricata and threat feed source list. Go normalizes and deduplicates IPv4/IPv6 prefixes. VPP validates all entries before replacing the list under the writer lock. The limit is 4,096 entries; an empty array clears the list. Pre-send connection or compatibility failures select the legacy CLI clear/add sequence, which can leave partial state on failure. Five-tuple flow blocks still use CLI.

On the VM below, `ARCA_TEST_ISOLATED_BLOCKS_DIR=$DIR ./af.test -test.run TestVPPBlocksLive -test.v` requires an empty disposable instance and clears the list on exit. L3 PASS: `show blocks` matched all 3 deduplicated entries, the same 3 after rejecting `/129`, all 4,096 entries at capacity and 0 after clearing. With 1,000 sessions, zero workers and no traffic, 100 four-host replacements took 370.346385 ms via CLI and 3.279054 ms via connected API (one run each). Final lists matched. Debian 12 and blocking/unblocking live packets: NOT_RUN.

API 2.1.0 adds `arca_fw_set_lease`. Restrict socket access to trusted operators: it can change HA fencing. `SetLease` uses a separate connection and checks the return code, active flag and remaining seconds. Negative input maps to `-1` (off), zero expires the lease, positive seconds renew it. CLI fallback is allowed before sending only. A lost reply returns an error without replaying the relative deadline. The engine mutex and shard locks still serialize updates.

L3 PASS on the VM below: `ARCA_TEST_ISOLATED_LEASE_DIR=$DIR ./af.test -test.run TestVPPLeaseLive -test.v` **changes fencing and leaves it disabled**. Use only a disposable instance. Replies matched `-1, 0, 300, 5, -1`. With 1,000 imported sessions, zero workers and no traffic, 100 consecutive five-second renewals succeeded per path: CLI 80.039233 ms, connected API 2.748475 ms (one run, total wall time). Debian 12, actual packet fencing and HA failover: NOT_RUN.

`0fc36aa` plus working changes, Debian 13.8 amd64 VM, VPP `26.10.0-58~g939f95e2d`, GoVPP v0.13.0. Build with `cmake -S vpp-plugin -B build && cmake --build build --target arca_fw_plugin` (requires Python ply). Regenerate bindings using `binapi-generator --gen= --input=build --no-source-path-info --no-version-info -o internal/binapi arca_fw`.

Load `build/vpp_plugins` in an isolated VPP with `api.sock` and `cli.sock` in `$DIR`. Run `go test -c -o af.test ./internal/dataplane`, then `ARCA_TEST_VPP_DIR=$DIR ARCA_TEST_VPP_RESTART=1 ./af.test -test.run TestVPPSocketLive -test.v`. At the prompt restart only that VPP with empty state and enter `ready`.

API 2.0.0 adds session family, packets and bytes, session limit, limit drops and NAT failures. Rebuild external bindings. `VPPDataPlane.ConntrackStats`, `Sessions` and `QoSCounters` prefer `/run/vpp/api.sock` and fall back to CLI on missing or incompatible APIs or failed reads. Linux management sessions still use conntrack.

L3 PASS: the production methods ran without VPP CLI fallback. Expected and observed CLI matches: 2 imported sessions (IPv4 TCP and IPv6 UDP `::1` to `::2`), then 1,000 UDP sessions and one `gold` class, then 0 sessions/classes after restart with exactly one reconnect. Workers 0, shards 64, limit 100000, packets/drops/NAT failures 0. Comparison includes session traffic counters and excludes expiry. `go test -race ./internal/dataplane` passed. Debian 12, nonzero traffic counters and live traffic: NOT_RUN for this change.

## Preparing v0.49.0 (Experimental)

The older records below are historical. For working changes from `8622620`, VPP 26.10-release `vppapigen` generated C and JSON. Zig CC 0.14.1 cross-compiled the plugin on macOS for Linux amd64. `ARCA_VPP_API_JSON=build/arca_fw.api.json GOOS=linux GOARCH=amd64 bash scripts/build-vpp-probe.sh` generated GoVPP v0.13.0 bindings and the probe.

`bash scripts/vpp-api-smoke.sh` ran in a disposable Debian 12 container (L3). The live socket and CLI agreed on statistics (0 workers, 64 shards, 0 packets), one QoS class and UDP session counts, addresses, ports, translations and rules. Expected and observed counts were 0, 1, 64, 65 and 1,000. The internal batch size is 64. The test changes configuration and sessions; run only with a dedicated VPP instance.

Sessions were imported. Forwarding, restart recovery and consistency under load: `NOT_RUN`. Compare idle snapshots only. The API cannot distinguish IPv6 addresses with 12 leading zero bytes from IPv4.

v0.48.16 adds a read-only VPP binary API abstraction so statistics and sessions
can be retrieved through a GoVPP-backed reader and compared with the VPP CLI
snapshots used by arca-firewall.

## Adapter and monitor

- `dataplane.VPPBinaryReader` defines read-only `Stats(ctx)` and
  `Sessions(ctx)` operations plus `Close()`. A GoVPP-backed implementation can
  be injected without changing the data plane or configuration engine.
- `dataplane.VPPBinaryMonitor` owns a reader created by
  `VPPBinaryFactory`, serializes bulk reads, counts read errors and reconnects
  once (closing the old reader and creating a new one) when a read fails, which
  models VPP restart/socket replacement.
- `CompareVPPBinaryWithCLI` compares binary stats (`Workers`, `Shards`,
  `Packets`, `Drops`, `Sessions`) and normalized session lists against CLI
  results. Session comparison checks content, not just counts.
- `CLIStatsFromVPPOutput` derives comparable stats/sessions from
  `arca-fw show datapath`, `show rules` and `show sessions` output.

## VPP API definition, handlers and GoVPP-compatible reader (v0.48.18)

- Added `vpp-plugin/arca_fw.api` defining read-only `arca_fw_stats`/
  `arca_fw_stats_reply`, `arca_fw_sessions_dump`/`arca_fw_sessions_details`
  (with `arca_fw_session`) and `arca_fw_qos_dump`/`arca_fw_qos_details`.
- Added `vpp-plugin/arca_fw_api_handlers.c` with the read-only stats reply
  handler skeleton for generated-API lab builds (`ARCA_FW_HAVE_GENERATED_API`);
  handlers snapshot counters/sessions without mutating forwarding state.
- Added `dataplane.VPPBinaryRPC` and `VPPRPCReader`, a GoVPP-compatible
  read-only reader that calls `arca_fw_stats` and `arca_fw_sessions_dump` over an
  injected RPC transport and converts sessions to the common `Session` model.
  Tests verify API definitions, handler source presence, RPC call names and
  stats/session conversion.
- Live VPP 26.10 GoVPP integration (generated bindings, VPP API socket and
  bulk-read forwarding impact) requires the Debian/VPP lab host; the local host
  has neither GoVPP nor a running VPP, so `scripts/vpp-binary-api-validation.sh`
  reports `SKIP` there.

## Live API build integration and QoS comparison (v0.48.22)

- `vpp-plugin/CMakeLists.txt` passes `arca_fw.api` via `API_FILES`, compiles
  `arca_fw_api_handlers.c` and defines `ARCA_FW_HAVE_GENERATED_API` for VPP
  generated API headers.
- `arca_fw_api_handlers.c` registers/uses the read-only stats, session dump and
  QoS dump handlers (`VL_API_ARCA_FW_STATS_REPLY`,
  `VL_API_ARCA_FW_SESSIONS_DETAILS`, `VL_API_ARCA_FW_QOS_DETAILS`) in generated
  API builds.
- GoVPP-compatible reader adds `VPPBinaryQoSReader.QoS` (`arca_fw_qos_dump`) and
  `ParseVPPShowQoS` CLI parsing for QoS snapshot comparison; tests verify CMake
  integration, handler markers, RPC call names and binary/CLI QoS equivalence.
- Live VPP 26.10 GoVPP binding generation, API socket comparison and VPP restart
  reconnection (L3 evidence) require the Debian/VPP lab host; local validation
  covers generated-file/handler markers, fake RPC monitor reconnect tests and
  reports `SKIP` for live VPP checks.

## Live handler registration and GoVPP validation (v0.48.25)

- `vpp-plugin/arca_fw_api_handlers.c` now follows the VPP 26.10 plugin API
  pattern: it includes the generated `arca_fw.api_enum.h`/`arca_fw.api_types.h`
  and generated `arca_fw.api.c` message table, allocates the plugin message ID
  block with `setup_message_id_table()`, and registers read-only handlers
  `vl_api_arca_fw_stats_t_handler`, `vl_api_arca_fw_sessions_dump_t_handler`
  and `vl_api_arca_fw_qos_dump_t_handler` using `VL_API_... + arca_fw_base_msg_id`.
- Replies are sent to the requesting registration with `vl_api_send_msg_end`
  after snapshotting stats, shard sessions and QoS counters under their owning
  locks; no forwarding state is modified.
- `VPPBinaryMonitor.QoS` adds QoS snapshot retrieval with reconnect/retry, and
  `CompareVPPBinaryQoSWithCLI` checks content (not only class counts) against
  `arca-fw show qos` output.
- `scripts/vpp-binary-api-validation.sh` checks the loaded `arca_fw` plugin,
  registered API messages (`show api message-table`) and GoVPP module before
  running the binary/CLI comparison tests; it reports `SKIP` when VPP/GoVPP are
  absent.
- **Support status: Experimental.** Live VPP 26.10 L3 validation (loading the
  generated plugin, connecting with generated GoVPP bindings over the live API
  socket, comparing known-traffic stats/sessions/QoS with CLI and reconnecting
  after VPP restart) is **NOT_RUN** on the local host (no VPP headers, vppctl,
  GoVPP module or lab). Local evidence is L0 source hooks and L1/L2 Go tests.
  Do not treat this feature as live-verified until the lab script passes.

## CI binding generation and live API smoke (v0.49.0)

- `.github/workflows/validation.yml` and `release.yml` run on Debian 12/13
  containers, generate `arca_fw.api` headers/JSON with `vppapigen`, compile the
  plugin, generate GoVPP bindings for the probe and run `scripts/vpp-api-smoke.sh`
  (plugin load, API registration, live stats/session/QoS comparison with CLI).
- Local hosts without VPP/GoVPP still report the live checks as `SKIP`; CI
  execution results must be recorded from the actual workflow run.

## Verification and limitations

- Tests verify binary/CLI equivalence (including mismatch detection when counts
  match but session content differs), concurrent bulk reads alongside a
  simulated forwarding loop, and reconnection after a simulated VPP restart
  (old reader closed, new reader created, reconnect/error counters updated).
- `scripts/vpp-binary-api-validation.sh` checks for the GoVPP module and a VPP
  API socket; it prints `SKIP` on hosts without GoVPP/VPP. The GoVPP module is
  not vendored in this repository, so the actual GoVPP adapter must be supplied
  by the lab/integration build; the local v0.48.16 validation host has neither
  GoVPP nor a running VPP.
