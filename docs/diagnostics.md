# Data-plane diagnostics (v0.48.24)

English | [日本語](diagnostics.ja.md)

v0.48.24 adds flow drop statistics, bounded flow traceoptions and per-worker
packet counters for verifying drop reasons, matched policies, NAT translations
and worker counts against known traffic.

## Commands

```
set security flow traceoptions file <path> [match <regex>] [records <n>] [duration <seconds>] [max-size <bytes>]
delete security flow traceoptions
show security flow drop-statistics
show security flow traceoptions
```

- `security flow traceoptions` configures bounded flow tracing: file path,
  optional regex match filter, record count (default 100, max 10000), duration
  seconds (default 60, max 86400) and max output bytes (default 65536, min
  1024, max 10485760). Session start/close events (and `RecordFlowTrace` API
  lines) are recorded only while within duration, matching scope, record count
  and byte limit; writes are mode 0600. `show security flow traceoptions` prints
  options, captured count/bytes/truncated flag and records.
- `show security flow drop-statistics` reports default drops, session-limit
  drops, NAT translation failures, zone drop counters, Suricata inline drops /
  verdict failures/timeouts, and plugin worker/shard/packet/lock/inline counters
  including per-worker packet counts when the VPP plugin exposes `show datapath`.
- Per-worker packet counters: the VPP plugin records packet observations per
  VPP worker index (`WORKER <i> packets=<n>` in `show datapath`), parsed by
  `ParseVPPShowDatapath`/`DatapathStats` and exported as
  `arca_firewall_vpp_worker_packets_total{worker="i"}`.

## v0.48.25 live-status reference

- The v0.48.25 Binary API and IPS live validation status is recorded in
  [vpp-binary-api.md](vpp-binary-api.md) and [suricata.md](suricata.md); both
  remain Experimental with L3/L4 `NOT_RUN` locally.

## Verification and limitations

- Tests cover trace scope regex filtering, record-count truncation, max-byte
  handling, duration expiry, trace file output, drop-statistics output including
  zone/default/NAT/worker counters, and per-worker parser/metrics.
- Live L4 verification of drop reasons, matched policies, NAT translations and
  worker counts against known traffic requires the Debian/VPP lab hosts;
  host-independent validation uses fake data-plane counters and parser/source
  hook tests.
