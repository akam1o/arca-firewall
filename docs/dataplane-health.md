# Dataplane consistency and resource alarms (v0.49.8)

English | [日本語](dataplane-health.ja.md)

Run these operational commands with read access. They leave the candidate and configuration lock untouched.

```text
> show security dataplane consistency
Configuration generation: 1 (in-sync)
Session index: ok errors=0
NAT port ownership: ok errors=0
IPS queue: ok errors=0
HA sync: disabled
Sessions: 2/100000
NAT claims: 0 peak=0/65536
IPS peak: buffers=0/64 queue=0/64

> show system alarms
No active resource alarms
```

- The generation counts successful VPP loads and updates, including identical reapplications. It resets at process restart. `drift` means the active SHA-256 differs from the daemon's expected rendering; `unloaded` means no successful load. Investigate with `show system configuration-drift`.
- The session check compares occupancy, counts and slot generations for original and translated keys in both directions. NAT compares reservations and owners by IP, protocol, VRF and port. `errors` counts failed invariants. IPS checks held slot ownership, byte accounting and verdict queue assignment. Inspection leaves sessions and indexes unchanged.
- HA `current` means the active node received a successful sync response or the standby processed a sync within the standby timeout. This does not prove identical session contents. `never`, `stale`, `full-sync-pending` and `no-peer` indicate no successful exchange, timeout, pending full replication and an unconfigured active peer respectively.

Unlike chassis-wide SRX alarms, `show system alarms` evaluates current dataplane usage on demand. `WARNING` starts at 80%, `CRITICAL` at 95%. Entries disappear below 80%. There is no history or notification service. An unavailable snapshot returns an error.

```text
WARNING sessions 16/20 (80%)
CRITICAL ips-queue 64/64 (100%)
```

Sessions use the configured limit. NAT checks port ranges per address, protocol and VRF, including CGNAT blocks. With no claims it shows the full port space (`0/65536`). IPS counts held and dispatch slots per forwarding worker and queue slots per verdict worker. `peak` identifies the busiest current allocation domain. IPS slots cover only the inspection path, not the entire VPP memory pool.

Both commands scan the tables under the VPP worker barrier. Forwarding pauses during inspection. Use for troubleshooting and avoid frequent polling.

## Candidate verification

The [validation procedure](release-validation.md) checks successful and rejected configuration updates, conflicting index entries and session/NAT transitions from 16/20 to 19/20 to zero (L3). Live UDP drives IPS through 52/64, 64/64 and zero with no stale delivery after reload. HA checks both peers during a traffic handoff (L4). Refer to `lab-evidence.json` for the matching commit and package results. Full-scale pause duration, physical NICs and sustained load remain unmeasured.
