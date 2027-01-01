# Modular VPP plugin (v0.48.21)

English | [日本語](vpp-modules.ja.md)

v0.48.21 incrementally separates the VPP plugin responsibilities into documented
modules while preserving the single compiled translation unit and behavior:

| Module | Header | Responsibility | Lock ownership | Buffer ownership |
| --- | --- | --- | --- | --- |
| Sessions | `vpp-plugin/arca_fw_sessions.h` | packet session lookup/creation, shard sessions and cleanup cursor | per-shard lock; striped `hash_locks`; all shards in fixed order on reload | per-shard session arrays |
| NAT | `vpp-plugin/arca_fw_nat.h` | SNAT/DNAT/static/CGNAT rewrite and port ownership | striped `nat_port_locks` by translated IP/protocol/VRF; atomic `nat_port_hint` | none (in-place packet rewrite) |
| QoS | `vpp-plugin/arca_fw_qos.h` | classification, DSCP marking, per-class policing/rate limiting | lock-free classification; per-class `qos_class_locks` for shared token buckets/counters | none (in-place DSCP rewrite) |
| IPS | `vpp-plugin/arca_fw_ips.h` | inline verdict cache/queue, verdict workers, bounded first-packet buffer | `verdict_mu` for verdict hash buckets/cache/pending; no shard lock during external I/O | bounded first-packet buffer (64 packets / 256 KiB), bounded verdict queue/cache; cleared on reload with `verdict_gen` |
| Statistics | `vpp-plugin/arca_fw_stats.h` | per-shard/global counters, `show rules`/`show qos`/`show datapath` snapshots | per-shard snapshots, per-class QoS locks, atomic datapath counters | none |
| API | `vpp-plugin/arca_fw_api.h`, `arca_fw.api` | read-only binary API messages/handlers and GoVPP-compatible reader | snapshot rules as CLI; GoVPP monitor serializes bulk reads | API reply messages only |

`vpp-plugin/arca_fw_modules.h` includes the module ownership headers and is
included by `arca_fw.c`. The split is incremental (headers/documentation and
shared ownership map first); the compiled plugin remains a single translation
unit for ABI compatibility.

## Lock and buffer ownership rules

- Forwarding workers never hold a shard lock while performing external IPS
  verdict socket I/O; verdict workers own socket I/O and communicate through
  the bounded queue/cache and first-packet buffer.
- Session index lookups use striped hash locks; NAT port ownership uses striped
  locks keyed by IP/protocol/VRF; QoS rate control uses per-class locks while
  classification reads immutable configuration.
- Configuration reload acquires all shard locks in fixed order, then updates
  module state and clears IPS buffers/cache with a new verdict generation.
- Monitoring/API reads only take snapshots and never mutate forwarding state.

## Verification and before/after comparison

- `internal/dataplane/vpp_modules_test.go` verifies the module headers include
  owner/lock/buffer documentation, `arca_fw.c` includes the module map and this
  document records the ownership matrix.
- Decision/translation equivalence before and after the split is regression
  tested by `TestPolicyFirstMatchAndNATTranslationEquivalence` (first-match and
  NAT translation), `TestRenderVPPConfigQoSAndPluginHooks` and the plugin
  source-hook suites.
- Forwarding performance before/after the split is compared on the
  Debian/VPP lab hosts with `scripts/vpp-performance-baseline.sh` under the
  0/1/2/4-worker conditions; the local host has no VPP, so the live comparison
  is reported as `SKIP`/not run rather than claimed.
