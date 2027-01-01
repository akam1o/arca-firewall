# Read-only VPP Binary API (v0.48.16, updated v0.48.18, v0.48.22 and v0.48.25)

English | [日本語](vpp-binary-api.ja.md)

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
