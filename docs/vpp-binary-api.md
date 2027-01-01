# Read-only VPP Binary API (v0.48.16, updated v0.48.18 and v0.48.22)

English | [日本語](vpp-binary-api.ja.md)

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
