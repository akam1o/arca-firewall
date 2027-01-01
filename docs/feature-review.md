# Implementation and validation review (v0.48.26)

English | [日本語](feature-review.ja.md)

v0.48.26 pauses new features and traces every feature from configuration input
through validation/apply to observed behavior. It records integration gaps,
required evidence levels, actual results, remaining work and support status for
the v0.49.1 feature matrix.

Evidence levels: L0 source inspection, L1 unit tests, L2 models/mocks, L3 live
process integration, L4 live VPP traffic, L5 physical NIC, L6 sustained load.

## Review method and scope

- Searched Go/C sources for `TODO`, `FIXME`, empty/stub handlers and panic
  placeholders; none were found, but generated-API code and lab-only scripts are
  excluded from local compilation/execution and are tracked below.
- Traced configuration input (`internal/config`, `internal/schema`), validation
  and apply (`internal/daemon`, `internal/dataplane`), VPP plugin apply/snapshot
  (`vpp-plugin/arca_fw.c`, `arca_fw_api_handlers.c`) and observation
  (`show security ...`, metrics, events, binary API).
- Checked tests for model/mock/source-hook dependence; these are valid L0/L1/L2
  evidence but are not counted as L3/L4 forwarding evidence.
- Ran `make release-validation` on the local host; optional lab scripts reported
  `SKIP` because vppctl/VPP 26.10/GoVPP/Suricata/root are unavailable.

## Feature trace and support matrix

| Feature | Configuration -> validation/apply -> observation | Actual evidence (v0.48.26 host) | Required / missing evidence | Remaining work | Support status |
| --- | --- | --- | --- | --- | --- |
| Policies, zones, screens, address books | `set security ...` -> schema/config validation -> daemon apply/VPP CLI -> `show security policies/zones/address-book`, events | L0/L1/L2 (Go tests, fake data plane) | L4 known-traffic allow/deny per routed/bridged path on candidate package | Rerun v0.48.25 candidate on Debian/VPP lab | Live revalidation pending |
| NAT (SNAT/DNAT/static/CGNAT), NAT port ownership | NAT rules -> config validation -> VPP config/apply -> `show security nat ...`, session translation fields | L0/L1/L2 | L4 translation/port-exhaustion and multi-worker uniqueness | Rerun on candidate package with opposite-direction worker test | Live revalidation pending |
| Sessions and timeouts | `set security flow ...` -> validation -> VPP plugin -> `show security flow session`, events | L0/L1/L2 | L4 session create/expire/timeout behavior | Rerun on candidate package | Live revalidation pending |
| IPS inline verdicts and first-packet buffering | `inspection drop|pass`, `set ... inline ...` -> daemon/VPP config -> `show security flow drop-statistics`, `arca-fw show inline/datapath` | L0 source hooks, L1/L2 Go pipeline/model tests; **L3/L4 NOT_RUN** | L4 routed/bridged IPv4/IPv6 UDP datagram and initial TCP SYN allow-once/deny-none without retransmission; saturation/timeout/reload reclamation | Implement actual VPP reinjection of retained slots on the original worker; run `scripts/vpp-ips-live-validation.sh` on lab | **Experimental** (live L4 NOT_RUN) |
| QoS classification, policing, shaping/bypass | `set class-of-service ...` -> validation -> VPP config -> `show qos`, `show security qos ...` | L0/L1/L2; live script `SKIP` | L4 per-class packets/bytes/drops and queue shaping limits | Rerun `scripts/qos-live-validation.sh` on candidate package | Live revalidation pending |
| DHCP server/relay/persistence (IPv4/IPv6) | `set system services dhcp ...` -> validation -> daemon/DHCP -> leases/events/metrics | L0/L1/L2 (E2E/persistence Go tests); live script `SKIP` | L3/L4 DHCPv4/DHCPv6 lease and persistence on Debian/VPP | Run `scripts/dhcp-ipv6-live-validation.sh` on lab | Live revalidation pending |
| Suricata IPS evaluator and live adapter | `set security ... suricata ...` -> validation -> evaluator/socket -> alerts/events/metrics | L0/L1/L2; live script `SKIP` (suricata not installed) | L4 Suricata EVE alert/replay and verdict timing | Run `scripts/suricata-live-validation.sh` with lab Suricata | Live revalidation pending |
| VPP Binary API (stats/sessions/QoS) | `arca_fw.api` -> generated API handlers/snapshots -> GoVPP-compatible reader/monitor -> binary/CLI comparison | L0 handler/build source hooks, L1/L2 fake RPC/reconnect tests; **L3 NOT_RUN** | L3 VPP 26.10 plugin load, registered message table, generated GoVPP bindings over live socket, known-traffic CLI comparison, reconnect after VPP restart | Add/verify generated GoVPP adapter in lab build; stream dumps beyond fixed 64-session/32-QoS batches; run `scripts/vpp-binary-api-validation.sh` | **Experimental** (live L3 NOT_RUN) |
| Data-plane diagnostics (drop stats, traceoptions, per-worker counters) | `set security flow traceoptions ...` -> validation -> trace capture/limits; `show security flow drop-statistics/traceoptions`; plugin `WORKER` counters -> Prometheus | L0/L1/L2 (Go tests, parser/metrics tests, source hooks); **L4 NOT_RUN** | L4 drop reasons, matched policies, NAT translations and per-worker counts against known traffic | Reconcile plugin worker/drop counters with known lab traffic; run with candidate package | **Experimental** (live L4 NOT_RUN) |
| Routing, interfaces, bridge, PBR | `set interfaces/routing-options ...` -> validation -> daemon/VPP -> `show route/interfaces` | L0/L1/L2; historical lab docs | L4 routed/bridged IPv4/IPv6 and failover on candidate | Rerun v0.49.2 lab matrix | Live revalidation pending |
| VPN (IPsec, IKE, WireGuard) | `set security ipsec/wireguard ...` -> validation -> daemon/VPP -> `show security ipsec/wireguard` | L0/L1/L2; historical lab docs | L4 tunnel traffic, rekey, HA/failover on candidate | Rerun on Debian 12/13 lab | Live revalidation pending |
| HA, witness, session sync | `set system ha ...` -> validation -> daemon sync -> `show system ha` | L0/L1/L2; historical lab docs | L3/L4 failover interruption, session/NAT sync on candidate | Rerun v0.49.2 HA lab | Live revalidation pending |
| CLI/NETCONF/REST/gRPC/gNMI/Web UI | Shared config schema/parsers -> candidate/commit/locks -> each management endpoint and `show` output | L0/L1/L2 (Go tests); cross-interface lab not rerun | Cross-check shared settings, RBAC, locks, pending conflicts, backup restore | Execute v0.49.3 consistency matrix | Live revalidation pending |
| Terraform provider / Ansible | Provider/Ansible -> REST/CLI -> config/state | L1 unit tests, `py_compile` | Idempotent reapply and live endpoint tests | Run against candidate daemon in lab | Unit-verified only |
| Release validation / packaging | `make release-validation`, scripts, Debian packaging metadata, `.github/workflows/validation.yml` and `release.yml` | L0/L1 mandatory checks PASS (including license review/SBOM); optional lab checks SKIP; DEB build/install and GitHub Actions/signing not run locally | CI VPP plugin build, DEB 12/13 build/install, live release profile, CI keyless signing | Execute v0.49.0 workflows on GitHub Actions and verify signed release assets; implement release profile | CI workflows implemented, local development profile only |

## Integration gaps and review findings

- **Stubs / unregistered or unused handlers:** no TODO/FIXME/panic stubs in
  Go/C. `arca_fw_api_handlers.c` now registers generated handlers via
  `arca_fw.api.c` + `setup_message_id_table()` with plugin message-ID offsets;
  however this file is compiled only when VPP headers/generated API exist
  (`ARCA_FW_HAVE_GENERATED_API`), so local validation cannot prove registration.
- **Code excluded from builds:** generated-API handler code and GoVPP live
  transport are lab/build-gated; the GoVPP module is not in `go.mod`, so the
  repository only ships a transport-neutral `VPPBinaryRPC` reader and tests use
  fake RPC transports.
- **Settings with no runtime effect:** Go config/schema tests cover new settings
  (`security flow traceoptions`, flow drop statistics, QoS/QoS bypass, DHCP,
  Suricata options); VPP plugin application for every setting still requires
  L4 lab verification. The IPS retained slots currently store bounded packet
  payload/metadata and release/reclaim bookkeeping, but the VPP node reinjection
  of a held packet back to the original worker is not implemented in C; the Go
  model proves intended semantics only.
- **Model/mock-dependent tests:** first-packet pipeline, async verdict queue,
  binary API monitor/reconnect, drop statistics and trace limits use Go
  models/fakes/source hooks. These are labeled L0/L1/L2, not live forwarding
  evidence.
- **API/documentation discrepancies:** `arca_fw_sessions_dump`/`qos_dump`
  handlers emit at most 64 sessions/32 QoS classes per request; full streaming
  or pagination is a remaining gap. Docs label v0.48.25 Binary API and IPS as
  **Experimental** and record L3/L4 as `NOT_RUN`; historical lab results in
  older docs are kept separate from current candidate results.
- **Unexecuted tests and reasons:** `vpp-binary-api-validation` and
  `vpp-ips-live-validation` SKIP (`vppctl` not found; no VPP 26.10/GoVPP lab);
  `qos-live-validation`, `dhcp-ipv6-live-validation`, `suricata-live-validation`
  SKIP (no root/VPP/Suricata); DEB build/install, physical NIC (L5), sustained
  168-hour load (L6) are NOT_RUN locally. None of these are claimed as passed.

## Required evidence before stable support

- L3 evidence for GoVPP connectivity and API registration/comparison on VPP
  26.10, including restart reconnection.
- L4 evidence for IPS first-packet delivery on routed and bridged IPv4/IPv6
  (UDP datagram and initial TCP SYN), including deny-none, exactly-once
  delivery, saturation/timeout/reload reclamation and stale-verdict rejection.
- L4 evidence for drop reasons, matched policies, NAT translations and
  per-worker packet counts against known traffic.
- Candidate-package L4 reruns for DHCP, QoS, Suricata, HA, VPN and routing on
  Debian 12/13 before any feature is listed as stable in the v0.49.1 matrix.

See [vpp-binary-api.md](vpp-binary-api.md), [suricata.md](suricata.md),
[diagnostics.md](diagnostics.md) and [release-validation.md](release-validation.md).
