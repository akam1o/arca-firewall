# Release candidate validation (v0.41.0)

English | [日本語](release-candidate.ja.md)

v0.41 repeats the v0.26 operational baseline as a release-candidate validation
pass and publishes the automated security/compatibility results together with
the host/lab procedures and existing performance and HA baselines. The
host-independent checks were run on the release candidate; VPP/VM-dependent
measurements require the Debian 12/13 lab hosts and are reproducible with the
scripts below. No new forwarding or failover timing numbers are claimed from
the local development host.

## Candidate and validation environment

- Candidate: `v0.41.0` source tree and tag, Debian package build scripts.
- Local validation host: development host with Go toolchain; no VPP/VM lab
  attached. Host-independent checks were executed with
  `scripts/release-validation.sh --version 0.41.0`.
- Lab baseline reference: Debian 12/13 amd64, FD.io VPP 26.10, 4 vCPU / 4 GB
  VMs from [operations.md](operations.md) (v0.26 baseline).

## Automated validation results (executed for this candidate)

`scripts/release-validation.sh --version 0.41.0` output summary:

| Check | Result |
| --- | --- |
| `go test ./...` | PASS |
| `go vet ./...` | PASS |
| `gofmt` check on tracked Go files | PASS |
| Linux amd64 cross-build of `arca-firewalld`, `arcafwctl`, `arcafw-witness` | PASS |
| Terraform provider tests | PASS |
| Ansible `py_compile` | PASS |
| Shell syntax (`bash -n scripts/*.sh`) | PASS |
| `git diff --check` | PASS |
| Total | `pass=8 fail=0` |

The full Go suite covers configuration compatibility/legacy backups, CLI,
NETCONF/YANG/partial updates, gNMI, REST/Web/Terraform, HA witness/quorum and
session sync, IPsec/WireGuard, NAT/NAT64/NPTv6/CGNAT, Suricata inline IPS,
policy impact analysis, Web UI editors/tracing, telemetry and security/RBAC.

## Security validation

| Area | Result | Evidence |
| --- | --- | --- |
| Authentication (local, RADIUS/TACACS+/OIDC, mTLS, API tokens) | PASS | `internal/auth`, `internal/restapi`, `internal/webui`, `internal/grpcapi` tests |
| RBAC/scope enforcement and CSRF | PASS | Web/REST/gRPC/NETCONF tests; RBAC-disabled writes denied |
| Secret redaction (PSK, keys, tokens) | PASS | Backup/audit/human/API/Web snapshot redaction tests |
| Shared configuration locks and stale-candidate rejection | PASS | CLI/NETCONF/Web/REST conflict tests (`lock-denied`, `candidate changed`, HTTP 409) |
| TLS/mTLS and management source allowlists | PASS | REST/Web/NETCONF/management tests |
| Suricata inline IPS failure policy and timeouts | PASS | Inline verdict timeout/failure tests |
| Release candidate script checks | PASS | `scripts/release-validation.sh` |

## Compatibility validation

| Area | Result | Evidence |
| --- | --- | --- |
| v0.1–v0.40 configuration JSON schema and legacy aliases | PASS | `internal/config` compatibility tests, legacy backup checksum tests |
| CLI SRX hierarchy and legacy shorthand | PASS | `internal/cli`, `cmd/arcafwctl`, config round-trip tests |
| NETCONF full replacement, partial `edit-config`, YANG capability | PASS | `internal/netconf` round-trip/partial/conflict tests |
| gNMI Capabilities/Get/Set/Subscribe | PASS | `internal/gnmi` tests |
| REST full apply, individual zone/policy resources, Terraform provider | PASS | `internal/restapi`, `internal/daemon`, provider tests |
| Web UI candidate workflow, structured editors, trace | PASS | `internal/webui`, `internal/daemon` tests |
| v0.26 operational baseline (Debian 12/13, upgrade/downgrade/recovery) | Reference baseline recorded | [operations.md](operations.md) |

## Performance baseline

The v0.12/v0.29 lab measurements remain the recorded performance baseline (see
[performance.md](performance.md)). VPP worker-count forwarding measurements are
host/lab-dependent; repeat them on the candidate package with the same
procedure as v0.12:

| VPP workers | Throughput (v0.12 baseline) | Connections/s | Connect p99 | Active sessions during hold |
| --- | --- | --- | --- | --- |
| 0 | 1145 Mbps | 541.2 | 16.36 ms | 248 |
| 1 | 1596 Mbps | 513.6 | 24.14 ms | 239 |
| 2 | 2214 Mbps | 449.2 | 16.28 ms | 250 |

v0.29 replaces the global lock with 64 sharded session/NAT/counter tables; the
v0.29 candidate measurements are to be repeated under the same conditions on
the release candidate host and recorded alongside this table.

## HA continuity matrix

| Scenario | Expected continuity behavior | Evidence / guide |
| --- | --- | --- |
| Active daemon stop/crash | VPP plugin lease expires; active stops forwarding; standby acquires witness quorum and becomes active | [ha.md](ha.md), `internal/ha` tests |
| Active VPP restart | Interfaces/addresses recreated by interface unit, daemon reapplies policy; forwarding resumes fail-closed until restored | [operations.md](operations.md), [network.md](network.md) |
| One of three witnesses lost | Active keeps forwarding while quorum (2/3) remains | `internal/ha` quorum tests, [ha.md](ha.md) |
| Loss of witness quorum | Active demotes fail-closed; split-brain prevented by quorum overlap | `internal/ha` partition tests |
| Peer sync failure | Full session resync sent after failure; standby applies config/sessions | [ha.md](ha.md), `internal/ha` tests |
| Path monitor failure | Active demotes after configured failures; healthy standby promotes | [ha.md](ha.md) |
| Maintenance mode / rolling upgrade | Active drains and releases leases; standby promotes; one node upgraded at a time while quorum remains | [ha.md](ha.md) |
| Configuration commit on active | Config synchronized to standby through normal validate/apply/persist path | [ha.md](ha.md), daemon tests |
| Session failover | IPv4/IPv6 sessions including NAT endpoints/timeouts/VRF sync to standby | [ha.md](ha.md), `internal/ha` tests |

## Operations, upgrade and recovery guide

Host-dependent validation is reproducible on Debian 12/13 with the candidate
package:

```
# Build/install candidate package (with VPP 26.10 headers and plugin .so)
scripts/build-deb.sh 0.41.0
sudo dpkg --force-confdef --force-confold -i dist/arca-firewall_0.41.0_amd64.deb
sudo systemctl restart vpp

# Run the v0.26 baseline sequence on the candidate:
sudo scripts/operational-baseline.sh candidate
# Optional upgrade/downgrade round-trip with candidate and previous package:
sudo scripts/operational-baseline.sh candidate dist/arca-firewall_0.41.0_amd64.deb dist/arca-firewall_0.40.0_amd64.deb
```

`candidate` runs `check` (version/services/status/metrics/backup-restore/render),
`load` (concurrent CLI/control-plane load and optional traffic command),
`recovery` (daemon and VPP restart checks) and, when package paths are given,
upgrade/downgrade with configuration preservation. The v0.26 procedures and
recorded Debian 12/13 results remain in [operations.md](operations.md);
upgrade/downgrade and recovery steps are unchanged.

## Known limitations

- The local validation host cannot run VPP/VM lab tests; new worker-count
  forwarding, combined-failure interruption and HA failover timing numbers must
  be recorded on the Debian 12/13 candidate hosts using the scripts above.
- The 168-hour sustained load test remains planned after v1.0.
- Existing feature limitations are consolidated in [operations.md](operations.md)
  and the linked feature guides.
