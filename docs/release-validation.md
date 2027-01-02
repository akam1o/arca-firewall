# Automated release validation decisions (v0.48.7)

English | [日本語](release-validation.ja.md)

## v0.50.0 publication decision

| `PROFILE` | Required | `release_ready` |
|---|---|---|
| `development` (default) | 11 checks including Go tests and vet. Five legacy lab helpers are optional. | Always false |
| `ci` | Those 11 results, provenance, race and two Debian plugin build/install/socket receipts (15 total) | Always false |
| `release` | CI plus lab inventory and eight measurements per OS (32 total) | Only true when all pass |

### Feature freeze rehearsal

Name the test interface `fw500` in each namespace. The client sets `gso_max_size 1500` to avoid oversized virtual frames. Disable GRO on the DUT data ports. The v0.48.0 tag has no attached DEB; use its Go binaries and plugin source. For the missing VPP 26.10 `vnet/l2/l2_in_out_feat_arc.h`, supply the exported function declaration from the current plugin. Compare the rendered configuration after each change. Use the original backup for rollback; new settings may be incompatible with older releases.

Use disposable, snapshotted Debian 12/13 VMs (4 vCPU, 4 GiB, VPP 26.10, `cpu { main-core 1 }`, two RX queues per port). Install a rebuild of tag `v0.48.0` with a `trust` to `untrust` TCP/5201 permit policy named `bench`. Keep SSH access on a separate management interface. Save `arcafwctl backup /var/tmp/from480` and `arcafwctl show configuration >/var/tmp/orig480`. Stage `old500.deb`, the matching `candidate.deb` and `operational-baseline.sh` in `/var/tmp`. Only on this disposable VM, create `/var/tmp/allow-freeze500`. The rehearsal replaces packages, edits VPP startup and stops services.

Build `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o tcp500 scripts/tcp-baseline.go`. On two separate 1-vCPU Debian endpoints place it in `/var/tmp`, create namespace `freeze500` and route between subnets via the DUT. Run `ip netns exec freeze500 /var/tmp/tcp500 listen 198.18.51.2:5201` on the server. Run `python3 scripts/freeze-lab.py DUT CLIENT SERVER "$SHA" >build/lab/12/freeze.log` using SSH destinations with passwordless sudo; repeat for 13. Restore the snapshots afterwards. Keep the separate TRex regression. The signed lab evidence includes recovery, TCP, upgrade, restore and downgrade results. Security and compatibility checks are covered by the mandatory Go suites; HA additionally requires live Witness handoff.

Aggregation checks the clean checkout, full commit ID, version and package SHA-256. Missing, duplicate, skipped, failed or invalid required measurements block publication. `make release-validation-selftest` exercises the decision and the pre-signing guard.

### Before tagging

Use the Validation run for the same commit. Prepare two dedicated Linux amd64 VMs with VPP 26.10, iproute2, Python 3, ethtool and sudo.

```sh
gh run download "$RUN_ID" -D build/evidence
make release-validation PROFILE=ci
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o af.test ./internal/dataplane
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o daemon.test ./internal/daemon
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o ha.test ./internal/ha
```

In a private staging directory per VM place the test binaries, `scripts/release-lab.sh`, `scripts/vpp-*`, executable `./ethtool`, and the matching candidate DEB and `SHA256SUMS`. Strip the `dist/` prefix in the staged checksum file. Run `bash release-lab.sh "$SHA" 0.50.0`. Discard incomplete logs.

- Record [consistency and resource alarms](dataplane-health.md) in `alarms.log`; also verify HA synchronization and the running configuration fingerprint.

- Routed and bridged IPv4/IPv6, live API/CLI agreement and routed QoS gold counters (16 packets, 736 bytes, zero drops).
- IPS checks 16 UDP and initial SYN allow/deny cases. DHCPv4 uses Go engine sockets in peer namespaces across VPP (6 direct, 4 relay and 4 forwarded packets, renewal and persistence). HA uses two VPP processes and a Witness per VM, checking fencing and 33 SNAT round trips.
- Follow the [separate VM TRex procedure](vpp-binary-api.md) with each OS as DUT. Run `vpp-trex-run.py` with `v2 --commit --release-lab --pps 128000`. Require five seconds, 20 overlapping commits, zero loss and at least 95% offered rate. Copy the contents of `logs/` to `build/lab/12/` and `build/lab/13/` respectively. Save TRex output there as `trex-128000.log`. Report 256k pps trials separately in the release notes, including packet loss. These stress measurements do not affect readiness.

```sh
python3 scripts/validation_profiles.py build/evidence build/lab
make release-validation PROFILE=release
```

Review raw logs and the public contents of `build/evidence/lab-evidence.json`. After publication approval attach that file to the GitHub Release draft before pushing the tag. Measurement provenance relies on trusted lab operators. Tag CI rechecks the results before signing and publishing. Physical NICs, VM power failure, sustained load and live DHCPv6-PD links are outside this gate.

`make release-validation` runs development checks. The exit code and JSON `checks_passed` reflect mandatory development results. Earlier figures below describe historical decisions.

`make release-validation` runs `scripts/release-validation.sh`, aggregates
mandatory and optional checks, and writes release readiness reports in JSON,
JUnit XML and Markdown.

## Usage

```
make release-validation
# or
scripts/release-validation.sh --version 0.48.7 --report-dir build/validation-report
```

Environment:

- `GO` (default `go`), `PYTHON` (default `python3`)
- `ARCA_ROUTER_DIR` optional arca-router checkout for CLI comparison tests
- `ARCA_VALIDATION_FORCE_SKIP` comma-separated mandatory check names to mark
  `SKIP` (used to test blocking behavior)
- `KEEP_TMP=1` keeps the cross-build temporary directory

## Checks and readiness

Mandatory checks (all must be `PASS`; `FAIL`, `SKIP`, `NOT RUN` or missing
checks block release):

- `go-test`, `go-vet`, `gofmt-check`
- `cross-build-linux-amd64`
- `terraform-provider-tests`, `ansible-py-compile`
- `shell-syntax`, `git-diff-check`
- `cli-consistency` (shared CLI acceptance tests; optional arca-router
  comparison inside the script)
- `license-review`, `sbom-generate` (dependency license review and CycloneDX
  SBOM generation added in v0.49.0)

Optional lab checks (reported, may `SKIP`/`FAIL` without blocking release):

- `dhcp-ipv6-live-validation`
- `qos-live-validation`
- `suricata-live-validation`
- `vpp-binary-api-validation`
- `vpp-ips-live-validation`

Reports include:

- environment: OS, hostname, Go version, git commit/dirty, timestamp, version
- individual check name, mandatory flag, status (`PASS`, `FAIL`, `SKIP`,
  `NOT RUN`), duration, reason for omission/failure, command
- summary counts for mandatory and optional checks
- blocking check list and `release_ready` boolean

Files written to the report directory:

- `validation-report.json`
- `validation-report.xml` (JUnit XML; mandatory SKIP/NOT RUN is emitted as a
  failure so CI systems block on it)
- `validation-report.md`

Exit status is `0` only when every mandatory check is `PASS`; any mandatory
`FAIL`, `SKIP`, `NOT RUN` or missing check exits non-zero and reports
`release_ready: false`.

## Self-test

```
make release-validation-selftest
# or scripts/release-validation-selftest.sh
```

Runs `--self-test` with synthetic mandatory pass, mandatory skip/fail and
optional skip checks, verifies a non-zero exit and that JSON, JUnit XML and
Markdown report `NOT READY`, `release_ready: false`, and the mandatory skip as
a blocking/failure entry. The local v0.48.7 validation passed this self-test and
`make release-validation` reported `pass=9 fail=0 skip=3 notrun=0 ready=true`
(the three optional lab checks skipped on the local host because root/VPP/
Suricata are unavailable).


## v0.49.0 release profile and distribution

`make release-validation` remains the development profile; its JSON
`checks_passed` reports whether mandatory development checks passed, while
`release_ready` stays `false` for development. For v0.49.3–v0.49.6 the `release` profile
in `release.yml` calls `validation.yml` on the release tag and requires every
mandatory development check and all CI jobs to pass. Label unverified features Experimental.
From v0.49.7, live traffic, HA and performance checks are also required.
The GitHub Release workflow runs the Debian 12/13 package build/install/VPP
API smoke matrix and publishes checksums, SBOM, license review, validation
reports and Sigstore signatures; see [release-automation.md](release-automation.md).
