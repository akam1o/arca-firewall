# Release automation

English | [日本語](release-automation.ja.md)

This guide is for maintainers. It describes how a release is built, checked, signed and published. Operators who want to download, verify and install a release follow [Installation](install.md).

A release consists of two Debian packages, one for Debian 12 and one for Debian 13 (amd64), with checksums, software bills of materials, the reports of the release gate, the lab measurements with their raw logs, and Sigstore signatures. It is published as a GitHub Release by `.github/workflows/release.yml` when a tag `v<version>` is pushed, and only when the release gate passes for exactly the tagged commit and the packages built from it.

## Validation profiles

`scripts/release-validation.sh` decides whether a commit passes. It has three profiles; each one includes the previous one.

```sh
make release-validation                  # PROFILE=development
make release-validation PROFILE=ci       # reads build/evidence
make release-validation PROFILE=release  # reads build/evidence
```

`EVIDENCE_DIR` (default `build/evidence`) and `REPORT_DIR` (default `build/validation-report`) can be set on the `make` command line.

| Profile | Mandatory checks | What it does |
|---|---|---|
| `development` | 11 | Runs the local checks: `go-test`, `go-vet`, `gofmt-check`, `git-diff-check`, `shell-syntax`, `cross-build-linux-amd64`, `terraform-provider-tests`, `ansible-py-compile`, `license-review`, `sbom-generate`, `cli-consistency`. The two Go test checks are judged per test by `scripts/go-test-report.py`: a skipped test blocks unless `scripts/expected-skips.json` declares it. Five lab scripts (`dhcp-ipv6-live-validation`, `qos-live-validation`, `suricata-live-validation`, `vpp-binary-api-validation`, `vpp-ips-live-validation`) are run as optional checks; their result is recorded but never blocks. |
| `ci` | 15 | Runs nothing itself. It reads the evidence directory and requires the `development` report of the same commit and version from a clean tree (`development-provenance`), a `go test -race ./...` run of the same commit judged per test (`go-race`), and for Debian 12 and Debian 13 a package that was built, installed and smoke-tested from that commit (`plugin-deb-install-api-debian12`, `plugin-deb-install-api-debian13`). |
| `release` | 42 | `ci`, plus `lab-evidence.json` and `lab-logs.tar.gz` with entries for exactly Debian 12 and Debian 13 (`lab-inventory`) and thirteen lab measurements per Debian release. |

Each check ends as `PASS`, `FAIL`, `SKIP` or `NOT RUN`. A mandatory check with any status other than `PASS` blocks, and the command exits with a non-zero status. The script writes `validation-report.json`, `validation-report.xml` (JUnit) and `validation-report.md` to the report directory. In the JSON report, `checks_passed` is `true` when every mandatory check of the profile that was run passed. `release_ready` is `true` only when that profile is `release`.

The thirteen lab measurements are taken on a Debian 12 VM and a Debian 13 VM with the packages that CI built. A measurement is accepted only when its commit, version, Debian release and package SHA-256 equal those of the CI-built package, its raw log is in `lab-logs.tar.gz` and yields the same entry when the gate derives it again, the log contains no `SKIP`, `FAIL` or `NOT RUN`, and the measured values meet the thresholds in `scripts/release-gate.json`.

| Entry | Requirement |
|---|---|
| `routed`, `bridged` | Single UDP probes over IPv4 and IPv6 through a VPP instance with two workers and the packaged plugin: every permitted probe is received once and every denied probe is not received. The counters read through the Binary API equal those read through `vppctl`. `routed` also checks the QoS class counters and that the running configuration is in sync; `bridged` checks the bridge setup. |
| `writes` | Writes over the Binary API against a real VPP: leases, blocks, session deltas and NAT rules (`TestVPPLeaseLive`, `TestVPPBlocksLive`, `TestVPPSessionDeltaLive`, `TestVPPNATRulesLive`), and all nine `arca-fw show` commands. The NAT test also uses up a source NAT range of two ports with UDP: the third flow is dropped and counted as a NAT failure, and after a session is removed the next flow gets the released port. |
| `ips` | First-packet delivery for inline IPS, routed and bridged, IPv4 and IPv6: a single UDP packet and an initial TCP SYN are delivered once when allowed and not delivered when denied. |
| `dhcp` | DHCPv4 across VPP: direct and relayed leases, renewal and lease persistence. The DHCP sockets are opened by the test itself. |
| `ipsec` | The payload of an IPsec tunnel does not cross the firewall without ESP, for IPv4 and for IPv6 tunnel endpoints. The tunnels have no SA. With the endpoint pair of a tunnel in the plugin configuration, a UDP datagram that is routed into the tunnel does not leave the firewall, a cleartext IP-in-IP packet from the address of the peer is not delivered, and both are counted as drops. Without the endpoint pair the same two packets are forwarded, which shows that the test detects a leak. No IKEv2 SA is negotiated. |
| `ha` | Two VPP instances with a witness: session synchronisation is current on both nodes; after the HA process of the active node is stopped, a packet sent before the standby takes over is not forwarded; the standby then forwards 33 source NAT round trips, the old node forwards none of them, and the takeover completes within `ha.max_failover_ms` (7,000 ms). |
| `alarms` | Resource alarms at the warning and critical thresholds, their clearing, an inconsistent consistency audit, and the IPS buffer and queue alarms; see [data-plane health](dataplane-health.md). |
| `junos-cli` | The packaged `arca-firewalld` and plugin with a VPP instance of two workers, driven through the CLI socket. `show version` reports the version under test; the output of `show configuration` loads back without a change; two `configure private` sessions commit different changes and a conflicting commit is refused; edits made while `commit confirmed 1` is pending are discarded by the rollback, which happens 55 to 90 seconds after the commit. With `source-nat interface`, every UDP datagram and TCP connection arrives from the address of the output interface and is answered, also after the address changes and over a second output interface; the sessions of a removed address are closed; and no datagram leaves an interface without an address: 8 are sent, and 8 are counted as dropped and as NAT failures. IPv6 is forwarded untranslated. |
| `logical-systems` | The packaged `arca-firewalld` and plugin with a VPP instance of two workers, driven through the CLI socket. `show version` reports the version under test, and each of the 15 steps passes. The log has 68 flows, each with a name of its own; every flow reports the same number of datagrams received by the socket and by the interface, 168 datagrams are sent and 111 delivered, 19 flows deliver none, 8 datagrams arrive from the source NAT address and 6 from the untranslated address. The counters of each system (sessions, maximum, reserved, and the three drop counters) equal the expected values at seven points. The plugin refuses a reservation above the maximum and a 33rd logical system. In the HA pair part each of the 8 steps passes, the counters of each system on both nodes equal the expected values at 19 points, and 17 sends report the expected datagrams sent and delivered and the node that forwarded them. The 4 answers to a delta through the Binary API change the sessions from 3 to 4, 4 to 4, 4 to 3 and 3 to 4, and the switchover by the HA managers ends within `ha.max_failover_ms`. A `HA_LSYS` line in the log that no check covers fails the entry. |
| `application-identification` | Three runs of `scripts/application-identification-live.py`. Routed, with the packaged `arca-firewalld`, `arcafwctl` and plugin and a VPP instance of two workers: `show version` reports the version under test, each of the 15 steps of the plugin (A1 to A7 for IPv4 and for IPv6, and A8) and each of the 7 steps of the daemon (B1 to B6 and the rollback of B4) passes, and 53 exchanges between the stacks of the peers end as expected: 32 are answered under the expected policy and application, 20 are refused and one connection is left unidentified. The log has a start line for 32 sessions and none for 6 refused flows, and an unconfirmed `commit confirmed 1` rolls back between 55 and 90 seconds after the commit. Bridged, with the packaged plugin and two workers, the 15 steps of the plugin pass again. In each of the two runs 290 frames are sent, 246 delivered and 44 dropped, every send reports the expected frames delivered and dropped, and the Binary API reports the 5 sessions of step A8 with their applications. On an HA pair of two VPP instances without workers each of the 5 steps passes: 56 frames are sent, 52 delivered and 4 dropped, the Binary API of the standby reports 4 and then 6 sessions with their applications, the 4 answers to a delta through the Binary API leave 6, 6, 5 and 6 sessions, the sessions of the standby have the expected applications at each point, and the switchover by the HA managers ends within `ha.max_failover_ms`. |
| `freeze` | With the installed package and the real systemd services: upgrade from the published package of the `upgrade_from` release (1.2.0) and downgrade with the configuration preserved, restore of a backup of that release, repeated CLI commands in parallel with none failing, recovery after a daemon restart and after a VPP restart within `recovery.max_daemon_restart_ms` and `recovery.max_vpp_restart_ms`, and TCP runs with 0, 1 and 2 workers that meet `tcp.min_mbps`, `tcp.max_drain_ms`, `tcp.min_cps` and `tcp.max_p99_ms`. |
| `trex-128000` | 128,000 packets per second for five seconds from a separate VM, with 8,192 sessions and 20 commits during the traffic: no packet is lost and at least 95% of the offered rate is reached. |

The thresholds and `upgrade_from` are declared in `scripts/release-gate.json`. They are set: the `status` field of the file reads "confirmed for 1.0 on the lab VM profile".

| Key | Value |
|---|---|
| `tcp.min_mbps` | 1,450 Mbps, the same for 0, 1 and 2 workers |
| `tcp.max_drain_ms` | 100 ms from the last write of the throughput stream until the receiver confirms it |
| `tcp.min_cps` | 8,000 connections per second |
| `tcp.max_p99_ms` | 25 ms connect time (99th percentile) |
| `recovery.max_daemon_restart_ms` | 2,500 ms |
| `recovery.max_vpp_restart_ms` | 3,000 ms |
| `ha.max_failover_ms` | 7,000 ms |
| `upgrade_from` | 1.2.0 |

The values are regression bounds derived from measurements on the 4-vCPU lab VM; `derived_from` in the file names them. They are not performance claims for other hardware.

The lab procedure and the thresholds are described in [release validation](release-validation.md). `make release-validation-selftest` checks the decision logic itself: that a skipped or failed mandatory check blocks, that incomplete, altered or below-threshold evidence is rejected, that `scripts/check-version.sh` rejects a mismatched tag, and that the unsigned asset assembly produces its files. It also runs `scripts/test-vpp-ifaces.sh` and `scripts/test-packaging.sh`.

## CI workflows

### `validation.yml`

`.github/workflows/validation.yml` runs on every branch push and pull request, and is called by `release.yml`. It has read-only repository permissions.

| Job | Runs on | Steps | Artifacts |
|---|---|---|---|
| `go` | `ubuntu-latest` | Installs net-snmp for the SNMPv3 manager interoperability test, then runs `make release-validation-selftest`, `make release-validation`, `go test -race ./...` through `scripts/go-test-report.py --profile ci`, `scripts/license-review.sh` and `scripts/generate-sbom.sh` | `development-report`, `release-metadata` |
| `vpp` | `debian:bookworm` and `debian:trixie` containers, pinned by image digest | Installs the pinned VPP 26.10 packages with `scripts/ci-install-vpp.sh`, builds `arca_fw_plugin.so` with `scripts/build-plugin.sh` and the Binary API probe with `scripts/build-vpp-probe.sh`, builds the package with `make deb`, installs it with `apt-get`, checks the installed version, the mode and owner of `/etc/arca-firewall` (`0750 root:root`) and of `config.json` (`0600 root:root`), compares the installed plugin with the compiled one and runs `scripts/vpp-api-smoke.sh` | `candidate-bookworm`, `candidate-trixie` |
| `ci` | `ubuntu-latest` | Downloads the artifacts of the two jobs above to `build/evidence` and runs `make release-validation PROFILE=ci` | `validation-report` |

Every action is pinned to a commit SHA and both container images to a digest.

The `vpp` job builds the package with `SOURCE_DATE_EPOCH` set to the commit time, so that a rebuild of the same commit yields the same file. The package version is always the content of the top-level `VERSION` file, printed by `scripts/check-version.sh`; the tag name is never used as the version. When the workflow runs for a tag, the job sets `REQUIRE_LICENSE=1`, and the package build fails unless a top-level `LICENSE` file exists. Each `candidate-<suite>` artifact contains the package, its `SHA256SUMS` and the commit ID that was installed and tested.

`scripts/build-plugin.sh` configures and builds `vpp-plugin/` with CMake. `vpp-plugin/CMakeLists.txt` passes `arca_fw.api` to the API generator of the installed VPP development package and compiles with `-Wall -Wextra`; implicit declarations and incompatible integer or pointer conversions are errors. The script fails when the build did not produce `arca_fw.api.json` or when the plugin does not contain the generated Binary API. `make vpp-plugin` and the package build use the same script.

`scripts/vpp-api-smoke.sh` starts VPP with only this plugin enabled, loads a configuration, checks that a rejected update leaves the plugin state unchanged, imports up to 1,000 sessions, and compares the answers of the Binary API, read with a GoVPP client, with the output of `vppctl`. It sends no traffic.

### `release.yml`

`.github/workflows/release.yml` runs when a tag that matches `v*` is pushed.

1. `version` runs `scripts/check-version.sh` with the tag name. It fails unless the tag is `v<VERSION>` and `integrations/ansible/galaxy.yml` carries the same version, so a mismatched tag stops before anything is built.
2. `validate` calls `validation.yml` for the tagged commit. Both packages are built again in this run.
3. `publish` runs only when `validate` succeeds. Before anything is signed, it requires:
   - a draft GitHub Release for the tag exists;
   - `lab-evidence.json` and `lab-logs.tar.gz` are attached to that draft;
   - `make release-validation PROFILE=release` passes, and the report names this version, the release profile, `release_ready: true`, a clean tree and the tagged commit.
4. `publish` then runs `scripts/release-artifacts.sh --sign` with the two packages of this run. The script repeats the checks on the exact files to be published (`scripts/check-release-assets.py`), generates the SBOMs and the licence review, writes the checksums and signs every file.
5. `publish` uploads the assets to the draft and publishes it as the latest release.

Because the packages are rebuilt in the tag run, the lab evidence is accepted only when the rebuilt package has the same SHA-256 as the package that was tested in the lab. A commit that changes the package needs a new lab run.

## CI VPP packages

FD.io publishes the VPP 26.10 packages for Debian 12 (`bookworm`) only. The `vpp` job therefore installs the same `bookworm` builds in both the Debian 12 and the Debian 13 container, with `scripts/ci-install-vpp.sh`:

- On Debian 12 the script downloads the repository key, requires its primary fingerprint to equal `FDIO_KEY_FINGERPRINT` in the workflow, adds the repository with `signed-by` and fetches the packages with `apt-get download`.
- On Debian 13 `apt` rejects that key because its self-signatures use SHA-1, so the script fetches the package files directly over HTTPS.
- On both, every package file must match its SHA-256 in `scripts/vpp-packages.sha256` before it is installed. A file that is missing from the list or differs from it stops the job.

The released plugin is compiled in this container against the `vpp-dev` headers installed this way. Moving to another VPP build means updating `scripts/vpp-packages.sha256` in a reviewed commit. The script also replaces `sysctl` with a stub and is meant for disposable CI containers only; operators install VPP as described in [Installation](install.md).

## Release assets

`scripts/release-artifacts.sh` assembles the assets:

```text
scripts/release-artifacts.sh --artifacts-dir <dir> --version <version> [--report-dir <dir>] [--output-dir <dir>] [--sign]
```

`--report-dir` defaults to `build/validation-report` and `--output-dir` to `release-assets`. The output directory is deleted and created again.

| File | Content |
|---|---|
| `arca-firewall_<version>-1.debian12_amd64.deb`, `arca-firewall_<version>-1.debian13_amd64.deb` | Packages built by the `vpp` job |
| `validation-report.json`, `validation-report.xml`, `validation-report.md` | Report of the `release` profile |
| `lab-evidence.json` | Lab measurements that the report was computed from |
| `lab-logs.tar.gz` | The raw lab logs behind `lab-evidence.json`, one per lab entry and Debian release |
| `sbom.cdx.json` | CycloneDX 1.5 SBOM of the Go modules in the packaged binaries |
| `sbom-terraform-provider.cdx.json` | CycloneDX 1.5 SBOM of the Terraform provider |
| `license-review.md` | [Third-party licence review](license-review.md) |
| `SHA256SUMS` | SHA-256 of the ten files above |
| `release-manifest.json` | Version, and name, size and SHA-256 of the ten files above |
| `<file>.sigstore.json` | Sigstore bundle, one for each of the twelve files above |

`release-manifest.json` is written after `SHA256SUMS` and is not listed in it, and `SHA256SUMS` is not listed in the manifest. Both are signed, so each can be verified with its own bundle.

`make release-artifacts` runs the script without `--sign` on the packages in `dist/`. This local assembly skips the pre-signing checks, omits `lab-evidence.json`, `lab-logs.tar.gz` and the bundles, and is not a release.

## Signing

The `publish` job signs with Sigstore keyless signing: `cosign sign-blob --yes --bundle <file>.sigstore.json <file>`. No signing key is stored in the repository. The job has the `id-token: write` permission and obtains a GitHub OIDC token, for which Sigstore issues a short-lived certificate. The certificate carries:

| Field | Value |
|---|---|
| Certificate identity | `https://github.com/akam1o/arca-firewall/.github/workflows/release.yml@refs/tags/v<version>` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |

A signature therefore states that the file was produced by `release.yml` of this repository for that tag. The `cosign verify-blob` commands are in [Installation](install.md).

## Commit IDs recorded before the history was rewritten

After 1.0.0 was published, the author and committer fields of six commits were changed. One of them is the first commit of the repository, so every commit and every tag received a new ID. No file in any commit changed, and neither did the commit dates, the tag names or the release assets. Two commit messages that cite a commit ID now cite the current one.

What was produced before that still records the earlier ID:

- the `git_commit` field of `validation-report.json` in the releases up to 1.0.0
- the Sigstore certificates of those releases, which name the commit of the workflow run
- the GitHub Actions runs of that time
- the documentation and the changelog as they are at the tags up to 1.0.0, and the changelog packaged with those releases

The earlier IDs no longer exist in the repository. The `cosign verify-blob` commands in [Installation](install.md) check the certificate identity and the issuer, not the commit, and are not affected. The table maps the earlier IDs to the current ones, abbreviated to seven characters.

| Earlier ID | Current ID | Commit |
|---|---|---|
| `fc9f8eb` | `140773d` | Tag `v0.49.0` |
| `1269740` | `9dc3c50` | Tag `v0.49.3` |
| `a860f84` | `fe32f68` | Tag `v0.49.4` |
| `22ff1c9` | `6126423` | Tag `v0.49.5` |
| `8bc201d` | `b3d12ce` | Tag `v0.49.6` |
| `b459306` | `dd51c27` | Tag `v0.49.7` |
| `968a2a6` | `179421e` | Tag `v0.49.8` |
| `ec87d52` | `28198bd` | Tag `v0.50.0` |
| `45cf91b` | `d8abdc3` | Tag `v1.0.0` |
| `0fc36aa` | `132d536` | Cited in the documentation |
| `1d55472` | `a7dedc6` | Cited in the documentation |
| `8290747` | `9874183` | Cited in the documentation |
| `1b8b157` | `03b90c1` | Cited in the documentation |
| `0547825` | `6044592` | Cited in the documentation |
| `5978775` | `ffcb7d1` | Cited in the documentation |

## Producing a release

1. Set the release version in the top-level `VERSION` file and in `integrations/ansible/galaxy.yml`, give the changelog a `## [<version>]` section with at least one entry, and push the commit. Wait for the `Validation` workflow of that commit to succeed. A tag build also needs the top-level `LICENSE` file.
2. Download the artifacts of that run and check them:

   ```sh
   gh run download <run-id> -D build/evidence
   make release-validation PROFILE=ci
   ```

3. Run the lab on the Debian 12 and Debian 13 VMs with the packages from `build/evidence`, as described in [release validation](release-validation.md). Collect the logs and check the result. The first command writes `build/evidence/lab-evidence.json` and `build/evidence/lab-logs.tar.gz`:

   ```sh
   python3 scripts/validation_profiles.py build/evidence build/lab
   make release-validation PROFILE=release
   ```

4. Create a draft GitHub Release for the tag `v<version>` and attach `build/evidence/lab-evidence.json` and `build/evidence/lab-logs.tar.gz` to it.
5. Push the tag `v<version>` on the validated commit. `release.yml` validates, signs and publishes.
6. Verify the published release as an operator would, following [Installation](install.md).

The release stays a draft until the last step of `publish`. When an earlier step fails, nothing is published.

## What the release gate does not cover

- IPsec and WireGuard have no traffic test in the gate.
- NAT port exhaustion under traffic is not tested.
- The expiry of `commit confirmed` and `rollback rescue` are covered by unit tests only (L1). The expiry test drives the real deadline timer of the engine against the test data plane; no check runs it on an installed system.
- The performance thresholds in `scripts/release-gate.json` (TCP throughput, connection rate and p99 latency, restart recovery and HA failover time) are set for one lab VM profile only and are regression bounds, not performance claims for other hardware. The only packet-rate requirement is the lossless 128,000 packets per second run; higher rates are not part of the decision.
- The `dhcp` entry passes against sockets that the test opens itself, not against the daemon's DHCP service on a real link.
- No physical NIC is involved (L5); every lab entry runs on virtual machines and virtual interfaces. Physical NIC validation is not a release requirement.
- There is no sustained load test and no 168-hour soak test (L6). Neither is a release requirement.
- The lab measurements and their raw logs are uploaded by the maintainer who ran the lab. The workflow checks that they belong to the tagged commit and to the rebuilt packages, derives every entry again from its raw log and applies the thresholds, but it cannot prove how or where they were measured.
- The signing and publishing steps run only in GitHub Actions for a tag. Outside of it, only the unsigned asset assembly is checked, by `make release-validation-selftest`.

The support status of each feature is listed in the [feature matrix](feature-matrix.md).
