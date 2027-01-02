# Release automation

English | [日本語](release-automation.ja.md)

This guide is for maintainers. It describes how a release is built, checked, signed and published. Operators who want to download, verify and install a release follow [Installation](install.md).

A release consists of two Debian packages, one for Debian 12 and one for Debian 13 (amd64), with checksums, software bills of materials, the reports of the release gate and Sigstore signatures. It is published as a GitHub Release by `.github/workflows/release.yml` when a tag `v<version>` is pushed, and only when the release gate passes for exactly the tagged commit and the packages built from it.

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
| `development` | 11 | Runs the local checks: `go-test`, `go-vet`, `gofmt-check`, `git-diff-check`, `shell-syntax`, `cross-build-linux-amd64`, `terraform-provider-tests`, `ansible-py-compile`, `license-review`, `sbom-generate`, `cli-consistency`. Five lab scripts (`dhcp-ipv6-live-validation`, `qos-live-validation`, `suricata-live-validation`, `vpp-binary-api-validation`, `vpp-ips-live-validation`) are run as optional checks; their result is recorded but never blocks. |
| `ci` | 15 | Runs nothing itself. It reads the evidence directory and requires the `development` report of the same commit and version from a clean tree (`development-provenance`), a `go test -race ./...` run of the same commit (`go-race`), and for Debian 12 and Debian 13 a package that was built, installed and smoke-tested from that commit (`plugin-deb-install-api-debian12`, `plugin-deb-install-api-debian13`). |
| `release` | 32 | `ci`, plus `lab-evidence.json` with entries for exactly Debian 12 and Debian 13 (`lab-inventory`) and eight lab measurements per Debian release. |

Each check ends as `PASS`, `FAIL`, `SKIP` or `NOT RUN`. A mandatory check with any status other than `PASS` blocks, and the command exits with a non-zero status. The script writes `validation-report.json`, `validation-report.xml` (JUnit) and `validation-report.md` to the report directory. In the JSON report, `checks_passed` is `true` when every mandatory check of the profile that was run passed. `release_ready` is `true` only when that profile is `release`.

The eight lab measurements are taken on a Debian 12 VM and a Debian 13 VM with the packages that CI built. A measurement is accepted only when its commit, version, Debian release and package SHA-256 equal those of the CI-built package and the recorded log lines contain the expected results.

| Entry | Requirement |
|---|---|
| `routed`, `bridged` | Single UDP probes over IPv4 and IPv6 through a VPP instance with two workers and the packaged plugin: every permitted probe is received once and every denied probe is not received. The counters read through the Binary API equal those read through `vppctl`. `routed` also checks the QoS class counters and that the running configuration is in sync; `bridged` checks the bridge setup. |
| `ips` | First-packet delivery for inline IPS, routed and bridged, IPv4 and IPv6: a single UDP packet and an initial TCP SYN are delivered once when allowed and not delivered when denied. |
| `dhcp` | DHCPv4 across VPP: direct and relayed leases, renewal and lease persistence. The DHCP sockets are opened by the test itself. |
| `ha` | Two VPP instances with a witness: session synchronisation is current on both nodes; after the HA process of the active node is stopped, a packet sent before the standby takes over is not forwarded; the standby then forwards 33 source NAT round trips, the old node forwards none of them, and the takeover completes within eight seconds. |
| `alarms` | Resource alarms at the warning and critical thresholds, their clearing, an inconsistent consistency audit, and the IPS buffer and queue alarms; see [data-plane health](dataplane-health.md). |
| `freeze` | With the installed package and the real systemd services: upgrade from 0.48.0 and downgrade with the configuration preserved, restore of a 0.48.0 backup, repeated CLI commands in parallel with none failing, recovery after a daemon restart and after a VPP restart, and TCP runs with 0, 1 and 2 workers. |
| `trex-128000` | 128,000 packets per second for five seconds from a separate VM, with 8,192 sessions and 20 commits during the traffic: no packet is lost and at least 95% of the offered rate is reached. |

The lab procedure is described in [release validation](release-validation.md). `make release-validation-selftest` checks the decision logic itself: that a skipped or failed mandatory check blocks, that incomplete or altered evidence is rejected, and that the unsigned asset assembly produces its files.

## CI workflows

### `validation.yml`

`.github/workflows/validation.yml` runs on every branch push and pull request, and is called by `release.yml`. It has read-only repository permissions.

| Job | Runs on | Steps | Artifacts |
|---|---|---|---|
| `go` | `ubuntu-latest` | `make release-validation-selftest`, `make release-validation`, `go test -race ./...`, `scripts/license-review.sh`, `scripts/generate-sbom.sh` | `development-report`, `release-metadata` |
| `vpp` | `debian:bookworm` and `debian:trixie` containers | Installs VPP 26.10, generates the API headers with `vppapigen`, compiles `arca_fw_plugin.so`, builds the package with `make deb`, installs it with `apt-get`, compares the installed plugin with the compiled one and runs `scripts/vpp-api-smoke.sh` | `candidate-bookworm`, `candidate-trixie` |
| `ci` | `ubuntu-latest` | Downloads the artifacts of the two jobs above to `build/evidence` and runs `make release-validation PROFILE=ci` | `validation-report` |

The `vpp` job builds the package with `SOURCE_DATE_EPOCH` set to the commit time, so that a rebuild of the same commit yields the same file. The package version is taken from the tag name when the workflow runs for a version tag, and from `VERSION` in the `Makefile` otherwise. Each `candidate-<suite>` artifact contains the package, its `SHA256SUMS` and the commit ID that was installed and tested.

`scripts/vpp-api-smoke.sh` starts VPP with only this plugin enabled, loads a configuration, checks that a rejected update leaves the plugin state unchanged, imports up to 1,000 sessions, and compares the answers of the Binary API, read with a GoVPP client, with the output of `vppctl`. It sends no traffic.

### `release.yml`

`.github/workflows/release.yml` runs when a tag that matches `v*` is pushed.

1. `validate` calls `validation.yml` for the tagged commit. Both packages are built again in this run.
2. `publish` runs only when `validate` succeeds. Before anything is signed, it requires:
   - the tag version equals `VERSION` in the `Makefile`;
   - a draft GitHub Release for the tag exists;
   - `lab-evidence.json` is attached to that draft;
   - `make release-validation PROFILE=release` passes, and the report names the release profile, `release_ready: true`, a clean tree and the tagged commit.
3. `publish` then runs `scripts/release-artifacts.sh --sign` with the two packages of this run. The script repeats the checks on the exact files to be published (`scripts/check-release-assets.py`), generates the SBOMs and the licence review, writes the checksums and signs every file.
4. `publish` uploads the assets to the draft and publishes it as the latest release.

Because the packages are rebuilt in the tag run, the lab evidence is accepted only when the rebuilt package has the same SHA-256 as the package that was tested in the lab. A commit that changes the package needs a new lab run.

## CI VPP repository

FD.io publishes the VPP 26.10 packages for Debian 12 (`bookworm`) only. The `vpp` job therefore uses the `bookworm` suite of the FD.io repository in both the Debian 12 and the Debian 13 container, with this APT source line:

```text
deb [trusted=yes] https://packagecloud.io/fdio/release/debian/ bookworm main
```

`[trusted=yes]` disables APT signature verification for that repository: APT installs its packages without checking who published them. According to the comment in the workflow, the option is needed because Debian 13 rejects the SHA-1 signature of the repository metadata. It is acceptable only in the CI container, which is discarded after the job. Do not use this line on a firewall host. Operators install VPP as described in [Installation](install.md).

The released plugin is compiled in this container against the `vpp-dev` headers installed this way. HTTPS is the only protection of that download.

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
| `sbom.cdx.json` | CycloneDX 1.5 SBOM of the Go modules in the packaged binaries |
| `sbom-terraform-provider.cdx.json` | CycloneDX 1.5 SBOM of the Terraform provider |
| `license-review.md` | [Third-party licence review](license-review.md) |
| `SHA256SUMS` | SHA-256 of the nine files above |
| `release-manifest.json` | Version, and name, size and SHA-256 of the nine files above |
| `<file>.sigstore.json` | Sigstore bundle, one for each of the eleven files above |

`release-manifest.json` is written after `SHA256SUMS` and is not listed in it, and `SHA256SUMS` is not listed in the manifest. Both are signed, so each can be verified with its own bundle.

`make release-artifacts` runs the script without `--sign` on the packages in `dist/`. This local assembly skips the pre-signing checks, omits `lab-evidence.json` and the bundles, and is not a release.

## Signing

The `publish` job signs with Sigstore keyless signing: `cosign sign-blob --yes --bundle <file>.sigstore.json <file>`. No signing key is stored in the repository. The job has the `id-token: write` permission and obtains a GitHub OIDC token, for which Sigstore issues a short-lived certificate. The certificate carries:

| Field | Value |
|---|---|
| Certificate identity | `https://github.com/akam1o/arca-firewall/.github/workflows/release.yml@refs/tags/v<version>` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |

A signature therefore states that the file was produced by `release.yml` of this repository for that tag. The `cosign verify-blob` commands are in [Installation](install.md).

## Producing a release

1. Set `VERSION` in the `Makefile` to the release version, update the changelog and push the commit. Wait for the `Validation` workflow of that commit to succeed.
2. Download the artifacts of that run and check them:

   ```sh
   gh run download <run-id> -D build/evidence
   make release-validation PROFILE=ci
   ```

3. Run the lab on the Debian 12 and Debian 13 VMs with the packages from `build/evidence`, as described in [release validation](release-validation.md). Collect the logs and check the result:

   ```sh
   python3 scripts/validation_profiles.py build/evidence build/lab
   make release-validation PROFILE=release
   ```

4. Create a draft GitHub Release for the tag `v<version>` and attach `build/evidence/lab-evidence.json` to it.
5. Push the tag `v<version>` on the validated commit. `release.yml` validates, signs and publishes.
6. Verify the published release as an operator would, following [Installation](install.md).

The release stays a draft until the last step of `publish`. When an earlier step fails, nothing is published.

## What the release gate does not cover

- IPsec and WireGuard have no traffic test in the gate.
- NAT port exhaustion under traffic is not tested.
- The expiry of `commit confirmed` and `rollback rescue` are covered by unit tests only.
- Performance has no pass threshold other than the lossless 128,000 packets per second run. Higher rates are not part of the decision.
- The `dhcp` entry passes against sockets that the test opens itself, not against the daemon's DHCP service on a real link.
- No physical NIC is involved (L5); every lab entry runs on virtual machines and virtual interfaces.
- There is no 168-hour soak test (L6). It is planned after 1.0.
- The lab measurements are uploaded by the maintainer who ran the lab. The workflow checks that they belong to the tagged commit and to the rebuilt packages and that the recorded results are complete, but it cannot prove how they were measured.
- The signing and publishing steps run only in GitHub Actions for a tag. Outside of it, only the unsigned asset assembly is checked, by `make release-validation-selftest`.

The support status of each feature is listed in the [feature matrix](feature-matrix.md).
