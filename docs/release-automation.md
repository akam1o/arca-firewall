# Automated builds and release distribution (v0.49.0)

English | [日本語](release-automation.ja.md)

v0.49.0 adds CI build/install coverage for Debian 12 and 13 and a GitHub
Releases workflow that publishes checksums, an SBOM, license review,
validation reports and Sigstore signatures.

## CI workflows

- `.github/workflows/validation.yml` (push/pull request)
  - `go`: `make release-validation-selftest`, `make release-validation`,
    `go test -race ./...`, license review and SBOM generation; uploads
    validation report and release metadata artifacts.
  - `vpp`: matrix on Debian `bookworm` (12) and `trixie` (13) containers.
    Installs VPP 26.10, generates `arca_fw.api` C headers/JSON with
    `vppapigen`, compiles `arca_fw_plugin.so`, builds the GoVPP probe with
    generated Go bindings, builds and installs the Debian package, checks the
    installed plugin, runs the VPP API smoke test (plugin load, API message
    registration, live GoVPP stats/session/QoS comparison with CLI) and uploads
    the candidate package.
- `.github/workflows/release.yml` (tag `v*`)
  - `validate`: reuses `validation.yml` including its `ci` aggregation job and both Debian builds.
  - Before tagging, follow the [lab procedure](release-validation.md) and attach `lab-evidence.json` to the draft release. The workflow requires matching rebuilt package hashes and a successful `release` decision. A changed package requires a new lab run.
  - `publish`: assembles release assets with `scripts/release-artifacts.sh`,
    signs each asset with keyless Sigstore (`cosign sign-blob --bundle`,
    OIDC `id-token: write`) and creates the GitHub Release.

## CI VPP repository note

- FD.io publishes VPP 26.10 packages for Debian 12 (`bookworm`); the CI matrix
  installs that suite in disposable Debian 12 and 13 containers with
  `[trusted=yes]` because Debian 13 `sqv` rejects the repository's legacy SHA-1
  metadata signature. This is a CI-only installation workaround; packages are
  still built and smoke-tested on both Debian releases.

## Release assets

`scripts/release-artifacts.sh --artifacts-dir <dir> --version <v> --report-dir <dir> --output-dir <dir> [--sign]`
produces:

- After v0.49.3: `arca-firewall_<version>-1.debian12_amd64.deb` and `arca-firewall_<version>-1.debian13_amd64.deb`. Use `DEBIAN_MAJOR=12 make deb` or `DEBIAN_MAJOR=13 make deb` on the corresponding build host. The CLI reports the upstream version.
- `SHA256SUMS` and `release-manifest.json` (name, size, SHA-256)
- `sbom.cdx.json` (CycloneDX 1.5) and `sbom-terraform-provider.cdx.json`
- `license-review.md`
- `validation-report.json`, `.xml`, `.md` and the signed release's `lab-evidence.json`
- with `--sign`: `<asset>.sigstore.json` bundles for each asset

The local host has no VPP/GoVPP lab and cannot run GitHub Actions or keyless
signing; local validation covers script syntax, checksum/manifest/SBOM
generation, documentation/workflow tests and `make release-validation`.
Actual Debian 12/13 CI execution and Sigstore signing must be verified in the
GitHub Actions run for the tag; they are reported as NOT_RUN locally rather
than claimed as passed.

## Packaging and license review

- `make deb` builds the Debian package with the prebuilt VPP plugin and
  installs the package metadata from `packaging/debian/`.
- `scripts/license-review.sh` and `docs/license-review.md` document dependency
  licenses; a project license file still needs to be chosen by the maintainer.
