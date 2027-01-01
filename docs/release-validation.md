# Automated release validation decisions (v0.48.7)

English | [日本語](release-validation.ja.md)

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
`release_ready` stays `false` locally. For v0.49.3–v0.49.6 the `release` profile
in `release.yml` calls `validation.yml` on the release tag and requires every
mandatory development check and all CI jobs to pass. Label unverified features Experimental.
From v0.49.7, live traffic, HA and performance checks are also required.
The GitHub Release workflow runs the Debian 12/13 package build/install/VPP
API smoke matrix and publishes checksums, SBOM, license review, validation
reports and Sigstore signatures; see [release-automation.md](release-automation.md).
