# Release validation

English | [日本語](release-validation.ja.md)

`make release-validation` runs `scripts/release-validation.sh`. It decides
whether a commit may be published and writes the decision as JSON, JUnit XML and
Markdown. A release is published by pushing a tag; the tag workflow repeats the
whole decision before it signs anything.

## Profiles

| `PROFILE` | Required checks | `release_ready` |
|---|---|---|
| `development` (default) | 11 local checks | Always false |
| `ci` | The 11 development results from the same commit, the race run and one package receipt per Debian release (15) | Always false |
| `release` | The `ci` checks, the lab inventory and thirteen lab tests per Debian release (42) | True only when all 42 pass |

Every required check must be `PASS`. `FAIL`, `SKIP`, `NOT RUN`, a missing
result, a duplicate result and a result recorded as optional all block. The exit
status is `0` and `checks_passed` is `true` only when every required check of
the selected profile passed.

## Version

The top-level `VERSION` file is the only version source. `make`, the package
build, the SBOM and the gate read it. `scripts/check-version.sh` prints it and
fails when `integrations/ansible/galaxy.yml` carries a different version. Given
a tag, it also fails unless the tag is `v<VERSION>`; the release workflow runs
this check first, so a tag that does not match stops before anything is built.

## Development profile

```sh
make release-validation
# or
scripts/release-validation.sh --profile development --report-dir build/validation-report
```

Environment:

- `GO` (default `go`), `PYTHON` (default `python3`)
- `ARCA_ROUTER_DIR`: arca-router checkout for the CLI comparison (default `../arca-router`)
- `ARCA_VALIDATION_FORCE_SKIP`: comma-separated check names to record as `SKIP`, used to confirm that a skipped required check blocks
- `KEEP_TMP=1`: keep the temporary build directory

Checks:

- `go-test`, `terraform-provider-tests`: Go tests of the main module and the Terraform provider, judged per test (see below)
- `go-vet`, `gofmt-check`, `git-diff-check`
- `cross-build-linux-amd64`: the three binaries for linux/amd64
- `ansible-py-compile`, `shell-syntax`
- `license-review`, `sbom-generate`
- `cli-consistency`: the shared CLI acceptance tests. The arca-router comparison tests another product; without a checkout the script prints `SKIP` for it and names that in its result line

Files written to the report directory:

- `validation-report.json`: environment (OS, host, Go version, commit, dirty flag, time), each check with status, duration, reason and command, summary counts, the blocking list, `checks_passed`, `release_ready` and the per-test Go results in `go_tests`
- `validation-report.xml`: JUnit XML; a required `SKIP` or `NOT RUN` is written as a failure
- `validation-report.md`: the same content, including each skipped Go test marked `declared` or `UNEXPECTED`

### Go test results and expected skips

`scripts/go-test-report.py` runs `go test -json` and judges every test. The run
fails when a test fails, when no test passes, when `go test` exits non-zero, or
when a test is skipped without being declared for the profile in
`scripts/expected-skips.json`. A declared entry whose package ran without that
test also fails the run, so the list cannot keep names of removed tests.

Each entry of `scripts/expected-skips.json` names one test, the profiles in
which it may skip, what it needs, and under `release` either the lab test that
runs it or why the release gate does not require it. The tests that the gate
does not require are:

| Test | Reason |
|---|---|
| `TestVPPVLANLive` | Tagged bridging is run by hand with `VPP_TEST_VLAN=1`; the gate covers untagged bridging |
| `TestIPSEngineLive`, `TestIPSEVELive`, `TestIPSSensorLive` | Suricata IDS/IPS is Experimental; the gate covers first-packet delivery in `ips` |
| `TestManagementIaC` | The Terraform provider and Ansible collection are Experimental and are not release assets |

## CI profile

`.github/workflows/validation.yml` runs on every push and pull request:

- `go`: the self-test, the development profile and `go test -race ./...` judged per test with the `ci` skip list.
- `vpp`: Debian 12 and 13 containers. `scripts/ci-install-vpp.sh` installs VPP 26.10 and refuses any package file whose SHA-256 is not in `scripts/vpp-packages.sha256`. FD.io publishes VPP 26.10 for Debian 12 only, so the Debian 13 package is built and tested against the same Debian 12 VPP build. `scripts/build-plugin.sh` builds the plugin with `-Wall -Wextra`, treats implicit declarations and incompatible integer or pointer conversions as errors, and fails when the result has no generated binary API. The job then builds the package, installs it, checks the installed version, the modes of `/etc/arca-firewall` and `config.json`, and the installed plugin, and runs `scripts/vpp-api-smoke.sh` against a real VPP socket.
- `ci`: `make release-validation PROFILE=ci` over the artifacts of both jobs.

The `ci` profile requires:

- `development-provenance`: the development report is for this commit and version, from a clean tree, with `checks_passed` true, and its Go results contain no failure and no undeclared skip
- `go-race`: the race run is for this commit and its results meet the same rule
- `plugin-deb-install-api-debian12`, `plugin-deb-install-api-debian13`: the install receipt names this commit and the package matches its `SHA256SUMS`

### Package contents

`scripts/build-deb.sh` adds to `/usr/share/doc/arca-firewall`:

- `THIRD-PARTY-NOTICES`: the licence files of Go and of every Go module linked into the binaries. The build fails when a module has no licence file.
- `changelog.Debian.gz`, made from `CHANGELOG.md` when that file exists. The version being built must then have a `## [<version>]` section with at least one entry. When its heading carries no date, the entry takes the build date (`SOURCE_DATE_EPOCH`); older entries without a date are left out.
- `copyright`, a copy of the top-level `LICENSE` when that file exists. Tag builds set `REQUIRE_LICENSE=1`, which makes a missing `LICENSE` an error.

## Release thresholds

`scripts/release-gate.json` declares what a release must meet. Changing it is a
reviewed change like any other; the gate reads the file from the tagged commit.

| Field | Meaning |
|---|---|
| `upgrade_from` | The earlier release whose published packages the rehearsal upgrades from and downgrades to. Must be lower than `VERSION` |
| `tcp.min_mbps` | Minimum TCP throughput in Mbps for 0, 1 and 2 VPP workers |
| `tcp.max_drain_ms` | Maximum time from the last write of the throughput stream until the receiver confirms it. A stream whose last segments wait for a retransmission exceeds it |
| `tcp.min_cps` | Minimum new TCP connections per second |
| `tcp.max_p99_ms` | Maximum p99 connection latency |
| `recovery.max_daemon_restart_ms`, `recovery.max_vpp_restart_ms` | Maximum time until the service answers again after a restart |
| `ha.max_failover_ms` | Maximum HA failover time |

`lab_profile` states the VM the values apply to and `derived_from` how they were
chosen. The values are regression bounds for that VM, not performance claims for
other hardware. In the measurements the throughput floor was derived from, one
worker was slower than none in all three runs on Debian 13; the floor is
therefore the same for every worker count.
The HA ceiling is lower than the 8000 ms at which the HA test itself gives up.

## Lab procedure before tagging

Use the Validation run of the commit that will be tagged. Both Debian releases
are measured on dedicated, snapshotted amd64 VMs with VPP 26.10, iproute2,
Python 3, ethtool and passwordless sudo.

```sh
gh run download "$RUN_ID" -D build/evidence
make release-validation PROFILE=ci
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o af.test ./internal/dataplane
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o daemon.test ./internal/daemon
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o ha.test ./internal/ha
```

### Functional tests

In a private staging directory on each VM place the three test binaries,
`scripts/release-lab.sh`, `scripts/vpp-*`, `scripts/junos-cli-live.py`, `scripts/logical-systems-live.py`, `scripts/logical-systems-pair.py`, `scripts/application-identification-live.py`, an executable `./ethtool`, and the package and `SHA256SUMS` from the matching
`candidate-*` artifact. Strip the `dist/` prefix in the staged checksum file.
Run `bash release-lab.sh "$SHA" "$(cat VERSION)"` and copy `logs/*.log` to
`build/lab/12/` or `build/lab/13/`. Discard the logs of an interrupted run.

Every entry starts its own VPP instances. If the package is installed on the
VM, stop `arca-firewalld`, `arca-firewall-vpp-ifaces` and `vpp` first. With
them running, a VM with 4 GiB of memory and 2 GiB of hugepages ran out of
memory in `ha`.

| Log | Content |
|---|---|
| `routed`, `bridged` | IPv4 and IPv6 permit, block, fence, renew, expire and default deny with one packet each; binary API and CLI agreement with two workers; routed QoS counters (16 packets, 736 bytes, no drops); bridge setup |
| `writes` | Lease, block, session delta and NAT rule writes over the binary API and the nine `arca-fw show` commands; a source NAT range of two ports that runs out (4 datagrams sent, 3 received, 1 drop, 1 NAT failure, a released port used again) |
| `ips` | 16 first-packet cases (UDP and initial SYN, allow and deny, IPv4 and IPv6, routed and bridged), each delivered once or not at all |
| `dhcp` | DHCPv4 through VPP: 6 direct, 4 relayed and 4 forwarded packets, renewal and persistence |
| `ipsec` | An IPv4 and an IPv6 tunnel without an SA, one packet in each direction: both forwarded in cleartext when the plugin does not know the tunnel endpoints, none forwarded and two drops counted when it does |
| `ha` | Two VPP instances and a witness: fencing, 33 SNAT round trips after failover, failover time, synchronisation |
| `alarms` | [Resource and consistency alarms](dataplane-health.md) raised and cleared at their thresholds |
| `junos-cli` | The packaged daemon and plugin with two workers, driven through the CLI socket by `scripts/junos-cli-live.py`: `show version`, `show configuration <path>`, `show security match-policies`, the output of `show configuration` loaded back with `load override`, `load merge`, `configure private` with and without a conflict, `configure exclusive`, edits while `commit confirmed 1` is pending and its rollback after one minute; `source-nat interface` with IPv4 UDP and TCP: translation to the address of the output interface, a changed and a removed address, a second output interface, link down, and 16 datagrams that are dropped and counted while the interface has no address |
| `logical-systems` | The packaged daemon and plugin with two workers, driven through the CLI socket by `scripts/logical-systems-live.py`: two logical systems with the same addresses, zone and policy names next to the root system, with IPv4 and IPv6 UDP; forwarding inside a system and none between systems; the sessions, policies and commits of two users who are bound to different systems; what such a user is refused; `flow-session` maximum and reservation of security profiles; source NAT and a static route in one system; removal of a system. Every datagram is sent once, and sent, received and dropped are compared with the counters of each system. Then `scripts/logical-systems-pair.py` runs two VPP instances without workers as an HA pair: the sessions of a logical system synchronized by a full import, by deltas as text and through the Binary API and by the HA managers; the established flows forwarded and new flows dropped at the maximum after a switchover; the drop counters of each node; the time of the switchover |
| `application-identification` | `scripts/application-identification-live.py`, three times. Routed, with the packaged daemon, `arcafwctl` and plugin and two workers: frames built by hand for HTTP, TLS, SSH, DNS, QUIC and NTP and for flows without a signature, over IPv4 and IPv6, with sent, delivered and dropped compared with the counters of the plugin; the packets before identification, out of order, without a SYN and in fragments; a policy inserted and removed while flows are being identified; the sessions through the Binary API. Then policies with `dynamic-application` configured through the CLI, with relative input, `insert`, a private candidate under the lock of another session, `rollback` and an unconfirmed `commit confirmed`, and real clients and servers on both sides: which exchanges are answered, under which policy and application, and what the show commands and the log report. Bridged, with the packaged plugin and two workers: the hand-built frames again. On an HA pair of two VPP instances without workers: the applications of the sessions synchronized by a full import, by deltas as text and through the Binary API and by the HA managers; the established flows forwarded and new flows identified after a switchover; the time of the switchover |

### TRex

Prepare the generator VM and the two isolated bridges as described under
[performance](performance.md#reproducing-the-measurements), with each Debian
release as DUT, and use the staging directory left by `release-lab.sh`. Give
the DUT more than 4 vCPUs for this entry: VPP runs four workers and does not
start with them on 4 vCPUs. Run
`vpp-trex-run.py` with `v2 --commit --release-lab --pps 128000` and save its
output as `build/lab/<12|13>/trex-128000.log`. The gate requires five seconds at
128,000 pps with at least 95% of the offered rate, no missing packet, and 20
commits that overlap the traffic.

### Upgrade rehearsal

The rehearsal replaces packages, edits the VPP startup configuration and stops
services. Run it only on a disposable VM (4 vCPU, 4 GiB, `cpu { main-core 1 }`,
two RX queues per data port, GRO off on the data ports, SSH on a separate
management interface).

1. Install the published package of the `upgrade_from` release for the Debian release of the DUT, and configure a `trust` to `untrust` TCP/5201 permit policy named `bench`. The package version is `<upgrade_from>-1.debian<release>`; the script refuses a package with another version, such as one rebuilt from the tag.
2. In `/var/tmp` on the DUT save `arcafwctl backup previous.backup` and `arcafwctl show configuration '|' display json >previous.conf`, and place the installed package as `previous.deb`, the candidate for the same Debian release as `candidate.deb`, and `scripts/operational-baseline.sh`. Create `/var/tmp/allow-freeze`; the script refuses to run without it.
3. Build `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o tcp-baseline scripts/tcp-baseline.go` and place it in `/var/tmp` on two separate 1-vCPU endpoints. On each, create the namespace `freeze` with the test interface `fw0` and route between the subnets through the DUT. A macvlan interface in bridge mode on the data port of the endpoint can serve as `fw0`. On the server run `ip netns exec freeze /var/tmp/tcp-baseline listen 198.18.51.2:5201`.
4. From the checkout run `python3 scripts/freeze-lab.py DUT CLIENT SERVER "$SHA" >build/lab/12/freeze.log` with SSH destinations, then the same for 13. Restore the snapshots afterwards.

The script upgrades to the candidate, restores the earlier backup, measures
service recovery and TCP with 0, 1 and 2 workers, downgrades again and compares
the configuration in JSON format after every step. Keep the earlier backup for a real
rollback: a configuration that uses settings of the newer release may not load
in the older one.

### Collecting the evidence

```sh
python3 scripts/validation_profiles.py build/evidence build/lab
make release-validation PROFILE=release
```

The first command checks every log against the thresholds and writes
`build/evidence/lab-evidence.json` and `build/evidence/lab-logs.tar.gz`. Review
the logs, create a draft GitHub Release for the tag, attach both files to it and
then push the tag.

## What the lab evidence shows

Each log starts with the commit, version, Debian release and package SHA-256 it
was measured with, a host record (host name, OS, kernel, VPP version) and start
and end times. `lab-evidence.json` holds, per test, that host record, the times,
the SHA-256 of the raw log and the measurement lines. The `release` profile
does not trust the summary: it reads each raw log from `lab-logs.tar.gz`,
derives the entry again, applies the thresholds and requires the result to equal
the attached entry. The package hash in the log must be the hash of the package
that the tag workflow built. Any log that contains `SKIP`, `FAIL` or `NOT RUN`
is rejected. Both files are published and signed with the other assets, so the
measurements behind a release can be read by anyone.

This does not prove where the logs came from. They are text files attached by a
person who may edit the draft release; the host record and the times are written
by the lab host itself, and nothing attests the hardware or that the package was
the one under test. The gate therefore detects incomplete, inconsistent, stale
or below-threshold evidence, and relies on the person who attaches the logs for
their origin.

## Tagging and publication

`.github/workflows/release.yml` runs on a `v*` tag:

1. `version`: the tag must match `VERSION`.
2. `validate`: the whole Validation workflow for the tagged commit.
3. `publish`: requires a draft release, downloads `lab-evidence.json` and `lab-logs.tar.gz` from it, runs `make release-validation PROFILE=release` and requires `release_ready` for this commit and version. It then assembles the packages, checksums, SBOMs, licence review, reports and lab files, signs each with keyless Sigstore and publishes the release. See [release-automation.md](release-automation.md).

A changed commit produces different packages, so it needs a new lab run.

## Outside the gate

Physical NICs, VM power loss, sustained load, live DHCPv6-PD links, tagged
bridging and the Experimental features listed above are not measured by this
gate. 256,000 pps trials are reported in the release notes, including loss, and
do not affect readiness.

## Self-test

```sh
make release-validation-selftest
```

It needs Go and Python but no VPP or lab, and checks that:

- a report with a skipped or failed required check exits non-zero and is written as not ready in all three formats
- `check-version.sh` rejects a tag or collection version that differs from `VERSION`
- `scripts/test-validation-profiles.py`: the profile decisions reject missing, duplicate, downgraded, below-threshold, mismatched and tampered evidence, undeclared Go skips, and a report that is not ready before signing
- `scripts/test-vpp-ifaces.sh`: the interface setup script reports rejected VPP commands, with a stand-in `vppctl`
- `scripts/test-packaging.sh`: the maintainer scripts create and keep the configuration with the intended modes and never enable or start a service, and the Debian changelog conversion
- the IPS delivery matrix accepts the complete result and rejects incomplete ones
- release asset assembly produces checksums, manifest and SBOMs
