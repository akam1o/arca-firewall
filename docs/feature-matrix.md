# Feature support matrix

English | [日本語](feature-matrix.ja.md)

This page is the single source of truth for what arca-firewall supports. Other
documents describe how a feature is configured; this page says how far it has
been verified and what is known to be missing.

## Supported platforms

| Item | Supported |
| --- | --- |
| Operating system | Debian 12 (bookworm) and Debian 13 (trixie), amd64 |
| Data plane | FD.io VPP 26.10 (`vpp (>= 26.10), vpp (<< 26.11)`) |
| Interfaces | AF_PACKET v2 host interfaces on virtual machines |
| Package | `arca-firewall_<version>-1.debian<12\|13>_amd64.deb` |

Physical NICs, DPDK drivers and other distributions or architectures have not
been tested.

## Support status

- **Stable**: the release gate exercises the feature with real traffic or real
  processes on both Debian 12 and Debian 13, and every gate entry passes for
  the release. Only the behaviour named in the evidence column is covered;
  anything listed under known gaps is not.
- **Experimental**: the feature ships and can be configured, but the release
  gate does not exercise it. It may change or be removed in a minor release,
  and defects in it are not treated as release blockers. The table gives the
  highest verification level reached and what is missing.
- **Not supported**: not implemented, or accepted by the configuration but not
  enforced.

## Verification levels

| Level | Meaning |
| --- | --- |
| L0 | Source inspection |
| L1 | Unit tests |
| L2 | Model, fake data plane or mock tests |
| L3 | Real processes and sockets (VPP 26.10, daemon, witness) |
| L4 | Real traffic forwarded by VPP |
| L5 | Physical NIC |
| L6 | 168-hour sustained load |

No feature has reached L5 or L6. Neither is a release requirement, and
neither has been run (`NOT_RUN`).

## Release gate

The `release` profile in `scripts/validation_profiles.py` defines the gate.
Besides build, unit, race, licence-review and SBOM checks, it requires the lab
entries below to pass on Debian 12 and on Debian 13. Each runs on a 4-vCPU
virtual machine, except `trex-128000`: its four workers need more vCPUs.
[Release validation](release-validation.md) describes how the gate is run and
reported.

| Gate entry | What it exercises |
| --- | --- |
| `plugin-deb-install-api` | Builds the plugin and package, installs the package and queries the plugin over the VPP Binary API socket. |
| `routed` | A private VPP instance with the packaged plugin and 2 workers, driven by test binaries in network namespaces. Single UDP datagrams over IPv4 and IPv6 for permit, default deny, address block and unblock, and HA lease fence, renewal and expiry. QoS class counters. Binary API results compared with the plugin CLI. |
| `bridged` | The same probes through an untagged bridge domain, plus TCP across the bridge. |
| `writes` | Write requests over the VPP Binary API socket to a private VPP instance: HA lease, address and flow blocks, session deltas and NAT rules, and all nine `arca-fw show` commands. The NAT test also uses up a source NAT range of two ports with UDP: the third flow is dropped and counted as a NAT failure, and after a session is removed the next flow gets the released port. |
| `ips` | First-packet hold and release through a test verdict adapter: routed and bridged, IPv4 and IPv6, a single UDP datagram and a first TCP SYN, delivered once when allowed and never when denied. IPv4 destination NAT before inspection. |
| `dhcp` | The Go DHCPv4 server and relay model against UDP sockets opened by the test; VPP only forwards the UDP packets. |
| `ipsec` | A private VPP instance with an IPv4 and an IPv6 IP-in-IP tunnel that have no SA. A datagram routed into the tunnel and a cleartext IP-in-IP packet from the address of the peer are forwarded when the plugin configuration lacks the tunnel endpoints and dropped when it has them. No IKEv2 negotiation. |
| `ha` | Two VPP instances in one virtual machine with a witness: session synchronisation and a witness-driven handover of an IPv4 UDP source-NAT session, 0 workers. The handover has to complete within `ha.max_failover_ms`. |
| `alarms` | Session, NAT-port and IPS-buffer usage alarms at warning and critical thresholds, and detection of a data plane that no longer matches the committed configuration. |
| `junos-cli` | A private VPP instance with the packaged plugin and 2 workers, and the packaged `arca-firewalld`, driven through the CLI socket: the Junos-style commands added in release 1.1.0 (display and load of the curly-brace format, `show version`, `show configuration <path>`, `show security match-policies`, `configure private` and `configure exclusive`, edits while a `commit confirmed` is pending and its rollback), and `source-nat interface` with IPv4 UDP and TCP, including a changed, a removed and a missing interface address. |
| `logical-systems` | Added for release 1.2.0. A private VPP instance with the packaged plugin and 2 workers, and the packaged `arca-firewalld`, driven through the CLI socket: two logical systems with the same addresses and names next to the root system, single IPv4 and IPv6 UDP datagrams inside each system and none between systems, the commands and commits of users who are bound to different systems, the session maximum and reservation of security profiles, source NAT and a static route in one system, and the removal of a system. Then two VPP instances without workers as an HA pair: the synchronization of the sessions of a logical system (all sessions, deltas as text and through the Binary API, the HA managers), forwarding and the maximum after a switchover, and the drop counters of each node. |
| `application-identification` | Added for release 1.3.0. `scripts/application-identification-live.py`, three times. A private VPP instance with the packaged plugin and 2 workers, and the packaged `arca-firewalld` and `arcafwctl`: frames built by hand for HTTP, TLS, SSH, DNS, QUIC, NTP and flows without a signature, over IPv4 and IPv6, with the frames sent, delivered and dropped compared with the counters of the plugin, and the sessions through the Binary API; then policies with `dynamic-application` configured through the CLI, with real clients and servers on both sides. The hand-built frames again across a bridge domain with the packaged plugin and 2 workers. Then two VPP instances without workers as an HA pair: the applications of the synchronized sessions (all sessions, deltas as text and through the Binary API, the HA managers), forwarding and identification after a switchover, and the time of the switchover. |
| `freeze` | The installed package and its systemd services: upgrade from the published package of an earlier release (0.50.0 for release 1.0.0, 1.0.0 for release 1.1.0, 1.1.0 for release 1.2.0, 1.2.0 for release 1.3.0), `arcafwctl restore`, CLI query load, daemon and VPP restart recovery, TCP runs with 0, 1 and 2 workers holding 200 connections, and downgrade. Restart recovery and the TCP runs have to meet the thresholds below. |
| `trex-128000` | 128,000 packets per second of UDP from a separate generator VM through 4 workers: 640,000 packets with no loss, 8,192 sessions and 20 commits during traffic. |

The thresholds are set in `scripts/release-gate.json`: at least 1,450 Mbps of
TCP throughput with 0, 1 and 2 workers alike, at most 100 ms from the last
write of that stream until the receiver confirms it, at least 8,000 connections per
second, a connect time of at most 25 ms at the 99th percentile, at most
2,500 ms to recover from a daemon restart and 3,000 ms from a VPP restart, and
at most 7,000 ms for an HA failover. They are regression bounds for the 4-vCPU
lab virtual machine, derived from lab measurements, and not
performance claims for other hardware.

### State of the evidence

The gate has run in full three times: on the v0.50.0 commit, where all 32
checks it then had passed, and on commit `ffcb7d1` and on the release commit
of 1.0.0, `d8abdc3`, where all 36 checks it had at release 1.0.0 passed. Where a row in the
tables below cites a gate entry, that entry passed on `d8abdc3`.

The gate of release 1.0.0 had 36 checks: compared with v0.50.0 it added the
`writes` and `ipsec` entries for each Debian release, applied the thresholds
above and required the raw lab logs (`lab-logs.tar.gz`). The `junos-cli` entry
was added for release 1.1.0, so the gate has 38 checks from that release
on. The `logical-systems` entry was added for release 1.2.0, so the gate has
40 checks from that release on. The `application-identification` entry was
added for release 1.3.0, so the gate has 42 checks from that release on. The
code has also changed since v0.50.0; the
[changelog](../CHANGELOG.md) lists the changes under 1.0.0.

#### Gate run on commit `ffcb7d1`

The `release` profile was run on commit `ffcb7d1`, which carries version
0.50.0 and contains every change listed under 1.0.0 except the release that
`freeze` upgrades from. All 36 checks
passed: the 15 checks of the `ci` profile, the check of the lab evidence files
(`lab-inventory`) and the 10 lab entries on each of Debian 12 and Debian 13.
The packages were the ones that the CI run of that commit built, and each lab
log records their SHA-256. Each log was judged by its content with
`scripts/validation_profiles.py` and `scripts/release-gate.json`, not by the
exit code.

| Lab entry | Debian 12 | Debian 13 |
| --- | --- | --- |
| `routed`, `bridged`, `writes`, `ips`, `dhcp`, `ipsec`, `alarms` | `PASS` | `PASS` |
| `ha` | `PASS`, first round trip after 4,769.247 ms | `PASS`, first round trip after 5,023.856 ms |
| `freeze` | `PASS` | `PASS` |
| `trex-128000` | `PASS`, 640,000 of 640,000 packets received at 127,834.6 packets per second | `PASS`, 640,000 of 640,000 packets received at 127,778.0 packets per second |

The Debian 12 VM ran kernel 6.1.0-59. On Debian 13, `freeze` ran on a VM with
kernel 6.12.122 and the other entries on a VM with kernel 6.12.121. VPP was
26.10.0-58 on every VM. The measurements are in
[performance](performance.md#measured-results).

The run differed from the lab profile and from a release in these points:

- `trex-128000` ran with 6 vCPUs on the firewall VM. With 4 vCPUs, VPP does
  not start with the four workers of the entry (`no available cpus to be used
  for the 'workers' thread #3`). The other entries ran with 4 vCPUs.
- The 0.48.0 package that `freeze` upgrades from was built in the lab from its
  tag on Debian 13, and the same file was used on Debian 12.
- The profile was run from a checkout. The tag workflow was not run, so the
  creation, signing and publication of a release were not exercised, and the
  evidence files (`lab-evidence.json`, `lab-logs.tar.gz`) are not published.

#### Gate of release 1.0.0

The gate is bound to a commit, so the run on `ffcb7d1` did not count for the
release. The `release` profile was run again on the release commit `d8abdc3`,
and all 36 checks passed. The packages were the ones that the CI run of that
commit built. The tag workflow built them again with the same SHA-256,
evaluated the profile with the lab evidence, signed the files and published
the release, so the packages that the lab ran are the published ones. The
validation report, the lab evidence (`lab-evidence.json`) and the raw logs
(`lab-logs.tar.gz`) are attached to release 1.0.0.

| Lab entry | Debian 12 | Debian 13 |
| --- | --- | --- |
| `routed`, `bridged`, `writes`, `ips`, `dhcp`, `ipsec`, `alarms` | `PASS` | `PASS` |
| `ha` | `PASS`, first round trip after 4,972.908 ms | `PASS`, first round trip after 4,973.196 ms |
| `freeze` | `PASS`, upgrade from the published 0.50.0 package and downgrade to it | `PASS`, upgrade from the published 0.50.0 package and downgrade to it |
| `trex-128000` | `PASS`, 640,000 of 640,000 packets received at 127,441.8 packets per second | `PASS`, 640,000 of 640,000 packets received at 127,580.6 packets per second |

The Debian 12 VM ran kernel 6.1.0-59 and the Debian 13 VM kernel 6.12.122;
all entries of a Debian release ran on one VM. VPP was 26.10.0-58. The
measurements are in [performance](performance.md#measured-results).

- `trex-128000` ran with 6 vCPUs on the firewall VM, as on `ffcb7d1`. The
  other entries ran with 4 vCPUs.
- After `trex-128000` on Debian 13, `vppctl show errors` listed 21
  `tx sendto temporary failure` on the egress host interface. Every packet
  was delivered. On Debian 12 it listed no counter.
- The published files were verified with the commands of the
  [installation guide](install.md#verify-the-release): cosign 3.1.7 reported
  `Verified OK` for `SHA256SUMS`, both packages and the nine other signed
  files, refused `SHA256SUMS` when given the identity of another tag, and
  every file matched `SHA256SUMS`. The check ran on macOS, not on a Debian
  host.

After `ffcb7d1` the version number, the release that `freeze` upgrades from,
the build script for the Debian changelog of the package and documents
changed. `upgrade_from` is 0.50.0 instead of 0.48.0, and `freeze` accepts
only the published package of that release. `scripts/deb-changelog.sh` failed
under mawk, the awk of Debian, on an entry longer than 8192 bytes, which the
1.0.0 entry is; it now joins the text without `sprintf`. The plugin, the
daemon and the maintainer scripts of the package did not change.

#### Gate of release 1.1.0

The gate of release 1.1.0 has 38 checks: the 36 of release 1.0.0 and the
`junos-cli` entry on each of Debian 12 and Debian 13. `upgrade_from` is
1.0.0, so `freeze` upgrades from the published 1.0.0 package and downgrades
to it. The thresholds are unchanged.

All 38 checks passed on the release commit `63c1882`, with the packages that
CI built for that commit. The kernel of the Debian 12 VM was 6.1.0-59 and
that of the Debian 13 VM 6.12.122; each Debian release ran every entry on one
VM, with VPP 26.10.0-58. The tag workflow built the packages again, required
lab evidence that was recorded for the tagged commit with packages of the
same SHA-256, evaluated the `release` profile, and then signed and published
the release. The validation report, the lab evidence (`lab-evidence.json`)
and the raw logs (`lab-logs.tar.gz`) of that run are attached to release
1.1.0, and the measurements are in
[performance](performance.md#measured-results). Where a table of this
document cites a gate entry on `d8abdc3`, that entry also passed on
`63c1882`.

- `junos-cli` passed every step on Debian 12 and 13, with 2 workers. For
  `source-nat interface`, 16 UDP flows and 4 TCP connections left with the
  address of the output interface and were answered, removing the address
  closed its sessions, and an output interface without an address delivered
  0 of 16 packets and counted 16 as dropped.
- `freeze` found `show configuration | display json` identical after the
  upgrade from the published 1.0.0 package, after the restore of the 1.0.0
  backup and after the downgrade. Its lab configuration has zones and one
  policy. The [changes in 1.1.0](compatibility.md#changes-in-110) that
  concern stored set files, NAT rules and private or confirmed commits were
  not exercised across the upgrade (`NOT_RUN`).
- `trex-128000` ran with 6 vCPUs on the firewall VM, and the other entries
  with 4. After it, `vppctl show errors` listed 19
  `tx sendto temporary failure` on the egress host interface on Debian 12
  and 21 on Debian 13, and no other counter. Every packet was delivered.
- The published files were verified with the commands of the
  [installation guide](install.md#verify-the-release): cosign 3.1.7 reported
  `Verified OK` for `SHA256SUMS`, both packages and the nine other signed
  files, refused `SHA256SUMS` when given the identity of another tag, and
  every file matched `SHA256SUMS`. The published packages have the SHA-256
  of the packages that ran in the lab. The check ran on macOS, not on a
  Debian host.

#### Gate of release 1.2.0

The gate of release 1.2.0 has 40 checks: the 38 of release 1.1.0 and the
`logical-systems` entry on each of Debian 12 and Debian 13. `upgrade_from` is
1.1.0, so `freeze` upgrades from the published 1.1.0 package and downgrades
to it. The thresholds are unchanged.

All 40 checks passed on the release commit `a51e14c`, with the packages that
CI built for that commit. The kernel of the Debian 12 VM was 6.1.0-59 and
that of the Debian 13 VM 6.12.122; each Debian release ran every entry on one
VM, with VPP 26.10.0-58. The tag workflow built the packages again, required
lab evidence that was recorded for the tagged commit with packages of the
same SHA-256, evaluated the `release` profile, and then signed and published
the release. The validation report, the lab evidence (`lab-evidence.json`)
and the raw logs (`lab-logs.tar.gz`) of that run are attached to release
1.2.0, and the measurements are in
[performance](performance.md#measured-results). Where a table of this
document cites a gate entry on `d8abdc3` or on `63c1882`, that entry also
passed on `a51e14c`.

- `logical-systems` passed every step on Debian 12 and 13: the 15 steps
  with the packaged daemon and a VPP instance with 2 workers (A1 to B7), and
  the 8 steps on an HA pair of two VPP instances without workers (H1 to H8).
  None of the 16 and 9 packets that led into another system was delivered,
  and all were counted as dropped. In the switchover by the HA managers the
  established flows were delivered 4,730 ms after the stop on Debian 12 and
  4,478 ms after it on Debian 13. The entry sends UDP only. TCP, ICMP and
  load in a logical system, the daemon synchronizing the configuration of
  an HA pair, an HA pair with several workers, the login from an OS account
  and an upgrade or downgrade with logical systems in the configuration
  were not run (`NOT_RUN`); the
  [run](logical-systems.md#run-in-the-gate-of-release-120) lists them.
- `freeze` found `show configuration | display json` identical after the
  upgrade from the published 1.1.0 package, after the restore of the 1.1.0
  backup and after the downgrade. Its lab configuration has zones and one
  policy, and no logical system. The
  [changes in 1.2.0](compatibility.md#changes-in-120) were not exercised
  across the upgrade (`NOT_RUN`).
- `trex-128000` ran with 6 vCPUs on the firewall VM, and the other entries
  with 4. After it, `vppctl show errors` listed no counter on either Debian
  release. Every packet was delivered.
- The published files were verified with the commands of the
  [installation guide](install.md#verify-the-release): cosign 3.1.7 reported
  `Verified OK` for `SHA256SUMS`, both packages and the nine other signed
  files, refused `SHA256SUMS` when given the identity of another tag, and
  every file matched `SHA256SUMS`. The published packages have the SHA-256
  of the packages that ran in the lab. The check ran on macOS, not on a
  Debian host.

#### Gate of release 1.3.0

The gate of release 1.3.0 has 42 checks: the 40 of release 1.2.0 and the
`application-identification` entry on each of Debian 12 and Debian 13.
`upgrade_from` is 1.2.0, so `freeze` upgrades from the published 1.2.0
package and downgrades to it. The thresholds are unchanged.

All 42 checks passed on the release commit `6441ef7`, with the packages that
CI built for that commit. The kernel of the Debian 12 VM was 6.1.0-59 and
that of the Debian 13 VM 6.12.122; each Debian release ran every entry on one
VM, with VPP 26.10.0-58. The tag workflow built the packages again, required
lab evidence that was recorded for the tagged commit with packages of the
same SHA-256, evaluated the `release` profile, and then signed and published
the release. The validation report, the lab evidence (`lab-evidence.json`)
and the raw logs (`lab-logs.tar.gz`) of that run are attached to release
1.3.0, and the measurements are in
[performance](performance.md#measured-results). Where a table of this
document cites a gate entry on `d8abdc3`, on `63c1882` or on `a51e14c`, that
entry also passed on `6441ef7`.

- `application-identification` passed every step on Debian 12 and 13: the
  22 routed steps with the packaged daemon and a VPP instance with 2 workers
  (A1 to A8 and B1 to B6), the 15 bridged steps with the packaged plugin and
  2 workers (A1 to A8), and the 5 steps on an HA pair of two VPP instances
  without workers (H1 to H5). Routed and bridged, 246 of the 290 hand-built
  frames were delivered and 44 were dropped. Of the 53 exchanges of real
  clients and servers 32 were answered, 20 were refused and one was left
  unidentified. On the HA pair 52 of 56 frames were delivered and 4 were
  dropped. All of this is as expected. The HA managers elected the standby
  4,375 ms after the active manager was killed on Debian 12 and 4,627 ms
  after it on Debian 13. 4 workers, the daemon on a bridged path,
  `dynamic-application` together with NAT, a logical system, screens or a
  schedule, the management APIs with real processes, the daemon
  synchronizing the configuration of an HA pair and an upgrade or downgrade
  with `dynamic-application` in the configuration were not run (`NOT_RUN`);
  the [run](application-identification.md#run-in-the-gate-of-release-130)
  lists them.
- `logical-systems` and `junos-cli` passed every step on both Debian
  releases. In the switchover by the HA managers of `logical-systems` the
  established flows were delivered 4,732 ms after the stop on Debian 12 and
  4,782 ms after it on Debian 13.
- `freeze` found `show configuration | display json` identical after the
  upgrade from the published 1.2.0 package, after the restore of the 1.2.0
  backup and after the downgrade. Its lab configuration has zones and one
  policy, and no `dynamic-application`. The
  [changes in 1.3.0](compatibility.md#changes-in-130) were not exercised
  across the upgrade (`NOT_RUN`).
- `trex-128000` ran with 6 vCPUs on the firewall VM, and the other entries
  with 4. After it, `vppctl show errors` listed 28
  `tx sendto temporary failure` on the egress host interface on Debian 12
  and 136 on Debian 13, and nothing else. Every packet was delivered.
- The published files were verified with the commands of the
  [installation guide](install.md#verify-the-release): cosign 3.1.7 reported
  `Verified OK` for `SHA256SUMS`, both packages and the nine other signed
  files, refused `SHA256SUMS` when given the identity of another tag, and
  every file matched `SHA256SUMS`. The published packages have the SHA-256
  of the packages that ran in the lab. The check ran on macOS, not on a
  Debian host.
- Physical NICs (L5) and sustained load (L6) were not run (`NOT_RUN`).
  Neither is a release requirement.

#### Lab run on commit `03b90c1`

Before the gate run above, the lab entries except `trex-128000` were run on
commit `03b90c1`, on Debian 12 (kernel 6.1.0-59) and Debian 13 (kernel
6.12.121) with VPP 26.10.0-58. The packages were built in the lab from that
commit, not by CI, so this was not a gate run. Between `03b90c1` and
`ffcb7d1` the plugin source did not change; the daemon, the package contents,
the gate thresholds and the TCP measurement tool did.

| Lab entry | Debian 12 | Debian 13 |
| --- | --- | --- |
| `dhcp`, `ipsec`, `alarms`, `routed`, `bridged`, `writes`, `ips` | `PASS` | `PASS` |
| `ha` | `PASS`, first round trip after 4,972.730 ms | `PASS`, first round trip after 5,024.110 ms |
| `freeze` | `PASS`, one run | `PASS`, three runs |
| `trex-128000` | `NOT_RUN`, the lab had no generator VM | `NOT_RUN` |

Each log was judged by its content with the check that the gate applies
(`scripts/validation_profiles.py` and `scripts/release-gate.json`), not by the
exit code. A summary of the `freeze` measurements of this run is in
[performance](performance.md#measured-results).

The Debian 13 package of that commit was also installed on a firewall VM
between a client VM and a server VM, with no worker. The following checks
went through the installed services (L4). They are single runs and not part
of the gate.

| Check | Expected | Measured |
| --- | --- | --- |
| 1,000 UDP datagrams that a policy permits | 1,000 received | 1,000 received and 1,000 replies; policy hits +1,000, default drops +0 |
| 1,000 UDP datagrams that no policy permits | None received | 0 received; default drops +1,000 |
| TCP stream, AF_PACKET v2 host interfaces | No stall | Two streams, 4,203.31 and 3,976.50 Mbps, confirmed 4.123 and 3.132 ms after the last write. `tx sendto temporary failure` stayed 0, and the queueing discipline of the egress interface counted 3,537,382 packets sent and none dropped |
| TCP stream with `ARCA_VPP_AF_PACKET=default` (AF_PACKET v3) | No stall | Three streams, 2,319.49 to 2,552.25 Mbps, confirmed 15.3 to 15.5 ms after the last write |
| `commit confirmed 1` of a policy that permits UDP, left unconfirmed | Permitted until the deadline, removed 60 s after the commit | 20 of 20 datagrams received before the deadline. The daemon rolled back 60 s after the commit; then 0 of 20 received, default drops +20, and the policy was gone from the configuration |
| `rollback rescue` and `commit`, with a NAT rule-set and two policies that the rescue configuration lacks | The three are removed | Removed. 0 of 20 datagrams of a removed policy received, default drops +20 |
| Source NAT without `port-range`, 1,000 UDP flows | Translated ports within 1024-65535 | 1,000 received from the translated address, with the 1,000 source ports 1024 to 2023; 1,000 replies returned; no translation failure |
| IKEv2 tunnel with a pre-shared key and IPv4 endpoints to a second firewall VM with the same package, 200 TCP connections | 200 connected, ESP only on the wire | 200 connected. 800 ESP packets from the firewall on the wire, equal to the tunnel counters of both firewalls. No cleartext between the firewalls or on the server VM |
| The same tunnel with no SA (profile deleted on the peer, VPP restarted on the firewall), 20 TCP connections | None connected, no cleartext | 0 connected. 3 IKE packets and nothing else on the wire |

The two TCP rows were measured with GRO off on the data ports of the firewall
VM and `gso_max_size 1500` on the client, the conditions of the upgrade
rehearsal. With GRO on, which is the default of the VM, three streams over
AF_PACKET v2 measured 4,599.98 to 4,836.51 Mbps, and the time from the last
write to the confirmation was 0.276 to 1.493 ms.

In two of these runs the first packet after a VPP restart was lost: 19 of 20
datagrams and 4 of 5 connections arrived. VPP drops the packet that starts
ARP resolution of the next hop. The runs in the table were made after the
address had been resolved.

The state of the changes made after v0.50.0 is:

| Area | Verification of the changes made after v0.50.0 |
| --- | --- |
| Release gate | `PASS` on `ffcb7d1` and on the release commit `d8abdc3`, as shown above: all 36 checks, with the packages that CI built. |
| VPP plugin: policy-based routing by FIB index, QoS token buckets, dropping of unparsable IPv6 packets, the receive-interface bound in postrouting, prefix parsing | Built against the VPP 26.10 headers and loaded into VPP by the lab entries on `03b90c1`, on `ffcb7d1` and on `d8abdc3` (L3). Policy-based routing was run with traffic once, outside the gate, on `6044592`: IPv4 UDP steered into the table of a WAN link ([lab run](routing.md#lab-run-of-routing-instances-and-policy-based-routing)). No lab entry sends a packet through a rate limit, an unparsable IPv6 packet, or a packet with a receive interface index of 1024 or higher: L4 is `NOT_RUN` for these changes. |
| Routing tables of routing instances and WAN links, binding of interfaces to them, static routes of an instance, routes between tables (`next-table`) | Go unit and model tests (L1, L2), and one [lab run](routing.md#lab-run-of-routing-instances-and-policy-based-routing) on `6044592` outside the gate (L3, L4): 69 checks passed on Debian 13 with VPP without worker threads. The gate has no entry for them, and the run lists what is `NOT_RUN`. |
| VPP plugin: IP-in-IP between the endpoints of an IPsec profile is dropped | `ipsec` on `03b90c1`, on `ffcb7d1` and on `d8abdc3` (L4), and the tunnel checks above. |
| Authentication and limits of the management interfaces, HA token, TLS and configuration sequence, external authentication, SNMPv3, file modes, `commit confirmed` timer | Go unit tests (L1). The `commit confirmed` timer was also run once on the installed package, as shown above. The rest has not been run on Debian, with real VPP or in the lab. |
| Daemon control of the data plane: bond modes, commit checks for screens and IPsec, ESP lifetime, source NAT port range, default IPS failure policy, reporting of routes that VPP refuses, masking of keys, checks of command and output paths, capture directory | Go unit tests (L1). The default source NAT port range was also run with traffic, by `writes` and by the check above. The rest has not been run against VPP (L3 and L4 `NOT_RUN`). |
| Package scripts, the interface helper and the transmit path of the host interfaces | Shell tests with stand-in commands (L2), and `freeze` on `03b90c1`, on `ffcb7d1` and on `d8abdc3`: upgrade, restart recovery, TCP and downgrade on Debian 12 and 13. The upgrade was from 0.48.0 in the first two runs and from the published 0.50.0 package on `d8abdc3`; the configuration file stayed unchanged. `trex-128000` passed on `ffcb7d1` and on `d8abdc3` with the changed transmit path. Afterwards `vppctl show errors` listed no `tx sendto temporary failure` on `ffcb7d1` and on Debian 12 on `d8abdc3`, and 21 on Debian 13 on `d8abdc3`, where every packet was delivered. On `63c1882`, where `freeze` upgraded from the published 1.0.0 package, it listed 19 on Debian 12 and 21 on Debian 13, and every packet was delivered. On `a51e14c`, where `freeze` upgraded from the published 1.1.0 package, it listed no counter on either release, and every packet was delivered. On `6441ef7`, where `freeze` upgraded from the published 1.2.0 package, it listed 28 on Debian 12 and 136 on Debian 13, and every packet was delivered. |

The changes made after release 1.0.0 are in release 1.1.0. The gate of that
release, with the `junos-cli` entry, passed on the release commit `63c1882`
([gate of release 1.1.0](#gate-of-release-110)). The changes were verified
as follows:

| Area | Verification of the changes made after 1.0.0 |
| --- | --- |
| CLI: the curly-brace format in `show configuration` and `load`, `show configuration <path>`, `show version`, `show security match-policies`, `system host-name`, `match application any`, `configure private` and `configure exclusive`, edits while a `commit confirmed` is pending | Go unit and model tests (L1, L2), and one [lab run](cli.md#lab-run-of-the-junos-style-commands) on `d19b239` outside the gate (L3): the daemon and a real VPP on Debian 13, with 0 and with 2 workers. The run lists what is `NOT_RUN`. The gate entry `junos-cli` ran the same script with the packaged daemon and plugin on Debian 12 and 13, with 2 workers, and passed on `63c1882`. |
| VPP plugin and daemon: `source-nat interface` | Go unit and model tests (L1, L2). The plugin was built against the VPP 26.10 headers and loaded into VPP, and one [lab run](nat.md#lab-run-of-source-nat-interface) on `d19b239` outside the gate sent IPv4 UDP and TCP through it on Debian 13, with 0 and with 2 workers (L3, L4). The plugin was measured before and after the change under the same conditions. The run lists what is `NOT_RUN`. The gate entry `junos-cli` ran the same script with the packaged daemon and plugin on Debian 12 and 13, with 2 workers, and passed on `63c1882`. |
| gRPC-Go 1.83.2 in the gRPC and gNMI servers and in the Terraform provider | Go unit tests (L1). Not run with real processes (L3 `NOT_RUN`). |

The changes made after release 1.1.0 are in release 1.2.0. The gate of that
release, with the `logical-systems` entry, passed on the release commit
`a51e14c` ([gate of release 1.2.0](#gate-of-release-120)). The changes were
verified as follows:

| Area | Verification of the changes made after 1.1.0 |
| --- | --- |
| Logical systems: `logical-systems`, `system login`, `system security-profile`, the `logical-system` argument of the show commands, `show system security-profile`, the metrics | Go unit and model tests (L1, L2), and one [lab run](logical-systems.md#lab-run) on `546896a` outside the gate (L3, L4): the daemon and a real VPP on Debian 13, with 0, 1, 2 and 4 workers, with single IPv4 and IPv6 UDP datagrams. The run lists what is `NOT_RUN`. The log of the run with 2 workers passed the checks of the gate entry `logical-systems`; that is not a gate result, because the binaries were built in the lab. The gate entry `logical-systems` ran the same script and the test on an HA pair with the packaged daemon and plugin on Debian 12 and 13, and passed on `a51e14c`. |
| VPP plugin: the system of each zone and session, the session limits of a system, the drop between systems, zone numbers and zone counters that a commit keeps | Built against the VPP 26.10 headers on Debian 13 and loaded into VPP. The change is on the path of every new session, with or without logical systems. On `546896a`, outside the gate, `routed`, `bridged`, `writes`, `ips`, `dhcp`, `ipsec`, `alarms`, `junos-cli` and `ha` ran once with the changed plugin on Debian 13, and every log passed the checks of its gate entry (L3, L4). The plugin was measured before and after the change under the same conditions with 0, 1, 2 and 4 workers ([measurement](logical-systems.md#measurement-before-and-after-the-change)). `plugin-deb-install-api`, `freeze`, `trex-128000` and every entry on Debian 12 were `NOT_RUN` in that run. In the gate of release 1.2.0 every entry, these among them, passed on `a51e14c` with the packaged plugin, on Debian 12 and 13. No test sends packets through a zone limit or a screen across a commit (`NOT_RUN`). |

The changes made after release 1.2.0 are in release 1.3.0. The gate of that
release, with the `application-identification` entry, passed on the release
commit `6441ef7` ([gate of release 1.3.0](#gate-of-release-130)). The changes
were verified as follows:

| Area | Verification of the changes made after 1.2.0 |
| --- | --- |
| Application identification: `match dynamic-application`, `application junos-defaults`, the `dynamic-application` argument of the show commands and of the regression tests, `show services application-identification`, the application in the sessions, the events, the log and the management APIs | Go unit and model tests (L1, L2), and one [lab run](application-identification.md#lab-run) on `6991ce6` outside the gate (L3, L4): the daemon, `arcafwctl` and a real VPP on Debian 13, routed and bridged, with 0, 1 and 2 workers, with hand-built IPv4 and IPv6 frames and with real clients and servers, and an [HA pair](application-identification.md#run-on-an-ha-pair) of two VPP instances without workers. The run lists what is `NOT_RUN`: 4 workers, which the VM with 4 vCPUs cannot start, among others. The log of a run as `scripts/release-lab.sh` makes it passed the checks of the gate entry `application-identification`; that is not a gate result, because the binaries were built in the lab and Debian 12 was not run. The gate entry `application-identification` ran the same three commands with the packaged daemon and plugin on Debian 12 and 13, and passed on `6441ef7`. |
| VPP plugin: the candidates of a new flow, the session that is being identified, the bytes held for each direction, the application in the session, in the events and in the session deltas | Built against the VPP 26.10 headers on Debian 13 and loaded into VPP. The change is on the path of every new session; a flow that no policy with `dynamic-application` can match is not identified. On `6991ce6`, outside the gate, `routed`, `bridged`, `writes`, `ips`, `dhcp`, `ipsec`, `alarms`, `junos-cli`, `logical-systems` and `ha` ran once with the changed plugin on Debian 13, and every log passed the checks of its gate entry (L3, L4). The plugin was measured before and after the change under the same conditions with 0, 1 and 2 workers ([measurement](application-identification.md#measurement-before-and-after-the-change)); 4 workers and connections that are identified at a high rate were not measured. `plugin-deb-install-api`, `freeze`, `trex-128000` and every entry on Debian 12 were `NOT_RUN` in that run. In the gate of release 1.3.0 every entry, these among them, passed on `6441ef7` with the packaged plugin, on Debian 12 and 13. |

A Stable status therefore rests on the gate runs on v0.50.0, on `ffcb7d1`,
on the release commit of 1.0.0, `d8abdc3`, on the release commit of 1.1.0,
`63c1882`, on the release commit of 1.2.0, `a51e14c`, and on the release
commit of 1.3.0, `6441ef7`.

## Feature matrix

### Forwarding and policy

| Feature | Status | Highest level | Evidence | Known gaps |
| --- | --- | --- | --- | --- |
| Routed zone-based stateful filtering of TCP and UDP, IPv4 and IPv6, first-match policy per zone pair, default deny | Stable | L4 | `routed`, `freeze`, `trex-128000` | ICMP and ICMPv6 echo sessions are not in the gate. IP fragments are not handled. Compiled-in limits: 100,000 sessions, 4,096 rules, 64 zones. |
| Transparent bridge filtering, untagged, IPv4 and IPv6 | Stable | L4 | `bridged` | No NAT and no QoS on bridged paths. VLAN-tagged bridge domains are not in the gate. |
| VPP worker threads | Stable | L4 | `routed` and `bridged` (2 workers), `freeze` (0, 1, 2), `trex-128000` (4) | Throughput did not scale with worker count in the measured virtual machines; see [performance](performance.md). |
| Commits while traffic is flowing | Stable | L4 | `trex-128000` (20 commits, no loss) | Commits took 16–47 ms on the lab virtual machines; the gate sets no upper bound. |
| Address books and sets, DNS-name addresses, applications and sets, schedules, policy hit counters, `show security policy-match`, `show security match-policies` | Experimental | L2 | Unit and model tests in `internal/config` and `internal/daemon` | No gate traffic through policies that reference these objects. |
| Policy regression tests and change impact analysis | Experimental | L2 | Unit tests | Evaluated against the Go policy model, not the data plane. |
| Screens and DoS limits | Experimental | L2 | Unit and model tests | Enforced: the land check and the SYN-flood, UDP-flood and IP-sweep thresholds. The thresholds are rate limits per zone and per session-table shard, without per-source tracking, and `icmp ip-sweep threshold` limits new flows of every protocol; this differs from SRX. `commit` refuses every other screen option; a stored configuration that contains one still loads and `show security screen` marks it `(not enforced)`. No gate traffic. |
| Logical systems: zones, policies, NAT, routing table, sessions, users and resource limits of each virtual firewall | Experimental | L4 | `logical-systems` from release 1.2.0; unit and model tests; one [lab run](logical-systems.md#lab-run) on `546896a`, outside the gate, with 0, 1, 2 and 4 workers | In the gate from release 1.2.0, where it passed on `a51e14c` on Debian 12 and 13 ([run](logical-systems.md#run-in-the-gate-of-release-120)): IPv4 and IPv6 UDP through a private VPP instance with 2 workers, and the HA synchronization and a switchover between two VPP instances without workers. The tests send UDP only: TCP, ICMP, screens, and destination and static NAT in a logical system were not sent. The HA pair is two VPP instances without workers, with the configuration loaded into the plugins directly ([run](logical-systems.md#run-on-an-ha-pair)); the daemon synchronizing the configuration was not run. Systems are not connected to each other. A user of a logical system has the CLI only, and the login from the OS account was not run. With several workers a system can exceed its session maximum by about the number of workers. |
| Application identification: seven applications from the first bytes of a flow, `match dynamic-application` in the security policies, the application in the sessions and in the HA synchronization | Experimental | L4 | `application-identification` from release 1.3.0; unit and model tests; one [lab run](application-identification.md#lab-run) on `6991ce6`, outside the gate, routed and bridged with 0, 1 and 2 workers, and on an [HA pair](application-identification.md#run-on-an-ha-pair) without workers | In the gate from release 1.3.0, where it passed on `6441ef7` on Debian 12 and 13 ([run](application-identification.md#run-in-the-gate-of-release-130)): hand-built frames through a private VPP instance with 2 workers, routed and bridged, real clients and servers through the packaged daemon, routed, and the HA synchronization and a switchover between two VPP instances without workers. Seven applications, decided once from at most 16 bytes of each direction: no application groups, no custom signatures, no signature package, and TLS is not decrypted. A TCP flow is forwarded until its first data identifies it, and a flow that is then denied is closed without a reset. `dynamic-application` cannot be combined with `then permit inspect`, and traffic to the firewall itself is not identified. Not run with packets: 4 workers, `dynamic-application` together with NAT, a logical system, screens or a schedule, and the daemon on a bridged path. The HA pair is two VPP instances without workers, with the configuration loaded into the plugins directly; the daemon synchronizing the configuration was not run. REST, NETCONF, the Web UI and the Terraform provider have unit and model tests only. |

### Address translation

| Feature | Status | Highest level | Evidence | Known gaps |
| --- | --- | --- | --- | --- |
| IPv4 source NAT and destination NAT | Stable | L4 | `ha` (source NAT of a UDP session, synchronised to the standby), `ips` (destination NAT), `writes` (source and destination NAT rules, exhaustion of a two-port source NAT range) | IPv4 only; compiled-in limit of 256 NAT rules. Source NAT without a port range translates the source port from 1024-65535 and no longer preserves it; this changed after v0.50.0, and `writes` and one lab check with 1,000 flows confirmed it on `03b90c1` ([state of the evidence](#state-of-the-evidence)). |
| Static NAT, NAT pools, twice NAT, hairpin NAT | Experimental | L2 | Unit and model tests | No gate traffic. |
| Source NAT to the address of the output interface (`source-nat interface`) | Experimental | L4 | `junos-cli` from release 1.1.0; unit and model tests; one [lab run](nat.md#lab-run-of-source-nat-interface) on `d19b239`, outside the gate | In the gate from release 1.1.0: IPv4 UDP and TCP through a private VPP instance with 2 workers. Passed on `63c1882` on Debian 12 and 13. Rules of a source rule-set only; IPv4 only. A packet whose output interface has no address is dropped. Not run: an HA pair, the installed package with its services, ICMP, physical NICs. See [NAT](nat.md#source-nat-to-the-interface-address). |
| NAT64, NPTv6, CGNAT | Experimental | L2 | Unit and model tests | Depends on the VPP `nat64` and `npt66` plugins. The `dns64` flag is display-only. No gate traffic. |
| IPv6 NAT (NAT66, NAPT66) | Not supported | | | |

### Interfaces and routing

| Feature | Status | Highest level | Evidence | Known gaps |
| --- | --- | --- | --- | --- |
| Host interfaces from `/etc/arca-firewall/vpp-ifaces.conf` | Stable | L4 | `freeze` (installed `arca-firewall-vpp-ifaces.service`, restored after a VPP restart) | AF_PACKET only. Bonds in this file are LACP only (`mode active` or `passive`). Since v0.50.0 the helper reports a command that VPP rejects and makes the unit fail; that change is tested with a stand-in `vppctl` only (L2). |
| Interfaces, VLAN subinterfaces and IPIP tunnels managed from the CLI | Experimental | L2 | Unit and model tests; an optional VLAN lab mode exists outside the gate | Not in the gate. Routed VLAN units created from the CLI were run on VPP in the lab run of routing instances only. |
| Bond interfaces | Experimental | L2 | Unit and model tests | LACP mode `active` or `passive` creates an LACP bond; `on` creates a static bond (VPP mode `xor`). Changing between `on` and an LACP mode recreates the bond and interrupts its traffic. Not run on VPP. |
| Static routes and ECMP | Experimental | L2 | Unit and model tests | Not in the gate. |
| Routing instances (VRF) | Experimental | L4 | Unit and model tests; one [lab run](routing.md#lab-run-of-routing-instances-and-policy-based-routing) on `6044592`, outside the gate | Not in the gate. An instance has static routes only: FRR does not run per instance. Not run: VPP worker threads, physical NICs, Debian 12, tunnel interfaces in an instance, NAT for traffic of an instance, HA pairs. See the [limitations](routing.md#routing-instance-limitations). |
| BGP, OSPF and BFD through FRR | Experimental | L3 | An optional management lab mode starts FRR; not in the gate | FRR is an external package. Route state is not synchronised between HA nodes. The FRR configuration file has to be directly in `/etc/frr`, and `reload-command` has to be a root-owned file that group and others cannot write and that is not a symbolic link. |
| Multi-WAN and policy-based routing | Experimental | L4 | Unit and model tests; the same lab run on `6044592`, outside the gate | Not in the gate. The lab run steered IPv4 UDP of one policy-based route into the table of a WAN link while other traffic followed the main default route. Not run: failover with traffic, session pinning after a failover, IPv6 policy-based routes, VPP worker threads, HA pairs. The plugin drops a matching packet when the table does not exist in VPP; that drop has not been run with traffic. |

### High availability

| Feature | Status | Highest level | Evidence | Known gaps |
| --- | --- | --- | --- | --- |
| Active/standby pair with witness lease, fencing and session synchronisation | Stable | L4 | `ha`, and lease fence, renewal and expiry in `routed` and `bridged` | Both nodes run in one virtual machine with 0 workers and an IPv4 UDP session. The first round trip after fencing took about 5 s at v0.50.0, on `03b90c1`, on `ffcb7d1` and on `d8abdc3`; the gate now requires at most 7 s. Not driven through the installed systemd services. The shared token, TLS between the nodes and the witness, and the configuration sequence were added after v0.50.0 and have unit tests only (L1). A clock difference between a node and the witness can open a dual-active window. |
| Virtual MAC, path monitoring, redundant witnesses, maintenance mode, rolling upgrade | Experimental | L2 | Unit and model tests in `internal/ha` | No gate traffic. |

### VPN

| Feature | Status | Highest level | Evidence | Known gaps |
| --- | --- | --- | --- | --- |
| Site-to-site IPsec (IKEv2) | Experimental | L2 | Unit and model tests | The gate checks only that the payload of a tunnel without an SA and cleartext IP-in-IP from the address of the peer are dropped; it establishes no tunnel and tests no rekey. The ESP lifetime is applied and the initiating side starts the rekey. `commit` refuses PFS, more than one proposal per policy and an IKE lifetime other than 28800 seconds. Pre-shared keys are masked in configuration output, the audit log and the support bundle, but are visible in the arguments of the `vppctl` process while it runs and in VPP's CLI log when `unix { log }` is set. |
| IKEv2 remote access | Experimental | L2 | Unit and model tests | No EAP and no address pool. |
| WireGuard | Experimental | L2 | Unit and model tests | IPv4 endpoints and IPv4 inner prefixes only. No gate traffic. Keys are masked in configuration output, the audit log and the support bundle, but are visible in the arguments of the `vppctl` process while it runs and in VPP's CLI log when `unix { log }` is set. |

### Services

| Feature | Status | Highest level | Evidence | Known gaps |
| --- | --- | --- | --- | --- |
| DHCPv4 server, relay and client, DHCPv6 prefix delegation, router advertisements | Experimental | L2 | `dhcp` exercises the Go model against sockets opened by the test | The daemon opens no DHCP or router-advertisement socket, so configuring these does not serve clients. |
| QoS classification and class counters | Experimental | L4 | `routed` (class packet and byte counters) | Policing drops and DSCP rewriting are not checked in the gate. There are no queues: `rate` drops packets above the rate instead of delaying them, and priority and queue limit are accepted and displayed but have no effect. The token-bucket refill was changed after v0.50.0 (separate clocks for `police-rate` and `rate`, refill no longer limited to `burst` bytes per second) and no test sends traffic above a rate (L4 `NOT_RUN`). Not applied on bridged paths. |
| PKI and certificate management | Experimental | L2 | Unit tests in `internal/pki` | No TLS reload or VPN renewal with real peers. |

### Threat prevention

| Feature | Status | Highest level | Evidence | Known gaps |
| --- | --- | --- | --- | --- |
| Address and flow block lists in the data plane | Stable | L4 | `routed`, `bridged` (block, unblock) | Compiled-in limits: 4,096 address blocks, 1,024 flow blocks. Blocks are not synchronised between HA nodes. |
| Threat intelligence feeds | Experimental | L2 | Unit tests in `internal/threatfeed` | Feed download and refresh are not in the gate. |
| Suricata EVE-driven blocking | Experimental | L4 | An optional lab mode runs Suricata; not in the gate | Blocks the 5-tuple after the alert is seen. |
| Inline IPS verdicts with first-packet hold | Experimental | L4 | `ips`, with a test verdict adapter instead of a sensor | Verdicts are keyed by 5-tuple and come from an external command. `verdict-command` has to be a root-owned file that group and others cannot write and that is not a symbolic link. When inspection fails, traffic is dropped unless `failure-policy pass` is configured; a stored `pass` is kept on upgrade. No gate run with a real sensor. Hold buffer: 64 packets, 262,144 bytes, 2,048 bytes per packet. |

### Management and observability

| Feature | Status | Highest level | Evidence | Known gaps |
| --- | --- | --- | --- | --- |
| `arcafwctl` CLI: candidate editing, `commit`, `rollback`, `load`, `show` | Stable | L3 | `cli-consistency`, `freeze` (CLI query load with no failures), `trex-128000`, `junos-cli` from release 1.1.0 | `rollback rescue` is unit-tested only (L1/L2). The expiry of `commit confirmed` and the commands added in 1.1.0, among them `configure private` and the curly-brace `load`, are in the gate from release 1.1.0 (`junos-cli`) and passed on `63c1882`, through the CLI socket of the daemon and not through the `arcafwctl` binary. Before that, a unit test ran the real timer against a test data plane, and one [lab run](cli.md#lab-run-of-the-junos-style-commands) on `d19b239` ran them against the daemon and VPP. |
| Backup and restore, package upgrade and downgrade, restart recovery | Stable | L4 | `freeze` | Upgrade is verified from one release per gate run: 0.48.0 on `ffcb7d1`, the published 0.50.0 package in the gate of release 1.0.0, the published 1.0.0 package in the gate of release 1.1.0, the published 1.1.0 package in the gate of release 1.2.0, the published 1.2.0 package in the gate of release 1.3.0. |
| Data plane health alarms and consistency check | Stable | L4 | `alarms`, `routed`, `freeze` | |
| VPP Binary API of the plugin | Stable | L4 | `plugin-deb-install-api`, `routed`, `bridged`, `ha` | The socket has no authentication; access is controlled by the VPP API socket permissions. |
| Prometheus metrics endpoint | Stable | L3 | `freeze` (endpoint reachable) | Individual metric values are not compared with traffic in the gate. No authentication. |
| Web UI, REST API, gRPC, gNMI, NETCONF | Experimental | L3 | An optional management lab mode, last run for v0.49.4; not in the gate | The Web UI, REST API, gRPC and gNMI are disabled by default. Authentication on gRPC and gNMI, login throttling, session limits and the NETCONF user binding were added after that lab run and have unit tests only (L1). gNMI has no streaming subscriptions. NETCONF has no startup datastore, `<copy-config>`, kill-session or subtree filtering. |
| RBAC, configuration history, audit log | Experimental | L3 | The same optional lab mode | Not in the gate. Secrets in the configuration file are stored in clear text and protected by the file mode (0600) only. |
| External authentication (RADIUS, TACACS+, OIDC bearer tokens, mTLS), API tokens | Experimental | L2 | Unit tests | No test against real authentication servers. Client certificates are not used as an identity on gRPC and gNMI. |
| IPFIX, syslog, SNMPv3, top talkers, packet capture, support bundle | Experimental | L2 | Unit tests | SNMP is v3 read-only with 13 OIDs and no traps. HMAC-SHA-256 authentication uses the 24-octet tag of RFC 7860. While a capture runs, `tcpdump` writes into a private temporary directory with mode 0700. No collector in the gate. |
| Drop counters, trace options, per-worker counters | Experimental | L2 | Unit tests | Not compared with known traffic in the gate. |
| Terraform provider, Ansible modules | Experimental | L1 | `terraform-provider-tests`, `ansible-py-compile`; an optional lab mode applies them through REST | Depend on the REST API. |

### Packaging and release

| Feature | Status | Highest level | Evidence | Known gaps |
| --- | --- | --- | --- | --- |
| Debian packages for Debian 12 and 13 | Stable | L4 | `plugin-deb-install-api`, `freeze` | The package does not enable or start services. |
| Checksums, Sigstore signatures, CycloneDX SBOM | Stable | L3 | Release workflow | `release-manifest.json` is not listed in `SHA256SUMS`; verify it through its own signature bundle. |

## Not supported

| Item | Notes |
| --- | --- |
| IP fragment reassembly or fragment filtering | The plugin does not handle fragments. |
| Queue-based shaping and scheduling | Classification, DSCP rewriting and policing only. |
| QoS on bridged paths | |
| SNMPv1, SNMPv2c, SNMP SET, SNMP traps | |
| Interactive OIDC browser login | Bearer tokens only. |
| Physical NIC validation (L5) | Not run. Not a release requirement. |
| Sustained load and the 168-hour run (L6) | Not run. Not a release requirement. |
| Virtual firewalls, layer-7 application identification, DNS proxy and URL filtering, dynamic address groups, EVPN/VXLAN | See the [roadmap](../ROADMAP.md). |
