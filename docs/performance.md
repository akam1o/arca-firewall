# Performance

English | [日本語](performance.ja.md)

This page records what has been measured for arca-firewall, how it was
measured, which settings affect forwarding performance and how to repeat the
measurements. Support status is listed in [feature-matrix.md](feature-matrix.md).

## What is measured and what is not

All numbers on this page come from the release gate. They were taken on
virtual machines with AF_PACKET host interfaces, not on hardware.

Not measured:

- Physical NICs (verification level L5) and sustained load, the 168-hour
  soak among it (L6). Neither is a release requirement.
- Packet sizes and traffic mixes other than one bulk TCP stream, short TCP
  connections and 64-byte UDP frames.
- Forwarding rates with NAT, IPS, QoS or IPsec applied to the measured traffic.
- The largest number of sessions, the highest packet rate without loss, and
  latency under load other than TCP connect time.

The release gate applies the thresholds in `scripts/release-gate.json` to TCP
throughput (at least 1450 Mbps with 0, 1 and 2 workers alike), the time from
the last write of that stream until the receiver confirms it (at most 100 ms),
connection rate (at least 8000 per second), connect time (p99 at most 25 ms),
recovery after a daemon restart (at most 2500 ms) and a VPP restart (at most
3000 ms), and HA failover (at most 7000 ms). They are regression bounds for
the 4-vCPU lab VM, not performance claims for other hardware; the
`derived_from` field of the file names the measurements behind each value. The
results below are from one gate run, which was judged against them and passed.
The gate also checks correctness: the 200 held connections must all be verified, no CLI
query may fail, and the TRex run must deliver every packet at the 128000 pps
target with no port errors.

## Measured results

Environment: Debian 12 and Debian 13 VMs, VPP 26.10, AF_PACKET v2 host
interfaces. The firewall VM has 4 vCPUs, and 6 for the UDP measurement. All
results are from the gate of release 1.3.0, run on the release commit
`6441ef7` with the published packages
([state of the evidence](feature-matrix.md#state-of-the-evidence)). They
include the transmit-path change described under [Tuning](#tuning). Each value
is a single run, and the same values are in the `lab-evidence.json` attached
to the release. The measurements of releases 1.0.0, 1.1.0 and
1.2.0 are in the `lab-evidence.json` attached to each release.

### TCP through the installed package

A client VM and a server VM send traffic through the firewall VM. VPP runs with
`cpu { main-core 1 }` plus 0, 1 or 2 workers. GRO is off on the data ports of
the firewall VM and the client limits `gso_max_size` to 1500, as the
[upgrade rehearsal](release-validation.md#upgrade-rehearsal) requires. Each
row is one run of `scripts/tcp-baseline.go`, 5 seconds per measurement:

- Throughput: one TCP stream; the receiver confirms the byte count.
- Drain: the time from the last write of that stream until the confirmation
  arrives. It is a few milliseconds unless the path holds segments back until
  TCP retransmits them.
- Connections/s and connect p99: eight loops that open and close connections.
- Held connections: 200 connections kept open for 5 seconds and each verified
  afterwards. Every run held and verified 200, and the firewall reported 200
  active sessions.

| Debian | VPP workers | Throughput (Mbps) | Drain (ms) | Connections/s | Connect p99 (ms) |
| --- | --- | --- | --- | --- | --- |
| 12 | 0 | 4119.54 | 1.374 | 11783.19 | 10.730 |
| 12 | 1 | 4138.16 | 2.107 | 12483.53 | 10.664 |
| 12 | 2 | 4113.29 | 1.679 | 11740.80 | 10.930 |
| 13 | 0 | 4011.02 | 3.860 | 12913.53 | 9.806 |
| 13 | 1 | 3018.87 | 2.008 | 12917.22 | 10.071 |
| 13 | 2 | 3928.16 | 1.188 | 12492.65 | 10.924 |

The gate of release 1.2.0, on commit `a51e14c`, measured 4103.89 to
4238.55 Mbps on Debian 12, and 4186.80, 3088.07 and 2945.58 Mbps with 0, 1 and
2 workers on Debian 13. The gate of release 1.1.0, on commit `63c1882`,
measured 3957.42 to
4107.96 Mbps on Debian 12, and 4196.63, 3030.21 and 3049.49 Mbps with 0, 1 and
2 workers on Debian 13. The gate of release 1.0.0, on commit `d8abdc3`,
measured 3931.32 to
4316.46 Mbps on Debian 12, and 2877.82, 3947.71 and 3977.88 Mbps with 0, 1 and
2 workers on Debian 13. The gate run on commit `ffcb7d1`, which has the same
plugin and daemon source as `d8abdc3`, measured 4025.40 to 4129.64 Mbps on
Debian 12, and 3890.93, 3043.01 and 3938.83 Mbps with 0, 1 and 2 workers on
Debian 13. An earlier lab run on
commit `03b90c1`, with packages built in the lab, measured 4083.81 to
4190.57 Mbps on Debian 12. On Debian 13 it was made three times: 4021.71 to
4117.90 Mbps with no worker, 2975.33 to 3133.78 Mbps with one worker and
3264.17 to 3997.20 Mbps with two. On Debian 13 the lowest throughput was
measured with no worker in the gate of release 1.0.0, with two workers in
the gate of release 1.2.0 and with one worker in the other runs, the gates
of releases 1.1.0 and 1.3.0 among them. These measurements do not demonstrate that throughput scales with the number of workers.

Before the transmit-path change, the same run failed on Debian 12 (commit
`9874183`): the stream with two workers stalled and measured 41.16 Mbps,
against 2542.61 Mbps with no worker and 2706.37 Mbps with one. The 0.50.0
package measured 1305.17 to 2581.81 Mbps in this run; the drain time was not
recorded then.

### Management operations

| Measurement | Debian 12 | Debian 13 |
| --- | --- | --- |
| `arca-firewalld` restart until all services are active and the CLI answers | 1055 ms | 1033 ms |
| VPP restart until all services are active and the CLI answers | 1279 ms | 1328 ms |
| CLI query pairs in 10 seconds from 4 parallel loops (failed) | 2465 (0) | 2320 (0) |

A query pair is `show system status` followed by `show security flow session`.
The restart script polls once per second, so the restart times have a
resolution of about one second. The package upgrade from 1.2.0 to 1.3.0 and
the downgrade back kept the configuration file unchanged.

### UDP at a fixed rate with commits

A TRex generator VM sends 64-byte UDP frames through two dedicated interfaces
of the firewall VM. VPP runs with 4 workers. The run first sends 8192 packets,
one per flow, and then 640000 packets at a target of 128000 pps over the same
8192 flows. The configuration has 512 policies and two source NAT rules; NAT
does not apply to the measured flows. During the traffic the daemon commits 20
times, each changing the action of one policy that the traffic does not match.

| Measurement | Debian 12 | Debian 13 |
| --- | --- | --- |
| Packets sent / received at the target rate | 640000 / 640000 | 640000 / 640000 |
| Send rate measured by the generator (pps) | 127326.6 | 127487.4 |
| Sessions in VPP | 8192 | 8192 |
| Commit time, shortest to longest of 20 (ms) | 19.3–33.3 | 15.4–36.8 |
| `tx sendto temporary failure` on the egress host interface | 28 | 136 |

Both runs delivered every packet. Afterwards `vppctl show errors` listed 28
`tx sendto temporary failure` on the egress host interface on Debian 12 and
136 on Debian 13, and nothing else. In the gate of release 1.2.0 it listed no
counter on either release, at 127563.7 and 127820.8 pps. In the gate of
release 1.1.0 it listed 19
`tx sendto temporary failure` on the egress host interface on Debian 12 and
21 on Debian 13, at 127544.4 and 127415.9 pps. In the gate of release 1.0.0
it listed no
counter on Debian 12 and 21 on Debian 13, at 127441.8 and 127580.6 pps. In
the gate run on `ffcb7d1` it listed no counter on either release, at
127834.6 and 127778.0 pps. The firewall VM had 6 vCPUs: with 4, VPP does not
start with four workers. The host interfaces of the 0.50.0 package bypassed
the Linux
queueing discipline. That package also delivered every packet in this
measurement, at 126296.0 and 126851.1 pps, and counted 18 and 23
`tx sendto temporary failure` on the egress host interface.

### HA handover

Two VPP instances in one VM share a witness. The test kills the HA manager of
the active node and measures the time until the first packet round trip through
the other node: 4770 ms on Debian 12 and 5024 ms on Debian 13. One packet sent
during fencing was dropped, 33 round trips followed, and the old node forwarded
no packets. The test script waits a fixed 3.3 seconds before it probes, so this
is one handover with that wait included, not the shortest possible
interruption.

## Targets (not measurements)

`ROADMAP.md` lists proposed benchmark targets. They are proposals. None has
been measured as met, and they are not meant to hold at the same time.

| Proposed target | Current state |
| --- | --- |
| 10 Gbps forwarding | Not measured on hardware. VM results are above. |
| 100,000 new connections/s | Not met by the VM results above. |
| 1 million concurrent sessions | The plugin's session table is compiled for 100000 sessions (`ARCA_MAX_SESSIONS`). |
| 500,000 NAT sessions | NAT sessions use the same table. |
| 10,000 policies | The plugin accepts at most 4096 rules (`ARCA_MAX_RULES`) and 256 NAT rules (`ARCA_MAX_NAT`). |
| 100,000 address objects | A rule accepts at most 128 prefixes in its source list and 128 in its destination list (`ARCA_MAX_CIDRS`). |
| At most 1 second of interruption during HA failover | The measured handover above took about 5 seconds. |

## Tuning

**Worker threads.** Set the VPP main core and the number of workers in
`/etc/vpp/startup.conf`, then run `systemctl restart vpp`. The interface service
and the daemon restart with it.

```
cpu { main-core 1 workers 2 }
```

**Receive queues.** VPP assigns receive queues, not packets, to workers. To give
a host interface more than one queue, add `rx-queues <n>` to its line in
`/etc/arca-firewall/vpp-ifaces.conf`:

```
ens19 host-ens19 rx-queues 2 192.0.2.1/24
```

Check the placement with `vppctl show interface rx-placement`.

**AF_PACKET version.** The package creates host interfaces with AF_PACKET v2.
To let VPP choose its own default instead, put `ARCA_VPP_AF_PACKET=default` in
`/etc/arca-firewall/vpp.env` (create the file if it does not exist) and restart
VPP. The measurements above used v2.

**Transmit path.** VPP hands frames to a host interface through a TX ring and
one `sendto()` call. When that call stops part-way, VPP sends the rest of the
ring only with the next packet for that interface; forwarded TCP then stalls
for seconds, and `vppctl show errors` counts `tx sendto temporary failure` on
the `-tx` node of the interface. The package removes the two causes that were
seen in the lab:

- It installs `/usr/lib/sysctl.d/80-arca-firewall.conf`, which sets
  `net.core.wmem_default` to 16777216 (16 MiB). VPP does not set the send
  buffer of a host interface, so each interface takes this default when it is
  created; the kernel default of 212992 bytes holds about 90 frames of 1500
  bytes. 16 MiB holds a full ring of 1024 frames at an MTU of 9000.
- It creates host interfaces with `qdisc-bypass-disable`, so that frames pass
  through the Linux queueing discipline of the NIC. With the bypass, a busy NIC
  refuses the frame and ends the `sendto()` call.

The sysctl value is the default for every socket on the host except TCP, and it
applies to host interfaces created after it is set. To use another value, copy
the file to `/etc/sysctl.d/80-arca-firewall.conf`, change it, run
`sysctl --system` and restart VPP. `arca-firewall-vpp-ifaces.service` logs a
warning when it creates a host interface while the value is below 16 MiB. The
queueing discipline of the NIC (`tc qdisc show dev <linux-if>`) now applies to
forwarded traffic.

**Session limit.** `set security flow session-limit <n>` sets the number of
sessions the plugin allows; the default is 100000. The session table is
allocated when the plugin starts for 100000 sessions plus a small reserve per
shard, so a larger limit does not enlarge it.

**What to watch.**

- `vppctl arca-fw show datapath`: workers, shards, packets, shard lock
  acquisitions, contended lock waits and their total time, and packets per
  worker.
- `arcafwctl show security flow drop-statistics` and
  `arcafwctl show security dataplane consistency`.
- `vppctl show errors` and `vppctl show interface` for interface counters.
- Prometheus metrics: the `arca_firewall_vpp_*` series (including workers,
  packets, lock acquisitions and waits, and packets per worker), `arca_firewall_sessions_active`,
  `arca_firewall_sessions_limit`, `arca_firewall_session_limit_drops_total` and
  `arca_firewall_nat_translation_failures_total`.

## How concurrency works

The plugin keeps sessions in 64 shards, each with its own lock. A worker locks
the shard of the packet it handles, not the whole table. The session index and
the NAT port ownership table each use 64 striped locks, and QoS uses one lock
per class, so there is no single lock that every packet takes. A `load` or `update`
parses and prepares the new configuration first and then publishes it while VPP
holds its worker barrier, so the workers pause for the publish step.

[architecture.md](architecture.md) describes the packet paths, locks and
compiled limits.

## Reproducing the measurements

Run these only on disposable lab VMs.

- `scripts/freeze-lab.py <dut> <client> <server> <commit>` produces the TCP and
  management results. **It is destructive:** it upgrades and downgrades the
  package on the firewall VM, rewrites the `cpu` line of
  `/etc/vpp/startup.conf`, restores a saved configuration, restarts the
  services several times and stops them at the end. It refuses to run unless
  the firewall VM has 4 vCPUs, has the published package of the `upgrade_from`
  release installed and contains the marker
  file `/var/tmp/allow-freeze`. It needs SSH access to the three VMs, both
  packages and `operational-baseline.sh` in `/var/tmp` on the firewall VM, and
  a prepared `freeze` network namespace with the `scripts/tcp-baseline.go`
  binary on the client and the server. The repository does not contain a
  script that prepares these.
- `scripts/operational-baseline.sh check|load|recovery|upgrade|downgrade|candidate`
  runs the management measurements on an installed host as root. `recovery`
  restarts the daemon and VPP; `upgrade` and `downgrade` install a package.
- `scripts/vpp-trex-run.py <dut> <dut-dir> <generator> <generator-dir> v2 --commit`
  runs the TRex measurement. It needs two VMs joined by two isolated bridges
  without uplinks, dedicated interfaces `ens21` and `ens22` with the MAC
  addresses that `scripts/vpp-trex-lab.sh` expects, and TRex v3.08 on the
  generator. `--pps` accepts 16000 to 512000. The firewall VM needs more than
  4 vCPUs, because VPP runs four workers there; the gate run used 6.
- `scripts/vpp-performance-baseline.sh` records `vppctl arca-fw show rules` and
  the output of a traffic command given in `ARCA_BASELINE_TRAFFIC_CMD` under
  `build/vpp-baseline/`. It does not generate traffic itself and is not part of
  the release gate.
