# Operational baseline: short load, recovery, upgrade and downgrade (v0.26, validated v0.41)

English | [日本語](operations.ja.md)

v0.26 publishes the short operational baseline for the v0.25 feature set and
reconciles feature support and limitations across the README and guides. This
is a short operational check, not a sustained soak or throughput benchmark;
the 168-hour (seven-day) sustained load test is planned after v1.0.

## Release candidate validation (v0.41)

v0.41 repeats the v0.26 baseline sequence on the release candidate and publishes
the validation report in [release-candidate.md](release-candidate.md). The
host-independent checks (`scripts/release-validation.sh`) cover tests, vet,
formatting, Linux amd64 cross-builds, Terraform/Ansible and shell/diff checks.
On Debian 12/13 candidate hosts, run the v0.26 sequence with:

```
sudo scripts/operational-baseline.sh candidate
# optional upgrade/downgrade round-trip:
sudo scripts/operational-baseline.sh candidate <candidate.deb> <previous.deb>
```

`candidate` runs `check`, `load`, `recovery` and optional package
upgrade/downgrade with configuration preservation. The v0.26 Debian 12/13
results below remain the recorded lab baseline; new v0.41 lab measurements
(worker-count forwarding during monitoring/configuration changes, combined
failure interruption and HA continuity timing) are recorded with the same
procedure on candidate hosts.

## Supported platforms and test conditions

| Platform | VPP | Test host |
| --- | --- | --- |
| Debian 13 (trixie), amd64 | FD.io VPP 26.10.0-58 | 4 vCPU / 4 GB VM, systemd services, VPP host interfaces |
| Debian 12 (bookworm), amd64 | FD.io VPP 26.10.0-58 | 4 vCPU / 4 GB VM, systemd services, VPP host interfaces |

Packages were built from the repository with `scripts/build-deb.sh` against
VPP 26.10 headers. Results below are from isolated lab VMs with representative
site configurations; they are not performance guarantees. CPU, NIC, worker
count and feature mix matter for real deployments.

Baseline checks are reproducible with `scripts/operational-baseline.sh`
(run with `sudo` on the firewall host):

```
sudo scripts/operational-baseline.sh check
sudo scripts/operational-baseline.sh load
sudo scripts/operational-baseline.sh recovery
sudo scripts/operational-baseline.sh upgrade /path/to/arca-firewall_0.26.0_amd64.deb
sudo scripts/operational-baseline.sh downgrade /path/to/arca-firewall_0.25.0_amd64.deb
sudo scripts/operational-baseline.sh candidate
```

`check` verifies package/CLI version, `vpp`/`arca-firewall-vpp-ifaces`/
`arca-firewalld` service state, `arcafwctl show system status`, Prometheus
metrics, backup/restore round-trip and configuration rendering. `load` runs
concurrent `arcafwctl show system status` + `show security flow session`
queries for a configured duration (default 10s, 4 workers), samples daemon and
VPP RSS, verifies services and optionally runs `ARCA_BASELINE_TRAFFIC_CMD` to
generate traffic during the same window. `recovery` restarts `arca-firewalld`
and `vpp` and verifies services, daemon socket/status and `vppctl arca-fw show
rules`. `upgrade`/`downgrade` install a `.deb` non-interactively (keeping
existing conffiles), restart VPP to load the matching plugin, wait for services
and status, and verify `/etc/arca-firewall/config.json` is preserved.

## Short load procedure and results

Procedure:

1. Confirm services are active and `arcafwctl show system status` succeeds.
2. Run the short management/control-plane load (`operational-baseline.sh load`)
   for 15 seconds with 4 CLI workers.
3. For forwarding traffic, add a matching zone permit rule (ICMP/TCP as needed)
   and generate a short stream from the client side, for example
   `ping -i 0.05 -c 300 -W 1 <peer-ip>` (about 20 pps for 15 seconds), then
   record packet loss and RTT.
4. Confirm services remain active, no CLI failures occur, VPP RSS is stable,
   and metrics/session output remains readable.

Recorded results (15-second short load):

| Platform | Version | Control-plane CLI pairs (status+session) | Failed | Daemon RSS | VPP RSS | Traffic check |
| --- | --- | --- | --- | --- | --- | --- |
| Debian 13 | 0.25.0 | 3004 ok | 0 | 19944 → 22612 KB | 524036 KB (stable) | - |
| Debian 13 | 0.26.0 | 2855 ok | 0 | 20476 → 22164 KB | 528296 KB (stable) | 300/300 ICMP echo, 0% loss; RTT min/avg/max/mdev 4.485/8.406/12.741/2.288 ms (15.186s) |
| Debian 12 | 0.25.0 | 2877 ok | 0 | 17160 → 21572 KB | 364420 KB (stable) | - |
| Debian 12 | 0.26.0 | 3039 ok | 0 | 19340 → 22856 KB | 371416 KB (stable) | - |

All services (`vpp`, `arca-firewall-vpp-ifaces`, `arca-firewalld`) stayed
active throughout. Daemon RSS increased during the CLI query load (in-process
session/event/audit/status buffers); VPP RSS stayed flat. The traffic check
used a simple permit-policy ICMP stream through VPP; it is a smoke/short-load
check, not a throughput measurement (see [performance.md](performance.md) for
worker-count throughput observations).

## Recovery procedure and results

Procedure:

1. Verify baseline health (`check`).
2. Restart the daemon: `systemctl restart arca-firewalld`; wait for the socket
   and `arcafwctl show system status`; record elapsed time.
3. Restart VPP: `systemctl restart vpp` (the interface setup unit and daemon
   follow via systemd ordering); wait for services, status and
   `vppctl arca-fw show rules`; record elapsed time.
4. For host reboot: reboot and verify `vpp`, interface setup and daemon become
   active and `show system status` / traffic works after boot.

Recorded results (`operational-baseline.sh recovery`; timing resolution 1s):

| Platform | Version | Daemon restart | VPP restart | Post-recovery checks |
| --- | --- | --- | --- | --- |
| Debian 13 | 0.25.0 | 1000 ms | 1000 ms | services active, status ok |
| Debian 12 | 0.25.0 | 1000 ms | 1000 ms | services active, status ok |
| Debian 12 | 0.26.0 | 1000 ms | 1000 ms | services active, status ok |

Daemon startup installs the fail-closed VPP configuration first and then
reapplies the persisted committed configuration; VPP restart recreates host
interfaces/addresses via the interface setup unit and reloads the plugin
configuration. HA failover recovery is covered in [ha.md](ha.md).

## Upgrade and downgrade procedure and results

Procedure:

1. Run `check` and record package/CLI version, configuration checksum and
   service state. Back up configuration with `arcafwctl backup <file>`.
2. Install the target package with non-interactive conffile preservation
   (`dpkg --force-confdef --force-confold -i <deb>`). Keep existing
   `/etc/arca-firewall/vpp-ifaces.conf` and `config.json`.
3. Restart VPP (`systemctl restart vpp`) so the VPP plugin matching the
   package version is loaded; wait for `vpp`, `arca-firewall-vpp-ifaces` and
   `arca-firewalld` to become active.
4. Verify `arcafwctl --version`, `show system status`, configuration checksum
   preservation, backup/restore and traffic. For downgrade, repeat with the
   previous package and verify the same.
5. Re-upgrade and confirm the final version.

Recorded results:

| Platform | Path | Config preserved | Services after restart | Post-checks |
| --- | --- | --- | --- | --- |
| Debian 13 | 0.25.0 → 0.26.0 → 0.25.0 → 0.26.0 | yes | active | version/status/backup-restore/render pass |
| Debian 12 | 0.25.0 → 0.26.0 → 0.25.0 → 0.26.0 | yes | active | version/status/backup-restore/render pass |

Older-package notes observed during the baseline:

- Upgrading Debian 13 from v0.11.0 and Debian 12 from v0.6.0 preserves
  configuration/state; keep the existing `vpp-ifaces.conf` at the conffile
  prompt (or use `--force-confdef --force-confold`).
- Older packages (v0.6) did not depend on `vpp-crypto-engines`; install that
  dependency (`apt-get install -y vpp-crypto-engines`) before upgrading to
  v0.25/v0.26 on such hosts.
- Always restart VPP after package upgrade/downgrade because the plugin ABI
  must match the running VPP; the daemon otherwise logs unsupported plugin
  command errors until VPP is restarted.

Before applying policy changes, `commit check detail` provides a read-only impact
report covering test-flow decision changes, affected active sessions and
potential loss of management access; see [cli.md](cli.md).

## PKI and certificate management (v0.48)

Configure trusted CA/CRL and local certificates with `set security pki ...`,
validate with `commit check`, and inspect expiration alerts/renewal state with
`show security pki`. Renewed management certificates reload Web UI/REST TLS for
new connections and renewed VPN certificates reconnect IPsec/VPN profiles. See
[pki.md](pki.md).

## QoS and traffic control (v0.47)

Configure class-of-service classification, DSCP marking, policing and shaping,
validate with `commit check`, and inspect with `show class-of-service`. Use
`Engine.RunQoSSimulation` in tests/tooling to evaluate per-class throughput,
latency, drops and egress DSCP under congestion. See [qos.md](qos.md).

## DHCP and IPv6 addressing (v0.46)

Configure DHCPv4 roles, DHCPv6-PD and router advertisements under
`system services`; validate with `commit check` and inspect runtime state with
`show system dhcp` and `show system router-advertisement`. See
[dhcp.md](dhcp.md) for syntax, renewal and RA prefix behavior.

## Policy regression tests (v0.45)

Define expected decisions for critical flows and validate candidate changes
before commit:

```
arca-fw# configure
arca-fw# set security regression-test https-ok from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 expect permit
arca-fw# set security regression-test http-denied from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 80 expect deny
arca-fw# commit
```

After changing policies, run `commit check detail`. It evaluates every
regression test against the candidate and reports each name with expected and
actual decisions and the matching rule. On mismatch it prints the tested flow
and description and returns an error, while leaving the candidate, committed
configuration and running data plane unchanged. Plain `commit check` and normal
`commit` do not run the tests.

## Rescue configuration and management-access recovery (v0.43)

Before a risky management change, save a known-good committed configuration
(admin RBAC; audited):

```
arca-fw# request system configuration rescue save
```

If a change removes management access or breaks policy, stage the rescue
configuration from configuration mode (operator, shared lock required) and
commit it as admin:

```
arca-fw# configure
arca-fw# rollback rescue
arca-fw# show | compare
arca-fw# commit
```

`rollback rescue` verifies the rescue bundle checksum/validation and stages only
the candidate; invalid or missing files leave the candidate unchanged. The
default rescue path is `/var/lib/arca-firewall/rescue.json` (`--rescue`). See
[management.md](management.md) and [history-rbac.md](history-rbac.md).

## Known limitations (v0.26 documentation review)

This list consolidates limitations from the feature guides:

- IPv6 NAT/NAPT is not implemented (classic NAT rules are IPv4 only; see
  [nat.md](nat.md)). NAT64/NPTv6 (v0.36) rely on the VPP `nat64`/`npt66`
  plugins (`npt66` is disabled by default), DNS64 synthesis is external, and
  CGNAT uses deterministic per-host port blocks over ports 1024..65535; see
  [nat64.md](nat64.md).
- IPsec is site-to-site IKEv2 with fixed transforms; no IKEv2 client profiles,
  per-profile transforms, CA-chain/CRL validation, multiple local keys or custom
  `ipsec-over-udp` ports. VPP 26.10 profiles negotiate one traffic-selector
  range per side, so multiple selector pairs use a covering CIDR while only
  configured remote selectors are routed (see [ipsec.md](ipsec.md)).
- HA is two-node active/standby with one or more required witness services
  (majority quorum; odd count recommended); no preemption or VRRP; losing more
  than `N - quorum` witnesses stops forwarding by design. Maintenance mode and
  the rolling-upgrade procedure are documented in [ha.md](ha.md).
- Integrated interface management (v0.27) creates/restores VPP host
  interfaces, bonds, VLAN subinterfaces, IPIP tunnels, MTU and addresses from
  the CLI/configuration and recovers interfaces plus zone/VRF bindings after a
  VPP restart; `vpp-ifaces.conf` remains supported for MAC/RX-queue/HA state
  control (see [network.md](network.md)).
- The VPP plugin supports worker threads with 64 sharded session/NAT/counter
  tables, a short-lived global session index lock and a global NAT-port
  ownership lock for new allocations; per-shard lock-free counters/indexing are
  future work (see [performance.md](performance.md)).
- FRR integration is external: arca-firewall renders FRR config and reloads it
  via a configured `frr-reload.py`-compatible command; route sync installs
  next-hop IPs, output interfaces, ECMP paths and VRF table IDs (`ip route ...
  table <id> via <next-hop> <interface>`) in the VPP FIB for BGP/OSPF/IS-IS
  dynamic routes and configured static routes, prefix lists and policy
  statements are defined by arca-firewall and rendered as FRR route maps, and
  the route table/counters are in-memory and not HA-synchronized (see
  [routing.md](routing.md)).
- Suricata `mode ips` remains EVE-log-driven and blocks the triggering 5-tuple
  after the alert is observed; `mode inline` (v0.37) holds new flows matching
  `then inspect` policies and enforces synchronous verdicts from
  `verdict-command` or an injected evaluator, with configurable timeout and
  `failure-policy pass|drop`. Inspection health is based on EVE log
  availability/readability, Suricata is not embedded and traffic is not
  mirrored, and blocks/verdict state are in-memory and not HA-synchronized.
  Threat feeds are plain-text IP/CIDR blocklists with local state caching and
  no HA sync (see [suricata.md](suricata.md), [threat-feeds.md](threat-feeds.md)).
- Web UI and REST API are disabled by default, require HTTPS and authentication
  (local/external Basic, Bearer API tokens/OIDC and optional mTLS), and require
  RBAC enabled for changes (Web UI also uses CSRF tokens and shared configuration
  locks). Interactive OIDC browser login is not implemented; Web UI v0.40
  provides structured policy-order/address/NAT editors, impact review and flow
  tracing, while other sections use raw `set`/`delete` commands; REST is a
  full-configuration declarative API plus individual zone/policy resources (see
  [history-rbac.md](history-rbac.md), [web-ui.md](web-ui.md),
  [rest-api.md](rest-api.md)).
- NETCONF uses the `urn:arca-firewall:config:1.0` YANG/XML model; v0.39 adds
  the embedded YANG module and partial `edit-config` operations for hostname,
  zones, interfaces and policies (legacy full replacement remains default). It
  does not implement startup datastore, `<copy-config>`, kill-session or
  subtree filtering; candidate `<lock>`/`<unlock>` is shared with the CLI and
  released on disconnect. gNMI (v0.39) supports Capabilities/Get/Set and
  ONCE/POLL Subscribe only (see [netconf.md](netconf.md), [gnmi.md](gnmi.md)).
- Management plane (`to-zone local`) filtering uses Linux nftables/conntrack;
  transit/NAT traffic bypasses Linux. Management source allowlists apply to new
  connections; configuration locks are per-daemon and not HA-synchronized (see
  [management.md](management.md)).
- Prometheus metrics listen on loopback by default and have no authentication;
  pass `--metrics-addr` to expose them to a protected Prometheus network.
- Policy/configuration changes reload the complete VPP plugin configuration
  atomically rather than incrementally updating rules.
- Terraform provider and Ansible modules require the REST API and an RBAC
  admin credential; Terraform `destroy` only removes state (retains firewall
  configuration); live `ansible-playbook` collection tests are not bundled
  (see [rest-api.md](rest-api.md)).
- WireGuard supports IPv4 outer/inner only, requires a configured peer endpoint
  and one inner CIDR per interface. IKEv2 remote access uses fixed per-client
  public endpoints/tunnels (dynamic endpoints use WireGuard); credential
  revocation uses `revoked`/`disabled`/delete and removes peer/profile routes
  and tunnels. See [wireguard.md](wireguard.md) and [ipsec.md](ipsec.md).
- Multi-WAN health probes use host `ping` (install `iputils-ping`). Failover
  updates new-flow PBR/default routes while established sessions stay pinned to
  their original WAN table until expiry/TCP close; SNAT mappings stay bound to
  the session. Per-WAN SNAT needs rules for each egress zone (see
  [routing.md](routing.md)).
- Transparent bridge filtering applies zone policies and stateful sessions to
  bridged IPv4/IPv6 traffic without NAT; ARP/non-IP frames and IPv6 ND/ICMPv6
  errors pass for neighbor discovery and PMTUD. Use separate dot1q
  subinterfaces and bridge domains per VLAN (see [network.md](network.md)).
- SNMPv3 is read-only Get/GetNext/GetBulk (SHA/SHA-256 + AES-128-CFB); SNMPv1/v2c,
  SET and traps are not implemented. Packet capture uses host `tcpdump` and writes
  files on the daemon host under `/var/lib/arca-firewall/captures/`. Support
  bundles exclude secrets and captures by default; explicit inclusion flags are
  audited (see [telemetry.md](telemetry.md)).
- Baseline numbers in this document are short VM observations, not performance
  guarantees; the 168-hour sustained load test is planned after v1.0.
