# Standalone stability verification (v0.6)

English | [日本語](stability.ja.md)

This document records the historical v0.6 standalone stability verification and
known limits. The current v0.26 operational baseline (short load, recovery,
upgrade/downgrade) is in [operations.md](operations.md). v0.8 IPsec VPN verification is in [ipsec.md](ipsec.md). See [compatibility.md](compatibility.md) for supported platforms and
the CLI/configuration compatibility policy.

## Tested platforms

| Platform | Kernel / VPP | Result |
| --- | --- | --- |
| Debian 13 (trixie), amd64, 4 vCPU / 4 GB VM | VPP 26.10.0-58 | Full acceptance, packaging, upgrade/downgrade, recovery and sustained-load tests passed |
| Debian 12 (bookworm), amd64, 4 vCPU / 4 GB VM | VPP 26.10.0-58 | Package installation, legacy backup restore, IPv4/IPv6 traffic smoke tests passed |

Both platforms used the same Debian package
`arca-firewall_0.6.0_amd64.deb` built with the repository build script and
VPP 26.10 development headers.

## Installation and backup restore

- Fresh `dpkg -i arca-firewall_0.6.0_amd64.deb` installs the daemon, CLI, VPP
  plugin, systemd units and the VPP interface setup script; package version is
  reported as `0.6.0` by `arcafwctl --version`.
- A v0.5.0 configuration backup (format version 1, no `schema_version` field)
  was restored on v0.6.0; checksum compatibility for legacy backups and
  schema-version defaults allowed the restore, and the restored configuration
  passed IPv4 HTTPS, UDP SNAT, ICMPv6, session, metrics and log checks.
- `vpp-ifaces.conf` creates the VPP host interfaces and IPv4/IPv6 addresses on
  service start and after VPP restarts.

## Upgrade and downgrade

Tested on Debian 13 with real packages built from the v0.5.0 tag and v0.6.0
source:

1. Install 0.6.0, restore configuration, verify HTTPS.
2. Downgrade with `dpkg -i arca-firewall_0.5.0_amd64.deb`: package version
   becomes 0.5.0, `/etc/arca-firewall/config.json` and state are preserved,
   VPP restarts with the 0.5.0 plugin, and HTTPS passes.
3. Upgrade back to 0.6.0: configuration is preserved, VPP restarts with the
   0.6.0 plugin, services are active, and HTTPS passes.

## Failure recovery

- Daemon crash (`kill -9` on `arca-firewalld`): systemd restarted the daemon
  (about 4 seconds in the lab); forwarding policy was restored and HTTPS passed.
- VPP restart (`systemctl restart vpp`): `PartOf=vpp.service` restarted the VPP
  interface setup unit and the daemon; interfaces/addresses were recreated,
  policy was reapplied, and HTTPS passed.
- Host reboot: VPP, interface setup and daemon started in order; IPv4 HTTPS,
  UDP SNAT and IPv6 traffic passed after reboot.

## Sustained load test

A 120-second sustained traffic test ran from the trust host to the untrust host
through the firewall (4 TCP/443 worker loops, 2 UDP/5000 worker loops and an
ICMPv6 Echo loop) with the v0.6.0 package and VPP 26.10.

| Metric | Result |
| --- | --- |
| TCP/443 connections | 7516 succeeded, 0 failed |
| UDP/5000 echo flows | 48 succeeded, 214 rejected (configured SNAT port range had only 2 ports; expected exhaustion behavior) |
| ICMPv6 Echo | 577 succeeded, 0 failed |
| Session events | 14802 starts, 8604 closes logged |
| Active sessions after test | 6197 / 100000 (no session-limit drops) |
| NAT translation failures | 214 (expected UDP SNAT port exhaustion, recorded and logged) |
| Daemon RSS | 10.5 MB → 15.2 MB (event history/logging buffers) |
| VPP RSS | ~521 MB → ~521 MB |
| Service health | vpp, interface setup and daemon remained active; no crashes |

## Known limits

- IPv6 NAT/NAPT is not implemented (NAT is IPv4 only).
- The VPP plugin currently runs on the VPP main thread.
- Closed TCP sessions are retained until the configured TCP timeout unless a
  reset or both-side FIN close is observed.
- HA/session sync, IPsec VPN, NETCONF and Suricata integration are not part of
  v0.6.
- Metrics listen on loopback by default and have no authentication.
- The VPP plugin must be rebuilt for a different VPP minor version.
