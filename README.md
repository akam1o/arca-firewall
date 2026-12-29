# arca-firewall

[English](README.md) | [日本語](README.ja.md)

**arca-firewall** is a VPP-based zone stateful IPv4 firewall for Linux. `arca-firewalld` manages persistent configuration,
candidate/commit workflow and automatic rollback, while `arcafwctl` provides
interactive and single-command CLI.

The transit data plane is the `arca_fw_plugin` VPP plugin (VPP 26.10). The
management interface remains on Linux and its `to-zone local` policies are
enforced by the Linux nftables management plane. See
[docs/feasibility.md](docs/feasibility.md) for the data plane decision and
limitations, and [docs/architecture.md](docs/architecture.md) for the
implementation structure.

## Features

### Stateful filtering and operations

- Interfaces assigned to zones; per source/destination zone pair first-match
  policy evaluation; unmatched traffic and unassigned interfaces are denied.
- Separate transit policies and management access policies (`to-zone local`).
- Stateful TCP, UDP and ICMP Echo inspection with configurable session expiry.
- Per-rule hit counters (`show security policies`) and active sessions with
  original/translated endpoints, protocol, applied rule, expiry and reason
  (`show security flow session`).
- Removing a permit rule expires its existing sessions on commit.
- Configurable session table limit; untrackable new flows are rejected and the
  drop count is recorded.
- Candidate editing in `configure`, `show | compare`, `commit check`, `commit`,
  `commit confirmed <minutes>`, `rollback`.
- Confirmed-commit rollback survives CLI disconnect, daemon restart and expiry
  while the daemon is stopped.
- Failed apply restores the previous configuration; if restore fails, forwarding
  is stopped (fail-closed) and a critical error is logged.

## Build

Requirements:

- Go 1.27 toolchain for the control plane binaries.
- VPP 26.10 and `vpp-dev` (headers and CMake plugin support) for the VPP plugin.
- Linux `nftables` and `conntrack` for the management plane.

```sh
make test
make build          # bin/arca-firewalld and bin/arcafwctl (linux/amd64)
make vpp-plugin     # build/vpp-plugin/vpp_plugins/arca_fw_plugin.so (on a host with VPP dev headers)
```

Install the plugin into VPP's plugin directory (for example
`/usr/lib/x86_64-linux-gnu/vpp_plugins/arca_fw_plugin.so`) and restart VPP.
Create VPP interfaces for the data NICs (for example `host-eth1` and
`host-eth2` with `create host-interface` and interface addresses); the daemon
binds zone names to VPP interface names from the configuration. Keep the
management NIC on Linux and assign it to the `mgmt` zone.

Install the binaries and `packaging/systemd/arca-firewalld.service`, write
`/etc/arca-firewall/config.json` (see `configs/example.json`), and start the
service. The initial configuration must include a management permit rule,
otherwise the management input policy denies new management connections.

```sh
sudo systemctl enable --now arca-firewalld
sudo arcafwctl show system status
sudo arcafwctl configure
```

## CLI examples

```
arca-fw> configure
arca-fw# set policy trust untrust allow-https match protocol tcp destination-port 443 then permit
arca-fw# set policy trust untrust allow-udp match protocol udp destination-port 5000 then permit
arca-fw# set policy trust untrust allow-icmp match protocol icmp then permit
arca-fw# set policy mgmt local allow-ssh match protocol tcp destination-port 22 then permit
arca-fw# show | compare
arca-fw# commit check
arca-fw# commit
arca-fw# show security policies
arca-fw# show security flow session
```

Single-command use:

```sh
sudo arcafwctl 'show | compare'
sudo arcafwctl show security policies
sudo arcafwctl show security flow session
sudo arcafwctl set flow timeout udp 30
sudo arcafwctl commit confirmed 5
sudo arcafwctl commit
```

