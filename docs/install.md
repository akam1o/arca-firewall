# Installation

English | [日本語](install.ja.md)

This guide installs arca-firewall on one Debian host, verifies the release
files, starts the services and passes the first traffic. For an active/standby
pair, finish this guide on both nodes and continue with
[high availability](ha.md).

## Requirements

| Item | Requirement |
| --- | --- |
| Operating system | Debian 12 (bookworm) or Debian 13 (trixie), amd64 |
| Data plane | FD.io VPP 26.10 (`26.10-release` packages) |
| Interfaces | One management NIC that stays with Linux, and one NIC per data network that is handed to VPP |
| Access | Root, and console access for the first start |

The package depends on `vpp` (26.10), `vpp-plugin-core`, `vpp-crypto-engines`,
`nftables`, `conntrack` and `iproute2`. `suricata`, `frr`, `tcpdump` and
`iputils-ping` are optional and only needed for the features that use them.

The product has been verified on virtual machines with AF_PACKET host
interfaces. See the [feature support matrix](feature-matrix.md) for what is
verified and how.

## Install VPP

FD.io publishes the VPP 26.10 packages for Debian 12 (bookworm) only. Debian 13
uses the same bookworm packages.

### Debian 12

Add the FD.io release repository with its signing key and install the pinned
version:

```sh
sudo apt-get install -y curl gnupg apt-transport-https
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://packagecloud.io/fdio/release/gpgkey \
  | sudo gpg --dearmor -o /etc/apt/keyrings/fdio_release-archive-keyring.gpg
echo "deb [signed-by=/etc/apt/keyrings/fdio_release-archive-keyring.gpg] https://packagecloud.io/fdio/release/debian bookworm main" \
  | sudo tee /etc/apt/sources.list.d/fdio_release.list
sudo apt-get update
sudo apt-get install -y \
  vpp=26.10-release libvppinfra=26.10-release \
  vpp-plugin-core=26.10-release vpp-crypto-engines=26.10-release
sudo apt-mark hold vpp libvppinfra vpp-plugin-core vpp-crypto-engines
```

`apt-mark hold` keeps a later `apt upgrade` from moving VPP to a release the
plugin was not built for. The package refuses to install next to any VPP
release other than 26.10.

### Debian 13

On Debian 13 `apt-get update` rejects the FD.io repository: its signature uses
SHA-1, which the signature verifier of Debian 13 (`sqv`) does not accept. Two
procedures work. Use the first one for any host that carries real traffic.

**Verified download (recommended).** Download the packages on a Debian 12 host,
where apt authenticates the repository, and carry them to the Debian 13 host
together with their checksums.

On the Debian 12 host, after adding the repository as shown above:

```sh
mkdir vpp-26.10 && cd vpp-26.10
apt-get download \
  vpp=26.10-release libvppinfra=26.10-release \
  vpp-plugin-core=26.10-release vpp-crypto-engines=26.10-release
sha256sum *.deb > SHA256SUMS
```

Copy the directory to the Debian 13 host over a channel you trust, then:

```sh
cd vpp-26.10
sha256sum -c SHA256SUMS
sudo apt install ./*.deb
sudo apt-mark hold vpp libvppinfra vpp-plugin-core vpp-crypto-engines
```

`apt-get download` checks each package against the signed repository index, so
the checksums you record come from authenticated packages.

**Unauthenticated repository.** Marking the repository as trusted makes
`apt-get update` succeed:

```sh
echo "deb [trusted=yes] https://packagecloud.io/fdio/release/debian bookworm main" \
  | sudo tee /etc/apt/sources.list.d/fdio_release.list
```

`[trusted=yes]` switches off signature verification for this repository. apt
then installs whatever that source serves, as root, without being able to tell
whether the packages come from FD.io. Anyone who can alter the repository or
the connection to it can run code on the firewall. Use this only on disposable
test machines. If you use it anyway, download the packages with
`apt-get download` first, compare their SHA-256 values with values obtained on
a Debian 12 host as shown above, install them with `sudo apt install ./*.deb`,
and remove the source file afterwards.

## Download the release

Each release on
<https://github.com/akam1o/arca-firewall/releases> carries these files:

| File | Content |
| --- | --- |
| `arca-firewall_<version>-1.debian12_amd64.deb` | Package for Debian 12 |
| `arca-firewall_<version>-1.debian13_amd64.deb` | Package for Debian 13 |
| `SHA256SUMS` | SHA-256 of the packages, reports, lab files and SBOMs |
| `sbom.cdx.json`, `sbom-terraform-provider.cdx.json` | CycloneDX software bills of materials |
| `validation-report.md`, `.json`, `.xml` | Result of the release gate for this build |
| `lab-evidence.json` | Measurements from the traffic tests of the release gate |
| `lab-logs.tar.gz` | Raw logs of those tests |
| `license-review.md` | Licences of third-party dependencies |
| `release-manifest.json` | List of the release files |
| `<file>.sigstore.json` | Sigstore signature bundle, one per file above |

Download the package for your Debian release, `SHA256SUMS` and their
`.sigstore.json` bundles into an empty directory.

## Verify the release

The release workflow signs every file with [Sigstore](https://www.sigstore.dev/)
keyless signing. Verification needs `cosign`; install it as described in the
[Sigstore documentation](https://docs.sigstore.dev/cosign/system_config/installation/).

1. Verify the signature of `SHA256SUMS`. Replace `<version>` with the release
   you downloaded, for example `0.50.0`:

   ```sh
   cosign verify-blob SHA256SUMS \
     --bundle SHA256SUMS.sigstore.json \
     --certificate-identity "https://github.com/akam1o/arca-firewall/.github/workflows/release.yml@refs/tags/v<version>" \
     --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
   ```

   `Verified OK` means the file was signed by the release workflow of this
   repository for that tag. Any other result means the file must not be used.

2. Check the downloaded files against the verified list:

   ```sh
   sha256sum -c --ignore-missing SHA256SUMS
   ```

   Every file you downloaded must be reported as `OK`.
   `--ignore-missing` skips the release files you did not download.

3. Optionally verify the package signature directly, with the same identity
   and issuer:

   ```sh
   cosign verify-blob arca-firewall_<version>-1.debian12_amd64.deb \
     --bundle arca-firewall_<version>-1.debian12_amd64.deb.sigstore.json \
     --certificate-identity "https://github.com/akam1o/arca-firewall/.github/workflows/release.yml@refs/tags/v<version>" \
     --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
   ```

`release-manifest.json` is not listed in `SHA256SUMS`; verify it with its own
bundle if you use it.

`sbom.cdx.json` lists the Go modules built into the daemon, the CLI and the
witness, and `sbom-terraform-provider.cdx.json` those of the Terraform
provider. Both are CycloneDX JSON and can be loaded into a vulnerability
scanner that reads that format. Verify them like the package before use.

## Install the package

```sh
sudo apt install ./arca-firewall_<version>-1.debian12_amd64.deb
```

On Debian 13 use the `debian13` file. The package installs:

| Path | Content |
| --- | --- |
| `/usr/bin/arca-firewalld`, `/usr/bin/arcafwctl`, `/usr/bin/arcafw-witness` | Daemon, CLI, HA witness |
| `/usr/lib/x86_64-linux-gnu/vpp_plugins/arca_fw_plugin.so` | VPP plugin |
| `/etc/arca-firewall/vpp-ifaces.conf` | Data interface mapping (kept on upgrade) |
| `/usr/lib/sysctl.d/80-arca-firewall.conf` | `net.core.wmem_default = 16777216`, the send buffer that VPP host interfaces take; see [performance](performance.md#tuning) |
| `/usr/share/arca-firewall/config.json` | Template of the first configuration |
| `/usr/share/doc/arca-firewall/` | Example environment files and configuration, the licence (`copyright`), third-party notices, changelog |
| `arca-firewalld.service`, `arca-firewall-vpp-ifaces.service`, `arcafw-witness.service` | systemd units |

The installation creates `/etc/arca-firewall/config.json` from the template
when the file does not exist, and puts the Linux interfaces that carry a
default route in the zone `mgmt`. It prints the interfaces it used, or a
warning when the host has no default route. An existing `config.json` is never
replaced, on upgrade or on reinstallation. The installation sets
`/etc/arca-firewall` to mode 0750 and `config.json` to mode 0600.

Installing does not enable or start any service.

## Map the data interfaces

`/etc/arca-firewall/vpp-ifaces.conf` lists the Linux NICs that VPP takes over.
`arca-firewall-vpp-ifaces.service` reads it each time VPP starts and creates
one VPP host interface per line.

```
# <linux-interface> <vpp-interface> [options] <address/prefix> [<address/prefix> ...]
ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
ens20 host-ens20 198.51.100.1/24 2001:db8:2::1/64
```

- The second field is the name of the interface in VPP. `host-` followed by
  the Linux interface name is the convention used in this documentation.
- The addresses are the firewall's addresses on that network. They are
  configured in VPP; do not configure an address on the same NIC in Linux.
- Do not list the management NIC. It stays with Linux.

Options, placed between the interface names and the addresses:

| Option | Meaning |
| --- | --- |
| `mac <mac>` | MAC address of the VPP interface |
| `virtual-mac <mac>` | MAC address shared by both nodes of an HA pair |
| `rx-queues <n>` | Number of receive queues |
| `vlan <id>` | Create the sub-interface `<vpp-interface>.<id>` and put the addresses on it |
| `bond <bond-interface>` | Make the interface a member of a bond |

A bond has its own line, `bond <bond-interface> [mode active|passive]
[options] <address/prefix> ...`. A bond in this file is an LACP bond; any
other mode is refused. A static bond without LACP is configured through the
CLI (`aggregated-ether-options lacp on`, see [network.md](network.md)). The
number that ends the bond name is its VPP bond ID, so two bonds need names
that end in different numbers.

The service checks the whole file before it changes VPP; when a line is
invalid, it applies nothing and fails. When VPP rejects a command, it reports
the error, still applies the remaining lines and then fails. `systemctl status arca-firewall-vpp-ifaces` and
`journalctl -u arca-firewall-vpp-ifaces` show the errors. Check the result
with `vppctl show interface address` after the first start.

## Start the services

Before the first start, check the management NIC. The configuration created
at installation has one zone, `mgmt`, and one policy that permits SSH from
that zone to the firewall. Once the daemon runs, Linux drops every inbound
connection that no `to-zone local` policy permits.

- Check that `"interfaces"` in `/etc/arca-firewall/config.json` maps your
  management NIC to `mgmt`, for example `"interfaces": {"ens18": "mgmt"}`. If
  the installation printed the warning about a missing default route, the map
  is empty and you must add the NIC yourself. The daemon
  reads this file only on its very first start. From then on it keeps its
  state in `/var/lib/arca-firewall/state.json` and rewrites `config.json` on
  every commit, so later changes must be made through the CLI.
- Keep console access to the host until you have confirmed that SSH still
  works.

Restart VPP so that it loads the plugin, then enable and start the services:

```sh
sudo systemctl restart vpp
sudo systemctl enable --now vpp arca-firewall-vpp-ifaces arca-firewalld
```

Check the result:

```sh
sudo vppctl show plugins | grep arca_fw
sudo vppctl show interface address
sudo arcafwctl --version
sudo arcafwctl show system status
```

The first command must list `arca_fw_plugin.so`, the second the host
interfaces with their addresses. `show system status` prints the hostname,
`Configuration: committed` and `Forwarding stopped (fail-closed): false`.

VPP runs without worker threads unless `/etc/vpp/startup.conf` says otherwise.
To add workers, set them in the `cpu` section and restart VPP:

```
cpu {
  main-core 1
  workers 2
}
```

More workers did not raise throughput in the virtual machines used for
verification; see [performance](performance.md) before changing this.

## First configuration

Transit traffic is dropped until a policy permits it. Create a zone for each
data network, bind the VPP interfaces and permit what you need. Zones must
exist before interfaces are bound to them.

```
$ sudo arcafwctl
arca-fw> configure
arca-fw# set security zones security-zone trust
arca-fw# set security zones security-zone untrust
arca-fw# set security zones security-zone trust interfaces host-ens19
arca-fw# set security zones security-zone untrust interfaces host-ens20
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web then permit
arca-fw# show | compare
arca-fw# commit check
arca-fw# commit confirmed 5
arca-fw# commit
arca-fw# exit
```

`show | compare` prints the difference from the running configuration and
`commit check` validates without applying. `commit confirmed 5` applies the
change and rolls it back after five minutes unless a plain `commit` confirms
it. Use it whenever a change could cut your own access.

Save a rescue configuration once management access works. It can be loaded
later with `rollback rescue`:

```sh
sudo arcafwctl request system configuration rescue save
```

[CLI](cli.md) describes the command set and
[deployment examples](deployment-examples.md) has complete configurations.

## Verify forwarding

Send traffic that the policy permits, for example an HTTPS request from a host
in `trust` to a server in `untrust`, and traffic that it does not permit. The
hosts need a route through the firewall addresses from `vpp-ifaces.conf`.

```sh
sudo arcafwctl show security flow session
sudo arcafwctl show security policies
sudo arcafwctl show security dataplane consistency
sudo arcafwctl show system alarms
```

- `show security flow session` lists the permitted connection while it is
  open.
- `show security policies` shows a `HITS` count for `allow-web` that grows
  with each new connection, and `Default transit drops` grows with each
  packet that no policy permits.
- `show security dataplane consistency` reports `(in-sync)` when the plugin
  runs the committed configuration.
- `show system alarms` lists resource alarms, if any.

## Enable management APIs

The CLI works over a local Unix socket and needs no setup. The other
management interfaces are Experimental and listen as follows after
installation:

| Interface | Default | Configured in |
| --- | --- | --- |
| Prometheus metrics | `127.0.0.1:9101`, no authentication | unit file |
| NETCONF over SSH | `127.0.0.1:830` | `/etc/arca-firewall/netconf.env` |
| gNMI | disabled | `ARCA_GNMI_ADDR` in `/etc/arca-firewall/web.env` |
| gRPC | disabled | `ARCA_GRPC_ADDR` in `/etc/arca-firewall/web.env` |
| Web UI (HTTPS) | disabled | `/etc/arca-firewall/web.env` |
| REST API (HTTPS) | disabled | `/etc/arca-firewall/web.env` |

To enable the Web UI and the REST API:

1. Copy `/usr/share/doc/arca-firewall/web.env.example` to
   `/etc/arca-firewall/web.env` and set `ARCA_WEB_ADDR` and `ARCA_REST_ADDR`,
   for example to `127.0.0.1:9443` and `127.0.0.1:9445`.
2. Place a TLS certificate and key at `/etc/arca-firewall/web-tls.crt` and
   `/etc/arca-firewall/web-tls.key`.
3. Create `/etc/arca-firewall/web_users` with mode `0600`. Each line is
   `username:<bcrypt hash>`; `htpasswd -nBC 12 <username>` prints such a
   line. Lines of the older forms `username:password` and
   `username:sha256:<hex>` still work and log a warning at start.
4. Restart the daemon: `sudo systemctl restart arca-firewalld`.

gRPC and gNMI are enabled by setting `ARCA_GRPC_ADDR` and `ARCA_GNMI_ADDR` in
the same file. Every request must carry an API token or the credentials of an
external authentication server, configuration changes need RBAC to be
enabled, and an address outside loopback needs a TLS certificate and key
(`ARCA_GRPC_TLS_CERT`, `ARCA_GRPC_TLS_KEY`, `ARCA_GNMI_TLS_CERT`,
`ARCA_GNMI_TLS_KEY`); without them the daemon does not start.

To reach an interface from another host, bind it to the address of the
management NIC instead of loopback and permit the port from the management
zone:

```
set security policies from-zone mgmt to-zone local policy allow-webui match protocol tcp destination-port 9443
set security policies from-zone mgmt to-zone local policy allow-webui then permit
```

Read the guide for the interface before exposing it:
[Web UI](web-ui.md), [REST API](rest-api.md), [NETCONF](netconf.md),
[gNMI](gnmi.md), [history and RBAC](history-rbac.md) for gRPC, roles and
external authentication, and [management](management.md) for source address
restrictions.

## Uninstall

```sh
sudo systemctl disable --now arca-firewalld arca-firewall-vpp-ifaces
sudo apt remove arca-firewall
sudo systemctl restart vpp
```

`apt remove` keeps `/etc/arca-firewall` and `/var/lib/arca-firewall`.
`sudo apt purge arca-firewall` deletes both, including the configuration, the
commit history and the rescue configuration; take a
[backup](operations.md) first if you may need them.

The daemon leaves its nftables table in place when it stops, so the host keeps
dropping inbound connections that the last configuration did not permit.
Remove the table, or reboot:

```sh
sudo nft delete table inet arca_fw_local
```

VPP and its repository entry are not removed. Remove them with
`sudo apt-mark unhold vpp libvppinfra vpp-plugin-core vpp-crypto-engines`,
`sudo apt remove vpp libvppinfra vpp-plugin-core vpp-crypto-engines` and by
deleting `/etc/apt/sources.list.d/fdio_release.list` if the host no longer
needs them.
