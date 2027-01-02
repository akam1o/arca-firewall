# Operations

English | [日本語](operations.ja.md)

This guide covers routine checks, backup and restore, the rescue
configuration, upgrades, rollback to the previous release and recovery after
restarts. Installation is described in the [installation guide](install.md);
what stays compatible between releases is in the
[compatibility policy](compatibility.md).

Commands are shown for a root shell or with `sudo`. `arcafwctl <command>` runs
one command and exits; `arcafwctl` without arguments opens the interactive
CLI.

## Routine checks

```sh
systemctl is-active vpp arca-firewall-vpp-ifaces arca-firewalld
sudo arcafwctl show system status
sudo arcafwctl show system alarms
sudo arcafwctl show security dataplane consistency
sudo arcafwctl show system configuration-drift
sudo arcafwctl show system commit
```

| Command | What to look for |
| --- | --- |
| `systemctl is-active …` | All three units are `active` |
| `show system status` | `Configuration: committed`, or the remaining time of a pending confirmed commit. `Forwarding stopped (fail-closed): false` |
| `show system alarms` | Resource alarms, if any |
| `show security dataplane consistency` | `(in-sync)`: the plugin runs the committed configuration |
| `show system configuration-drift` | Differences between the committed configuration and what is programmed in VPP, FRR and nftables |
| `show system commit` | Who committed what and when; revision 0 is the running configuration |

`Forwarding stopped (fail-closed): true` means a commit and the automatic
return to the previous configuration both failed, and the plugin drops all
transit traffic. Fix the cause shown in the daemon log
(`journalctl -u arca-firewalld`) and commit again, or load a known-good
configuration with `rollback <n>` or `rollback rescue` and commit it.

[Data-plane health](dataplane-health.md) explains alarms and the consistency
check, [configuration drift](configuration-drift.md) the drift report and
`request system reconcile`, and [diagnostics](diagnostics.md) drop counters,
tracing and the support bundle. The Prometheus endpoint
(`http://127.0.0.1:9101/metrics` by default) exposes counters for monitoring;
see [telemetry](telemetry.md).

## Backup and restore

### What a backup contains

`arcafwctl backup` writes the committed configuration, with a SHA-256
checksum, as one JSON file. The file contains keys and passwords from the
configuration in clear text. It is created with mode `0600`; store copies
accordingly.

A backup does not contain:

- the candidate configuration, the commit history and the audit log
  (`/var/lib/arca-firewall/state.json`);
- `/etc/arca-firewall/vpp-ifaces.conf` and the environment files
  (`ha.env`, `web.env`, `netconf.env`, `vpp.env`, `witness.env`);
- certificates, private keys and user files referenced by path, such as
  `web-tls.crt`, `web-tls.key`, `web_users` and `netconf_authorized_keys`;
- the NETCONF host key and the rescue configuration in
  `/var/lib/arca-firewall`;
- `/etc/vpp/startup.conf`;
- sessions, NAT bindings, DHCP leases and block-list entries.

To be able to rebuild a host, copy these files as well:

```sh
sudo tar -C / -czf arca-firewall-files.tar.gz \
  etc/arca-firewall var/lib/arca-firewall etc/vpp/startup.conf
```

### Taking a backup

```sh
sudo arcafwctl backup /root/arca-firewall-backup.json
```

The command prints `backup written to <file>`. Use `-` as the file name to
write to standard output. Take a backup before every upgrade and after every
significant change. When RBAC is enabled, the command needs the `admin` role.

To keep a readable copy that can be reviewed and diffed, save the
configuration as set commands. This output masks secrets, so it is not a
replacement for the backup:

```sh
sudo arcafwctl save /root/config.set
```

### Restoring

```sh
sudo arcafwctl restore /root/arca-firewall-backup.json
```

`restore` checks the format and the checksum, validates the configuration and
applies it immediately; it prints `restore complete`. The restored
configuration becomes both the committed and the candidate configuration and
is recorded as a new revision, so `rollback 1` followed by `commit` returns to
the configuration that was running before.

- `restore` is refused while the candidate has uncommitted changes. Commit
  them, or discard them with `rollback` in configuration mode.
- `restore` is refused while another user holds the configuration lock.
- If the data plane rejects the restored configuration, the previous
  configuration is put back.
- A pending `commit confirmed` is cancelled by a restore.
- `restore` does not ask for confirmation and is not a confirmed commit. If
  the backup could cut your management access, work from the console.

To rebuild a host from the file copy, install the package as described in the
[installation guide](install.md), keep the services stopped, extract the
archive over `/`, and start the services. The daemon then starts from the
restored `state.json`.

## Rescue configuration

The rescue configuration is a backup that the daemon keeps on the host at
`/var/lib/arca-firewall/rescue.json`, meant for getting management access
back.

Save it whenever the running configuration is known to be good:

```sh
sudo arcafwctl request system configuration rescue save
```

Load it from the console when a change has locked you out:

```
$ sudo arcafwctl
arca-fw> configure
arca-fw# rollback rescue
arca-fw# show | compare
arca-fw# commit
```

`rollback rescue` only loads the candidate. Nothing changes until `commit`.
If the rescue file is missing or damaged, the candidate is left unchanged.

For a change that might cut your access, prefer `commit confirmed <minutes>`:
the daemon returns to the previous configuration by itself when no `commit`
follows in time, also across a daemon restart.

## Upgrade

An upgrade replaces the daemon and the VPP plugin. VPP must be restarted to
load the new plugin, which interrupts forwarding and clears all sessions.
Plan a maintenance window. For an active/standby pair, see
[high availability](ha.md).

1. Read the [changelog](../CHANGELOG.md) for every release between the
   installed and the new version.

2. Check the current state and take a backup:

   ```sh
   arcafwctl --version
   sudo arcafwctl show system status
   sudo arcafwctl backup /root/backup-before-upgrade.json
   sudo tar -C / -czf /root/files-before-upgrade.tar.gz \
     etc/arca-firewall var/lib/arca-firewall etc/vpp/startup.conf
   ```

   Keep the package of the installed version as well; you need it to roll
   back.

3. Verify the new package as described in the
   [installation guide](install.md#verify-the-release).

4. Install it, keeping the local configuration files:

   ```sh
   sudo DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold \
     -i arca-firewall_<version>-1.debian<major>_amd64.deb
   ```

   `sudo apt install ./arca-firewall_<version>-1.debian<major>_amd64.deb`
   does the same and asks what to do if a configuration file differs from the
   packaged one; answer that you keep the installed version.

5. Restart VPP. The interface service and the daemon restart with it:

   ```sh
   sudo systemctl restart vpp
   ```

6. Verify:

   ```sh
   arcafwctl --version
   systemctl is-active vpp arca-firewall-vpp-ifaces arca-firewalld
   sudo vppctl show plugins | grep arca_fw
   sudo arcafwctl show system status
   sudo arcafwctl show security dataplane consistency
   sudo arcafwctl save - | diff /root/config.set -
   ```

   The last command compares the configuration with the set commands saved
   before the upgrade and prints nothing when they are identical. Then pass
   traffic and check `show security flow session`.

Until VPP is restarted, the old plugin keeps running with the new daemon.
That combination is not supported.

## Rollback to the previous release

Roll back by installing the previous package and restoring the backup taken
before the upgrade. The previous release does not know configuration fields
that a newer release added: it ignores them when it starts and removes them
with its next commit. Restoring the backup makes sure the configuration is
exactly what that release wrote.

1. Install the previous package. `dpkg` accepts the lower version:

   ```sh
   sudo DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold \
     -i arca-firewall_<previous-version>-1.debian<major>_amd64.deb
   ```

2. Restart VPP so that it loads the previous plugin:

   ```sh
   sudo systemctl restart vpp
   ```

3. Restore the backup and verify as after an upgrade:

   ```sh
   sudo arcafwctl restore /root/backup-before-upgrade.json
   arcafwctl --version
   sudo arcafwctl show system status
   sudo arcafwctl show security dataplane consistency
   ```

If the previous daemon does not start with the state written by the newer
one, stop the services, restore the file copy and start again:

```sh
sudo systemctl stop arca-firewalld
sudo tar -C / -xzf /root/files-before-upgrade.tar.gz
sudo systemctl restart vpp
sudo systemctl start arca-firewalld
```

## Restarts and recovery

| Event | What happens |
| --- | --- |
| `systemctl restart arca-firewalld` | The daemon reloads its state, installs an empty plugin configuration that drops all transit traffic, and then applies the committed configuration |
| `systemctl restart vpp` | All sessions are lost. `arca-firewall-vpp-ifaces` recreates the host interfaces from `vpp-ifaces.conf`, and the daemon restarts and programs the new VPP process |
| Host reboot | As for a VPP restart, provided the three units are enabled |
| Daemon stopped | VPP keeps forwarding with the last configuration and the existing sessions. The CLI and the management APIs are unavailable, and an HA node stops renewing its lease |
| Confirmed commit pending at restart | The daemon applies the pending configuration and continues the countdown, or returns to the previous configuration if the time ran out while it was stopped |

If the committed configuration cannot be applied at startup, the daemon exits
with an error and the plugin keeps dropping transit traffic. systemd restarts
the daemon every two seconds; `journalctl -u arca-firewalld` shows the reason.

## Release gate measurements

The release gate runs the following sequence on Debian 12 and Debian 13
virtual machines for every release, using
`scripts/operational-baseline.sh` from the source repository. The numbers are
from the 0.50.0 gate. They are single runs on virtual machines and are not
guarantees.

| Step | Debian 12 | Debian 13 |
| --- | --- | --- |
| Upgrade from 0.48.0, configuration file unchanged, services active | Pass | Pass |
| Restore of a backup written by 0.48.0, configuration identical | Pass | Pass |
| Four parallel CLI clients running `show system status` and `show security flow session` | 3,094 pairs, 0 failed | 2,944 pairs, 0 failed |
| `systemctl restart arca-firewalld` until `show system status` answers | 1,054 ms | 1,030 ms |
| `systemctl restart vpp` until services and plugin answer | 1,306 ms | 1,294 ms |
| Downgrade to 0.48.0, configuration file unchanged, services active | Pass | Pass |

Other upgrade paths, upgrades of HA pairs, and the expiry of `commit
confirmed` on a live system are not part of the gate. Throughput measurements
are in [performance](performance.md).
