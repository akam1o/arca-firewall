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
| `show system status` | `Configuration: committed`, or the remaining time and the `Rollback deadline:` of a pending confirmed commit. `Configuration revision:` is the number of the last confirmed commit, and `Candidate:` says whether the shared candidate has uncommitted changes. `Configuration lock:` names the session that holds the lock, with `(exclusive)` after `configure exclusive`, and `Private configuration sessions:` counts the sessions in `configure private`; both lines are absent when there is none. `Forwarding stopped (fail-closed): false` |
| `show system alarms` | Resource alarms, if any |
| `show security dataplane consistency` | `(in-sync)`: the plugin runs the committed configuration |
| `show system configuration-drift` | Differences between the committed configuration and what is programmed in VPP, FRR and nftables |
| `show system commit` | Who committed what and when; revision 0 is the running configuration. A pending confirmed commit is revision 0, with the time that is left |

`sudo arcafwctl show version` shows the versions of the daemon, `arcafwctl`, the running VPP and the firewall plugin together. Before and after an upgrade it shows whether the daemon and `arcafwctl` are of the same version and whether the two VPP lines are other than `unavailable`.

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
   sudo arcafwctl save /root/config.set
   sudo tar -C / -czf /root/files-before-upgrade.tar.gz \
     etc/arca-firewall var/lib/arca-firewall etc/vpp/startup.conf
   ```

   Keep the package of the installed version as well; you need it to roll
   back. When the installed version is 1.2.0, read
   [Upgrading from 1.2.0](#upgrading-from-120) now. When it is 1.1.0, also
   read [Upgrading from 1.1.0](#upgrading-from-110). When it is 1.0.0, also
   read [Upgrading from 1.0.0](#upgrading-from-100). When it is 0.50.0 or
   earlier, also work through
   [Upgrading from 0.50.0 or earlier](#upgrading-from-0500-or-earlier).

3. Verify the new package as described in the
   [installation guide](install.md#verify-the-release).

4. Install it, keeping the local configuration files:

   ```sh
   sudo DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold \
     -i arca-firewall_<version>-1.debian<major>_amd64.deb
   ```

   `/etc/arca-firewall/vpp-ifaces.conf` is the only configuration file that
   `dpkg` manages, and the options above keep your version of it.
   `sudo apt install ./arca-firewall_<version>-1.debian<major>_amd64.deb`
   does the same and may ask what to do with `vpp-ifaces.conf`; answer that
   you keep the installed version. `/etc/arca-firewall/config.json` is not
   part of the package: the installation script creates it only when it is
   missing and never replaces it. The script sets `/etc/arca-firewall` to
   mode 0750 and `config.json` to mode 0600, and restarts `arca-firewalld`
   when it is running.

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
   before the upgrade and prints nothing when they are identical. After an
   upgrade from 0.50.0 it prints the lines with IKE pre-shared keys and
   WireGuard keys, because the newer release masks them. After an upgrade
   from 1.0.0 to 1.1.0 it prints the host name, which 1.1.0 writes as
   `set system host-name`, and the NAT lines when both named NAT rules and
   rule-sets are configured, because 1.1.0 lists them in evaluation order.
   Then pass traffic and check `show security flow session`.

Until VPP is restarted, the old plugin keeps running with the new daemon.
That combination is not supported.

### Upgrading from 1.2.0

A stored configuration and a backup of 1.2.0 load unchanged into 1.3.0, and
no default changes. Release 1.3.0 adds application identification as an
Experimental feature. Without `dynamic-application` in a policy, the first
point is the one to check:

- **`junos-defaults`** is reserved for `match application junos-defaults`.
  A configuration with an application or an application set of this name is
  refused. Rename such an application before the upgrade.
- **Policy hit counts**: the hit count of a policy that is several rules in
  the plugin, for example a policy with an application set of several
  members, is the sum of the hits of its rules. 1.2.0 showed the count of
  the last rule.
- **`dynamic-application`** needs the plugin of 1.3.0: restart VPP, as
  step 5 says, before you commit a policy with it. By its code, the plugin
  of 1.2.0 refuses the rule of such a policy, so the commit fails until the
  restart.
- **Rollback**: 1.2.0 does not know the field `dynamic_applications`. It
  loads a policy without `match application` without an error and ignores
  the field, so a permit that was limited to an application permits every
  protocol and port between its zones. It refuses a configuration with
  `match application junos-defaults`. Before a rollback, delete the policies
  that use `dynamic-application`, or restore the backup taken before the
  upgrade, as
  [Rollback to the previous release](#rollback-to-the-previous-release)
  describes. Deleting only the `dynamic-application` statement is not
  enough: it leaves a policy that matches every protocol and port.

The gate of release 1.3.0 upgraded from the published 1.2.0 package with a
small lab configuration, which has no `dynamic-application`, and downgraded
to it, and passed on Debian 12 and 13; the items above were not exercised
across the upgrade in the lab (`NOT_RUN`).
What 1.2.0 does with a configuration of 1.3.0 was checked with the
configuration code of 1.2.0 (L1), not with the installed packages.

### Upgrading from 1.1.0

A stored configuration and a backup of 1.1.0 load unchanged into 1.2.0, and
no default changes. Release 1.2.0 adds logical systems as an Experimental
feature. Without logical systems, the first two points are the ones to
check:

- **`set system se`** is an error, because it can mean `services` or
  `security-profile`. 1.1.0 completed it to `services`. Change scripts and
  set files that use this abbreviation to `set system services`.
- **Zone counters and rate limits**: across a commit the plugin keeps the
  drop counters of the zones that stay in the configuration, and the tokens
  of the rate limits and screen thresholds whose values do not change. 1.1.0
  set the counters to 0 and refilled the rate limits on every commit. Review
  monitoring that expects the counters to return to 0 on a commit.
- **Logical systems and `flow-session` limits** need the plugin of 1.2.0:
  restart VPP, as step 5 says, before you commit them. Until the restart such
  a commit fails with `unknown/invalid directive LSYS`, and the running
  configuration stays in effect.
- **Rollback**: 1.1.0 does not know the fields `logical_systems`,
  `security_profiles` and `login`. It loads the file without an error and
  treats every object as part of the root system, so the separation, the
  limits and the binding of users are lost. Before a rollback, delete the
  logical systems, login classes and security profiles, or restore the
  backup taken before the upgrade, as
  [Rollback to the previous release](#rollback-to-the-previous-release)
  describes.

The release gate upgrades from the published 1.1.0 package with a small lab
configuration, which has no logical system, and downgrades to it; the items
above were not exercised across the upgrade in the lab (`NOT_RUN`).

### Upgrading from 1.0.0

A stored configuration and a backup of 1.0.0 load unchanged into 1.1.0, and
no default changes. Release 1.1.0 changes the CLI where it differed from
Junos SRX. Check these points before you install the package:

- **Scripts that read `show configuration`** without `| display` get the
  curly-brace format with the hierarchy of the `set` statements. Read
  `| display set` or `| display json` instead.
- **Set files**: `| display set` and `save` write `set system host-name`.
  1.1.0 reads both forms, and 1.0.0 reads `set system hostname` only. Keep
  the set file saved before the upgrade in case you roll back.
- **Set files written by hand**: a bracketed list after `match application`,
  `application-set`, `protocol` or `destination-port`, or for an address of
  a NAT rule, is an error. 1.0.0 used the first value and dropped the rest.
- **`configure exclusive`** discards the uncommitted changes when the session
  leaves configuration mode, and **`configure private`** edits a candidate of
  the session. In 1.0.0 both did the same as `configure`. `configure`
  followed by another word is an error, and `arcafwctl -c` stops at a
  `configure` that is refused. Check the scripts that use these commands.
- **`commit confirmed`**: the candidate can be edited while the confirmation
  is pending, and `show | compare` then compares it with the running
  configuration. `rollback <n>` and `show system commit` count the applied
  configuration as revision 0.
- **gRPC**: the `Execute` request refuses `configure private`.
- **`source-nat interface`** needs the plugin of 1.1.0: restart VPP, as step
  5 says, before you commit such a rule. 1.0.0 does not know the rule, so a
  rollback has to restore the backup taken before the upgrade, as
  [Rollback to the previous release](#rollback-to-the-previous-release)
  describes.

The release gate upgrades from the published 1.0.0 package with a small lab
configuration and downgrades to it; the items above were not exercised
across the upgrade in the lab (`NOT_RUN`).

### Upgrading from 0.50.0 or earlier

Release 1.0.0 changes defaults and refuses settings that 0.50.0
accepted. Work through this list before you install the package. A stored
configuration still loads in every case below; the items say where a service
stays down, a login fails or the next `commit` is refused until you act. The
release gate upgrades from the published 0.50.0 package with a small lab
configuration; the items below were not exercised in the lab (`NOT_RUN`).

Management interfaces:

- **gRPC and gNMI** are disabled unless an address is configured. 0.50.0
  listened on `127.0.0.1:9444` (gRPC) and `127.0.0.1:9339` (gNMI) by default.
  To keep them, set `ARCA_GRPC_ADDR` and `ARCA_GNMI_ADDR` in
  `/etc/arca-firewall/web.env`. An address that is not a loopback address also
  needs `ARCA_GRPC_TLS_CERT` and `ARCA_GRPC_TLS_KEY` (`ARCA_GNMI_TLS_CERT` and
  `ARCA_GNMI_TLS_KEY`); without them the daemon does not start.
- Every gRPC and gNMI request needs `authorization: Bearer <api token>` or
  `authorization: Basic` credentials of a RADIUS or TACACS+ user. The `user`
  request field and the `x-arca-user` metadata are ignored, and a
  configuration change needs a role that permits it. Create an API token for
  each client (`set system auth api-token <name> token <secret> role <role>`)
  and configure it in the client. See [history and RBAC](history-rbac.md) and
  [gNMI](gnmi.md).
- **Web UI and REST users file**: entries are bcrypt hashes. Create each line
  with `htpasswd -nBC 12 <user>`. Entries in the older formats still log in,
  and the daemon logs a warning for each at start; replace them. A bcrypt
  cost above 16 makes the daemon reject the file.
- A REST token with only the `read` scope gets `403` for every request other
  than `GET`. Give automation that changes configuration a token with the
  scopes it needs.
- **NETCONF**: a key in `netconf_authorized_keys` without `principals` logs in
  only as the user `netconf`, and so does the shared password. Put
  `principals="<user>[,<user>...]"` in front of each key that logs in under
  another name. Lines with `from=`, `command=`, `environment=`,
  `expiry-time=` or `cert-authority` are ignored; remove the option or the
  key cannot log in. See [NETCONF](netconf.md).
- **CLI socket**: a local account other than root is recorded and authorized
  under its own account name, whatever `--user` says. Run scripts that name
  another author as root.
- The files `fail-apply` and `fail-restore` are no longer read, and
  `--hooks-dir` is accepted and ignored. Remove the flag from your own unit
  files.

High availability:

- `ARCA_HA_TOKEN` is mandatory on both nodes and `ARCA_WITNESS_TOKEN` on every
  witness, with the same value. With an empty value or the example value, a
  daemon with `ARCA_HA_ENABLED=1` and the witness do not start, and the node
  stays fenced.
- A listener or URL that is not on a loopback address needs TLS:
  `ARCA_HA_TLS_CERT`, `ARCA_HA_TLS_KEY` and `ARCA_HA_TLS_CA` with `https://`
  peer and witness URLs on the nodes, `ARCA_WITNESS_TLS_CERT` and
  `ARCA_WITNESS_TLS_KEY` on the witnesses. `ARCA_HA_INSECURE_PLAINTEXT=1` and
  `ARCA_WITNESS_INSECURE_PLAINTEXT=1` allow HTTP instead and are insecure.
- The packaged witness unit listens on `127.0.0.1:9500` unless
  `ARCA_WITNESS_LISTEN` in `/etc/arca-firewall/witness.env` names another
  address. 0.50.0 listened on every address.
- Edit `ha.env` on both nodes and `witness.env` on every witness before you
  install the package. A running daemon or witness reads its file only when
  it starts.
- 0.50.0 speaks only HTTP between the nodes and to the witnesses, so a pair
  cannot move to TLS one node at a time. Either upgrade both nodes and the
  witnesses in one maintenance window with TLS configured, or upgrade node by
  node with the two `INSECURE_PLAINTEXT` settings and move to TLS afterwards
  as described under [TLS](ha.md#tls).
- Upgrade the standby node first, as in the rolling upgrade procedure in
  [high availability](ha.md). A node that runs 0.50.0 without a token sends
  none, so the upgraded standby refuses its syncs until the other node is
  upgraded.
- After a rollback to 0.50.0, delete `/var/lib/arca-firewall/ha-sync.json` on
  both nodes; stop the daemon first on a node that still runs the newer
  release. 0.50.0 sends no configuration sequence, and a node that has
  recorded one refuses its syncs.

Authentication servers and SNMP:

- **RADIUS and TACACS+**: every server needs a `secret`. A stored server
  without one still loads, but logins through it fail and every further
  `commit` is refused until the secret is set or the server is deleted. Check
  with `show configuration | display set | match "radius|tacacs"` before the
  upgrade.
- A RADIUS server must send Message-Authenticator in its replies. Replies
  without it are rejected and there is no setting to relax this.
- A TACACS+ server must obfuscate its replies with the shared secret. A reply
  marked as unobfuscated is rejected.
- **OIDC**: a provider needs `client-id`, `issuer` and `jwks-url` must be
  `https` (loopback hosts excepted), and a token without `exp` is rejected.
  Complete the provider before the upgrade.
- **SNMPv3** with `auth-protocol SHA-256` uses the 24-octet tag of RFC 7860.
  Select SHA-256 with the 192-bit tag in the manager (net-snmp `-a SHA-256`,
  net-snmp 5.8 or later). A manager that sends a 16-octet tag no longer
  authenticates.

Files and packaging:

- The daemon keeps `config.json` and `state.json` at mode 0600 and their
  directories at mode 0750, and tightens wider modes at start with a log
  line. Accounts other than root that read these files lose access; use
  `arcafwctl` instead.
- `arca-firewall-vpp-ifaces` fails when a line of `vpp-ifaces.conf` is invalid
  or VPP refuses a command, and it refuses a bond mode other than `active`
  and `passive`. An invalid line means that nothing is applied. The daemon
  still starts after a failure, so check
  `systemctl is-active arca-firewall-vpp-ifaces` after the upgrade.
- The package sets `net.core.wmem_default` to 16777216 through
  `/usr/lib/sysctl.d/80-arca-firewall.conf`. This is the default send buffer
  of every socket on the host except TCP. New host interfaces are also created
  with `qdisc-bypass-disable`, so the queueing discipline of the NIC applies
  to forwarded traffic. Both take effect when VPP creates the interfaces, that
  is with the VPP restart of the upgrade. See
  [performance](performance.md#tuning).
- The Ansible module `arca_firewall_info` refuses `include_secrets: true`
  unless the task also sets `no_log: true`.

Data plane:

- **Source NAT** without a port range translates the source port into
  1024-65535. 0.50.0 kept the source port. Configure `port-range` where a
  peer expects a particular range.
- **Inline IPS**: a new configuration drops traffic when inspection fails. A
  configuration stored by 0.50.0 keeps `failure-policy pass`; set
  `failure-policy drop` to fail closed.
- **Screens**: `commit` refuses every screen option that the plugin does not
  enforce. `show security screen` marks such stored options
  `(not enforced)`; delete them before the next change. The options that stay
  are listed in [CLI](cli.md).
- **IPsec**: `commit` refuses `perfect-forward-secrecy`, a second proposal in
  a policy and an IKE `lifetime-seconds` other than 28800. Delete them. The
  `lifetime-seconds` of an IPsec proposal now takes effect: the initiator
  rekeys the ESP SA when it expires.
- **Session limit**: `commit` refuses a `security flow session-limit` above
  100000, the size of the session table of the plugin. Set 100000 or less.
- **WireGuard**: the `address` of an interface keeps its host part. 0.50.0
  stored `10.8.0.1/24` as `10.8.0.0/24` and assigned the network address to
  the interface. A stored configuration keeps the value it has; set the
  address again to give the interface the address you intended.
- **Bonds**: `lacp on` creates a static bond without LACP, and `passive`
  only answers LACP. 0.50.0 negotiated LACP actively in every mode. Make the
  peer match, or set `active`.
- **FRR and Suricata commands**: `routing frr reload-command` and the
  Suricata `verdict-command` must be root-owned regular files that group and
  others cannot write, not symbolic links. Otherwise `commit` is refused.
- **Output files**: `routing frr config-file` must be a file directly in
  `/etc/frr`, and the flow trace file a file directly in
  `/var/log/arca-firewall`. A stored path elsewhere still loads with a
  warning at start, and the next `commit` is refused until it is corrected.
- **Routes that VPP refuses** are reported: `show security routing` prints
  `Routing error: ...` and `arca_firewall_routing_healthy` is 0. 0.50.0
  recorded them as installed, so an alert on this metric can fire after the
  upgrade.
- **Routing instances and WAN links** have their own VPP routing tables.
  0.50.0 created no table and forwarded the traffic of an interface in a
  routing instance by the main table. After the upgrade, the daemon moves
  each of these interfaces into the table of its instance when it starts, and
  the instance forwards between its own interfaces only. Before the upgrade,
  list the traffic that crosses between an instance and another table; after
  it, add a `next-table` route for each direction and put the static routes
  of an instance under `routing-instances <name> routing-options`. See
  [Routes between tables](routing.md#routes-between-tables). A configuration
  without routing instances is not affected.
- **Interface addresses**: `commit` refuses two interfaces whose addresses
  overlap in the same routing table. Move one of them into a routing
  instance or change its address.
- **`show route`** has a `TABLE` column in front of `METRIC`. Adjust scripts
  that read the columns by position.
- **Keys**: `show configuration | display set`, the audit log, the Web UI,
  REST and the support bundle mask IKE pre-shared keys and WireGuard keys.
  Use `arcafwctl backup` for a copy that can be restored.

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
| Confirmed commit pending at restart | The daemon applies the pending configuration and continues the countdown, or returns to the last confirmed configuration if the time ran out while it was stopped. Edits made after the confirmed commit are not applied in either case |

If the committed configuration cannot be applied at startup, the daemon exits
with an error and the plugin keeps dropping transit traffic. systemd restarts
the daemon every two seconds; `journalctl -u arca-firewalld` shows the reason.

## Release gate measurements

The release gate runs the following sequence on Debian 12 and Debian 13
virtual machines for every release, using
`scripts/operational-baseline.sh` from the source repository. The numbers are
from the gate of release 1.3.0, run on the release commit `6441ef7` with the
published packages. They are single runs on virtual machines and are not
guarantees. The earlier release was 1.2.0, installed from its published
packages. The same numbers are in the `lab-evidence.json` attached to the
release. The gate of release 1.2.0 used 1.1.0 as the earlier release, the
gate of release 1.1.0 used 1.0.0 and the gate of release 1.0.0 used 0.50.0,
and their numbers are in the `lab-evidence.json` attached to each release.

| Step | Debian 12 | Debian 13 |
| --- | --- | --- |
| Upgrade from 1.2.0, configuration file unchanged, services active | Pass | Pass |
| Restore of a backup written by 1.2.0, configuration identical | Pass | Pass |
| Four parallel CLI clients running `show system status` and `show security flow session` | 2,465 pairs, 0 failed | 2,320 pairs, 0 failed |
| `systemctl restart arca-firewalld` until `show system status` answers | 1,055 ms | 1,033 ms |
| `systemctl restart vpp` until services and plugin answer | 1,279 ms | 1,328 ms |
| Downgrade to 1.2.0, configuration file unchanged, services active | Pass | Pass |

The gate fails when the daemon restart takes longer than 2,500 ms or the VPP
restart longer than 3,000 ms; the limits are in `scripts/release-gate.json`.
The run above was judged against these limits and met them.

Other upgrade paths, upgrades of HA pairs, and the expiry of `commit
confirmed` on a live system are not part of the gate. Throughput measurements
are in [performance](performance.md).
