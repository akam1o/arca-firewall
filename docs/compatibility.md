# Compatibility policy

English | [日本語](compatibility.ja.md)

This document states what stays compatible between releases and what may
change. Changes made by each release are listed in the
[changelog](../CHANGELOG.md); upgrade and downgrade procedures are in
[operations](operations.md).

## Status of this policy

The rules for 1.x in this document are a **proposal**. They become binding when
the project owner confirms them, at the latest with the 1.0.0 release. The
section [Releases before 1.0](#releases-before-10) describes what applies to
0.x today.

## Versioning

Releases are numbered `MAJOR.MINOR.PATCH` as in
[Semantic Versioning 2.0.0](https://semver.org/).

| Release | May contain |
| --- | --- |
| Patch (1.2.3 → 1.2.4) | Bug and security fixes. No new configuration statements, no change to stored formats |
| Minor (1.2 → 1.3) | New features, new configuration statements, new commands, new optional fields and output columns. Deprecations |
| Major (1 → 2) | Removal or incompatible change of anything covered by this policy |

A fix for a security vulnerability may break compatibility in a patch or minor
release when there is no compatible way to fix it. The changelog says so under
"Security".

## Supported platforms

| Component | Supported |
| --- | --- |
| Operating system | Debian 12 (bookworm) and Debian 13 (trixie), amd64 |
| VPP | FD.io VPP 26.10 |
| Linux tools | `nftables`, `conntrack`, `iproute2` |

Support for a Debian release or a VPP release can be added in a minor release.
Dropping one is a major change, except that a Debian release which has reached
its end of life upstream may be dropped in a minor release.

## What is covered

The policy covers Stable features only; see
[Experimental features](#experimental-features).

### Configuration statements

The `set` and `delete` statements described in [CLI](cli.md), including the
legacy shorthand forms listed there, keep their syntax and meaning within a
major version.

- A configuration saved as set commands (`show configuration | display set`)
  by any 1.x release loads into every later 1.x release with the same effect.
- Minor releases add statements and optional keywords. They do not change the
  default of an existing statement.
- Validation may become stricter in a minor release only where the previous
  behaviour let a configuration commit that could not work. The changelog
  lists each such case.

### Operational commands and output

| Class | Covered | Rule |
| --- | --- | --- |
| Command names and arguments | `show`, `request`, `commit`, `rollback`, `load`, `backup`, `restore`, `save` and the other commands in [CLI](cli.md) | Kept within a major version. New commands and arguments are added in minor releases |
| Structured output | `show configuration` with `\| display set`, `\| display json`, `\| display xml`; the backup file | Existing fields keep name, type and meaning. Fields are added in minor releases |
| Table and text output | All other `show` output | Not an interface. Columns, spacing and wording may change in any release |
| Messages | Error and confirmation texts | Not an interface |

Scripts should read the structured output or use a management API. Do not
parse tables or match on message texts.

### Stored configuration and state

- `/etc/arca-firewall/config.json` carries `schema_version`. The current value
  is 1; a file without the field is read as version 1. Validation rejects any
  other value, so such a configuration cannot be committed or restored.
- Within a major version the schema changes only by adding optional fields
  with defaults, and `schema_version` does not change. A newer release
  therefore reads the files of every older release of the same major version
  without conversion.
- A change that is not additive raises `schema_version` and happens only in a
  major release. That release reads the previous schema version and converts
  it on the first commit.
- An older release does not understand fields added by a newer one. It ignores
  them when it loads the file and drops them on its next commit. Downgrading
  is therefore supported only by restoring a backup taken with the older
  release; see [operations](operations.md).
- `/var/lib/arca-firewall/state.json` (committed and candidate configuration,
  commit history, audit log)
  follows the same rules. The file is internal: read it through the CLI, not
  directly.
- Backup files (`arcafwctl backup`) have `format: arca-firewall-backup` and
  `version: 1`. Every 1.x release restores backups written by every earlier
  1.x release and by 0.x releases.
- `/etc/arca-firewall/vpp-ifaces.conf` and the environment files in
  `/etc/arca-firewall` keep their syntax and variable names within a major
  version.

### Management APIs

All management APIs other than the CLI are Experimental today, so the rules
below take effect for each API when it becomes Stable.

| API | Version identifier | Rule within that version |
| --- | --- | --- |
| REST | Path prefix `/api/v1` | Existing resources, fields and status codes are kept. Resources and optional fields are added in minor releases |
| gRPC | Service `arca.firewall.v1.Firewall` | Existing methods and fields are kept; additions only |
| NETCONF and YANG | Namespace `urn:arca-firewall:config:1.0`, module `arca-firewall` | Existing nodes are kept. Each change adds a YANG `revision` statement |
| gNMI | Paths listed in [gNMI](gnmi.md) | Existing paths are kept; paths are added in minor releases |
| Prometheus metrics | Metric names starting with `arca_firewall_` | Existing names, types and labels are kept; metrics are added in minor releases |

An incompatible change is published under a new version identifier
(`/api/v2`, `arca.firewall.v2`, a new namespace). The previous version stays
available for the [deprecation period](#deprecation).

The Terraform provider and the Ansible collection under `integrations/` are
versioned with the product and are Experimental.

### VPP plugin and daemon

- The daemon and `arca_fw_plugin.so` are built, tested and shipped together in
  one package. Only that combination is supported. Do not combine a daemon
  from one release with a plugin from another.
- The plugin is built against the VPP release named under
  [Supported platforms](#supported-platforms), and the package depends on
  exactly that VPP release. Rebuild the plugin when you build for another VPP
  release; such a build is not covered by the release gate.
- The plugin's Binary API (`arca_fw.api`, version 2.5.0) and its `vppctl
  arca-fw` commands are internal interfaces between the two components. They
  may change in any release.
- After a package upgrade or downgrade, VPP must be restarted so that it loads
  the matching plugin.

### Packages

- The package name is `arca-firewall`. Files are named
  `arca-firewall_<version>-1.debian<major>_amd64.deb`.
- Paths of binaries, unit names and configuration files listed in the
  [installation guide](install.md) are kept within a major version.
- `/etc/arca-firewall/vpp-ifaces.conf` is the only conffile. Upgrades keep the
  local version.
- `/etc/arca-firewall/config.json` is not part of the package. The
  installation script creates it from `/usr/share/arca-firewall/config.json`
  when it is missing, and an upgrade never replaces or removes it.
- Installing or upgrading the package does not enable or start services. An
  upgrade restarts `arca-firewalld` only when it was running.

## Deprecation

- A statement, command, field or API version is marked deprecated in a minor
  release. The changelog lists it under "Deprecated" with its replacement.
- Deprecated items keep working for at least two minor releases and at least
  six months after the release that deprecated them, and are removed only in
  a major release.
- Where the CLI can detect the use of a deprecated statement, `commit check`
  prints a warning.

## Experimental features

The [feature support matrix](feature-matrix.md) marks each feature as Stable
or Experimental. For Experimental features:

- Syntax, output, stored fields and behaviour may change or be removed in a
  minor release. The changelog lists such changes.
- A configuration that uses them is still preserved by upgrades wherever the
  statements still exist.
- They move to Stable in a minor release once the release gate verifies them
  as the matrix requires.

## Upgrades and downgrades

- Upgrading from any 1.x release to any later 1.x release is supported
  directly, without intermediate releases.
- Upgrading from the last 0.x release to 1.0.0 is supported. From earlier 0.x
  releases, upgrade to the last 0.x release first.
- Downgrading is supported to the release that was installed before the
  upgrade, by installing its package and restoring the backup taken before the
  upgrade.
- The release gate exercises one upgrade and one downgrade path per release;
  the feature matrix names the versions.

## Changes in 1.3.0

Release 1.3.0 adds application identification as an Experimental feature.
Experimental features are outside the rules above and may change in a patch
release. The complete list is in the [changelog](../CHANGELOG.md), and what
to check is in [operations](operations.md#upgrading-from-120).

- Validation: `junos-defaults` is reserved for
  `match application junos-defaults`. A configuration with an application or
  an application set of this name is refused. 1.2.0 accepted the name.
- Policy hit counts: the hit count of a policy that is several rules in the
  plugin, for example a policy with an application set of several members,
  is the sum of the hits of its rules. 1.2.0 reported the count of the last
  rule.
- VPP plugin: the Binary API is version 2.5.0. The session of
  `arca_fw_sessions_details` and the delta of `arca_fw_sync_sessions` have
  the field `application`. The daemon and the plugin have to be of the same
  build, as before.
- `match dynamic-application`, the argument `dynamic-application` of
  `show security flow session`, `show security match-policies` and
  `show security policy-match`, the commands
  `show services application-identification` and the column `APPLICATION`
  of `show security flow session` are additions. The column appears only
  when a session has an application, so without `dynamic-application` in the
  configuration the existing output is unchanged.

`config.json`, `state.json` and backups keep `schema_version` 1. The new
field is `dynamic_applications` of a policy. 1.2.0 does not know it. It
loads a policy without `match application` without an error and ignores the
field, so the policy matches every protocol and port, whatever the
application: a permit that 1.3.0 limits to an application permits everything
between its zones in 1.2.0. It refuses a configuration with
`match application junos-defaults`. Before a downgrade, delete the policies
that use `dynamic-application`, or restore the backup taken before the
upgrade. These two points were checked by loading a configuration of 1.3.0
with the configuration code of 1.2.0 (L1), not with the installed packages.
The gate of release 1.3.0 upgraded from the published 1.2.0 package and
downgraded to it with a small lab configuration, which has no
`dynamic-application`, and passed on Debian 12 and 13; the items above were
not exercised across the upgrade in the lab (`NOT_RUN`).

## Changes in 1.2.0

Release 1.2.0 adds logical systems as an Experimental feature. Experimental
features are outside the rules above and may change in a patch release. The
complete list is in the [changelog](../CHANGELOG.md), and what to check is in
[operations](operations.md#upgrading-from-110).

- Commands: `set system se` is an error, because it can mean `services` or
  `security-profile`. 1.1.0 completed it to `services`. Type `set system ser`
  or more. Abbreviations are for interactive input; use the full words in
  scripts and in saved files.
- VPP plugin: across a commit the plugin keeps the drop counters of the zones
  that stay in the configuration, and the tokens of the rate limits and
  screen thresholds whose values do not change. 1.1.0 reset them on every
  commit.
- The last argument `logical-system <name>` of the `show` commands, the
  metrics `arca_firewall_logical_system_*` and `[logical-system <name>]` in
  the audit log are additions. Without a logical system in the configuration
  the existing output is unchanged.

`config.json`, `state.json` and backups keep `schema_version` 1. The new
fields are `logical_systems`, `security_profiles` and `login`. 1.1.0 does not
know them: it loads the file without an error and treats every object as
part of the root system. Before a downgrade, delete the logical systems,
login classes and security profiles, or restore the backup taken before the
upgrade. The gate of release 1.2.0 upgrades from the published 1.1.0 package
and downgrades to it with a small lab configuration, which has no logical
system; the items above were not exercised across the upgrade in the lab
(`NOT_RUN`).

## Changes in 1.1.0

Release 1.1.0 makes the CLI follow Junos SRX. The changes below go beyond
what the rules above allow in a minor release; keeping the earlier behaviour
would have kept the difference from Junos. The complete list is in the
[changelog](../CHANGELOG.md), and what to check is in
[operations](operations.md#upgrading-from-100).

- Structured output: `show configuration | display set` and `save` print
  `set system host-name` instead of `set system hostname`. Both forms load,
  so a set file of 1.0.0 loads into 1.1.0. A set file that 1.1.0 saved with a
  host name does not load into 1.0.0. The field in `config.json`, in backups,
  in `| display json` and in the management APIs is still `hostname`.
- Structured output: `| display set` lists named NAT rules and NAT rule-sets
  in evaluation order. 1.0.0 listed the rule-sets first.
- Commands: `configure exclusive` discards the uncommitted changes when the
  session leaves configuration mode, and `configure private` edits a
  candidate of the session. In 1.0.0 both did the same as `configure`.
  `configure` followed by any other word is an error; 1.0.0 ignored the
  words.
- Commands: while a `commit confirmed` is pending, the candidate can be
  edited, `show | compare` compares the candidate with the running
  configuration, and revision 0 is the applied configuration in
  `rollback <n>` and `show system commit`.
- Validation: a bracketed list after `match application`, `application-set`,
  `protocol` or `destination-port`, or for an address of a NAT rule, is an
  error. 1.0.0 used the first value and dropped the rest.
- The text of `show configuration` without `| display` is the curly-brace
  format. Text output is not an interface; scripts that read it need
  `| display set` or `| display json`.

`config.json`, `state.json` and backups keep `schema_version` 1. The one new
field is `translate_source_interface` of a source NAT rule. 1.0.0 does not
know it, so a downgrade needs the backup taken before the upgrade, as for
every added field. The gate of release 1.1.0 upgrades from the published
1.0.0 package and downgrades to it with a small lab configuration; the items
above were not exercised across the upgrade in the lab (`NOT_RUN`).

## Releases before 1.0

For 0.x:

- Minor releases (0.49 → 0.50) may change anything. The changelog lists the
  changes that affect an existing configuration.
- All 0.x releases use `schema_version` 1, and added fields have defaults.
  Configurations and backups written by earlier 0.x releases load into later
  ones.
- The release gate of 0.50.0 exercised the upgrade from 0.48.0 and the
  downgrade back to it on Debian 12 and Debian 13. The gate of 1.0.0 does the
  same from 0.50.0. Other paths are not tested.
- No release has deprecation warnings yet.

### Changes in 1.0.0

Release 1.0.0 breaks compatibility with 0.50.0 in the points below, as the
first rule above allows. Configurations and
backups written by 0.50.0 still load. What to do for each item is in
[operations](operations.md#upgrading-from-0500-or-earlier), and the complete
list is in the [changelog](../CHANGELOG.md). The release gate upgrades from
the published 0.50.0 package with a small lab configuration; the items below
were not exercised in the lab (`NOT_RUN`).

Defaults that changed:

- gRPC and gNMI are disabled unless `ARCA_GRPC_ADDR` and `ARCA_GNMI_ADDR` are
  set. 0.50.0 listened on `127.0.0.1:9444` and `127.0.0.1:9339`.
- The packaged witness unit listens on `127.0.0.1:9500`. 0.50.0 listened on
  every address.
- Source NAT without a port range translates the source port into 1024-65535.
  0.50.0 kept the source port.
- The inline IPS failure policy of a new configuration is `drop`. A
  configuration stored by 0.50.0 keeps `pass`.
- A bond with `lacp on` is a static bond without LACP, and one with
  `lacp passive` only answers LACP. 0.50.0 negotiated LACP actively in every
  mode.

Stored settings that still load and that the next `commit` refuses:

- A RADIUS or TACACS+ server without `secret`; logins through it fail.
- An OIDC provider without `client-id`, or with an `issuer` or `jwks-url` that
  is not `https` (loopback hosts excepted).
- Every screen option other than `tcp land`, `tcp syn-flood
  attack-threshold`, `udp flood threshold` and `icmp ip-sweep threshold`.
- IPsec `perfect-forward-secrecy`, a second proposal in an IKE or IPsec
  policy, and an IKE `lifetime-seconds` other than 28800.
- A `security flow session-limit` above 100000.
- `routing frr config-file` outside `/etc/frr` and a flow trace file outside
  `/var/log/arca-firewall`.
- `routing frr reload-command` and the Suricata `verdict-command` when the
  file is not a root-owned regular file that group and others cannot write.

Peers and clients that must change:

- gRPC and gNMI clients authenticate every request with an API token or
  RADIUS or TACACS+ credentials. The `user` field and `x-arca-user` are
  ignored.
- A REST token with only the `read` scope gets `403` for every request other
  than `GET`.
- A NETCONF key without `principals` and the shared password log in only as
  the user `netconf`. Key lines with `from=`, `command=`, `environment=`,
  `expiry-time=` or `cert-authority` are ignored.
- On the CLI socket a local account other than root acts only under its own
  account name.
- HA needs `ARCA_HA_TOKEN` on both nodes and `ARCA_WITNESS_TOKEN` on every
  witness, and TLS beyond loopback unless `ARCA_HA_INSECURE_PLAINTEXT=1` and
  `ARCA_WITNESS_INSECURE_PLAINTEXT=1` are set. 0.50.0 speaks only HTTP, so a
  0.50.0 node and a newer node synchronize only with these two settings and
  the same token on both. A node that has recorded a configuration sequence
  refuses the syncs of a 0.50.0 node, which carry none.
- A RADIUS server must send Message-Authenticator, a TACACS+ server must
  obfuscate its replies, and an OIDC token must carry `exp`.
- An SNMPv3 manager that uses `SHA-256` must send the 24-octet tag of
  RFC 7860.
- Users files for the Web UI and REST hold bcrypt hashes. The older formats
  are still accepted, with a warning in the log.
- The Ansible module `arca_firewall_info` refuses `include_secrets: true`
  without `no_log: true`.

Files, services and output:

- `config.json` is no longer a conffile; see [Packages](#packages).
- `config.json` and `state.json` have mode 0600 and their directories mode
  0750. The daemon tightens wider modes at start.
- `arca-firewall-vpp-ifaces` fails when a line of `vpp-ifaces.conf` is invalid
  or VPP refuses a command, and refuses a bond mode other than `active` and
  `passive`.
- The files `fail-apply` and `fail-restore` are not read, and `--hooks-dir` is
  ignored.
- `show security routing` reports a route that VPP refuses as
  `Routing error: ...` and `arca_firewall_routing_healthy` is 0 while it is
  refused. 0.50.0 recorded such a route as installed.
- Routing instances and multi-WAN links have their own VPP routing tables,
  and the interfaces of an instance are bound to its table. 0.50.0 created no
  table and forwarded the traffic of these interfaces by the main table. An
  instance now forwards between its own interfaces only; traffic that has to
  cross between tables needs `next-table` routes.
- `commit` refuses two interfaces whose addresses overlap in the same routing
  table.
- `show route` has a `TABLE` column in front of `METRIC`.
- IKE pre-shared keys and WireGuard keys are masked in
  `show configuration | display set`, the audit log, the Web UI, REST and the
  support bundle.
