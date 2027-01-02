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
- The plugin's Binary API (`arca_fw.api`, version 2.4.0) and its `vppctl
  arca-fw` commands are internal interfaces between the two components. They
  may change in any release.
- After a package upgrade or downgrade, VPP must be restarted so that it loads
  the matching plugin.

### Packages

- The package name is `arca-firewall`. Files are named
  `arca-firewall_<version>-1.debian<major>_amd64.deb`.
- Paths of binaries, unit names and configuration files listed in the
  [installation guide](install.md) are kept within a major version.
- `/etc/arca-firewall/config.json` and `/etc/arca-firewall/vpp-ifaces.conf`
  are conffiles. Upgrades keep the local versions.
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

## Releases before 1.0

For 0.x, including the current 0.50.0:

- Minor releases (0.49 → 0.50) may change anything. The changelog lists the
  changes that affect an existing configuration.
- All 0.x releases use `schema_version` 1, and added fields have defaults.
  Configurations and backups written by earlier 0.x releases load into later
  ones.
- The upgrade from 0.48.0 to 0.50.0 and the downgrade back to 0.48.0 are
  exercised by the release gate on Debian 12 and Debian 13. Other paths are
  not tested.
- No release has deprecation warnings yet.
