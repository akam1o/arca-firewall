# Security policy

English | [日本語](SECURITY.ja.md)

## Supported versions

The policy below is a proposal and takes effect when the project owner confirms
it.

| Version | Security fixes |
| --- | --- |
| Latest 1.x release | Yes |
| Earlier 1.x releases | No. Upgrade to the latest 1.x release |
| 0.x | Until 1.0.0 is released, only the latest 0.x release. None after that |

Fixes are published as a new release. They are not back-ported to earlier
releases.

## Reporting a vulnerability

Vulnerabilities are reported privately through GitHub private vulnerability
reporting. The form is not active yet: the repository is private, and the form
becomes available when the repository is public. From then on:

1. Open <https://github.com/akam1o/arca-firewall/security>.
2. Select **Report a vulnerability**.
3. Fill in the form and submit it.

Do not open a public issue, pull request or discussion for a vulnerability, and
do not include exploit details in one.

## What to include

- The arca-firewall version (`arcafwctl --version`), the Debian release and the
  VPP version (`vppctl show version`).
- The affected component: daemon, CLI, VPP plugin, witness, a management API,
  the package or the release artifacts.
- The relevant configuration as set commands (`arcafwctl save <file>`). This
  output masks secrets; check it before sending.
- Steps to reproduce, and the traffic or request that triggers the problem.
- What you observed and what you expected, and the impact you see: policy
  bypass, privilege escalation, information disclosure, denial of service.
- Whether the problem is already public or known to anyone else.

A support bundle (`arcafwctl support-bundle <file>`) is useful. It leaves out
secrets and packet captures unless you ask for them; review it before
attaching it.

## What to expect

The project has a single maintainer, so response times are goals rather than
commitments.

- Acknowledgement of the report: within 7 days.
- A first assessment, stating whether the report is accepted as a
  vulnerability: within 14 days.
- A fix or a mitigation: as soon as the maintainer can produce and verify one.
  You will be told when the schedule changes.

If you receive no reply within 14 days, add a comment to the same private
report.

## Disclosure

- Reports are kept private until a fixed release is available or until 90 days
  have passed since the report, whichever comes first. The period can be
  extended by agreement with the reporter.
- A fix is announced in a GitHub security advisory and under "Security" in the
  [changelog](CHANGELOG.md).
- Reporters are credited in the advisory unless they ask not to be.
- The project does not pay bounties.

## Scope

Treated as vulnerabilities:

- Transit traffic that is forwarded although the committed policy denies it,
  or a session that survives a commit which should have removed it.
- Access to the firewall itself (`to-zone local`) that no policy permits.
- Authentication or authorisation bypass in the CLI socket, Web UI, REST,
  gRPC, gNMI or NETCONF interfaces, including role checks.
- Disclosure of secrets (keys, passwords, tokens) through command output,
  logs, backups, support bundles or APIs.
- Memory-safety errors, crashes or resource exhaustion in the daemon or the
  VPP plugin that remote traffic or an unauthenticated request can trigger.
- Tampering with release artifacts, or a flaw in the published verification
  procedure.

Features marked **Experimental** in the
[feature support matrix](docs/feature-matrix.md) are in scope and reports are
welcome. Their fixes may be scheduled after fixes for Stable features, and a
report can be answered by documenting a limitation instead of changing the
code.

Not treated as vulnerabilities:

- Behaviour that the documentation lists as a limitation, such as settings
  that are accepted but not enforced. Report these as ordinary issues.
- Actions by a user who already has root on the firewall host. The CLI socket
  has mode 0660 and belongs to root; a local account other than root that is
  given access to it can act only under its own account name.
- The lab, benchmark and validation scripts under `scripts/` and the test
  adapters they install. They are meant for disposable test machines.
- Vulnerabilities in VPP, FRR, Suricata, the Linux kernel or Debian packages.
  Report them to those projects. Do report them here when arca-firewall
  configures the component in an unsafe way.
- Reduced throughput under load without a crash or a policy bypass.

## Hardening summary

- Keep management services on a dedicated management interface. The NETCONF
  and metrics listeners bind to loopback by default, and the Web UI, REST API,
  gRPC and gNMI are disabled until you configure an address. The daemon
  refuses to start when gRPC or gNMI is given an address outside loopback
  without a TLS certificate and key. See [management](docs/management.md).
- Permit access to the firewall itself with explicit `to-zone local` policies
  and narrow source addresses. Inbound connections that no such policy
  permits are dropped.
- The metrics endpoint has no authentication. Leave it on loopback, or put an
  authenticating proxy in front of it.
- Give each operator an account and the least role that fits. See
  [history and RBAC](docs/history-rbac.md), which also covers external
  authentication.
- Use a certificate issued for the host for the Web UI and REST API. See
  [PKI](docs/pki.md).
- Keep `/etc/arca-firewall` and `/var/lib/arca-firewall` readable by root
  only. The daemon writes the configuration with mode 0600, and the package
  and the systemd unit set the directories to 0750. Secrets in the configuration are stored in
  clear text and are protected by the file mode only. Backups, the rescue
  configuration and support bundles made with `include-secrets` contain keys
  and passwords; store them accordingly.
- Protect HA traffic. The HA token is mandatory, and peer and witness traffic
  beyond loopback needs TLS. See [high availability](docs/ha.md).
- Verify the checksums and signatures of release assets before installing.
  See the [installation guide](docs/install.md).
- Use `commit confirmed` for changes that can cut your own management access.
