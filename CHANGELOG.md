# Changelog

English | [日本語](CHANGELOG.ja.md)

All notable changes to arca-firewall are recorded in this file. The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/). The project intends to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) from 1.0.0; 0.x releases made incompatible changes without notice. Release dates are omitted because the 0.x tags carry no meaningful dates. An entry describes what a release added or changed, not the current support status of a feature; for that, see [docs/feature-matrix.md](docs/feature-matrix.md).

## [1.3.0]

### Changed

- `junos-defaults` is reserved for `match application junos-defaults`. A configuration with an application or an application set of this name is refused.
- VPP plugin: the Binary API is version 2.5.0. The session of `arca_fw_sessions_details` and the delta of `arca_fw_sync_sessions` have the field `application`. The daemon and the plugin have to be of the same build, as before.
- Release validation: the gate has an `application-identification` lab entry for each Debian release, which makes 42 mandatory checks instead of 40. `scripts/release-lab.sh` runs `scripts/application-identification-live.py` three times: routed against the packaged daemon, `arcafwctl` and plugin with two workers, across a bridge domain against the packaged plugin with two workers, and with two VPP instances without workers as an HA pair. Stage `scripts/application-identification-live.py` in the lab with the other scripts.
- Release validation: `freeze` upgrades from the published 1.2.0 packages and downgrades to them (`upgrade_from` in `scripts/release-gate.json`, revision 7). The thresholds are unchanged.

### Added

- Application identification, as Experimental. The VPP plugin identifies seven applications from the first bytes of a flow: `junos:HTTP`, `junos:SSL`, `junos:SSH`, `junos:DNS`, `junos:QUIC`, `junos:NTP` and `junos:UNKNOWN` for everything else. It reads at most 16 bytes of each direction of a TCP flow, and the first datagram of a UDP flow. There are no application groups, no custom signatures and no signature package. Only flows that a policy with `dynamic-application` may match are identified; a configuration without such a policy forwards as before. See [application identification](docs/application-identification.md).
- `set security policies from-zone <src> to-zone <dst> policy <name> match dynamic-application <any|none|application|[application ...]>`, as in the unified policies of Junos SRX. Without `match application` the policy matches the default ports of its applications (`application junos-defaults`), or every protocol and port with `dynamic-application any`; `show security policies detail` shows which. A TCP flow that such a policy may permit is forwarded under `pre-id-default-policy` until its first data identifies it; then the first policy that accepts the application decides, and a flow that is denied is closed without a reset. A TCP flow that no candidate policy permits is dropped at its SYN. A UDP flow is decided by its first datagram. `commit` refuses an application that does not exist, `any` or `none` combined with another value, `dynamic-application` combined with `match protocol` or `destination-port` or with `then permit inspect`, and `junos:UNKNOWN` without `match application any`.
- `show security flow session` shows the application of each session in the column `APPLICATION` and takes `dynamic-application <application>` as a filter. A session that is being identified is listed under `pre-id-default-policy` as `junos:UNKNOWN`. The column appears only when a session has an application; the session events and the session log lines carry the application in the same way.
- `show security match-policies` and `show security policy-match` take `dynamic-application <application>` and answer for a flow identified as that application. Without the argument they answer for the first packet, and list what each application would lead to. `show security match-policies` refused the argument before.
- `show services application-identification statistics applications`, which lists the sessions identified as each application since VPP started, and `show services application-identification counter`, which lists the sessions being identified, the sessions closed by a policy after identification, and the packets dropped before identification: TCP packets without a SYN, data out of order and fragments.
- `dynamic-application <application>` in `set security regression-test`, for a flow identified as that application. The commit impact analysis and `show security policies diagnostics` take the applications of a policy into account.
- `dynamic_applications` of a policy in the saved configuration, the REST API and the Terraform resource `arca_firewall_policy`, `<dynamic-application>` in NETCONF, and the application of a session in the Web UI.
- HA: a session is synchronized to the standby node with its application once it is identified. A session that is being identified is not synchronized.

### Fixed

- The hit count of a policy that is several rules in the plugin, for example a policy with an application set of several members, is the sum of the hits of its rules. It was the count of the last of them.

## [1.2.0]

### Changed

- `set system se` is ambiguous between `services` and `security-profile`, and is an error. It was completed to `services`. Enter `set system ser` or more.
- VPP plugin: a commit keeps the state of a zone that stays in the configuration: the counts of packets that its zone limits and its screens dropped, and the tokens of a rate limit or screen threshold whose value the commit does not change. Every commit set these counts to 0 and filled the rate limits again. A zone also keeps its number in the plugin from one commit to the next. A commit in one logical system therefore leaves the zones of the other systems as they are. The lab run of the logical systems checks that the counters of a logical system are kept; the counts and rate limits of a zone were not checked with packets (`NOT_RUN`).
- Release validation: the gate has a `logical-systems` lab entry for each Debian release, which makes 40 mandatory checks instead of 38. `scripts/release-lab.sh` runs `scripts/logical-systems-live.py` against the packaged daemon and plugin with two workers. It then runs `scripts/logical-systems-pair.py` with two VPP instances without workers as an HA pair, for the synchronization of the sessions of a logical system and a switchover. Stage `scripts/logical-systems-live.py` and `scripts/logical-systems-pair.py` in the lab with the other scripts.
- Release validation: `freeze` upgrades from the published 1.1.0 packages and downgrades to them (`upgrade_from` in `scripts/release-gate.json`, revision 6). The thresholds are unchanged.

### Added

- Logical systems, as `logical-systems` on Junos SRX: virtual firewalls inside one arca-firewall. `set logical-systems <name> ...` gives a system security zones, policies, an address book, applications, NAT rules, screens and static routes of its own, with the statements of the root system; `edit logical-systems <name>` and the same commands without the prefix give the same candidate configuration. The root system defines the interfaces and gives units to a system with `set logical-systems <name> interfaces <interface> unit <unit>`; the unit joins the routing table of the system, whose ID is shown as `logical-systems <name> table <id>`. Two systems can use the same names and the same IP addresses. A packet is forwarded only to a zone of the system it arrived in: the plugin drops and counts a packet that a route or a rule would send into another system. The firewall holds 32 logical systems. A statement that a logical system does not have is refused with the reason, among them `host-inbound-traffic`, `inspect`, `scheduler-name`, `dns-name`, `next-table`, routing protocols, VPN, QoS and DHCP. There is no interconnect between systems. The feature is Experimental. The gate of this release runs it in the `logical-systems` lab entry. On an HA pair the plugins of two VPP instances and the HA managers were tested; the daemon synchronizing a configuration with logical systems to its peer has not been run (`NOT_RUN`). In saved configuration files and the management APIs the fields are `logical_systems`, `security_profiles` and `login`. Release 1.1.0 and earlier read such a file without an error and treat every object as one of the root system, so delete the logical systems, the login classes and the security profiles before a downgrade. The plugin of this release is needed: until VPP is restarted after an upgrade, a commit with a logical system or with a `flow-session` limit fails with `unknown/invalid directive LSYS` and the running configuration stays in operation. See [docs/logical-systems.md](docs/logical-systems.md), which lists the differences from Junos SRX.
- `set system login class <class> logical-system <name>` and `set system login user <user> class <class>`, which bind the operating system account of a CLI user to a logical system. The user works without the `logical-systems <name>` prefix and sees and changes that system only: `configure` opens a private candidate, `commit` applies the changes of the system and is refused when it would change anything else, and the show commands for policies, zones, screens, NAT, the address book, applications and sessions show the system only. Interfaces, the routing table ID, `commit confirmed`, `rollback <n>`, `load override`, `configure exclusive` and every other command are refused with `permission denied`. The commit waits, with a message, while a user of the root system holds the configuration lock, while the shared candidate has uncommitted changes and while a `commit confirmed` of the root system is pending. REST, gNMI, NETCONF and the Web UI refuse such a user, and gRPC `Execute` runs the show commands only. The permissions still come from `system rbac`; `system login` has no password, key or permission statement.
- `set system security-profile <name>` with `zone`, `policy`, `nat-source-rule`, `nat-destination-rule`, `nat-static-rule` and `flow-session`, each with `maximum` and `reserved`, bound with `logical-system <name>` or `root-logical-system`. A commit that exceeds the maximum of a configuration resource is refused. The plugin counts the sessions of each system and drops a new session of a system that is at its `flow-session maximum`, or when the free sessions are reserved for other systems; established sessions are never closed by a limit. With several workers a system can exceed its maximum by about the number of workers. The other resources of Junos security profiles are refused.
- `show system security-profile [<resource>|all-resource] [logical-system <name>|all]`, which lists what each system uses, reserves and may use, and the packets dropped at the maximum, at a full or reserved session table and between systems.
- `logical-system <name>` and `logical-system all` as the last argument of `show security policies`, `policy-match`, `match-policies`, `policy-diagnostics`, `zones`, `screen`, `nat`, `address-book`, `applications` and `flow session`. Without the argument a user of the root system sees the root system, as before.
- Metrics `arca_firewall_logical_system_sessions_active`, `arca_firewall_logical_system_sessions_maximum`, `arca_firewall_logical_system_sessions_reserved` and `arca_firewall_logical_system_drops_total`, with the label `logical_system` (`root` for the root system).
- The audit log marks a command of a user who is bound to a logical system with `[logical-system <name>]`.

## [1.1.0]

### Changed

- `show configuration`, `show` in configuration mode and `show | compare` print the curly-brace format with the hierarchy of the `set` statements: every statement is one line of `| display set`, the statements of a level are in the order of the configuration schema, a deactivated statement carries `inactive:`, and a description of more than one word is one quoted value. The earlier text grouped statements under names that the `set` hierarchy does not have, such as `application-sets` and `router-advertisements`, and could not be entered again. Scripts that read this text need `| display set` or `| display json`, whose content is unchanged.
- `show` inside `[edit ...]` shows only what is below that level; it used to repeat the enclosing level.
- While a `commit confirmed` is pending, the candidate can be edited: `set`, `delete`, `load`, `rollback 0`, `rollback <n>`, `rollback rescue`, NETCONF `<edit-config>` and `<discard-changes>`, and edits in the Web UI are accepted. They were refused with `confirmed commit pending; confirm or roll back first`. The edits are not in operation until the next commit. `commit` applies the candidate and confirms it. Another `commit confirmed`, which was refused too, applies the candidate and starts the time again; the deadline still returns to the last confirmed configuration. A commit that fails leaves the confirmation and its deadline as they are. When the deadline passes or plain `rollback` cancels the confirmation, the uncommitted edits are discarded. `restore`, REST writes and gNMI `Set` are still refused while the confirmation is pending.
- While a `commit confirmed` is pending, `show | compare` compares the candidate with the running configuration, so it prints `No changes.` until the candidate is edited; it listed the change that was waiting for confirmation. `show | compare rollback 1` shows that change. Revision 0 is the applied configuration and the confirmed revisions are numbered from 1 in `rollback <n>`, `show | compare rollback <n>` and `show system commit`, which shows the pending confirmed commit as revision 0.
- `configure exclusive` discards the uncommitted changes of the candidate when the session leaves configuration mode or disconnects, as on Junos, and says so when it is entered and when it discards. It did the same as `configure`, which keeps them. `show system status` shows the lock as `Configuration lock: <owner> (exclusive)`.
- `configure private` edits a candidate of the session; see Added. It did the same as `configure`. Through the gRPC `Execute` request, which has no session to keep the candidate for, it is now refused.
- `configure` with a word other than `private` or `exclusive`, or with more than one word, is an error. The words after `configure` were ignored.
- `arcafwctl -c` does not run the commands that follow a `configure` that was refused. It ran them, and they failed on the lock.
- `show configuration | display set` lists the named NAT rules and the NAT rule-sets in evaluation order. It listed the rule-sets first, so a configuration that was loaded from the output evaluated the rule-set rules before the named rules, whatever the order had been.
- Release validation: `scripts/freeze-lab.py` compares `show configuration | display json` across the upgrade and the downgrade instead of the text of `show configuration`. Save `previous.conf` in that format.
- Release validation: the gate has a `junos-cli` lab entry for each Debian release, which makes 38 mandatory checks instead of 36. `scripts/release-lab.sh` runs `scripts/junos-cli-live.py` against the packaged daemon and plugin with two workers: the Junos-style commands of this release through the CLI socket, and `source-nat interface` with packets. Stage `scripts/junos-cli-live.py` in the lab with the other scripts.
- Release validation: `freeze` upgrades from the published 1.0.0 packages and downgrades to them (`upgrade_from` in `scripts/release-gate.json`, revision 5). The thresholds are unchanged.

### Added

- `set system host-name <name>` and `delete system host-name`, as on Junos. `set system hostname` is still accepted and sets the same item. The display and `| display set` now print `host-name`, so a set file that is saved from this release does not load on 1.0.0 or earlier. The field in saved configuration files and in the management APIs remains `hostname`.
- `match application any` in security policies and NAT rules, as on Junos. It matches every protocol and port, as a policy without `application`, `protocol` and `destination-port` does, and is not an application object. Giving it with `protocol` or `destination-port` in one command is an error. A configuration that defines its own application or application set named `any` keeps using that definition, and the definition cannot be deleted while a policy or NAT rule refers to it.
- `load merge` and `load override` read the curly-brace format that `show configuration` prints, from a file or the terminal, and still read set commands; the format is told from the text. The statements go through the checks of the `set` command in the order of the text, inside an edit level they are relative to it, and an error names the line of the input and leaves the candidate unchanged. Comments, quoted values, lists and `inactive:` before a policy are read; quoted text with spaces is read for a description and is an error elsewhere. Levels can be nested 32 deep and the text can be 8 MiB long. `load set` reads set commands only and rejects the curly-brace format. The gRPC `Load` request reads the same formats.
- `load ... <file|terminal> relative` is accepted. A load inside an edit level was relative to it already, so the word changes nothing.
- The output of `show configuration` and of `show configuration | display set` can be loaded back with `load override` on the device it came from. A statement whose secret is shown as `********` takes the value of the same statement in the candidate or, failing that, in the committed configuration.
- `show configuration` writes the NAT rules in evaluation order, in more than one block for a level and after a comment that says so, where one block for each level would change the rule a packet matches when the output is loaded. When the rules of rule-sets that match the same traffic alternate, which only a management API can write and no text keeps, `show configuration` and `show configuration | display set` print a `## Warning` comment.
- `show configuration <path>`, which shows one part of the configuration: the committed configuration in operational mode and the candidate in configuration mode, where the path is taken below the `[edit ...]` level. The path is resolved as the path of `edit` is, with abbreviations, completion and `?`. `| display set` prints the commands of that part, complete in operational mode and relative to the edit level in configuration mode, and `| match`, `| except` and `| count` can follow. A path that the configuration syntax does not have is an error, and a valid path that holds nothing prints nothing. `| display json` and `| display xml` show the whole configuration and are errors with a path.
- `show` inside the `[edit ...]` level of a deactivated policy, and `show configuration` at its path, start with the comment `## inactive: <path>`. The marker was not shown there, because it belongs to the enclosing level.
- `show security match-policies from-zone <zone> to-zone <zone> source-ip <ip> destination-ip <ip> source-port <port> destination-port <port> protocol <protocol>`, which looks a flow up with the argument names of Junos. The decision and the output are those of `show security policy-match`, which is unchanged. The protocol is `tcp`, `udp`, `icmp` or `icmp6`, or its number. `source-port` can be left out and does not affect the result. `global`, `result-count` and `source-identity` are not supported and are errors.
- `show version`, which shows the host name, the product name, the version of `arca-firewalld`, the version of the `arcafwctl` that ran the command, the commit and the Go version the daemon was built with, the version of the running VPP and the version of the firewall plugin. The two VPP lines say `unavailable` when VPP does not answer. `arcafwctl --version` is unchanged.
- `configure private`, as on Junos: the session edits a candidate of its own, which starts as the running configuration, takes no lock, and is not visible to other sessions or the management APIs. `show`, `show | compare`, `commit check`, `load` and `rollback` work on it. `commit` merges the changes of the session into the running configuration statement by statement, so that the commits made since are kept, checks the merged configuration and applies it. Changes to the same statement, a change to an entry that the other side deleted, and two reorderings of, or two additions at the same position of, one ordered list are conflicts: the commit is refused with the place of each, nothing is applied and the private candidate is kept. `update` brings the private candidate up to date with the commits made since, keeps the change of the session where the two conflict and lists those places. The private candidate ends with `exit`, `commit and-quit`, a disconnect or a restart of the daemon. `configure private` and a commit from it are refused while the shared candidate has uncommitted changes, and the commit is refused while another session holds the configuration lock. NAT rules that no packet can match together are merged whatever order they are stored in. A configuration in which the rules of NAT rule-sets that match the same traffic alternate, which only a management API can write, cannot be merged and is refused. `arcafwctl configure private` and `arcafwctl configure exclusive` start the shell in that mode. `show system status` prints `Private configuration sessions:`.
- `set security nat source rule-set <name> rule <rule> then source-nat interface [port-range <start>-<end>]`, as on Junos: the rule translates the source to the IPv4 address of the interface the packet leaves through. It was refused with `source-nat interface is not supported; use pool or address`. The address is the numerically lowest IPv4 address that VPP holds on that interface, which is the default primary address of Junos. A packet whose output interface has no address, or is unnumbered, is dropped and counted in `nat-translation-failures`; it is never forwarded with its original source. A new session follows an address change at once. Removing an address closes the sessions that such a rule translated to it, with reason `nat-address-removed`; other sessions continue. A rule has one of `interface`, `pool` and `address`, and entering another replaces it. `show security nat` shows the rule as `source interface:<ports>` and lists the address that each output interface gives and the number of packets dropped for want of one. The feature is Experimental: it is for the rules of a source rule-set only, it is IPv4 only, and it has not been run on an HA pair. In saved configuration files and the management APIs the field is `translate_source_interface`; NETCONF uses the attribute `translate-source-interface`. The rule needs the plugin of this release: until VPP is restarted after an upgrade, a commit that contains such a rule fails with `unknown/invalid directive SNAT_IFACE` and the running configuration stays in operation. See [docs/nat.md](docs/nat.md#source-nat-to-the-interface-address).
- `show system status` prints `Configuration revision:`, the number of the last confirmed commit, and `Candidate: uncommitted changes` or `Candidate: no uncommitted changes`. While a `commit confirmed` is pending it also prints `Rollback deadline:` with the time of the automatic rollback.
- Build: `make build` and `scripts/build-deb.sh` embed the commit that `scripts/build-commit.sh` prints in the binaries; the `COMMIT` environment variable overrides it. A binary that is built outside a git work tree shows the commit as `unknown`.

### Fixed

- After the output of `show configuration` or `show configuration | display set` was loaded back, `show | compare` printed `~ a secret value or metadata changed` and `show system status` reported uncommitted changes, when the zones had not been created in name order or policies of different zone pairs had been created alternately. The text lists zones by name and policies by zone pair, and the order they are stored in is no longer taken as a change; neither is the stored order of NAT rules that no packet can match together.
- `match application`, `application-set`, `protocol` and `destination-port` reject a bracketed list. The list was accepted and everything after its first value was dropped, so `match application [ a b ]` matched `a` only. A NAT rule rejects a list for `source-address` and `destination-address` for the same reason.
- `show | display set` and `show configuration | display set` show the file name after `private-key` in `set security pki local` instead of `********`. The value is a path, and the masked line could not be loaded again.

### Security

- A `load`, a `set` command and an edit in the Web UI fail when a statement holds the mask `********` in place of a secret and the configuration has no statement that is the same in everything else. They used to succeed and stored `********` as the key or password, so loading the file that `save` wrote on another device set every pre-shared key and password in it to that string. A statement with a secret that is added or changed now needs the value itself. The mask in a value that is not a secret, such as a description, is stored as written.
- The errors of `load` and of an edit in the Web UI, and their audit log entries, show `********` in place of secret values.
- `arca-firewalld` is built with gRPC-Go 1.83.2 instead of 1.79.3. `govulncheck` reported GO-2026-6443, GO-2026-6348 and GO-2026-6061 in 1.79.3 as reachable through the gRPC and gNMI servers, which are disabled by default, and reports no vulnerability after the update. The 1.0.0 packages contain gRPC-Go 1.79.3.
- Terraform provider: the module selects the Go 1.27.5 toolchain and updates gRPC-Go from 1.67.1 to 1.83.2, `golang.org/x/net` from 0.28.0 to 0.65.0 and `golang.org/x/text` from 0.19.0 to 0.45.0. `govulncheck` reported 21 reachable vulnerabilities in these three modules and the Go 1.27.0 standard library, and reports none after the update. The provider is built from source; rebuild it.

## [1.0.0]

### Changed

- **Breaking:** gRPC and gNMI are disabled by default; 0.50.0 listened on `127.0.0.1:9444` and `127.0.0.1:9339`. To keep them, set `ARCA_GRPC_ADDR` and `ARCA_GNMI_ADDR` in `/etc/arca-firewall/web.env`. An address that is not a loopback address also needs `ARCA_GRPC_TLS_CERT` and `ARCA_GRPC_TLS_KEY`, or `ARCA_GNMI_TLS_CERT` and `ARCA_GNMI_TLS_KEY`; without them the daemon does not start.
- **Breaking:** Every gRPC and gNMI request needs `authorization: Bearer <api token>` or `authorization: Basic` credentials. The `user` request field and the `x-arca-user` metadata are ignored, a configuration change needs a role that permits it, and a client certificate is not an identity on gRPC and gNMI. Create an API token for each client and configure it there.
- **Breaking:** NETCONF binds keys to user names. A key without `principals` and the shared password log in only as the user `netconf`. Put `principals="alice,bob"` in front of each key that logs in under another name.
- **Breaking:** NETCONF ignores and reports key lines with `from=`, `command=`, `cert-authority`, `expiry-time=` or `environment=`. Remove the option, or the key cannot log in.
- **Breaking:** HA needs `ARCA_HA_TOKEN`; an empty value or the example value is refused. Set the same token on both nodes and as `ARCA_WITNESS_TOKEN` on every witness before the upgrade.
- **Breaking:** HA needs TLS for a listener or URL that is not on a loopback address: `ARCA_HA_TLS_CERT`, `ARCA_HA_TLS_KEY`, `ARCA_HA_TLS_CA` and `https://` URLs. `ARCA_HA_INSECURE_PLAINTEXT=1` allows HTTP instead. Set one or the other on both nodes before the upgrade, and upgrade the standby first.
- **Breaking:** The witness needs `ARCA_WITNESS_TOKEN`, and the packaged unit listens on `127.0.0.1:9500` instead of every address. Set `ARCA_WITNESS_LISTEN` in `/etc/arca-firewall/witness.env`, with `ARCA_WITNESS_TLS_CERT` and `ARCA_WITNESS_TLS_KEY` or with `ARCA_WITNESS_INSECURE_PLAINTEXT=1`.
- **Breaking:** HA configuration sync carries a sequence number that is stored in `/var/lib/arca-firewall/ha-sync.json`, and the standby answers `409` to an older sync. After a downgrade, delete `ha-sync.json` on both nodes.
- **Breaking:** A RADIUS or TACACS+ server without `secret` is refused. A stored configuration without it still loads, but logins through that server fail and every further commit is refused. Set the secret or delete the server.
- **Breaking:** RADIUS replies without a valid Message-Authenticator are discarded. Make the RADIUS server send the attribute.
- **Breaking:** TACACS+ packet bodies are obfuscated with the shared secret as in RFC 8907, and a reply that is marked unobfuscated or whose header does not match the session is rejected. Configure the same secret on the TACACS+ server.
- **Breaking:** OIDC rejects tokens without `exp`, needs `client-id` for every provider, and needs `https` for `issuer` and `jwks-url` except on loopback hosts. Complete the provider configuration.
- **Breaking:** SNMPv3 `auth-protocol SHA-256` uses the 24-octet tag of RFC 7860. Select SHA-256 with the 192-bit tag in the manager (net-snmp 5.8 or later: `-a SHA-256`).
- **Breaking:** The users file of the Web UI and REST holds bcrypt hashes. Create each line with `htpasswd -nBC 12 <user>`. Entries in the older formats still log in and are logged with a warning; a cost above 16 rejects the file.
- **Breaking:** A REST token with only the `read` scope gets `403` for every request other than `GET`. Give automation that changes configuration a token with the scopes it needs.
- **Breaking:** On the CLI socket, a local account other than root acts only under its own account name, and an author that starts with `token:` is refused. Run scripts that name another author as root.
- **Breaking:** `config.json` and `state.json` have mode 0600, and the configuration and state directories mode 0750. The daemon tightens wider modes at start and logs each change. Read the files as root or use `arcafwctl`.
- **Breaking:** `/etc/arca-firewall/config.json` is no longer a conffile. The installation script creates it from `/usr/share/arca-firewall/config.json` when it is missing, puts the interfaces that carry a default route into zone `mgmt`, and warns of a lockout when there is none. An existing file is kept; nothing to do on upgrade.
- **Breaking:** `arca-firewall-vpp-ifaces` fails when a line of `vpp-ifaces.conf` is invalid or VPP refuses a command, and refuses a bond mode other than `active` and `passive`. Check `systemctl is-active arca-firewall-vpp-ifaces` after the upgrade.
- **Breaking:** The Ansible module `arca_firewall_info` refuses `include_secrets: true` unless the task sets `no_log: true`.
- **Breaking:** A release needs `lab-logs.tar.gz` next to `lab-evidence.json`, and the tag must be `v` followed by the content of the `VERSION` file (`scripts/check-version.sh`).
- **Breaking:** Source NAT without a port range translates the source port into 1024-65535 instead of keeping it. Configure `port-range` where a peer expects a particular range.
- **Breaking:** `commit` refuses every screen option that the plugin does not enforce. Stored options still load, and `show security screen` marks them `(not enforced)`; delete them. The enforced options are rate limits for a whole zone, per session-table shard and without per-source tracking, and `icmp ip-sweep threshold` limits new flows of every protocol. This differs from SRX.
- **Breaking:** `commit` refuses IPsec `perfect-forward-secrecy`, more than one proposal per policy and an IKE lifetime other than 28800 seconds. Delete these statements.
- **Breaking:** `commit` refuses a `security flow session-limit` above 100000, the size of the session table of the plugin. A stored larger value still loads; set 100000 or less before the next commit.
- **Breaking:** A bond with LACP mode `on` is a static bond (VPP mode `xor`), and mode `passive` only answers LACP; 0.50.0 negotiated LACP actively in every mode. Make the peer match. Changing between `on` and an LACP mode recreates the bond and interrupts traffic.
- **Breaking:** `routing frr reload-command` and the Suricata `verdict-command` must be root-owned regular files that group and others cannot write, and not symbolic links. Change the owner and mode, or `commit` is refused.
- **Breaking:** The FRR configuration file must be directly in `/etc/frr` and the flow trace file directly in `/var/log/arca-firewall`. A stored path elsewhere still loads; correct it before the next commit.
- **Breaking:** A route that VPP refuses is reported in `show security routing` as `Routing error: ...`, and `arca_firewall_routing_healthy` is 0 while it is refused; 0.50.0 recorded it as installed.
- **Breaking:** Routing instances (VRF) and multi-WAN links have their own VPP routing tables. The daemon creates the IPv4 and the IPv6 table of each instance and each WAN link, binds the interfaces of an instance to its table, and deletes a table that the configuration no longer uses. 0.50.0 created no table and forwarded the traffic of these interfaces by the main table. After the upgrade an instance forwards between its own interfaces only: add `next-table` routes for traffic that has to cross between tables. Experimental: run once in a lab, outside the release gate ([routing](docs/routing.md#lab-run-of-routing-instances-and-policy-based-routing)).
- **Breaking:** `commit` refuses two interfaces whose addresses overlap in the same routing table. VPP refused the second address while the commit was being applied.
- **Breaking:** `show route` has a `TABLE` column in front of `METRIC`. Adjust scripts that read the columns by position.
- The inline IPS failure policy defaults to `drop` in the modes `ips` and `inline`. A stored `pass` is kept on upgrade.
- The lifetime of an IPsec proposal is applied to the ESP SA; the initiator rekeys.
- A role resolved by an external authentication provider expires five minutes after the authentication that produced it.
- When HA settings are refused, the node is fenced before the daemon exits.
- The witness grants a lease of at most six times `--ttl`.
- The package ships `THIRD-PARTY-NOTICES`, `changelog.Debian.gz` and, when the source tree has a `LICENSE` file, `copyright`; a tag build fails without `LICENSE`. `/etc/arca-firewall` has mode 0750.
- `arca-firewall-vpp-ifaces` creates each interface and bond under its configured name and reads `ha.env` without executing it.
- The `release` validation profile has 36 required checks (`development` 11, `ci` 15), with ten lab entries per Debian release including the new `writes` and `ipsec` entries.
- The release gate reads its thresholds from `scripts/release-gate.json`: TCP throughput of at least 1,450 Mbps with 0, 1 and 2 workers, at most 100 ms from the last write of the throughput stream until the receiver confirms it (a stream that stalls until a retransmission fails), at least 8,000 connections per second, connect p99 of at most 25 ms, daemon restart within 2,500 ms, VPP restart within 3,000 ms, HA failover within 7,000 ms, and 0.50.0 as the upgrade origin: `scripts/freeze-lab.py` upgrades from the published package of that release and refuses a package with another version. They are regression bounds for the 4-vCPU lab VM, not performance claims for other hardware.
- The Go test checks are judged per test by `scripts/go-test-report.py`; a skipped test passes only when `scripts/expected-skips.json` lists it.
- CI installs VPP with `scripts/ci-install-vpp.sh`, which verifies the packages against `scripts/vpp-packages.sha256`, builds the plugin with `scripts/build-plugin.sh`, pins actions and container images to digests, and installs net-snmp for the SNMPv3 interoperability test.
- The Terraform provider and the Ansible collection take their version from `VERSION`.

### Added

- `VERSION`, the single source of the version number, and `scripts/check-version.sh`.
- `scripts/release-gate.json`, `scripts/go-test-report.py`, `scripts/expected-skips.json`, `scripts/ci-install-vpp.sh`, `scripts/vpp-packages.sha256`, `scripts/build-plugin.sh`, `scripts/test-packaging.sh`, `scripts/test-vpp-ifaces.sh` and `scripts/vpp-ipsec-plaintext.py`.
- `lab-logs.tar.gz`, the raw lab logs behind `lab-evidence.json`, as a release asset.
- Environment variables `ARCA_HA_TLS_CERT`, `ARCA_HA_TLS_KEY`, `ARCA_HA_TLS_CA`, `ARCA_HA_INSECURE_PLAINTEXT`, `ARCA_WITNESS_LISTEN`, `ARCA_WITNESS_TLS_CERT`, `ARCA_WITNESS_TLS_KEY` and `ARCA_WITNESS_INSECURE_PLAINTEXT`.
- `principals="..."` in `netconf_authorized_keys`.
- `config_seq` in the HA sync and in `/ha/status`.
- Installation guide (`docs/install.md`), security policy (`SECURITY.md`) and this changelog, in English and Japanese.
- `set routing-options static route <prefix> next-table <table>`, a route that looks the destination up again in another routing table. The tables are named `inet.0`, `inet6.0`, `<instance>.inet.0` and `<instance>.inet6.0`, as on Junos.
- `set routing-instances <name> routing-options static route ...`, static routes in the table of a routing instance.
- `show route table <table>`.
- `LICENSE`: arca-firewall is licensed under the Apache License 2.0. The Ansible collection declared MIT before and now declares Apache-2.0, and the SBOM names the licence of the application.

### Removed

- The hook files `fail-apply` and `fail-restore` are no longer read. `--hooks-dir` is accepted and ignored.
- Tests that only searched plugin sources, scripts and documents for strings.

### Fixed

- SNMPv3 localizes USM keys once per configuration, authenticates time-window reports, and no longer reports `snmpEngineBoots` as 1 after every start.
- The deadline of the Suricata `verdict-command` is enforced when a child process of the helper keeps the output pipe open.
- HA promotion creates a missing bond with `create bond mode lacp id <n>` under its configured name and adds members of a `passive` bond as passive; it sent `create bond mode active`, which VPP has no mode for. Not run against VPP (L3 `NOT_RUN`).
- The packaged daemon unit creates `/var/log/arca-firewall` (mode 0750), the directory of the flow trace file.
- A WireGuard interface keeps the host part of `address`; `10.8.0.1/24` was stored as `10.8.0.0/24`, and VPP got the network address as the interface address. A stored configuration keeps its value until the address is set again. Not run on VPP (L3 `NOT_RUN`).
- A threat feed whose `url` changed no longer applies the entries of the previous URL again when the first fetch from the new URL fails.
- `show security flow traceoptions` reports a trace file that cannot be written as `file-error`, and `show security pki` drops `reload-error` and `vpn-error` after the next successful reload or reconnect.
- `show ... | display json` and `| display xml` apply the `match`, `except` and `count` filters of the same line instead of ignoring them, and an empty list is `[]` in JSON instead of `null`.
- `set security policies ... policy <name> match ... then ...` on one line is accepted, and a policy `set` with an error no longer leaves a policy with only the `match` part in the candidate.
- `set security zones security-zone <name> interfaces|screen|protection|host-inbound-traffic ...` creates the zone, as on SRX; `commit` refused the statement until the zone had been set on its own line.
- A static route whose next hop is in no subnet configured under `interfaces` is installed in VPP as `ip route add <prefix> via <next-hop>`; it was not installed and no error was reported. This affected every firewall whose interface addresses are only in `vpp-ifaces.conf`.
- Forwarded TCP no longer stalls for seconds on host interfaces. When the `sendto()` call that flushes the TX ring stopped part-way, VPP sent the rest only with the next packet for that interface (`tx sendto temporary failure` in `vppctl show errors`). Two causes are removed: the package sets `net.core.wmem_default` to 16 MiB in `/usr/lib/sysctl.d/80-arca-firewall.conf`, because VPP's AF_PACKET sockets took the kernel's default send buffer of 212992 bytes, and new host interfaces are created with `qdisc-bypass-disable`, because a busy NIC refused frames that bypassed the Linux queueing discipline. The sysctl value is the default for every socket on the host except TCP, and the queueing discipline of the NIC now applies to forwarded traffic. `arca-firewall-vpp-ifaces` warns when it creates a host interface below that value. Restart VPP after the upgrade.
- A commit no longer fails when an interface under `interfaces` already has its address in VPP. The daemon set the address again with every commit and VPP refused it, so the commit after the one that configured the address failed.
- A WAN link entered on the CLI without `interval`, `timeout`, the thresholds, `priority` or `table` gets their defaults before the commit; the commit refused such a link.
- `show configuration` and `show | compare` print `wan-link` and `policy-based-route` inside the `routing-options` block; they opened a second `routing-options` block inside it.
- `scripts/build-deb.sh` builds with umask 022, so the modes of the packaged files do not depend on the umask of the caller.
- VPP plugin: policy-based routing steers by the FIB index of the table and drops the packet when the table does not exist.
- VPP plugin: each QoS token bucket is refilled from its own microsecond clock.
- VPP plugin: prerouting drops an IPv6 packet that it cannot parse, and postrouting drops a packet whose receive interface index is 1024 or higher.
- VPP plugin: a prefix length that is not a number is rejected instead of being read as `/0`.
- The plugin with the fixes above was loaded into VPP by the lab entries of the release gate, which passed on commit `ffcb7d1` on Debian 12 and 13 with the packages that CI built ([state of the evidence](docs/feature-matrix.md#state-of-the-evidence)). Policy-based routing was run with IPv4 UDP once, outside the gate, on `6044592`. No lab entry sends a packet through a rate limit or the two new drops: L4 is `NOT_RUN` for these fixes.

### Security

- Web UI and REST throttle failed logins: the fifth failure starts a lockout of 30 seconds that doubles up to 15 minutes, answered with `429` and `Retry-After`.
- Web UI sessions end after 30 minutes without a request and after 8 hours in any case, with at most 16 sessions per user and 1024 in total. Request bodies are limited to 8 MiB.
- NETCONF allows 3 authentication attempts and 20 seconds for the handshake, closes a connection after 30 minutes without a request, and accepts at most 64 connections (8 per source), 32 sessions, 4 channels per connection and 16 MiB per message.
- The HA and witness tokens are compared in constant time.
- The metrics server has read, write and idle timeouts.
- VPP plugin: IP-in-IP between the endpoint pair of an IPsec profile is dropped in both directions and counted under `Default transit drops`. Up to v0.50.0, a tunnel without an SA sent the packets that were routed into it in cleartext when a zone policy permitted traffic from their zone to the zone of the WAN interface, and with IPv6 endpoints whatever the policy. A host that sent cleartext IP-in-IP with the address of the peer reached the zones behind the tunnel as if it had come through the tunnel, also while an SA was established. See [IPsec](docs/ipsec.md#how-a-profile-is-applied).
- IKE pre-shared keys and WireGuard keys are masked in `show configuration | display set`, the audit log, the Web UI, REST and the support bundle. They remain visible in the arguments of the `vppctl` process while it runs, and in VPP's CLI log when `unix { log }` is set.
- Packet capture writes into a private temporary directory with mode 0700.
- Known and not fixed: a node compares the lease deadline of a witness with its own clock, so clock skew can open a window with two active nodes; session sync has no sequence number; the HA token has no minimum length and failed attempts are not limited; the default `ARCA_HA_LISTEN` is `:9443`, which is every address.

## [0.50.0]

### Added

- `scripts/freeze-lab.py` and `scripts/tcp-baseline.go`, which produce the measurements for the `freeze` lab entry.

### Changed

- Feature freeze. Runtime behaviour, commands and the configuration schema are the same as in 0.49.8.
- The `release` validation profile requires a `freeze` lab entry on Debian 12 and on Debian 13. Each OS now needs eight lab entries (`routed`, `bridged`, `ips`, `dhcp`, `ha`, `alarms`, `freeze`, `trex-128000`), and the profile has 32 required checks instead of 30.
- The `freeze` entry records measured TCP throughput, connection rate and connect p99 with 0, 1 and 2 VPP workers, CLI load with no failed command, recovery time after a daemon restart and after a VPP restart, and an upgrade from 0.48.0, a backup restore from 0.48.0 and a downgrade back to 0.48.0 with the configuration preserved.
- `scripts/operational-baseline.sh` measures in milliseconds, fails when a CLI worker fails or a result is missing, checks the installed version after upgrade and downgrade, and checks each of the three services separately.

## [0.49.8]

### Added

- `show security dataplane consistency`. It reports whether the plugin holds the active configuration generation (`in-sync`, `drift` or `unloaded`), audits the session index, NAT port ownership and the IPS queue, and shows the HA synchronization state (`current`, `never`, `stale`, `full-sync-pending`, `no-peer` or `disabled`) with session, NAT claim and IPS peak counts.
- `show system alarms`. It evaluates sessions, NAT ports, IPS slots and the IPS queue on demand and prints `WARNING` at 80% and `CRITICAL` at 95% of capacity, or `No active resource alarms`. It keeps no history and sends no notification.
- Both commands need read access and do not touch the candidate configuration or the shared lock. They scan state under the VPP worker barrier, so forwarding pauses for the duration of the scan; do not poll them at short intervals. See [docs/dataplane-health.md](docs/dataplane-health.md).
- `alarms` lab entry in the `release` validation profile (seven lab entries per OS, 30 required checks).

## [0.49.7]

### Added

- Validation profiles `development` (default), `ci` and `release`, selected with `make release-validation PROFILE=<name>`. Only `release` can report `release_ready: true`.
- `scripts/validation_profiles.py`, `scripts/release-lab.sh` and `scripts/check-release-assets.py`.
- `lab-evidence.json` as a release asset.

### Changed

- Publication requires the `release` profile: CI results for the same commit, the SHA-256 of the packages, and Debian 12 and Debian 13 lab measurements (`routed`, `bridged`, `ips`, `dhcp`, `ha`, `trex-128000`). The tag workflow checks them again before signing and publishing.
- `trex-128000` passes only with zero loss at 128,000 pps for 5 seconds with 20 overlapping commits and at least 95% of the offered rate. Trials at 256,000 pps are reported separately as stress results.
- The QoS lab check requires the traffic observation and the socket observation independently.
- Runtime behaviour and commands are unchanged. See [docs/release-validation.md](docs/release-validation.md).

## [0.49.6]

### Added

- `show system configuration-drift`. It compares the active intent, including a pending confirmed commit, with the live content of `vpp`, `nftables`, `frr-file` and `frr-running`, and reports `in-sync`, `drift` or `unknown` for each target.
- `request system reconcile`, which previews the repair and prints a `Review digest`, and `request system reconcile confirm <64-character review digest>`, which reapplies the targets that differ. Confirmation requires RBAC to be enabled and the `admin` role. It is refused when the digest has changed, a target is `unknown`, the shared lock is held, the candidate has edits, a confirmed commit is pending, the node is standby or the firewall is fail-closed. Targets are reapplied one after another without a cross-backend transaction, no revision is created, and the action is audited.
- `vppctl arca-fw show config-digest`, the SHA-256 of the plugin input that was loaded last.
- The nftables comparison needs `unshare --net` and compares `nft -s list table inet arca_fw_local` without counters. The FRR comparison uses `/usr/lib/frr/frr-reload.py --test` from `frr-pythontools`; a repair rewrites and reloads the whole managed FRR file. See [docs/configuration-drift.md](docs/configuration-drift.md).

## [0.49.5]

### Added

- `show system capabilities`, also with `| display json` and `| display xml`. Operational mode inspects the active configuration including a pending confirmation; configuration mode inspects the candidate.
- "System capabilities" panel on the Web UI dashboard.

### Changed

- `commit check` and `commit` reject a configuration that needs a capability reported as `unavailable`, for example `security nat64: nat64_plugin.so not loaded`, a missing FRR reload executable, an FRR daemon (`zebra`, `staticd`, `bgpd`, `ospfd`, `bfdd`) absent from `vtysh -c 'show daemons'`, or a missing inline IPS evaluator. An unreadable VPP plugin list blocks the apply. Optional features that the configuration does not use do not block a commit.
- The diagnostics never run the inline IPS evaluator or the FRR reload command. See [docs/capabilities.md](docs/capabilities.md).

## [0.49.4]

### Added

- `GET /api/v1/system` reports the shared lock and a pending confirmation.
- `scripts/management-iac.sh`.

### Changed

- REST writes (full and partial) and gNMI `Set` return HTTP 409 or gNMI `Aborted` while the shared lock is held, the candidate has uncommitted edits or a confirmed commit is pending. This applies even when the write would not change anything. An RBAC denial returns HTTP 403 or `PermissionDenied`.
- While a `commit confirmed` is pending, confirm it with `commit`, cancel it with plain `rollback`, or let the timer expire. Candidate edits, `rollback 0`, loading a revision, restoring a backup and a second `commit confirmed` are rejected. Reads and `commit check` remain available.
- NETCONF partial edits are atomic: reading, merging and storing the candidate happen as one step.
- Validation on every management path includes the inline IPS evaluator check and the PKI checks.
- `scripts/build-deb.sh` with `DEBIAN_MAJOR` builds `arca-firewall_<version>-1.debian<major>_amd64.deb` instead of `arca-firewall_<version>_amd64.deb`, and the package version carries the `-1.debian<major>` revision.
- See [docs/management-consistency.md](docs/management-consistency.md).

## [0.49.3]

Versions 0.49.1 (documentation only) and 0.49.2 (a development stage) were not tagged; their changes are part of this release.

### Added

- The daemon talks to the plugin over the VPP Binary API through GoVPP (`go.fd.io/govpp` v0.13.0) for statistics, sessions, QoS counters, HA leases, replacement of dynamic source and flow blocks and HA session deltas, and falls back to `vppctl`. The plugin API is version 2.4.0 and includes write messages. Replacing flow or source blocks is atomic and keeps the existing blocks when validation fails; session synchronization sends up to 128 records per message.
- `show class-of-service` and `show security qos` append live per-class counters from VPP (`VPP class counters: <class> packets=… bytes=… drops=…`, or `unavailable` / `no installed classes`). In configuration mode use `run show security qos`.
- `show security suricata` shows `Block sync pending: sources=… flows=…`, and the monitor retries block updates that failed.
- `vppctl arca-fw show flow-blocks`, and `flow_block_drops` in `vppctl arca-fw show datapath`.
- IPS first-packet buffering with reinjection on the original worker (Experimental). The retention limit follows `inspection-timeout` down to 10 ms.
- `ARCA_VPP_AF_PACKET` in `/etc/arca-firewall/vpp.env`; `arca-firewalld.service` and `arca-firewall-vpp-ifaces.service` read the file with `EnvironmentFile=-/etc/arca-firewall/vpp.env`.
- `docs/README.md` (documentation index), `docs/feature-matrix.md` (support status; features without live traffic evidence are labelled `Experimental`), `docs/cli-comparison.md` and `docs/deployment-examples.md`.

### Changed

- New AF_PACKET host interfaces created at startup, by reconciliation or on HA promotion use AF_PACKET V2 (`create host-interface v2 name …`). Existing ports keep their mode until they are recreated; restart VPP and the related services to switch them. Set `ARCA_VPP_AF_PACKET=default` in `/etc/arca-firewall/vpp.env` to get the VPP default (V3 on VPP 26.10) back, and use the same setting on both HA nodes. With TRex on a separate VM against Debian 12, V2 delivered all 11,520,000 packets in 12 trials at 128,000 and 256,000 pps with and without configuration changes, and V3 lost packets in all 12.
- A configuration reload builds the new plugin configuration in a second buffer and switches to it, so reloads and lease updates no longer lock every session shard.
- HA delta synchronization applies deletions before upserts, so a NAT port released by one session can be reused by another in the same delta.
- Releases 0.49.3 to 0.49.6 required the development mandatory checks and every CI job to pass on the release commit.
- Plugin internals: less lock contention on the fast path (lock-free session lookups, per-worker statistics and events, a separate lock for blocks, rule and NAT indexes).

### Fixed

- The HA lease in the plugin expired up to one second late because the lifetime was rounded up to whole seconds; the plugin now keeps a monotonic deadline in milliseconds.
- `vppctl arca-fw block-flow …` could be parsed as `block` with the address `-flow`; the plugin now tests for `block-flow` first.

## [0.49.0]

### Added

- CI workflows for Debian 12 and Debian 13: Go tests with the race detector, a plugin build with generated API and GoVPP bindings, package build and installation, and a Binary API smoke test against a running VPP.
- Release automation (`scripts/release-artifacts.sh`) that publishes `SHA256SUMS`, `release-manifest.json`, CycloneDX SBOMs, a review of third-party dependency licences and the validation reports to GitHub Releases, signed with Sigstore.
- Mandatory validation checks `license-review` and `sbom-generate`.

### Changed

- Runtime behaviour, commands and the configuration schema are unchanged.

## [0.48.26]

### Changed

- Reviewed the implementation and validation status of every feature. Runtime behaviour and commands are unchanged; the Binary API, IPS first-packet delivery and the diagnostics remain Experimental.

## [0.48.25]

### Added

- The plugin registers generated read-only VPP 26.10 Binary API handlers (Experimental).

### Changed

- Inline IPS distinguishes pending verdicts from denied ones and keeps retained packets in a bounded number of per-worker slots that are reclaimed on timeout (Experimental).

## [0.48.24]

### Added

- `show security flow drop-statistics`.
- `security flow traceoptions` with `file`, `match`, `records`, `duration` and `max-size` limits. The output file has mode 0600.
- Per-worker packet counters: `WORKER` lines in `vppctl arca-fw show datapath` and matching Prometheus metrics. See [docs/diagnostics.md](docs/diagnostics.md).

## [0.48.23]

### Changed

- Plugin internals: the routed and bridged IPv4 and IPv6 inspection paths call the first-packet gate with bounded buffer accounting.

## [0.48.22]

### Added

- `arca_fw_qos_dump`, a GoVPP-compatible reader for QoS class counters.

### Changed

- The CMake build generates `arca_fw.api` and compiles its handlers.

## [0.48.21]

### Changed

- Plugin internals: module ownership headers (`vpp-plugin/arca_fw_*.h`, `arca_fw_modules.h`). The plugin stays a single translation unit with the same ABI.

## [0.48.20]

### Changed

- Cached and pending IPS verdicts are indexed by hash, and duplicate verdict requests for one flow are suppressed.
- When a verdict worker cannot start, the configured `failure-policy` is applied directly. Forwarding workers no longer fall back to synchronous socket I/O.

## [0.48.19]

### Changed

- `vppctl arca-fw show datapath` and the Prometheus metrics report per-node packet observations separately from shard lock acquisitions and contention (`arca_firewall_vpp_lock_acquisitions_total`).

## [0.48.18]

### Added

- `vpp-plugin/arca_fw.api` with read-only statistics, session and QoS messages, a handler skeleton and a GoVPP-compatible reader in the daemon.

## [0.48.17]

### Added

- Go model of the first-packet pipeline (asynchronous verdict queue, bounded first-packet buffer, stale verdicts invalidated on reload). It is not part of the forwarding path.

## [0.48.16]

### Added

- Read-only VPP Binary API adapter and monitor in the daemon with reconnect and a comparison of Binary API and CLI results; `scripts/vpp-binary-api-validation.sh`.

## [0.48.15]

### Added

- `vppctl arca-fw show datapath`: workers and session shards, packet counts, lock waits and IPS verdict counters.
- Prometheus metrics `arca_firewall_vpp_*` and verdict latency metrics.

### Changed

- `scripts/vpp-performance-baseline.sh` rejects a run whose traffic generation failed or whose measurements are missing.

## [0.48.14]

### Changed

- Plugin internals: QoS classification takes no lock and rate control uses per-class locks. The rate of a class is still shared by all workers.

## [0.48.13]

### Changed

- Plugin internals: rule candidates are indexed per zone pair and sessions expire incrementally per shard. First-match and NAT behaviour are unchanged.

## [0.48.12]

### Changed

- The plugin starts four verdict threads, suppresses duplicate requests by flow and submits requests without blocking.

## [0.48.11]

### Added

- Bounded first-packet buffer model and plugin hooks. The buffer is cleared on reload.

## [0.48.10]

### Changed

- Plugin internals: 64 striped session hash locks replace the global hash lock, NAT port allocation uses striped locks with a rotating hint, and QoS processing is skipped when QoS is disabled.

## [0.48.9]

### Changed

- Inline verdict socket I/O moved off the forwarding workers into a bounded asynchronous verdict queue and cache served by a dedicated thread. `failure-policy` applies on verdict delay, evaluator outage and queue saturation; `vppctl arca-fw show inline` reports `INLINE_QUEUE pending` and `queue_drops`.
- A reload discards cached and queued verdicts.

## [0.48.8]

### Added

- `scripts/vpp-performance-baseline.sh`, which writes JSON and Markdown reports and reports `SKIP` when VPP is not available. Runtime behaviour is unchanged.

## [0.48.7]

### Added

- `scripts/release-validation.sh` aggregates mandatory and optional checks into `validation-report.json`, `validation-report.xml` (JUnit) and `validation-report.md` with a `release_ready` field. A mandatory check that is `FAIL`, `SKIP`, `NOT RUN` or missing blocks the release and gives a non-zero exit status.
- `make release-validation`, `make release-validation-selftest` and `scripts/release-validation-selftest.sh`.

## [0.48.6]

### Changed

- Documented the QoS boundary: DSCP marking and token-bucket policing are enforced in VPP for routed IPv4 and IPv6; queue-based shaping, priority scheduling and QoS on bridged traffic are not implemented in VPP.
- `scripts/qos-live-validation.sh` can run `iperf3` and capture DSCP values.

### Fixed

- QoS result metadata was not kept per packet for queued packets.

## [0.48.5]

### Added

- Go DHCPv4 responder API (`dhcp.UDP4Responder`) with tests over real UDP sockets. The daemon does not start it, and the configuration is unchanged; DHCP service is not provided to clients (see [docs/feature-matrix.md](docs/feature-matrix.md)).

## [0.48.4]

### Added

- `rollback load <N>`, an alias of `rollback <N>`. Both load revision N into the candidate without applying it.
- Completion offers the `commit confirmed` default and the revisions available to `rollback`.
- `scripts/cli-consistency-validation.sh`.

### Changed

- `commit confirmed` without a number of minutes uses 10 minutes.

## [0.48.3]

### Added

- Timing of reactive blocking (EVE alert timestamp to block applied) and inline verdict latency in `show security suricata` and in the Prometheus metrics.
- `scripts/suricata-live-validation.sh` measures replay timing and accepts a verdict adapter (`--adapter` or `ARCA_SURICATA_VERDICT_ADAPTER`).

## [0.48.2]

### Added

- The plugin applies the `class-of-service` policy to IPv4 and IPv6: classification, DSCP rewrite and token-bucket policing, with per-class packet, byte and drop counters in `vppctl arca-fw show qos`. There are no queues: `rate` drops packets above the rate instead of delaying them, and priority and queue limit are accepted and displayed but have no effect (see [docs/feature-matrix.md](docs/feature-matrix.md)).
- Plugin configuration directives `QOS_LINE`, `QOS_DEFAULT`, `QOS_CLASS` and `QOS_CLASSIFIER`.
- `scripts/qos-live-validation.sh`.

## [0.48.1]

### Added

- DHCPv4 leases and DHCPv6-PD delegated prefixes held by the model are stored in the daemon state and restored after a restart.
- `scripts/dhcp-ipv6-live-validation.sh` (uses `ip`, `dnsmasq` and `dhclient`).

## [0.48.0]

### Added

- `security pki` (`set security pki ca …`, `set security pki local …`) for trusted CA bundles, CRLs and local certificate and key pairs.
- `show security pki` with expiration alerts and renewal status.
- `commit check` and `commit` reject certificates and CRLs that are missing, expired, revoked, mismatched with their key or have a broken chain.
- A renewed management certificate is used by the Web UI and REST TLS listeners for new connections, and a renewed VPN certificate reconnects the IPsec profiles that use it. See [docs/pki.md](docs/pki.md).

### Security

- mTLS client authentication enforces CRL validation, including the CRL signature and its expiry.

## [0.40.0] – [0.47.0]

- **[0.47.0]**
  - Added configuration and model for `class-of-service` (`set class-of-service …`): classifiers, forwarding classes, DSCP marking, token-bucket policing and per-class shaping. Nothing was enforced in the data plane in this release; marking and policing followed in 0.48.2.
  - Added `show class-of-service` (alias `show security qos`).
- **[0.46.0]**
  - Added configuration and model for `system services` (`set system services …`): DHCPv4 server, relay and client, DHCPv6-PD client and IPv6 router advertisements. The daemon opens no DHCP or RA socket (not enforced in the data plane; see [docs/feature-matrix.md](docs/feature-matrix.md)).
  - Added `show system dhcp` and `show system router-advertisement`.
- **[0.45.0]**
  - Added `set security regression-test <name> … expect permit|deny`.
  - `commit check detail` evaluates the regression tests and fails on a mismatch, printing the test name, the expected and actual result and the matching rule. It changes neither the candidate nor the running configuration. Plain `commit check` and `commit` do not run them.
- **[0.44.0]**
  - Changed: `commit check`, `commit` and `commit confirmed` reject `suricata mode inline` when `verdict-command` is empty, does not exist or is not executable.
  - `show security suricata` shows `Evaluator: command <path>`.
  - Added `scripts/suricata-live-validation.sh`.
- **[0.43.0]**
  - Added `request system configuration rescue save` (admin, audited). It writes a checksummed bundle with mode 0600 to the path given by `--rescue`, by default `/var/lib/arca-firewall/rescue.json`.
  - Added `rollback rescue` (operator, shared lock). It loads the rescue configuration into the candidate without applying it; an admin applies it with `commit`. A missing, corrupt or invalid bundle leaves the candidate unchanged.
  - Security: `backup` is admin-only (scope `restore`), because the backup contains secrets.
  - Security: `show configuration`, `| display set`, `| display json`, `| display xml`, `show | compare`, gNMI `Get` and NETCONF `get` / `get-config` redact secret fields, as REST, the Web UI and gRPC already did. NETCONF `edit-config` still accepts secrets as input.
- **[0.42.0]**
  - Added `vppctl arca-fw update <file>`, an incremental reload that keeps unaffected sessions, NAT mappings and port claims and the counters of unchanged rules. Only sessions whose rule or NAT rule changed are removed. The daemon uses it after the first apply.
  - `vppctl arca-fw show rules`, `show sessions` and `export sessions` read one shard at a time instead of holding all 64 shard locks.
- **[0.41.0]** – Added `scripts/release-validation.sh` and the `candidate` mode of `scripts/operational-baseline.sh`. Schema, commands, APIs and the data plane are unchanged.
- **[0.40.0]**
  - Added structured candidate editors to the Web UI: policy order (move up and down), address books and global named addresses, and NAT rules (`snat`, `dnat`, `static`, `twice`, `hairpin`). An optional `expected_hash` rejects edits against a stale candidate.
  - The Web UI shows the impact analysis before Commit and Commit Confirmed.
  - Added traffic tracing to the Web UI (`/trace`, `POST /api/trace`).
  - The Web API JSON gained the fields `address_books`, `named_addresses`, `candidate_policies`, `candidate_nat_rules` and `impact`, and the trace result.

## [0.30.0] – [0.39.0]

- **[0.39.0]**
  - Added the embedded YANG module `arca-firewall`, advertised in the NETCONF hello.
  - Added NETCONF `edit-config` partial updates for `hostname`, `zones`, `interfaces` and `policies` with `default-operation` (`merge`, `replace`, `none`) and the element attribute `operation` (`merge`, `replace`, `create`, `delete`, `remove`, `none`). Full replacement remains the default.
  - Added a gNMI server (`--gnmi-addr`, default `127.0.0.1:9339`) with `Capabilities`, `Get`, `Set` and ONCE / POLL `Subscribe` for `/config`, `/zones`, `/interfaces` and `/policies`.
  - Added REST `GET`, `PUT` and `DELETE` on `/api/v1/config/zones/{name}` and `/api/v1/config/policies/{from}/{to}/{name}` with `expected_hash` or `If-Match`.
  - Added the Terraform resources `arca_firewall_zone` and `arca_firewall_policy`.
- **[0.38.0]** – Added `commit check detail`, a read-only impact analysis that lists added, removed, modified and reordered policies, test-flow decisions and affected active sessions, and prints `WARNING potential loss of management access`. It does not block a commit. Plain `commit check` is unchanged.
- **[0.37.0]**
  - Added `set suricata mode inline` (aliases `sync`, `synchronous`, `inline-ips`) with `verdict-socket` (default `/run/arca-firewall/suricata-verdict.sock`), `inspection-timeout` (default 1000 ms) and `verdict-command`. The command receives JSON on stdin and answers `allow` / `pass` or `drop` / `deny` on stdout. Verdicts are keyed by 5-tuple.
  - Added the policy actions `then inspect` and `then permit inspect`.
  - `failure-policy pass|drop` also applies to verdict timeouts and to evaluator and socket failures.
  - Added inline status to `show security suricata`, `vppctl arca-fw show inline`, and the metrics `arca_firewall_suricata_verdict_*` and `arca_firewall_suricata_mode{mode="inline"}`.
  - Added the configuration fields `inspection_timeout`, `verdict_socket`, `verdict_command` and the policy field `inspect`; plugin directives `INLINE_SOCKET`, `INLINE_TIMEOUT_MS`, `INLINE_FAILURE` and `INSPECT_RULE`.
  - Changed: `mode inline`, until then an undocumented alias of `ips`, selects synchronous inline IPS. Use `mode ips` for reactive blocking from EVE alerts.
- **[0.36.0]**
  - Added `security nat64` (`prefix`, default `64:ff9b::/96`; `pool`; `inside-interface`; `outside-interface`; static BIB entries; `dns64`). The `dns64` flag is only displayed; DNS64 has to be provided by an external resolver.
  - Added `security nptv6 binding <name> interface <iface> internal <prefix> external <prefix>`.
  - Added `security cgnat rule <name> inside-prefix <cidr> outside-pool <start>-<end> block-size <n> [from-zone <zone>] [to-zone <zone>]`, which allocates port blocks from 1024–65535.
  - Added `show security nat64`, `show security nptv6` and `show security cgnat`, and the metrics `arca_firewall_nat64_enabled`, `arca_firewall_nptv6_bindings` and `arca_firewall_cgnat_rules`.
  - NAT64 and NPTv6 need the VPP `nat64` and `npt66` plugins; `npt66` is disabled by default in VPP. Plugin directive `CGNAT`.
- **[0.35.0]**
  - Added `security wireguard interface <name>` (`listen-port`, `private-key`, `source-address`, `address`, `zone`, `mtu`, `disabled`) and `security wireguard peer <iface> <peer>` (`public-key`, `endpoint`, `port`, `allowed-ip`, `preshared-key`, `keepalive`, `revoked`, `disabled`). IPv4 only.
  - Added `security ike remote-access <name>` (`gateway`, `ipsec-policy`, `remote-address`, `client-id`, `client-address`, `local-subnet`, `zone`, pre-shared key, `revoked`, `disabled`). The effective profile is `ra_<name>` and the tunnel is `ipsec-ra_<name>`. There is no EAP and no address pool.
  - Added `show security wireguard` and `show security ike remote-access`, and the metrics `arca_firewall_wireguard_interfaces`, `arca_firewall_wireguard_peers` and `arca_firewall_ike_remote_access_clients`. Keys are masked in output.
- **[0.34.0]**
  - Added `routing-options wan-link <name>` (interface, gateway, ICMP probe, interval, timeout, thresholds, priority, table, `disabled`) and `routing-options policy-based-route <name> … then wan-link <name>` (Experimental; not verified with live traffic).
  - Added `show security wan` and the metrics `arca_firewall_wan_link_healthy`, `arca_firewall_wan_probes_total` and `arca_firewall_policy_routes`.
  - Established sessions stay on their WAN table (`pbr_table`), which is carried in HA synchronization. HA session snapshots with 13 or 15 tokens are still accepted. Plugin directive `PBR`.
  - The package gained `Suggests: iputils-ping`.
- **[0.33.0]**
  - Added `bridge-domain <name> domain-id <id> interface <iface>...` for a transparent layer-2 bridge. Policy applies to bridged IPv4 and IPv6; ARP, other non-IP frames and ICMPv6 neighbour discovery and error messages pass.
  - Members must be assigned to a zone and belong to at most one bridge domain. QinQ is not supported. Plugin directive `BRIDGE`.
- **[0.32.0]**
  - Added a read-only SNMPv3 (USM) agent: `system snmp` with `enabled`, `listen`, `engine-id` and `v3 user …` (SHA or SHA-256, AES-128-CFB). OIDs are under `1.3.6.1.4.1.32473`. There are no traps and no SNMPv1/v2c.
  - Added `capture interface|zone …` with filters, `max-packets`, `max-bytes`, `snaplen` and `duration` (admin). It runs the host `tcpdump` and writes files under `/var/lib/arca-firewall/captures/`.
  - Added `arcafwctl support-bundle <file>`. Secrets and packet captures are left out unless `include-secrets` (admin with RBAC enabled) or `include-captures` is given.
  - The package gained `Suggests: tcpdump`.
- **[0.31.0]**
  - Added `system auth radius|tacacs|oidc|mtls|api-token`. REST, the Web UI and gRPC accept local credentials, RADIUS (PAP), TACACS+ (ASCII login), API bearer tokens (role, scopes `read` / `configure` / `commit` / `restore`, expiry, revocation), OIDC JWTs and, on the HTTPS REST and Web UI listeners, mTLS with a CA and a CRL.
  - The TACACS+ client does not use the configured shared secret; the exchange is not obfuscated.
  - Basic authentication from the users file and the gRPC trusted-user mode work as before when no external authentication is configured.
- **[0.30.0]**
  - `ARCA_HA_WITNESS` accepts a comma-separated list of witnesses and requires a majority, `floor(N/2)+1`. A single URL remains valid.
  - Added HA maintenance mode, set by the file `/var/lib/arca-firewall/ha-maintenance` (`ARCA_HA_MAINTENANCE_FILE`) or by `ARCA_HA_MAINTENANCE=1`. An active node in maintenance demotes itself and releases its leases, and a node in maintenance is not promoted.
  - `show system status` shows witness, quorum and held-lease lines and the maintenance state.
  - Documented the rolling upgrade procedure for an HA pair.

## [0.20.0] – [0.29.0]

- **[0.29.0]** – Plugin state is split into 64 lock-protected shards. `vppctl arca-fw show rules` ends with a `SHARDS 64` line.
- **[0.28.1]**
  - Added `security ike proposal|policy|gateway` and `security ipsec proposal|policy|vpn`, including `security ipsec vpn <name> bind-interface st0.0` and `traffic-selector local <cidr> remote <cidr>`. The tunnel source and destination can supply gateway endpoint addresses that are not configured, and must match them when both are configured. Only the first proposal is used, and lifetime and PFS settings are not applied.
  - Added `show security ike [proposals|policies|gateways]`; `show security ipsec` shows the tunnel binding. Pre-shared keys are redacted.
  - Added the configuration fields `ike_proposals`, `ike_policies`, `ike_gateways`, `ipsec_proposals`, `ipsec_policies` and `ipsec_vpns`.
  - `security ipsec profile` and `set ipsec profile` are kept as aliases.
- **[0.28.0]**
  - Added `routing-options` (`autonomous-system`, `router-id`, static routes with several next hops for ECMP, distance and BFD), `protocols` (`bgp` groups, neighbours and networks; `ospf`; `bfd profile`) and `policy-options` (`prefix-list`, `policy-statement`).
  - Added configuration and model for `routing-instances` (VRF). No VPP table is created or bound (not enforced in the data plane; see [docs/feature-matrix.md](docs/feature-matrix.md)).
  - Added `show route [terse|<prefix>]` and `show bgp summary`.
  - Static routes are installed even when FRR is disabled. Route synchronization passes the next-hop address, output interface, ECMP paths and table ID.
  - Added the configuration fields `router_id`, `static_routes`, `prefix_lists`, `policy_statements` and `routing_instances`, BGP `groups` and OSPF `priority`.
  - The `set routing …` forms are kept as aliases.
- **[0.27.1]**
  - Added `security nat source|destination|static rule-set <name>` with `from zone`, `to zone` and ordered `rule <name> match … then …` (`source-nat pool|address`, `destination-nat pool|address`, `static-nat prefix`), and destination NAT pools. The flat `set nat …` and `security nat <snat|dnat|static>` forms are kept as aliases.
  - Added `security screen ids-option <name>`, `security zones security-zone <zone> screen <profile>`, `show security screen` and screen metrics. Only the land, SYN-flood, UDP-flood and IP-sweep options are enforced; the other options are accepted but have no effect in the data plane.
  - Added `security zones security-zone <zone> host-inbound-traffic system-services …` and `protocols …`.
  - Changed: traffic to the firewall itself from a zone that has `host-inbound-traffic` needs both a `to-zone local` permit policy and the host-inbound permission. Zones without `host-inbound-traffic` behave as before.
  - Added the configuration fields `nat_rule_sets`, `screen_profiles`, `zone_screens`, `zone_host_inbound`, `rule_set` and `translate_destination_pool`.
- **[0.27.0]**
  - Added `interfaces <name> unit <n> family inet|inet6 address <cidr>`, `unit <n> vlan-id <id>`, `mtu <n>`, `set interfaces <member> ether-options 802.3ad ae0`, `set interfaces ae0 aggregated-ether-options lacp active|passive|on` and `set interfaces st0 tunnel source <ip> destination <ip>` (IPIP). The VPP bond is created in LACP mode whatever mode is configured.
  - Added `show interfaces [terse|<name>]`.
  - The daemon creates VPP host interfaces, bonds, VLAN sub-interfaces, tunnels, MTU and addresses, and restores them after a VPP restart. Configuration field `interface_configs`.
  - The `bond … lacp … members …` and `vlan … unit …` forms are kept as aliases. `/etc/arca-firewall/vpp-ifaces.conf` is still read for MAC address, RX queues and HA state; do not configure conflicting addresses in both places.
- **[0.26.1]** – One hierarchy schema drives `edit` / `up` / `top`, relative `set` and `delete`, scoped `show`, completion, `?`, abbreviations and rendering for every hierarchy (`system`, `management`, `telemetry`, `routing`, `interfaces`, `vrf`, `applications`, `suricata`, `security`). Changed: ambiguous abbreviations such as `int` are rejected. The shorthand forms are kept.
- **[0.26.0]** – Added `scripts/operational-baseline.sh` (`check`, `load`, `recovery`, `upgrade`, `downgrade`). No incompatible schema or API change.
- **[0.25.0]**
  - Added `set routing frr|bgp|ospf|bfd …`. The FRR configuration is written atomically with mode 0600 and reloaded with a `frr-reload.py`-compatible command only when it changed. Learned routes are read from `vtysh` as JSON and installed in the VPP FIB.
  - Added `show security routing` and routing metrics.
  - The package gained `Suggests: frr`.
- **[0.24.0]**
  - Added the HTTPS REST API (`--rest-addr`, `--rest-tls-cert`, `--rest-tls-key`, `--rest-users`; disabled by default): `PUT /api/v1/config`, `/api/v1/validate`, and read endpoints for status, configuration, sessions, policies, NAT, zones, network, system and audit. Writes are idempotent (`changed: false`) and need RBAC to be enabled (admin to apply, operator to validate). `include_secrets=true` is available to admins.
  - Added the Terraform provider (`integrations/terraform-provider-arca-firewall`) with the `arca_firewall_config` resource and data source; destroying the resource does not remove the configuration.
  - Added the Ansible modules `arca_firewall_config` and `arca_firewall_info` (`integrations/ansible`).
- **[0.23.0]** – Added the HTTPS Web UI (`--web-addr`, `--web-tls-cert`, `--web-tls-key`, `--web-users`; disabled by default): dashboard, session viewer, zone matrix and the candidate workflow (Compare, Commit Check, Commit Confirmed, Commit) under the shared lock, with RBAC and CSRF protection. Changes are refused while RBAC is disabled.
- **[0.22.0]**
  - Added Suricata `mode ids|ips`. In `ips` mode the 5-tuple flow that raised the alert is blocked for `block-timeout`. Added `failure-policy pass|drop`.
  - Added `set security threat-feed <name> url <url> [interval <seconds>]` (up to 4096 entries; the last good entries are kept on disk) and `show security threat-feed`.
  - Added the configuration fields `mode`, `failure_policy` and `threat_feeds`.
- **[0.21.0]**
  - Added IPv6 endpoints and selectors for IPsec, and several `local-subnet` / `remote-subnet` pairs per profile.
  - Changed: NAT traversal is enabled by default; disable it with `nat-traversal false`. Added `udp-encap`.
  - Added certificate authentication: `set ipsec local-key <file>`, `delete ipsec local-key`, and `auth-method rsa-sig certificate <peer-cert>`.
  - Added the configuration fields `traffic_selectors`, `auth_method`, `certificate_file`, `disable_nat_traversal`, `udp_encapsulation` and `ipsec_local_key`.
- **[0.20.0]**
  - Added source NAT pools: `set security nat pool <name> address <ip>`, `port-range`, and `translate source-pool <name>`.
  - Added `set security nat twice …` and `set security nat hairpin …`.
  - Added the configuration fields `nat_pools` and `translate_source_pool`; plugin directives `SNAT_POOL` and `TWICE`.

## [0.13.0] – [0.19.0]

- **[0.19.0]**
  - Added commit history: `commit comment <text>`, `show system commit`, `rollback 0`, `rollback <N>`, `show | compare rollback <N>` and `save <file>`.
  - Added the audit log, `show system audit [limit <N>]`.
  - Added role-based access control, `set system rbac …`, with the roles `read-only`, `operator` and `admin`, and `arcafwctl --user`.
  - Added the gRPC API (`--grpc-addr`, default `127.0.0.1:9444`; `arca.firewall.v1.Firewall/Execute`).
  - State files from earlier versions load, and the loaded configuration becomes the first revision.
- **[0.18.0]**
  - Added incremental HA session synchronization (`vppctl arca-fw sync sessions <file>`; message fields `full` and `sessions_delta`, `config` optional; periodic full synchronization set by `ARCA_HA_FULL_SYNC_SECONDS`). Full snapshots from an active node running an earlier version are still accepted.
  - Added a virtual MAC address: `virtual-mac <mac>` in `vpp-ifaces.conf`, or `ARCA_HA_VIRTUAL_MAC`.
  - Added path monitoring: `ARCA_HA_PATH_TARGETS`, `ARCA_HA_PATH_INTERVAL_MS` and `ARCA_HA_PATH_FAILURES`. `show system status` shows the path monitor state and the last interruption.
- **[0.17.0]**
  - Added `telemetry`: `set telemetry ipfix collector <ip> port … protocol … source-id … interval …`, `set telemetry syslog host <ip> port … protocol … facility …`, and `show system telemetry`.
  - Added per-session packet and byte counters. Changed: plugin `SESSION` output has 14 fields instead of 12; the daemon parses both.
  - Added `summary`, `top-talkers` and prefix, port and protocol filters to `show security flow session`; `show security policies detail` and its `from-zone` / `to-zone` filters; `show security packet-trace` and `show security flow trace`.
  - Added the pipes `| display json`, `| display xml` and `| no-more`.
- **[0.16.0]**
  - Added `security zones security-zone <zone> protection` with `max-sessions`, `session-rate` / `session-burst`, `packet-rate` / `packet-burst`, `anti-spoof` and `allowed-source`.
  - Added `show security zones protection` and the metric `arca_firewall_zone_drops_total{zone,reason}`.
  - Added the configuration field `zone_protections`; plugin directive `ZONE_PROTECT` and `ZONE` lines in `vppctl arca-fw show rules`.
- **[0.15.0]**
  - Added `set interfaces <parent> vlan <id> [unit <name>] [zone <zone>]` and `set interfaces <bond> lacp mode <active|passive|on> members <iface>...`.
  - Added configuration and model for VRFs: `set vrf <name> table <id>` and `set interfaces <iface> vrf <name>`. The table ID is part of the session key, but no VPP table is created or bound (not enforced in the data plane; see [docs/feature-matrix.md](docs/feature-matrix.md)).
  - Added the configuration fields `vlans`, `bonds`, `vrfs` and `interface_vrfs`. Plugin `IFACE` lines are `IFACE <iface> <zone> <table>`.
  - `vpp-ifaces.conf` accepts `vlan <id>` and `bond <bond-if>` on an interface line and `bond <name> mode <active|passive|on>` lines.
- **[0.14.0]**
  - Added `security address-book global` with `address <name> <cidr>`, `dns-name` and `address-set`. Policies refer to names and lists, such as `source-address [ office-a office-b ]` and `any`.
  - Added built-in applications such as `arca-https`.
  - Added `set security schedules <name> daily start-time … end-time … [days …]` and the policy statements `scheduler-name`, `description`, `then log session-init` and `then log session-close`.
  - Added `show security policies diagnostics` (alias `show security policy-diagnostics`).
  - DNS names and schedules are re-evaluated every 5 seconds.
  - Added the configuration fields `description`, `scheduler_name`, `log_session_init` and `log_session_close`.
- **[0.13.1]**
  - Changed: `[edit …]` is printed on the line above the prompt, and `up` leaves one logical level including its name.
  - Changed: `show` and `show | display set` in configuration mode are limited to the current hierarchy level.
  - Changed: `load set` applies its lines on top of the existing candidate as one step; in 0.13.0 it replaced the candidate. `load override` replaces the candidate. Input that fails leaves the candidate unchanged.
  - Added `load set terminal` and `load … terminal`, which read until `EOF` or `.`.
  - Changed: `interfaces` is the canonical keyword inside a zone; `interface` is kept as an alias. Only unambiguous abbreviations are accepted.
  - Added `commit and-quit` and the pipes `| match`, `| except` and `| count`.
- **[0.13.0]**
  - Added the Junos SRX-style hierarchy: `security zones security-zone <name>`, `security policies from-zone <src> to-zone <dst> policy <name>` with `match` and `then` edited separately, `security address-book`, `applications application|application-set`, `security nat <snat|dnat|static>`, `security ipsec profile` and `security flow session-limit|timeout`.
  - Added `edit`, `up`, `top`, relative `set`, `delete`, `activate`, `deactivate`, `insert` and `rename`, Tab completion, `?`, history and line editing.
  - Added `show configuration | display set` and `load set|merge|override`.
  - Added the policy field `inactive`.
  - The shorthand forms (`set zone`, `set interface … zone …`, `set address-book`, `set application`, `set application-set`, `set policy … match … then …`, `set nat`, `set ipsec`, `set suricata`, `set management`, `set flow` and the matching `delete` forms) are kept as compatibility aliases.

## [0.1.0] – [0.12.0]

- **[0.12.0]** – The plugin is safe to run with VPP worker threads. `vpp-ifaces.conf` accepts `rx-queues <n>`.
- **[0.11.0]**
  - Added `set management allowed-source <cidr>`, applied to nftables and to NETCONF over SSH.
  - Added the `protocol esp` match for transit ESP. When a tunnel is down, traffic for its protected prefixes is dropped instead of leaving in cleartext.
  - `arcafwctl configure` and NETCONF `<lock>` / `<unlock>` share one candidate lock, released when the session disconnects.
- **[0.10.0]**
  - Added Suricata EVE JSON integration: `set suricata enabled`, `eve-log` (default `/var/log/suricata/eve.json`), `block-alerts` and `block-timeout` (default 300 seconds). Alert sources are put on a dynamic blocklist in the plugin.
  - Added `show security suricata`.
  - The package gained `Suggests: suricata`.
  - Backups created before the `suricata` section existed are still accepted by `arcafwctl restore`.
- **[0.9.0]** – Added NETCONF over SSH (subsystem `netconf`, default listener `127.0.0.1:830`) with the model `urn:arca-firewall:config:1.0`: candidate and running configuration, validate, commit, confirmed commit, discard, cancel and close-session. Authentication uses `/etc/arca-firewall/netconf_authorized_keys` and `ARCA_NETCONF_PASSWORD` in `/etc/arca-firewall/netconf.env`.
- **[0.8.0]**
  - Added site-to-site IKEv2 IPsec with a pre-shared key over IPv4: `set ipsec profile …` and `delete ipsec profile <name>`. The tunnel interface is `ipsec-<name>`.
  - Added `show security ipsec` and `show security ipsec sa`.
  - The package gained `Depends: vpp-crypto-engines`.
  - `vpp-ifaces.conf` accepts `mac <mac>`.
- **[0.7.0]**
  - Added active/standby HA with the witness service `arcafw-witness` (`arcafw-witness.service`, port 9500). Configuration and sessions are synchronized over TCP port 9443; the management policy must permit `tcp/9443` between the nodes.
  - Added `/etc/arca-firewall/ha.env` with `ARCA_HA_ENABLED`, `ARCA_HA_NODE_ID`, `ARCA_HA_LISTEN`, `ARCA_HA_PEER`, `ARCA_HA_WITNESS`, `ARCA_HA_TOKEN`, `ARCA_WITNESS_TOKEN`, `ARCA_HA_PREFERRED`, `ARCA_HA_LEASE_TTL_SECONDS`, `ARCA_HA_PLUGIN_LEASE_SECONDS`, `ARCA_HA_HEARTBEAT_MS`, `ARCA_HA_STANDBY_TIMEOUT_MS` and `ARCA_HA_IFACES_CONF`.
  - `show system status` shows the HA role and lease.
- **[0.6.0]**
  - Added the Debian package (`Depends: vpp (>= 26.10), vpp (<< 26.11), vpp-plugin-core, nftables, conntrack, iproute2`) with `arca-firewall-vpp-ifaces.service`. `/etc/arca-firewall/config.json` and `/etc/arca-firewall/vpp-ifaces.conf` are conffiles.
  - Added `schema_version` to the configuration. A missing value means 1; an unknown version is rejected.
  - Runtime state is kept in `/var/lib/arca-firewall/state.json`.
  - The daemon retries at startup until VPP is ready.
- **[0.5.0]**
  - Added session start and close events (`show system events`, journald).
  - Added Prometheus metrics at `http://127.0.0.1:9101/metrics` (`--metrics-addr`).
  - Added `arcafwctl backup <file>` and `arcafwctl restore <file>` (format `arca-firewall-backup`, version 1, SHA-256 checksum).
- **[0.4.0]** – Added IPv6 and dual-stack filtering, including ICMPv6, neighbour discovery and path MTU discovery.
- **[0.3.0]**
  - Added IPv4 source, destination and static NAT: `set nat snat … translate source <ip> [port-range <a>-<b>]`, `set nat dnat … translate destination <ip> [translate-port <port>]` and `set nat static …`.
  - Added `show security nat`. Sessions show the original and the translated endpoints.
- **[0.2.0]**
  - Added address books, applications and application sets, referenced from policies with `source-address-book` and `destination-address-book`. `commit check` and `commit` reject references to undefined objects.
  - Added `show security policy-match`, `show security address-book` and `show security applications`, and the `REASON` column in `show security flow session`.
- **[0.1.0]**
  - Added zone-based stateful IPv4 filtering in VPP for TCP, UDP and ICMP Echo, and `to-zone local` policies for traffic to the firewall itself through nftables and conntrack.
  - Added the daemon `arca-firewalld` and the CLI `arcafwctl`: `configure`, `show | compare`, `commit check`, `commit`, `commit confirmed <minutes>` and `rollback`. An unconfirmed commit rolls back automatically, also after a CLI disconnect or a daemon restart. A failed apply restores the previous configuration; when that fails too, forwarding is stopped (fail-closed).
  - Added `show security policies`, `show security flow session` and `show system status`.
  - Added `set flow timeout …` and a session limit.

[1.3.0]: https://github.com/akam1o/arca-firewall/releases/tag/v1.3.0
[1.2.0]: https://github.com/akam1o/arca-firewall/releases/tag/v1.2.0
[1.1.0]: https://github.com/akam1o/arca-firewall/releases/tag/v1.1.0
[1.0.0]: https://github.com/akam1o/arca-firewall/releases/tag/v1.0.0
[0.50.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.50.0
[0.49.8]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.8
[0.49.7]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.7
[0.49.6]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.6
[0.49.5]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.5
[0.49.4]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.4
[0.49.3]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.3
[0.49.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.0
[0.48.26]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.26
[0.48.25]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.25
[0.48.24]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.24
[0.48.23]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.23
[0.48.22]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.22
[0.48.21]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.21
[0.48.20]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.20
[0.48.19]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.19
[0.48.18]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.18
[0.48.17]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.17
[0.48.16]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.16
[0.48.15]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.15
[0.48.14]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.14
[0.48.13]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.13
[0.48.12]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.12
[0.48.11]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.11
[0.48.10]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.10
[0.48.9]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.9
[0.48.8]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.8
[0.48.7]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.7
[0.48.6]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.6
[0.48.5]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.5
[0.48.4]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.4
[0.48.3]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.3
[0.48.2]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.2
[0.48.1]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.1
[0.48.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.0
[0.47.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.47.0
[0.46.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.46.0
[0.45.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.45.0
[0.44.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.44.0
[0.43.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.43.0
[0.42.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.42.0
[0.41.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.41.0
[0.40.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.40.0
[0.39.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.39.0
[0.38.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.38.0
[0.37.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.37.0
[0.36.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.36.0
[0.35.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.35.0
[0.34.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.34.0
[0.33.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.33.0
[0.32.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.32.0
[0.31.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.31.0
[0.30.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.30.0
[0.29.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.29.0
[0.28.1]: https://github.com/akam1o/arca-firewall/releases/tag/v0.28.1
[0.28.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.28.0
[0.27.1]: https://github.com/akam1o/arca-firewall/releases/tag/v0.27.1
[0.27.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.27.0
[0.26.1]: https://github.com/akam1o/arca-firewall/releases/tag/v0.26.1
[0.26.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.26.0
[0.25.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.25.0
[0.24.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.24.0
[0.23.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.23.0
[0.22.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.22.0
[0.21.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.21.0
[0.20.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.20.0
[0.19.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.19.0
[0.18.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.18.0
[0.17.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.17.0
[0.16.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.16.0
[0.15.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.15.0
[0.14.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.14.0
[0.13.1]: https://github.com/akam1o/arca-firewall/releases/tag/v0.13.1
[0.13.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.13.0
[0.12.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.12.0
[0.11.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.11.0
[0.10.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.10.0
[0.9.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.9.0
[0.8.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.8.0
[0.7.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.7.0
[0.6.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.6.0
[0.5.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.5.0
[0.4.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.4.0
[0.3.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.3.0
[0.2.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.2.0
[0.1.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.1.0
