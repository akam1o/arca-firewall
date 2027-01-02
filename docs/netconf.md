# NETCONF over SSH

English | [日本語](netconf.ja.md)

`arca-firewalld` includes a NETCONF over SSH server (RFC 6241/6242, SSH
subsystem `netconf`). It exposes the candidate/running configuration workflow
using the same validation, apply and rollback engine as `arcafwctl`, with an
embedded YANG model and partial `edit-config` updates for zones, policies,
interfaces and hostname.

## Deployment

The server listens on `--netconf-addr` (default `127.0.0.1:830`) and uses:

- Host key: `--netconf-host-key` (default
  `/var/lib/arca-firewall/ssh_host_ed25519_key`, generated automatically).
- Authorized keys: `--netconf-authorized-keys` (default
  `/etc/arca-firewall/netconf_authorized_keys`, OpenSSH `authorized_keys`
  format). Each key is bound to the user names it may log in as; see
  [Users and keys](#users-and-keys).
- Optional password: `--netconf-password` or `ARCA_NETCONF_PASSWORD`. Prefer
  the environment variable: a command-line argument is visible in the process
  list.

The Debian package sets `ARCA_NETCONF_ADDR=127.0.0.1:830` in
`arca-firewalld.service` and loads `/etc/arca-firewall/netconf.env` if present
(see `/usr/share/doc/arca-firewall/netconf.env.example`).

To expose NETCONF on the management network:

```sh
# /etc/arca-firewall/netconf.env
ARCA_NETCONF_ADDR=0.0.0.0:830

# /etc/arca-firewall/netconf_authorized_keys
principals="alice" ssh-ed25519 AAAA... alice@workstation

sudo systemctl restart arca-firewalld
```

Because `to-zone local` traffic is filtered by the Linux nftables management
plane, add a management permit rule for TCP/830 as well:

```
set security policies from-zone mgmt to-zone local policy allow-netconf match protocol tcp destination-port 830
set security policies from-zone mgmt to-zone local policy allow-netconf then permit
commit
```

### Users and keys

The SSH user name is the author of every NETCONF operation: it is written to
the audit log and selects the role under `system rbac`
(`set system rbac user alice role admin`; see
[history-rbac.md](history-rbac.md)). The server therefore accepts a user name
only from a key that is bound to it.

```
# /etc/arca-firewall/netconf_authorized_keys
principals="alice" ssh-ed25519 AAAA... alice@workstation
principals="deploy,backup" ssh-ed25519 AAAA... automation
ssh-ed25519 AAAA... shared
```

- `principals="name[,name...]"` in front of a key lists the user names that key
  may log in as. A login with that key under any other name is refused.
- A key without `principals` can log in only as the user `netconf`.
- The password, when one is configured, can log in only as the user `netconf`.
  Without a configured password the server does not offer password
  authentication.
- User names follow the `system rbac user` syntax: a letter or digit followed
  by letters, digits, `_`, `.` or `-`, at most 64 characters.
- `restrict`, `no-pty`, `no-port-forwarding`, `no-agent-forwarding`,
  `no-x11-forwarding`, `no-user-rc` and their positive forms are accepted and
  have no effect: the server offers only the `netconf` subsystem.
- A line with any other option (`from=`, `command=`, `environment=`,
  `expiry-time=`, `cert-authority`, ...), with an invalid user name in
  `principals` or with a key that cannot be parsed is ignored: the server
  cannot enforce what the option asks for, so the key cannot log in.
- The file is read at every login; changes take effect without a restart. At
  start the daemon logs each ignored line and each key without `principals`,
  for example
  `netconf authorized keys /etc/arca-firewall/netconf_authorized_keys: line 3 has no principals option; the key can log in only as "netconf"`.

To give the shared user `netconf` more than the default role, add
`set system rbac user netconf role <role>`. While RBAC is disabled every
authenticated user may perform every operation.

Wrong passwords are counted per source (one IPv4 address, or one IPv6 /64).
The fifth failure refuses password logins from that source for 30 seconds; each
further failure doubles the time, up to 15 minutes. Key logins from the same
source are not affected. The start of each lockout is logged and recorded in
the audit log as `netconf-login`.

### Limits

| Limit | Value | When it is reached |
|-------|-------|--------------------|
| Authentication attempts per connection | 3 | The server disconnects with `too many authentication failures`. |
| SSH handshake, including authentication | 20 seconds | The connection is closed. |
| Time without a request | 30 minutes | The connection is closed and its lock released. SSH keepalives do not count as requests. |
| Connections | 64 in total, 8 per source address | Further connections are closed before the SSH handshake. |
| NETCONF sessions | 32 in total, 4 per connection | The `netconf` subsystem or the channel is refused. |
| Message size | 16 MiB | The server replies with a `too-big` `<rpc-error>` and closes the session. |

Failed logins, handshake timeouts, idle closes and refused connections are
written to the daemon log with the peer address. Refusals caused by a
connection or session limit are logged at most once every 10 seconds.

## Protocol

After the SSH subsystem `netconf` starts, the server and client exchange
NETCONF `<hello>` messages using RFC 6242 chunked framing (`\n#<len>\n...`).
Advertised capabilities include:

- `urn:ietf:params:netconf:base:1.0` and `:base:1.1`
- `urn:ietf:params:netconf:capability:candidate:1.0`
- `urn:ietf:params:netconf:capability:confirmed-commit:1.0`
- `urn:ietf:params:netconf:capability:validate:1.1`
- `urn:arca-firewall:config:1.0` (module `arca-firewall`, revision `2026-12-31`; also advertised as `urn:arca-firewall:config:1.0?module=arca-firewall&revision=2026-12-31`)

### Supported RPCs

| RPC | Behaviour |
| --- | --- |
| `<get>` | Returns the running configuration |
| `<get-config>` | Returns running or candidate configuration |
| `<edit-config>` | Replaces the candidate configuration from `<config>` (legacy default) or applies partial updates with `default-operation`/`operation` attributes; validates before accepting |
| `<validate>` | Validates the candidate (or running) configuration |
| `<commit>` | Commits the candidate through the normal apply/commit path |
| `<commit><confirmed/><confirm-timeout>N</confirm-timeout></commit>` | Confirmed commit with rollback timeout (default 5 minutes) |
| `<discard-changes/>` | Resets the candidate to the running configuration |
| `<cancel-commit/>` | Cancels a pending confirmed commit by rolling back |
| `<lock><target><candidate/></target></lock>` | Acquires the shared candidate configuration lock |
| `<unlock><target><candidate/></target></unlock>` | Releases the shared lock if held by this session |
| `<close-session/>` | Returns `<ok/>` and closes the session |

Unsupported operations return an `<rpc-error>` with
`operation-not-supported`; validation failures return `invalid-value` or
`operation-failed` with the validation message. Lock conflicts return
`lock-denied`. A message larger than 16 MiB, in chunked or `]]>]]>` framing,
returns `too-big` and ends the session; the size declared in a chunk header is
checked before any of the chunk is read.

### Partial `edit-config`

When `default-operation` is `merge` or `none`, or any element carries an
`operation` attribute, `edit-config` applies a partial update to the current
candidate instead of replacing it. Supported elements are `hostname`, `zones`,
`interfaces` and `policies`; unrelated configuration is preserved. Operations
are `merge` (default), `replace`, `create`, `delete`, `remove` (missing is a
no-op) and `none`. A container operation applies to its children unless a child
overrides it; `replace` on `zones`, `interfaces` or `policies` replaces only
that section. The same configuration normalization and validation as the CLI
are used, so equivalent NETCONF partial edits and `set`/`delete` commands
produce the same candidate. Reapplying the same `merge` is idempotent.

Conflict rejection: `create` on an existing zone/interface/policy returns
`data-exists` with a conflict message; `delete` on a missing object returns
`invalid-value`; validation errors leave the candidate unchanged. Lock
conflicts remain `lock-denied`. When no `operation` attribute is present and
`default-operation` is absent or `replace`, the legacy full-candidate
replacement behavior is preserved.

The YANG model is embedded from `internal/yang/arca-firewall.yang` (module
`arca-firewall`, namespace `urn:arca-firewall:config:1.0`, revision
`2026-12-31`) and advertised in the hello capability. `<startup>`, subtree
filtering and `<copy-config>` are still not implemented.

### Shared configuration lock

- The candidate configuration has one lock shared with `arcafwctl`.
- CLI interactive `configure` acquires the lock for that connection; `exit` or
  connection close releases it.
- NETCONF `<lock>` acquires it for the session; `<unlock>`, close-session or
  disconnect releases it.
- While locked by another session, mutating CLI/NETCONF operations are rejected
  (`lock-denied` for NETCONF); read-only `get`, `get-config`, `validate` remain
  available.
- `management.allowed_sources` is also enforced by the NETCONF SSH
  server before the SSH handshake. See [management.md](management.md).

## Configuration XML

Configuration is represented in namespace `urn:arca-firewall:config:1.0`:

```xml
<config xmlns="urn:arca-firewall:config:1.0">
  <hostname>fw-a</hostname>
  <zones>
    <zone>mgmt</zone>
    <zone>trust</zone>
    <zone>untrust</zone>
  </zones>
  <interfaces>
    <interface name="eth0" zone="mgmt"/>
    <interface name="host-ens19" zone="trust"/>
    <interface name="host-ens20" zone="untrust"/>
  </interfaces>
  <address-books>
    <address-book name="corp">
      <address>192.0.2.0/24</address>
    </address-book>
  </address-books>
  <applications>
    <application name="https" protocol="tcp" destination-port="443"/>
  </applications>
  <application-sets>
    <application-set name="web"><member>https</member></application-set>
  </application-sets>
  <nat-rules>
    <nat-rule name="snat1" kind="snat" from-zone="trust" to-zone="untrust"
              protocol="udp" destination-port="5000"
              translate-source="198.51.100.1"/>
  </nat-rules>
  <ipsec-profiles>
    <ipsec-profile name="site_b" zone="untrust" interface="host-ens20"
                   local-address="192.0.2.1" remote-address="198.51.100.2"
                   local-subnet="192.0.2.0/24" remote-subnet="10.20.0.0/24"
                   pre-shared-key="..." initiator="true"/>
  </ipsec-profiles>
  <policies>
    <policy name="allow-ssh" from-zone="mgmt" to-zone="local"
            protocol="tcp" destination-port="22" action="permit"/>
  </policies>
  <suricata enabled="false" eve-log="/var/log/suricata/eve.json"
            block-alerts="false" block-timeout="300"/>
  <flow session-limit="100000" tcp-established="3600"
        tcp-unreplied="30" udp-timeout="30" icmp-timeout="30"/>
</config>
```

`get`/`get-config` return the configuration with secret fields redacted
(PSKs, private keys, passwords, tokens); `edit-config` still accepts secrets
when configuring them. Access to NETCONF must still be restricted like any
other privileged management interface.

## Verification

Verified on Debian 13 amd64 with the v0.9.0 package, VPP 26.10 and OpenSSH /
Paramiko clients:

- Daemon started the NETCONF SSH server on `127.0.0.1:830` using the generated
  host key and authorized client key.
- `get-config` returned the running configuration; `edit-config` + `validate`
  updated the candidate; `discard-changes` reverted it.
- `commit` updated the running configuration through the real daemon engine;
  invalid candidate configuration returned an `invalid-value` `<rpc-error>`.
- `get` returned the running configuration and `close-session` closed cleanly.
- With `ARCA_NETCONF_ADDR=0.0.0.0:830` and a `mgmt -> local` TCP/830 permit
  policy, a remote OpenSSH NETCONF subsystem client retrieved the running
  configuration over the management network.

## Known limitations

- NETCONF uses the `urn:arca-firewall:config:1.0` XML/YANG model; the embedded
  YANG module describes zones, interfaces, policies, address books,
  applications, Suricata and flow settings, but full standard YANG datastore
  semantics and arbitrary subtree edits are not implemented.
- Partial `edit-config` supports hostname, zones, interfaces and policies only;
  other sections must still be updated with a legacy full replacement.
- No startup datastore, copy-config, kill-session or subtree filtering. Locks
  are in-memory per daemon and not synchronized across HA nodes.
- Authentication is SSH public key and/or a single shared password. Users
  exist only as `principals` on authorized keys; authorization is the
  `system rbac` role of the SSH user name, and there is no NETCONF ACL (NACM).
  SSH certificates and the `from=`, `command=` and `expiry-time=` key options
  are not supported.
- The connection, session, message-size and time limits are fixed and cannot
  be configured.
- The default listener is loopback only; exposing it on the management network
  requires changing `ARCA_NETCONF_ADDR` and permitting TCP/830 in the
  management plane.
- NETCONF operates on the local node; in HA deployments, make changes on the
  active node so the configuration is synchronized to the standby.
