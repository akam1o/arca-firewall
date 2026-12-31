# NETCONF over SSH (v0.9, updated v0.39)

English | [日本語](netconf.ja.md)

v0.9 adds a NETCONF over SSH server (RFC 6241/6242, SSH subsystem `netconf`)
to `arca-firewalld`. It exposes the candidate/running configuration workflow
using the same validation, apply and rollback engine as `arcafwctl`. v0.39
adds an embedded YANG model and partial `edit-config` updates for zones,
policies, interfaces and hostname.

## Deployment

The server listens on `--netconf-addr` (default `127.0.0.1:830`) and uses:

- Host key: `--netconf-host-key` (default
  `/var/lib/arca-firewall/ssh_host_ed25519_key`, generated automatically).
- Authorized keys: `--netconf-authorized-keys` (default
  `/etc/arca-firewall/netconf_authorized_keys`, OpenSSH `authorized_keys`
  format).
- Optional password: `--netconf-password` or `ARCA_NETCONF_PASSWORD`.

The Debian package sets `ARCA_NETCONF_ADDR=127.0.0.1:830` in
`arca-firewalld.service` and loads `/etc/arca-firewall/netconf.env` if present
(see `/usr/share/doc/arca-firewall/netconf.env.example`).

To expose NETCONF on the management network:

```sh
# /etc/arca-firewall/netconf.env
ARCA_NETCONF_ADDR=0.0.0.0:830

# /etc/arca-firewall/netconf_authorized_keys
ssh-ed25519 AAAA... netconf-client

sudo systemctl restart arca-firewalld
```

Because `to-zone local` traffic is filtered by the Linux nftables management
plane, add a management permit rule for TCP/830 as well:

```
set policy mgmt local allow-netconf match protocol tcp destination-port 830 then permit
commit
```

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
| `<edit-config>` | Replaces the candidate configuration from `<config>` (legacy default) or applies partial updates with `default-operation`/`operation` attributes (v0.39); validates before accepting |
| `<validate>` | Validates the candidate (or running) configuration |
| `<commit>` | Commits the candidate through the normal apply/commit path |
| `<commit><confirmed/><confirm-timeout>N</confirm-timeout></commit>` | Confirmed commit with rollback timeout (default 5 minutes) |
| `<discard-changes/>` | Resets the candidate to the running configuration |
| `<cancel-commit/>` | Cancels a pending confirmed commit by rolling back |
| `<lock><target><candidate/></target></lock>` | Acquires the shared candidate configuration lock (v0.11) |
| `<unlock><target><candidate/></target></unlock>` | Releases the shared lock if held by this session |
| `<close-session/>` | Returns `<ok/>` and closes the session |

Unsupported operations return an `<rpc-error>` with
`operation-not-supported`; validation failures return `invalid-value` or
`operation-failed` with the validation message. Lock conflicts return
`lock-denied`.

### Partial `edit-config` (v0.39)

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

### Shared configuration lock (v0.11)

- The candidate configuration has one lock shared with `arcafwctl`.
- CLI interactive `configure` acquires the lock for that connection; `exit` or
  connection close releases it.
- NETCONF `<lock>` acquires it for the session; `<unlock>`, close-session or
  disconnect releases it.
- While locked by another session, mutating CLI/NETCONF operations are rejected
  (`lock-denied` for NETCONF); read-only `get`, `get-config`, `validate` remain
  available.
- `management.allowed_sources` (v0.11) is also enforced by the NETCONF SSH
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

## Verification (v0.9)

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
- Authentication is SSH public key and/or a single shared password from
  configuration; there is no per-user authorization or NETCONF ACL.
- The default listener is loopback only; exposing it on the management network
  requires changing `ARCA_NETCONF_ADDR` and permitting TCP/830 in the
  management plane.
- NETCONF operates on the local node; in HA deployments, make changes on the
  active node so the configuration is synchronized to the standby.
