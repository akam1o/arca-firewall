# Management controls, ESP filtering and shared locks

English | [日本語](management.ja.md)

This guide covers management source restrictions, host inbound traffic
permissions, zone-policy filtering for transit ESP, the configuration lock
shared by `arcafwctl` and NETCONF, and the rescue configuration.

## Management source restrictions

An optional management allowlist restricts new management connections
(including SSH, NETCONF and other `to-zone local` services) by source address:

```
arca-fw# set management allowed-source 192.0.2.0/24
arca-fw# set management allowed-source 2001:db8:10::/48
arca-fw# commit
```

`delete management allowed-source <cidr>` removes one entry and
`delete management` removes the allowlist entirely. When no allowlist is
configured, management access is controlled only by the normal `to-zone local`
policies.

The allowlist is enforced in two places:

1. The Linux nftables management table `inet arca_fw_local` drops new input
   connections whose source is not in `mgmt_allowed_v4` / `mgmt_allowed_v6`
   (`arca-mgmt-source-drop` counter). Loopback and established/related
   management sessions are unaffected.
2. The NETCONF over SSH server rejects connections from disallowed source
   addresses before the SSH handshake.

Existing established management sessions are not terminated by a commit; new
connections from disallowed sources are dropped. Use `commit confirmed` when
changing the allowlist from a management connection that may become
disallowed.

The setting is available in JSON (`management.allowed_sources`), NETCONF XML
(`<management><allowed-source>...</allowed-source></management>`) and CLI.

## Host inbound traffic permissions

Zone `host-inbound-traffic` permissions restrict traffic from a zone to the
firewall itself and are combined with `to-zone local` policies:

```
set security zones security-zone mgmt host-inbound-traffic system-services ssh
set security zones security-zone mgmt host-inbound-traffic system-services ping
set security zones security-zone mgmt host-inbound-traffic protocols tcp
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
```

- `system-services` supports `all`, `ssh`, `telnet`, `ping`, `snmp`, `netconf`,
  `https`, `http`, `dns`, `ntp`, `dhcp` and `traceroute`.
- `protocols` supports `all`, `tcp`, `udp`, `icmp`, `icmpv6`, `esp`, `gre`,
  `ospf` and `bgp`.
- For a new connection to the firewall to be permitted, the source zone's
  host-inbound-traffic configuration must allow the matching service or
  protocol **and** an active `to-zone local` permit policy must match. The
  Linux nftables management ruleset applies this intersection; disallowed
  services/protocols are omitted from the permit rules and fall through to the
  default drop.
- Zones with no `host-inbound-traffic` configuration keep the previous
  behavior (normal `to-zone local` policy evaluation). The global
  `management allowed-source` allowlist continues to apply independently.
- `delete security zones security-zone <zone> host-inbound-traffic [system-services <service>... | protocols <protocol>...]`
  removes selected entries or the whole configuration.

## Transit ESP filtering and local IPsec

Zone policies can match `protocol esp` (IP protocol 50):

```
arca-fw# set security policies from-zone trust to-zone untrust policy allow-esp match protocol esp
arca-fw# set security policies from-zone trust to-zone untrust policy allow-esp then permit
arca-fw# commit
```

- Transit ESP packets between configured zones are evaluated by the normal
  first-match zone policy and recorded as sessions (protocol `esp`); unmatched
  ESP is denied by the default drop policy.
- Local IPsec traffic is preserved: the daemon passes each configured IPsec
  profile's `local-address`/`remote-address` pair to the plugin
  (`IPSEC_LOCAL` directives, IPv4 or IPv6). ESP packets (protocol 50) and
  ESP-in-UDP packets (UDP 4500, NAT-T) matching a local pair are treated as
  locally terminated/encapsulated IPsec and bypass transit policy after the
  inner packet has already been evaluated.
- ESP is not supported in NAT rules (`validate` rejects `protocol esp` for
  NAT).
- Every configured remote traffic selector route points at the IPsec tunnel
  interface. When the tunnel/SA is down the route becomes a drop (no fallback
  to a cleartext path), so protected traffic does not escape in the clear.

## Shared configuration lock

The candidate configuration has a single shared lock across CLI and NETCONF:

- `arcafwctl` interactive `configure` acquires the lock for that connection;
  `exit` releases it; closing the connection/EOF releases it automatically.
- NETCONF `<lock><target><candidate/></target></lock>` acquires the lock for
  that NETCONF session; `<unlock>` releases it; closing the session/disconnect
  releases it automatically.
- While another session holds the lock, CLI `set`/`delete`/`commit`/`rollback`/
  `restore` and NETCONF `edit-config`/`commit`/confirmed commit/
  `discard-changes`/`cancel-commit`/`lock` are rejected with a lock error
  (`lock-denied` for NETCONF).
- Read-only operations (`show`, `get-config`, `get`, `validate`) remain
  available while locked; `backup` is admin-only and `rollback rescue` requires
  the shared lock.
- `arcafwctl show system status` reports the current lock owner.

## Verification

Verified on Debian 13 amd64 with VPP 26.10 and the v0.11.0 package:

- Transit ESP: a raw ESP packet from trust to untrust was dropped by the
  default policy (default transit drops incremented); after adding a
  `protocol esp` permit policy, the packet matched the rule and appeared as an
  `esp` session.
- Local IPsec: a site-to-site IKEv2 tunnel between two firewall VMs continued
  to pass HTTPS with the ESP permit policy present (local ESP matched
  `IPSEC_LOCAL` and bypassed transit policy).
- Tunnel failure: deleting the IKE SA brought the tunnel interface down and the
  remote-subnet route became `dpo-drop`; HTTPS failed, captures on the WAN and
  remote LAN saw no cleartext HTTPS packets, and traffic recovered after
  re-initiating IKE.
- Management restriction: with `allowed-source 192.0.2.10/32`, a new SSH
  connection from another host timed out while the allowed source remained
  connected; NETCONF connections from disallowed sources (including loopback
  when not listed) were rejected before the SSH banner. Removing the
  restriction restored access.
- Shared locks: CLI `configure` blocked NETCONF `lock`/`edit-config` with
  `lock-denied`; after CLI disconnect NETCONF acquired the lock; CLI edits were
  rejected while NETCONF held the lock; closing the NETCONF session without
  unlock released the lock and CLI edits succeeded.

## Rescue configuration and management recovery

Save a known-good configuration before risky management changes:

```
arca-fw# request system configuration rescue save
rescue configuration saved to /var/lib/arca-firewall/rescue.json
```

- The rescue file is a checksummed backup bundle with mode 0600 at `--rescue`
  (default `/var/lib/arca-firewall/rescue.json`). Saving requires admin RBAC
  (`configure` token scope); the command is audited.
- If a change removes management access or breaks policy, stage the rescue
  configuration from configuration mode (operator, shared lock required):

```
arca-fw# configure
arca-fw# rollback rescue
candidate loaded from rescue configuration
arca-fw# show | compare
arca-fw# commit
```

`rollback rescue` only stages the candidate; it verifies the rescue format,
version, SHA-256 checksum and configuration validation and leaves the candidate
unchanged on failure. Commit remains admin-only and restores the known-good
management policies/allowlist.
- Secret redaction is enforced across CLI/Web/gRPC/REST/gNMI/NETCONF read
  output; see [history-rbac.md](history-rbac.md).

## Known limitations

- The management allowlist is a node-local source-IP allowlist; it does not
  provide per-user authorization or rate limiting.
- Management restrictions apply to new connections; existing conntrack
  management sessions remain until they expire.
- The configuration lock is in-memory per daemon; it is not synchronized
  across HA nodes.
- ESP filtering matches protocol/addresses/zones only; there is no deep ESP
  inspection or SPI-aware policy.
