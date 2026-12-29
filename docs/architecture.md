# Architecture

English | [日本語](architecture.ja.md)

The transit data plane is the VPP `arca_fw_plugin`; the management plane stays
on Linux.

```
arcafwctl (interactive / single command)
    │ JSON over Unix socket /run/arca-firewall/arcafw.sock
    ▼
arca-firewalld
    ├── candidate configuration (edited by set/delete/rollback)
    ├── committed configuration + pending confirmed commit
    ├── persistent state /var/lib/arca-firewall/state.json
    ├── committed configuration /etc/arca-firewall/config.json
    └── data plane
          ├── VPP arca_fw_plugin (VPP 26.10)
          └── Linux management plane (nftables table inet arca_fw_local)
```

## Configuration model

- `address_books` maps a name to a list of IPv4 addresses/CIDRs.
- `applications` defines reusable protocol/destination-port matches;
  `application_sets` groups named applications. A policy references an
  application or application set through its `application` field.
- Zones are named groups of interfaces. The reserved `local` zone represents
  the firewall itself and is used only as a policy destination.
- `interfaces` maps an interface to one zone. Interfaces used by transit
  interfaces (for example `eth0`) remain Linux interfaces.
- `policies` is an ordered list; within a source/destination zone pair the first
  matching rule wins. Transit rules apply to VPP interfaces; `to-zone local`
  rules apply to the Linux management plane.
- `flow` sets the session table limit and TCP/UDP/ICMP timeouts.

Validation runs on `commit` and `commit check`: undefined zone, address-book,
application and application-set references, invalid protocols/ports/addresses,
touching the data plane.

## VPP plugin mapping

- `arca-fw-prerouting` on `ip4-unicast` looks up active sessions by 5-tuple.
  a pending session before route lookup.
- `arca-fw-postrouting` on `ip4-output` evaluates first-match zone-pair policy
  IP; when exhausted, the new flow is dropped, existing sessions are untouched
  and the translation failure counter is incremented.
- `vppctl arca-fw show sessions` returns active sessions with original and
  translated endpoints, protocol, applied rule and remaining expiry.
  still exist and removes sessions for deleted rules.

## Management plane and recovery

- `to-zone local` policies are rendered to Linux nftables table
  `inet arca_fw_local` with conntrack marks; locally originated firewall traffic
  receives mark `0x1` so replies are accepted.
- `commit` validates, applies atomically, and updates the committed
  configuration.
- `commit confirmed N` applies the candidate and persists a deadline plus the
  previous committed configuration; a timer restores the previous configuration
  at the deadline unless confirmed first.
- On daemon startup a fail-closed VPP configuration (no rules/interfaces) is
  loaded first so transit forwarding is denied until persisted policy is
  restored.
- If an apply fails, the previous configuration is restored. If restoration also
  fails, the fail-closed configuration stays active and a critical error is
  recorded and logged.

## Test hooks

For fault-injection verification, the daemon checks for files in `--hooks-dir`
(`/run/arca-firewall` by default): `fail-apply` makes the next apply fail once,
and `fail-restore` makes the subsequent restore attempt fail.
