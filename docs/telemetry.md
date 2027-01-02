# IPFIX, Syslog, top talkers, packet tracing, SNMPv3, capture and support bundles (v0.17, updated v0.32)

English | [日本語](telemetry.ja.md)

v0.17 adds flow export, session logging, traffic visibility, packet tracing and
machine-readable/rich CLI output. v0.32 adds a read-only SNMPv3/USM agent,
scoped/size-limited PCAP capture and sanitized support bundles.

## IPFIX and Syslog configuration

```
set telemetry ipfix collector 192.0.2.50 port 4739 protocol udp source-id 1 interval 30
set telemetry syslog host 192.0.2.60 port 514 protocol udp facility local0
delete telemetry ipfix
delete telemetry syslog
show system telemetry
```

- IPFIX exports active sessions periodically (default 30 seconds, `interval`
  1..3600) to the configured collector over UDP or TCP. The exporter sends
  templates 256 (IPv4) and 257 (IPv6) with source/destination addresses,
  ports, protocol, packet/byte counts, translated IPv4 endpoints, end
  timestamp and rule key.
- Syslog sends RFC5424 session start/close events over UDP or TCP with the
  configured facility (`kern`, `user`, `mail`, `daemon`, `auth`, `syslog`,
  `local0`-`local7`). Messages include the event kind, rule, original and
  translated endpoints and close reason, allowing correlation with sessions.
- `show system telemetry` displays the active exporter configuration.

## Session visibility and top talkers

```
show security flow session
show security flow session summary
show security flow session top-talkers 10
show security flow session protocol tcp destination-port 443 source-prefix 192.0.2.0/24
```

- The session table includes per-session `PACKETS` and `BYTES` counters
  collected by the VPP plugin.
- Filters: `source-prefix <cidr>`, `destination-prefix <cidr>`,
  `source-port <port>`, `destination-port <port>` and `protocol <proto>`.
- `summary` aggregates sessions/packets/bytes by rule and protocol.
- `top-talkers [N]` aggregates by source address sorted by bytes (default 10).

## Policy details and filters

```
show security policies from-zone trust to-zone untrust
show security policies detail from-zone trust to-zone untrust
```

`detail` displays description, scheduler, log flags, hits and policy
diagnostic status for each matching policy; `from-zone`/`to-zone` filter the
table.

## Packet tracing

```
show security packet-trace in-interface host-eth1 to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
show security flow trace from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
```

The trace command predicts anti-spoofing, DNAT/static/SNAT decisions and the
winning zone-pair policy, then compares the prediction with an active observed
session (rule, translated endpoints, counters and expiry) and reports whether
they match.

## Display formats and no-more

```
show security policies | display json
show security flow session | display json
show security policies | display xml
show security flow session | display xml
show security policies | no-more
show configuration | display json
show configuration | display xml
```

`| display json` and `| display xml` are supported for policies, policy
diagnostics, flow sessions, NAT, address books, applications, zone protection
and configuration. `| no-more` is accepted as a no-op because the CLI does not
paginate output.

## SNMPv3 agent (v0.32)

```
set system snmp enabled true
set system snmp listen 127.0.0.1:1161
set system snmp engine-id 80001f8880a1b2c3d4e5f6
set system snmp v3 user monitor auth-protocol SHA-256 auth-password <auth-secret> \
    priv-protocol AES priv-password <priv-secret> security-level authPriv
```

- The built-in agent is read-only SNMPv3 with USM users:
  `security-level` `noAuthNoPriv`, `authNoPriv` or `authPriv`; auth protocols
  `SHA` (`usmHMACSHAAuthProtocol`, HMAC-SHA-96 with a 12-octet authentication
  tag, RFC 3414) and `SHA-256` (`usmHMAC192SHA256AuthProtocol`,
  HMAC-SHA-256-192 with a 24-octet tag, RFC 7860); privacy `AES`
  (AES-128-CFB, RFC 3826). Passwords must be at least 8 characters.
  A `noAuthNoPriv` user can read every OID without a password; use
  `authNoPriv` or `authPriv` outside a lab.
- Managers must select the matching protocol: `SHA` for `SHA`, and SHA-256
  with the 192-bit tag (net-snmp `-a SHA-256`, available from net-snmp 5.8)
  for `SHA-256`. A request with a tag of any other length, including a
  SHA-256 tag truncated to 128 bits, is answered with a
  `usmStatsWrongDigests` Report.
- Localized keys are derived from the passwords when the SNMP configuration is
  committed, not for each request.
- Requests must fall within the 150-second USM time window. A manager that is
  out of step receives an authenticated `usmStatsNotInTimeWindows` Report
  carrying the agent's `snmpEngineBoots` and `snmpEngineTime` and
  resynchronises from it. `snmpEngineBoots` is derived from the system clock
  when the daemon starts (seconds since 2024-01-01 UTC) rather than from a
  stored counter, so it increases across restarts only while the system clock
  does not move backwards; keep the clock synchronised. `snmpEngineTime`
  counts from daemon start and is not reset by reconfiguring the agent.
- Set a unique `engine-id` (5 to 32 octets in hexadecimal) on every device.
  When it is not configured, every installation uses the same built-in engine
  ID, and localized keys for the same password are then identical across
  devices.
- Supported PDUs: GetRequest, GetNextRequest, GetBulkRequest and USM Report
  (engine discovery, time synchronisation and the `usmStats` error counters).
  SetRequest is answered with `noAccess`. Data OIDs under enterprise
  `1.3.6.1.4.1.32473` expose:
  - `.1.1.0` sysDescr, `.1.2.0` sysName, `.1.3.0` version,
    `.1.4.0` HA enabled, `.1.5.0` HA active
  - `.2.1.0` active sessions, `.2.2.0` session limit,
    `.2.3.0` default drops, `.2.4.0` session-limit drops,
    `.2.5.0` NAT failures, `.2.6.0` policy count, `.2.7.0` zone count,
    `.2.8.0` route count
- These values use the same active configuration and counters as
  `show system status` and Prometheus metrics, so SNMP polls can be compared
  directly with CLI output. Human/API/audit output masks SNMP passwords.

## Packet capture (v0.32)

```
capture interface host-eth1 protocol tcp source 192.0.2.0/24 destination 198.51.100.0/24 \
    port 443 max-packets 500 max-bytes 1048576 snaplen 128 duration 10 file web.pcap
```

- `capture` runs `tcpdump` on a scoped interface (or resolves a `zone` to a
  single interface using `vpp-ifaces.conf` and configured zones), applying
  protocol, source/destination CIDR and port filters.
- Limits: `max-packets` (default 1000, max 100000), `max-bytes` (default
  1 MiB, max 100 MiB), `snaplen` (default 128), `duration` seconds (default 10,
  max 300). The resulting PCAP is rewritten/truncated only at packet
  boundaries to enforce packet and byte limits.
- While a capture runs, `tcpdump` writes to a file that the daemon opened in
  a private temporary directory with mode 0700; the directory is removed
  afterwards.
- Files are written with mode 0600 to `/var/lib/arca-firewall/captures/`
  (simple filename via `file <name>`); `capture` requires an admin role.
  `tcpdump` must be installed (`Suggests: tcpdump` in the Debian package).

## Support bundles (v0.32)

```
arcafwctl support-bundle /tmp/arca-support.tar.gz
arcafwctl support-bundle /tmp/arca-support.tar.gz include-captures
arcafwctl support-bundle /tmp/arca-support.tar.gz include-secrets
```

- The daemon creates a tar.gz containing `manifest.json`, `config.set`,
  `config.render`, `status.txt`, `audit.json` and (when available)
  `sessions.txt`. The CLI decodes the response and writes the file locally
  (mode 0600).
- **Secrets and packet captures are excluded by default**: `config.set`,
  `config.render`, status and audit output are redacted, and files under the
  capture directory are not included. `include-captures` explicitly adds
  `captures/*.pcap`; `include-secrets` explicitly includes the unredacted
  set configuration and is allowed only for an RBAC-enabled admin.
- Support-bundle generation is audited; the bundle manifest records the
  inclusion flags and file list.

## Limitations

- The VPP plugin tracks packet and byte counts per session; IPFIX exports
  current session snapshots and does not implement full NetFlow/IPFIX
  biflow/template lifecycle negotiation or sampling.
- IPFIX template/data sets are sent every export; no template refresh timer or
  option templates are implemented.
- Syslog exports session events and logs; configuration audit/commit logging is
  provided by the v0.19 audit log (`show system audit`, see
  [history-rbac.md](history-rbac.md)).
- Packet tracing uses configured policy/NAT data and the observed session
  table; it does not query the VPP FIB/adjacency to display the resolved
  outgoing route.
- Structured output is available for the listed commands; unsupported show
  commands return an explicit error with `display json`/`display xml`.
- SNMPv3 supports read-only Get/GetNext/GetBulk with USM SHA/SHA-256 and
  AES-128-CFB; SNMPv1/v2c, SET, traps and additional MIBs are not implemented.
  MD5, SHA-224, SHA-384 and SHA-512 authentication and DES or AES-192/256
  privacy are not supported. `snmpEngineBoots` is not stored on disk.
- Packet capture uses the host `tcpdump` command and captures on the specified
  Linux/VPP host interface; it does not capture inside the VPP graph. Capture
  files remain on the daemon host under the capture directory and must be
  retrieved separately (for example with `scp`).
