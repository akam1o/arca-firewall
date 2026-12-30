# IPFIX, Syslog, top talkers, packet tracing and CLI output (v0.17)

English | [日本語](telemetry.ja.md)

v0.17 adds flow export, session logging, traffic visibility, packet tracing and
machine-readable/rich CLI output.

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
