# Suricata EVE JSON integration (v0.10)

English | [日本語](suricata.ja.md)

v0.10 integrates Suricata alerts into arca-firewall by tailing Suricata's EVE
JSON log (`eve.json`) and optionally blocking the alert source address in the
VPP data plane for a configurable time.

## Configuration

Suricata integration is configured in the firewall configuration:

```
arca-fw# set suricata enabled true
arca-fw# set suricata eve-log /var/log/suricata/eve.json
arca-fw# set suricata block-alerts true
arca-fw# set suricata block-timeout 300
arca-fw# commit
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Enable EVE JSON ingestion |
| `eve-log` | `/var/log/suricata/eve.json` | Absolute path to Suricata EVE JSON log |
| `block-alerts` | `false` | Automatically block the alert source IP |
| `block-timeout` | `300` | Source block lifetime in seconds (1-86400) |

`delete suricata` resets the whole section to defaults; individual fields can be
reset with `delete suricata <enabled|eve-log|block-alerts|block-timeout>`.

The same settings are available in JSON (`suricata` object) and NETCONF XML
(`<suricata enabled="..." eve-log="..." block-alerts="..." block-timeout="..."/>`).

Suricata is not bundled with the package (`Suggests: suricata`). Configure
Suricata to write EVE JSON alerts to the configured path. The daemon tails the
file from its end when it first becomes available (existing historical events
are not replayed), handles partial lines, and resets to the beginning if the
file is truncated/rotated.

## Alert ingestion and blocking

- Only EVE events with `event_type` `alert` or `drop` are processed.
- Parsed fields include timestamp, signature, signature ID, category, severity,
  action, source/destination IP and port, protocol, flow ID and input
  interface.
- Alerts are logged (`suricata alert ...`), kept in memory (last 200) for
  `show security suricata`, and counted in Prometheus metrics.
- With `block-alerts true`, the alert source IP (IPv4 or IPv6) is added to the
  VPP `arca_fw` plugin dynamic blocklist for `block-timeout` seconds. Repeated
  alerts refresh the expiry. Expired blocks are removed automatically.
- The plugin drops packets whose source IP is in the blocklist in IPv4/IPv6
  prerouting, before session lookup. Existing sessions from that source are also
  dropped while the block is active.
- Blocks are in memory; they are cleared on daemon/VPP restart. At most 1024
  source entries are held in the plugin blocklist.

## Status and metrics

- `arcafwctl show security suricata` displays configuration, recent alerts and
  currently blocked sources with expiry.
- `arcafwctl show system status` includes Suricata alert/blocked counts when
  enabled.
- VPP CLI: `vppctl arca-fw show blocks` lists active blocks.
- Prometheus metrics:
  - `arca_firewall_suricata_alerts_total{signature="...",category="...",severity="..."}`
  - `arca_firewall_suricata_blocked_sources`
  - `arca_firewall_suricata_blocks_total`

## Verification (v0.10)

Verified on Debian 13 amd64 with the v0.10.0 package and VPP 26.10:

- Enabled Suricata integration with `eve-log /var/log/suricata/eve.json`,
  `block-alerts true`, `block-timeout 5`.
- Appended a Suricata EVE alert with source `10.10.1.10`; the daemon logged the
  alert, incremented metrics, and `show security suricata` displayed the alert
  and blocked source.
- `vppctl arca-fw show blocks` showed `BLOCK 10.10.1.10`; HTTPS traffic from
  `10.10.1.10` through the firewall was dropped.
- After the 5-second timeout the daemon logged `suricata unblock source`, the
  blocklist was empty, and HTTPS traffic recovered.

## Known limitations

- Integration is IDS/log-driven (EVE JSON tailing), not inline IPS: Suricata
  itself must inspect traffic (for example via a mirror/TAP or its own capture
  setup). arca-firewall does not embed Suricata or mirror VPP traffic to it.
- All `alert`/`drop` events are treated equally; there is no per-signature or
  per-severity filtering for automatic blocking yet.
- Blocks are in-memory only and are not persisted across daemon/VPP restarts or
  synchronized over HA.
- The plugin blocklist is limited to 1024 entries; additional blocks fail with
  an error logged by the daemon.
- Blocking is source-IP based; alert metadata (destination, port, signature) is
  recorded but not used in the drop decision.
