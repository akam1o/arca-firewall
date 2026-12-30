# Threat intelligence feeds (v0.22)

English | [日本語](threat-feeds.ja.md)

v0.22 adds external IP/CIDR threat intelligence feeds. Feed entries are
installed into the VPP `arca_fw` plugin source blocklist and refreshed on a
configurable interval. A failed download or parse keeps the last good entries.

## Configuration

```
arca-fw# set security threat-feed badhosts url https://192.0.2.10/badhosts.txt interval 3600
arca-fw# set security threat-feed localfeed url /var/lib/arca-firewall/local-feed.txt
arca-fw# commit
arca-fw# show security threat-feed
```

| Field | Default | Meaning |
| --- | --- | --- |
| `url` | (required) | `http://`, `https://`, `file://` URL or absolute local path |
| `interval` | `3600` | Refresh interval in seconds (1-86400) |

`set threat-feed <name> ...` is accepted as a shorthand alias of
`set security threat-feed ...`. Use `delete security threat-feed <name>` to
remove a feed. Feed names use letters, digits and underscores.

The same settings are available in JSON (`threat_feeds` object) and NETCONF XML
(`<threat-feeds><feed name="..." url="..." interval="..."/></threat-feeds>`).

## Feed format

Plain text, one entry per line:

```
# bad hosts
192.0.2.10
198.51.100.0/24
2001:db8:10::/64 ; trailing comment
```

- Blank lines and comments starting with `#` or `;` (including trailing
  comments) are ignored.
- Each entry must be a valid IPv4/IPv6 address or CIDR. Invalid lines reject the
  whole update so a malformed response cannot replace good data.
- An update with zero entries is rejected as a failure.
- Downloads/reads are limited to 8 MiB; HTTP fetches have a 15 second timeout
  and require HTTP 200.

## Update behavior and last-good retention

- On commit/startup, cached last-good entries from the daemon state file are
  applied immediately to the plugin.
- The daemon refreshes due feeds periodically (checked every second; each feed
  obeys its own interval). A successful update replaces the feed's entries,
  persists them in the state file, logs `threat-feed <name> updated: N entries`,
  and resynchronizes the plugin blocklist.
- If fetch or parse fails, the previous entries are retained and remain active.
  The daemon logs `threat-feed <name> update failed (retaining N entries): ...`,
  records the error in
  `show security threat-feed`, and increments the failure metric. The cached
  last-good entries are still applied after a daemon restart.
- Removing a feed from configuration stops applying its cached entries on the
  next sync; the cache remains in state for diagnostics but is not active.

## Status and metrics

- `arcafwctl show security threat-feed` displays URL, interval, entry count,
  last success, last attempt, update/failure counts and the last error.
- `arcafwctl show system status` shows configured feed/entry counts.
- `vppctl arca-fw show blocks` lists active plugin blocks (single IPs and CIDRs).
- Prometheus metrics:
  - `arca_firewall_threat_feed_entries{feed="..."}`
  - `arca_firewall_threat_feed_updates_total{feed="...",result="success|error"}`
  - `arca_firewall_threat_feed_last_success_timestamp{feed="..."}`

## Interaction with Suricata and plugin limits

- Feed entries and Suricata source blocks share the plugin source blocklist.
  The plugin supports IPv4/IPv6 addresses and CIDRs and holds up to 4096
  entries (v0.22).
- Feed blocks are source-address blocks applied before session lookup in
  IPv4/IPv6 prerouting; existing sessions from a blocked source are dropped
  while the entry is present.
- Suricata flow blocks (IPS mode) are a separate 1024-entry flow blocklist.

## Verification (v0.22)

- Unit tests cover feed parsing (comments, IPv4/IPv6, CIDR, invalid/empty
  input), HTTP/file fetching and failure handling.
- Engine tests verify successful updates install entries, failed/invalid updates
  retain the last good entries and record errors, subsequent successful updates
  replace entries, metrics/show output, and cached entries are applied on
  daemon restart.
- Plugin CIDR block parsing and flow blocklist are built against VPP 26.10
  headers.

## Known limitations

- Feeds are blocklists only (no allowlist/score/expiry per entry); every entry
  blocks the source address while present.
- Feed content is plain text IP/CIDR; JSON/STIX or signed feeds are not
  implemented.
- Feed state is persisted in the local daemon state file; it is not
  synchronized over HA (each node refreshes feeds independently).
- Feed update failure retention is in memory plus the local state file; there
  is no multi-version history of previous feeds.
- HTTP redirects follow Go's default client behavior; custom TLS CA settings
  are not configurable in the firewall configuration.
