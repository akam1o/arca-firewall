# Threat intelligence feeds

English | [日本語](threat-feeds.ja.md)

A threat feed is a text list of IP addresses and prefixes that the daemon
downloads on a schedule and installs into the source block list of the VPP
`arca_fw` plugin. Packets whose source address matches an entry are dropped.
When a download or parse fails, the last good list stays in effect.

Feed download and refresh are Experimental (L2); the block list in the data
plane is tested with real traffic. See the [feature matrix](feature-matrix.md).

## Configuration

```
set security threat-feed badhosts url https://192.0.2.10/badhosts.txt interval 3600
set security threat-feed localfeed url /var/lib/arca-firewall/local-feed.txt
```

| Keyword | Default | Meaning |
| --- | --- | --- |
| `url` | (required) | `https://`, `http://` or `file://` URL, or an absolute local path |
| `interval` | `3600` | Refresh interval in seconds (1–86400) |

A feed name starts with a letter or digit and continues with letters, digits,
`_`, `.` or `-`. `set threat-feed <name> ...` is accepted as a short form.
Remove a feed with:

```
delete security threat-feed localfeed
```

The same settings are available in JSON (`threat_feeds`) and NETCONF XML
(`<threat-feeds><feed name="..." url="..." interval="..."/></threat-feeds>`).

## Feed format

Plain text, one entry per line:

```
# bad hosts
192.0.2.10
198.51.100.0/24
2001:db8:10::/64 ; trailing comment
```

- An entry is an IPv4 or IPv6 address or prefix. The host bits of a prefix are
  cleared, and duplicates are removed.
- Blank lines are ignored, as is everything from `#` or `;` to the end of a
  line. Only the first word on a line is read.
- One invalid line rejects the whole update, and so does a list with no
  entries. A truncated or malformed response therefore cannot replace a good
  list.
- A feed is limited to 8 MiB.

Every entry is installed as written. A feed that lists `0.0.0.0/0` or one of
your own networks blocks that traffic, so use only sources you trust.

## Fetching

- The daemon checks once per second which feeds are due. A feed is fetched
  when it is first committed, when its `url` changes, and then each time
  `interval` has passed since the previous attempt. A failed fetch is not
  retried earlier than that.
- An HTTP or HTTPS request must complete within 15 seconds and must return
  status 200. Redirects are followed.
- HTTPS server certificates are verified against the trust store of the
  firewall host. There is no setting for a private CA, a client certificate or
  an authentication header. `http://` is accepted and is not authenticated.
- The request is sent from the firewall host through its Linux network stack,
  and honours the proxy environment variables of the daemon process.
- A local path or `file://` URL is read by the daemon on every refresh.

## Update behaviour

- A successful fetch replaces the entries of that feed, updates the block list
  in the plugin, and logs `threat-feed <name> updated: N entries`.
- After a failed fetch or parse, the previous entries stay active. The daemon
  logs `threat-feed <name> update failed (retaining N entries): <error>` and
  shows the error in `show security threat-feed`.
- Entries and status of each feed are stored in the daemon state file,
  `/var/lib/arca-firewall/state.json`, under `threat_feeds`. After a restart
  the stored entries are applied at once, and the next fetch happens when the
  interval has passed since the last attempt.
- When the `url` of a feed changes, its entries are withdrawn and the new URL
  is fetched at once. The entries obtained from the previous URL are
  discarded, also when that fetch fails, so the feed blocks nothing until a
  fetch from the new URL succeeds.
- Deleting a feed stops its entries from being applied. Its record remains in
  the state file, and the entries are applied again if a feed with the same
  name and URL is configured later.

## Enforcement

- All feeds and the source blocks created by Suricata share one block list in
  the plugin, which holds 4,096 distinct prefixes. Suricata flow blocks are a
  separate list of 1,024 entries. See [suricata.md](suricata.md).
- If the combined list exceeds 4,096 prefixes, the update is not sent to the
  plugin and the previous list stays in effect. The daemon logs a
  `sync blocklist` error, retries every second, and shows
  `Block sync pending: sources=true` in `show security suricata`. New Suricata
  source blocks do not take effect either while this lasts. Reduce the feeds
  to recover.
- The plugin checks the source address of IPv4 and IPv6 packets on routed and
  bridged paths, before session lookup. Packets of established sessions from a
  blocked source are dropped as well. The destination address is not checked,
  so traffic from inside towards a listed address is not blocked.
- The daemon replaces the list with one VPP Binary API request. If the plugin
  API is unavailable, it clears the list and adds the entries one by one
  through `vppctl`.
- The blocks are not added to the nftables rules of the firewall host.

## Status and metrics

```
arca-fw> show security threat-feed
arca-fw> show system status
```

- `show security threat-feed` prints, per feed, the URL, interval, number of
  entries, time of the last success and the last attempt, counts of updates
  and failures, and the last error.
- `show system status` prints the number of feeds and the total number of
  entries.
- `vppctl arca-fw show blocks` lists the prefixes installed in the plugin.
- Prometheus metrics:
  - `arca_firewall_threat_feed_entries{feed="..."}`
  - `arca_firewall_threat_feed_updates_total{feed="...",result="success|error"}`
  - `arca_firewall_threat_feed_last_success_timestamp{feed="..."}`

## Limitations

- A feed is a block list only. There are no allow lists, scores or per-entry
  expiry, and no JSON, STIX or signed formats.
- The block list is searched linearly for every packet while it is not empty.
  Its effect on throughput with a large list has not been measured.
- Feed state is local to each node and is not synchronised between HA nodes.
- Only the latest good list of each feed is kept.
- Feeds are fetched one after another in the daemon's periodic task loop. A
  feed that is slow to answer delays the other periodic tasks for up to
  15 seconds.
