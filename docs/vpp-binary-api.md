# VPP Binary API

English | [日本語](vpp-binary-api.ja.md)

The `arca_fw` VPP plugin registers its own messages on the VPP Binary API. The
daemon (`arca-firewalld`) uses them to read statistics, sessions and QoS
counters and to write HA leases, block tables and session deltas. Policy, NAT
and other rule configuration does not go through this API; see
[How the daemon uses it](#how-the-daemon-uses-it).

- Definition: `vpp-plugin/arca_fw.api`, `option version = "2.5.0"`.
- Socket: the VPP API socket `/run/vpp/api.sock`. The plugin opens no socket of
  its own.
- Go bindings: `internal/binapi/arca_fw/arca_fw.ba.go`, generated with GoVPP
  v0.13.0 (`go.fd.io/govpp` in `go.mod`).

The plugin does not authenticate callers. Any process that can open the VPP API
socket can stop forwarding (`arca_fw_set_lease`), replace the block tables and
insert or delete sessions. Keep the socket restricted to root and the daemon,
and do not expose it to other users, containers or the network.

Support status is listed in [feature-matrix.md](feature-matrix.md).

## Messages

| Request | Reply | Access | Purpose |
| --- | --- | --- | --- |
| `arca_fw_stats` | `arca_fw_stats_reply` | read | Global counters in one reply. |
| `arca_fw_sessions_dump` | `arca_fw_sessions_details`, one per session | read | All live transit sessions. |
| `arca_fw_qos_dump` | `arca_fw_qos_details`, one per class | read | Counters of each QoS class (at most 32 classes). |
| `arca_fw_set_lease` | `arca_fw_set_lease_reply` | write | Set the HA forwarding lease. |
| `arca_fw_replace_blocks` | `arca_fw_replace_blocks_reply` | write | Replace the source block table (at most 4096 prefixes). |
| `arca_fw_replace_flows` | `arca_fw_replace_flows_reply` | write | Replace the flow block table (at most 1024 entries). |
| `arca_fw_sync_sessions` | `arca_fw_sync_sessions_reply` | write | Apply 1 to 128 ordered session upserts and deletes. |

Integers are in network byte order on the wire, as in every VPP API message;
generated bindings convert them. Every address field is 16 bytes and every
typedef carries a `family` field that is 4 or 6. Read `family` to tell IPv4 from
IPv6; do not infer it from the bytes. The position of an IPv4 address differs
between the write typedefs and the session dump, as described below.

### Statistics and dumps

`arca_fw_stats_reply` returns `workers` (VPP worker threads), `shards` (always
64), `packets`, `drops`, `sessions` (active), `session_limit`,
`session_limit_drops` and `nat_failures`. `drops` is the sum of default-deny
drops, session-limit drops and NAT failures; it does not include other drop
reasons.

`arca_fw_sessions_dump` takes no arguments and returns every session that is in
use and not expired. There is no paging and no cap. The plugin copies sessions
one shard at a time and sends the details after releasing the shard lock, so a
dump is not a point-in-time snapshot: a session created or removed while the
dump runs may or may not appear. The dump has no end message of its own; send
VPP's `control_ping` after the request and read details until its reply
arrives (GoVPP's multi-request call does this).

`arca_fw_session` carries `family`, `protocol`, the original tuple (`src`,
`dst`, `src_port`, `dst_port`), the tuple after NAT (`trans_src`, `trans_dst`,
`trans_src_port`, `trans_dst_port`), `rule_key` (key of the rule that created
the session, at most 127 characters), `expires` (remaining timeout in seconds)
and the counters `packets` and `bytes`. An IPv4 address occupies the **last**
four bytes (12–15) and bytes 0–11 are zero. `application` is the number of
the application the session was identified as (1 `junos:UNKNOWN`,
2 `junos:HTTP`, 3 `junos:SSL`, 4 `junos:SSH`, 5 `junos:DNS`, 6 `junos:QUIC`,
7 `junos:NTP`), 0 for a session without one and 255 while the session is
being identified; see [application identification](application-identification.md).

`arca_fw_qos_details` carries `name` (at most 31 characters), `packets`, `bytes`
and `drops`.

### Lease

`arca_fw_set_lease` takes `seconds` as a signed 32-bit integer.

| `seconds` | Effect | Reply |
| --- | --- | --- |
| `-1` | Lease check disabled; the plugin forwards without a lease. | `active` 0, `remaining` 0 |
| `0` | Fenced at once; the plugin drops transit packets. | `active` 1, `remaining` 0 |
| positive | Forward for that many seconds from now, then drop until the lease is set again. | `active` 1, `remaining` = `seconds` |

Values below -1 are rejected. The deadline is relative to the time the plugin
handles the request, so sending the same request again extends the lease. Do not
resend a lease request after a lost reply unless extending it is safe.

### Block tables

`arca_fw_replace_blocks` and `arca_fw_replace_flows` replace a whole table. A
request with `count` 0 clears it. The plugin validates the complete request
before changing anything: on success `applied` equals `count`, on failure
`applied` is 0 and the table is unchanged.

`arca_fw_block` (source prefix, 18 bytes): `family`, `prefix` (0–32 for IPv4,
0–128 for IPv6) and `addr`. An IPv4 address occupies the **first** four bytes.
Host bits and all bytes after the prefix must be zero. Entries must be strictly
increasing by family, prefix length, then address, so duplicates are rejected.

`arca_fw_flow_block` (38 bytes): `family`, `proto`, `sport`, `dport`, `src`,
`dst`. An IPv4 address occupies the first four bytes and the remaining twelve
must be zero. `proto` is 0 (any), 1, 6, 17, 50 or 58; a port of 0 matches any
port. An entry matches packets in both directions. Entries must be strictly
increasing in wire order (family, protocol, source port, destination port,
source, destination).

### Session deltas

`arca_fw_sync_sessions` carries `count` operations (1–128) in `deltas`. The
plugin applies them in order and stops at the first one that fails. `applied` is
the number of leading operations that succeeded; they stay applied when a later
one fails.

Fields of `arca_fw_delta`:

| Field | Meaning |
| --- | --- |
| `remove` | 0 inserts or updates the session, 1 deletes it. |
| `family` | 4 or 6. |
| `protocol` | 0, 1, 6, 17, 50 or 58. |
| `seen_reply` | 1 when a reply packet has been seen, otherwise 0. |
| `src`, `dst`, `src_port`, `dst_port` | Original tuple. |
| `trans_src`, `trans_dst`, `trans_src_port`, `trans_dst_port` | Tuple after NAT. |
| `from_vrf`, `to_vrf`, `pbr_table` | Source VRF, destination VRF and policy-routing table. |
| `expires` | Remaining timeout in seconds; must not be 0 for an upsert. |
| `rule_key` | Rule key; required for an upsert, no spaces or control characters, at most 127 characters. |
| `application` | Number of the application the session was identified as, 0 to 7; 0 for a session without one. |

An IPv4 address occupies the first four bytes; the plugin ignores the other
twelve. A delete uses only the original tuple and `from_vrf`, and deleting a
session that does not exist succeeds. An upsert fails when the session limit is
reached, when the key belongs to another session or when the translated port is
already claimed. An upsert of an existing session keeps its packet and byte
counters.

### Errors and locking

`retval` is 0 on success. Every rejection uses `VNET_API_ERROR_INVALID_VALUE`
(-7): a count out of range, an invalid field, entries out of order, or a session
delta batch that stopped early. When a field of a session delta is invalid the
whole message is rejected with `applied` 0 before any operation runs.

`arca_fw_sync_sessions` holds all 64 shard locks while it applies a batch. The
block tables are validated without a lock and swapped under the writer side of
the block-table lock. `arca_fw_set_lease` is a single atomic store.
`arca_fw_stats` and the dumps take one shard lock, or one QoS class lock, at a
time.

## How the daemon uses it

Rule configuration never uses the Binary API. The daemon writes zones,
policies, NAT, QoS and flow settings to `/run/arca-firewall/vpp.conf` and
applies the file through the VPP CLI: `vppctl arca-fw load <file>` for the first
apply and `vppctl arca-fw update <file>` afterwards.

| Operation | Binary API message | VPP CLI used instead or as fallback |
| --- | --- | --- |
| Session count, limit and drop totals | `arca_fw_stats` | `arca-fw show rules` |
| Transit session list | `arca_fw_sessions_dump` | `arca-fw show sessions` |
| QoS class counters | `arca_fw_qos_dump` | `arca-fw show qos` |
| HA lease | `arca_fw_set_lease` | `arca-fw lease <seconds\|off>` |
| IPS source blocks | `arca_fw_replace_blocks` | `arca-fw clear blocks`, then `arca-fw block <prefix>` per entry |
| IPS flow blocks | `arca_fw_replace_flows` | `arca-fw clear flow-blocks`, then `arca-fw block-flow ...` per entry |
| HA incremental session sync | `arca_fw_sync_sessions` | `arca-fw sync sessions <file>` |
| HA full session snapshot | none | `arca-fw export sessions`, `arca-fw import sessions <file>` |
| Rule and zone counters, events, data-path counters, inspection policy | none | `arca-fw show rules`, `drain events`, `show datapath`, `inspection` |

Reads use one shared connection. When a read fails the daemon reconnects once
and retries once; if that also fails, the call falls back to the CLI command in
the table. Timeouts are 5 seconds for statistics, 15 seconds for the session
dump and 3 seconds for QoS.

Each write message has its own connection and a 1-second timeout. A write falls
back to the CLI only when the request was never sent: the socket is missing, the
connection fails, or the plugin does not offer the message. Details:

- Flow blocks fall back only when a connected plugin lacks the message. If the
  socket is missing or the connection fails, the update fails.
- The CLI fallback for source blocks and flow blocks clears the table and adds
  entries one by one, so it is not atomic.
- Session deltas go out in batches of 128. Only the first batch can fall back to
  the CLI; a later batch that cannot be sent is an error.

After a request is sent and no valid reply arrives, the daemon reports that the
outcome is unknown. It does not retry and does not replay the request through
the CLI, because repeating a lease would extend it and repeating a delta could
revive expired sessions. When a session delta fails, the active HA node sends a
full snapshot on the next sync.

The daemon remembers the socket file it connected to. When VPP restarts and
creates a new socket file, the next call reconnects and checks the messages
again.

## Compatibility

The API version is fixed when the plugin is built. The plugin and the daemon
ship in the same package and must come from the same build.

The daemon does not compare version strings. On connect it looks up each message
by name and CRC, so any change to a message definition makes that message
unavailable to a daemon built against another definition:

- If one of the six read messages is missing or differs, the daemon stops using
  the Binary API for reads and uses the CLI until VPP replaces the socket.
- A missing or different write message is handled per message with the CLI
  fallback described above.

External clients must regenerate their bindings from the `arca_fw.api` of the
plugin they talk to. Bindings generated from another version fail the same
name-and-CRC lookup.

## Building and regenerating bindings

Building needs the VPP 26.10 development packages (`vpp-dev`,
`libvppinfra-dev`) on Debian 12 or 13.

```sh
make vpp-plugin
```

This runs CMake on `vpp-plugin/` with `build/vpp-plugin` as the build directory.
`vpp-plugin/CMakeLists.txt` passes `arca_fw.api` to `add_vpp_plugin`, which
generates the C headers and `arca_fw.api.json` and compiles `arca_fw.c` and
`arca_fw_api_handlers.c` into `arca_fw_plugin.so`.

`make vpp-plugin` runs `scripts/build-plugin.sh`, and CI
(`.github/workflows/validation.yml`) and the package build run the same script.
It fails when the build produced no `arca_fw.api.json` or when the plugin
contains no generated Binary API.

`scripts/build-vpp-probe.sh` generates Go bindings from
`build/vpp-plugin/arca_fw.api.json` in a temporary module and builds
`build/vpp-probe`, a small standalone client that prints statistics, sessions
and QoS counters.

The repository has no make target that regenerates the checked-in bindings.
After changing `arca_fw.api`, run GoVPP's generator on the new JSON and commit
the result together with the plugin change:

```sh
go run go.fd.io/govpp/cmd/binapi-generator --gen= --input build/vpp-plugin \
  --no-source-path-info --no-version-info -o internal/binapi arca_fw
```

## Verification

- **CI package job.** For Debian 12 and 13, CI builds the plugin and the
  package, installs the package in a container, checks that the installed
  plugin is identical to the built one and runs `scripts/vpp-api-smoke.sh`. The
  script starts VPP with that plugin, imports 0, 1, 64, 65 and 1000 sessions and
  checks each time that statistics, the session dump and the QoS dump from the
  socket equal the CLI output. No packets are forwarded.
- **Release gate.** The lab entries `routed` and `bridged` run on Debian 12 and
  13 VMs through `scripts/vpp-api-traffic.sh` with two VPP workers. They run
  `TestVPPAPITraffic` and `TestVPPSocketLive`: single IPv4 and IPv6 UDP packets
  cross a private VPP instance while the tests read statistics, sessions and
  QoS counters from the socket and compare them with the CLI. The traffic test
  also sets leases and source blocks through the socket, with the CLI fallback
  disabled, and checks that each packet is delivered or dropped as expected.
- **Optional write tests.** `VPP_TEST_WRITES=1` adds dedicated tests for the
  lease, both block tables, session deltas and NAT rules, and
  `VPP_TEST_RESTART=1` keeps one client connected across a VPP restart.
  `scripts/release-lab.sh` sets neither, so the release gate does not run them.

## Limitations

- The dedicated live tests for `arca_fw_sync_sessions` and
  `arca_fw_replace_flows` are optional and not part of the release gate.
- There is no message for rule, NAT, zone or QoS configuration, and none for
  per-rule counters, events or the full session snapshot. These use the VPP
  CLI.
- The session dump is not a point-in-time snapshot and has no filter; a client
  always receives every session. It puts IPv4 addresses in the last four bytes
  while the write typedefs use the first four.
- A lost reply leaves the outcome of a write unknown; the API has no request
  identifier that would make a retry safe.
- Every rejection is `VNET_API_ERROR_INVALID_VALUE`; the reply does not say
  which field or entry was rejected.
- Access control is limited to the file permissions of the VPP API socket.
