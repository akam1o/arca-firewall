# Active/standby HA

English | [日本語](ha.ja.md)

Two arca-firewall nodes form an active/standby pair. A witness grants the
leader lease, and the active node synchronizes its configuration and its
sessions, in full and incrementally, to the standby. The pair also supports
redundant witnesses with majority quorum, a virtual MAC, path monitoring,
maintenance mode and a rolling-upgrade procedure. The
[feature matrix](feature-matrix.md) gives the status and the evidence for each
part.

## Components

- **Two firewall nodes** with identical VPP data interfaces and
  `/etc/arca-firewall/vpp-ifaces.conf`. Each node runs `arca-firewalld` with
  `ARCA_HA_ENABLED=1`.
- **Witness services** (`arcafw-witness`) reachable by both nodes. Each witness
  grants one renewable lease at a time. Several independent witnesses are
  configured as a comma-separated `ARCA_HA_WITNESS` list (recommend an odd
  number, for example 3). A node becomes active only while it holds a
  majority quorum (`floor(N/2)+1`) of witness leases; losing one witness keeps
  forwarding when quorum remains, while losing quorum demotes the node
  fail-closed. A single witness URL remains supported (quorum 1).
- **Management-plane rule** permitting HA sync TCP port 9443 on the `mgmt` zone:

  ```
  set security policies from-zone mgmt to-zone local policy allow-ha-sync match protocol tcp destination-port 9443
  set security policies from-zone mgmt to-zone local policy allow-ha-sync then permit
  ```

  This rule is needed on both nodes because `to-zone local` traffic is filtered
  by the Linux nftables management plane.

## Lease and fencing

- On startup an HA node sets the VPP plugin lease to expired and brings its VPP
  data interfaces down (standby, fail-closed).
- A node becomes active only after a quorum of witnesses grants it a lease.
  Promotion brings the VPP interfaces up/addresses back, then sets a short
  plugin lease (`ARCA_HA_PLUGIN_LEASE_SECONDS`, default 3s). The daemon
  refreshes the plugin lease while it remains active.
- The active node renews leases on all witnesses before expiry; if a witness
  restarted or lost its lease it tries to re-acquire that witness. If fewer
  than quorum renew/acquire succeed, the node stops forwarding first (plugin
  lease 0, data interfaces down), then releases reachable leases and demotes.
  Because a new active node also needs a majority of the same witnesses, two
  partitions cannot both forward (split-brain is prevented by quorum overlap).
- If the daemon stops/freezes, the plugin lease expires and the VPP prerouting
  nodes drop transit traffic. A demoted node also brings its VPP data
  interfaces down. Partial leases from a failed quorum acquisition are released
  so they do not block the peer.
- `ARCA_HA_PREFERRED=active` makes a node try to take the lease first at
  startup; `standby` waits for `ARCA_HA_STANDBY_TIMEOUT_MS` (default 3s) before
  trying. There is no preemption: a recovered preferred node stays standby
  while the peer holds the lease.

## Maintenance mode and rolling upgrades

While the maintenance file exists (default
`/var/lib/arca-firewall/ha-maintenance`, configurable with
`ARCA_HA_MAINTENANCE_FILE`), a node does not acquire witness leases. If it is
currently active it stops forwarding, releases its leases and demotes, and
`show system status` reports `HA maintenance: enabled`. The file persists
across daemon restarts and package upgrades; remove it to return the node to
standby and allow promotion. `ARCA_HA_MAINTENANCE=1` can also force maintenance
mode from the environment.

Rolling upgrade procedure (one node at a time, preserving quorum):

1. Confirm all witnesses are healthy and `show system status` shows the active
   node with `held >= quorum`.
2. On the standby node, create the maintenance file
   (`sudo touch /var/lib/arca-firewall/ha-maintenance`), upgrade/restart the
   package and verify the daemon is healthy, then remove the maintenance file.
   The active node continues forwarding and keeps quorum.
3. Planned switchover: on the active node create the maintenance file. The
   node drains (stops forwarding, releases leases, interfaces down); the
   upgraded standby acquires quorum and becomes active. Record the interruption
   from `HA last interruption` / traffic probes.
4. Upgrade and restart the old active node (it remains in maintenance while
   upgrading), verify health, then remove its maintenance file so it returns as
   standby.
5. Verify `show system status` on the new active (`role=active`, quorum held)
   and standby, and confirm sessions/config are synchronized.

With three witnesses, one witness can be down during the procedure while both
firewall nodes still reach the remaining two. Do not lose more than
`N - quorum` witnesses during an upgrade.

An upgrade from 0.50.0 or earlier needs the token and the TLS settings, or
`ARCA_HA_INSECURE_PLAINTEXT=1`, on both nodes and on every witness before the
first package is installed. See
[Upgrading from 0.50.0 or earlier](operations.md#upgrading-from-0500-or-earlier).

## Configuration and session synchronization

- The active node sends a JSON payload (`/ha/sync`, authenticated with the
  shared token, see [Authentication and TLS](#authentication-and-tls)) to the
  peer on each heartbeat (default 1s). Configuration is sent only when it changes
  (or on a full sync). Sessions are synchronized incrementally:
  - Initial sync, periodic full sync (`ARCA_HA_FULL_SYNC_SECONDS`, default 30s)
    and recovery after a peer sync failure send a full session snapshot
    (`full: true`, `vppctl arca-fw import sessions`).
  - Subsequent heartbeats send only a delta (`sessions_delta`): `SYNC` lines
    for new or structurally changed sessions and `DEL` lines for removed
    sessions. Deletes precede upserts so that NAT ports can be reused. Changes limited to the
    remaining timeout are not treated as deltas because the standby decrements
    timeout locally.
  - Empty heartbeats are still sent to keep the standby aware that the active
    node is alive.
- The standby applies synchronized configuration through the same
  validation/apply/persist path as commit, and applies session snapshots or
  deltas to its VPP plugin.
- The VPP plugin exports/imports/syncs IPv4 and IPv6 sessions including NAT
  translation endpoints, remaining timeout, reply state and VRF IDs
  (`vppctl arca-fw export sessions`, `import sessions <file>`,
  `sync sessions <file>`). Old snapshots without VRF IDs remain accepted.
- A session that was established through the active node remains usable after
  failover to the standby node.

### Configuration sequence

Every configuration the active node sends carries a sequence number
(`config_seq`). The standby records the sequence and a hash of the
configuration it applied, and answers `409 Conflict` to a sync whose sequence
is lower than the recorded one, or equal to it with a different configuration.
A rejected sync applies neither its configuration nor its sessions, so a
captured older sync cannot be replayed to roll the standby back. Repeating the
applied configuration under the same sequence, as every full sync does, is
accepted.

- Both nodes store the sequence and hash in
  `/var/lib/arca-firewall/ha-sync.json` (next to `state.json`), so the rule
  holds across daemon restarts. `/ha/status` reports the value as `config_seq`.
- The active node issues the next sequence whenever its committed configuration
  differs from the recorded one. After a failover the new active node continues
  from the sequence it applied as standby.
- When the active node is behind the standby (it took over without the peer's
  latest commits, or its `ha-sync.json` was lost), the `409` reply reports the
  sequence the standby holds. The active node logs
  `peer holds configuration sequence N`, moves above that sequence and sends
  its configuration again on the next heartbeat. The lease holder's
  configuration wins: commits that only the previous active node had are
  replaced on that node.
- A sync without a sequence, sent by a peer that predates sequencing, is
  accepted only while the node has no recorded sequence. The rolling-upgrade
  order above (standby first, then switchover) keeps sync working. If the older
  node becomes active again after the upgraded node has issued a sequence, the
  upgraded node rejects its syncs until the older node is upgraded or
  `ha-sync.json` is removed on the upgraded node.
- To reset the sequence deliberately, stop the daemon, remove `ha-sync.json`
  and start the daemon. A corrupt `ha-sync.json` stops HA from starting with an
  error that names the file.
- Session snapshots and deltas carry no sequence. They are protected by the
  token and by TLS.

### Incremental apply (Experimental)

The standby validates the complete delta format before sending batches of up to 128 records through the Binary API message `arca_fw_sync_sessions`. It falls back to `vppctl arca-fw sync sessions` only if connection or compatibility checks fail before the first send. Full snapshot export and import still use CLI.

Operations apply in order. Earlier changes remain in place on conflict. The client verifies the applied count and reports only confirmed operations when a reply is lost. Failure triggers a full sync on the next heartbeat without replaying the delta. Each batch locks all shards; impact under load is unmeasured. The [live traffic checks](vpp-binary-api.md) cover standby-side VPP application. HA pair failover requires separate validation.

## Virtual MAC

Configure the same virtual MAC per data interface on both nodes in
`vpp-ifaces.conf` (or set `ARCA_HA_VIRTUAL_MAC` as a fallback for all managed
interfaces):

```
ens19 host-ens19 mac 02:00:00:00:00:19 virtual-mac 02:00:00:00:aa:19 10.10.1.1/24
ens20 host-ens20 mac 02:00:00:00:00:20 virtual-mac 02:00:00:00:aa:20 10.10.2.1/24
```

Promotion sets the virtual MAC on the VPP interface and brings it up; the
standby keeps its interfaces down. Upstream switches learn the shared MAC from
the active node's frames; gratuitous ARP/neighbor refresh may still be useful
for faster convergence. VRRP is not implemented.

## Path monitoring

Set upstream probe targets to monitor path health on the active node:

```
ARCA_HA_PATH_TARGETS=192.0.2.1,198.51.100.1
ARCA_HA_PATH_INTERVAL_MS=1000
ARCA_HA_PATH_FAILURES=3
```

- Each interval the active node probes targets with ICMP `ping`; at least one
  reachable target is considered healthy.
- After `ARCA_HA_PATH_FAILURES` consecutive failures the active node releases
  its witness lease and demotes (interfaces down, plugin lease expired), so the
  standby can take over.
- A standby node does not acquire the lease while its own path monitor is
  unhealthy.
- `show system status` reports path monitor state and the measured duration of
  the last leadership interruption (`HA last interruption`).

## Configuration

HA settings are node-local and read from environment variables, normally from
`/etc/arca-firewall/ha.env` (loaded by `arca-firewalld.service`). See
`/usr/share/doc/arca-firewall/ha.env.example`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ARCA_HA_ENABLED` | `0` | `1` enables HA mode |
| `ARCA_HA_NODE_ID` | `fw` | Unique node name (`fw-a`, `fw-b`, ...) |
| `ARCA_HA_PREFERRED` | `active` | `active` or `standby` startup preference |
| `ARCA_HA_LISTEN` | `:9443` | Peer sync listener address. Set the node's address on the HA link, e.g. `192.0.2.1:9443` |
| `ARCA_HA_PEER` | empty | Peer base URL, e.g. `https://192.0.2.2:9443` |
| `ARCA_HA_WITNESS` | empty | Comma-separated witness base URLs, e.g. `https://192.0.2.100:9500,https://192.0.2.101:9500,https://192.0.2.102:9500` (single URL remains valid) |
| `ARCA_HA_TOKEN` | empty | Shared bearer token for sync and witness. Required: HA does not start while it is empty or an example value |
| `ARCA_HA_TLS_CERT` | empty | PEM certificate for the peer sync listener (HTTPS) |
| `ARCA_HA_TLS_KEY` | empty | PEM private key for `ARCA_HA_TLS_CERT` |
| `ARCA_HA_TLS_CA` | empty | PEM CA bundle or pinned server certificates that verify `https://` peer and witness URLs (system roots when empty) |
| `ARCA_HA_INSECURE_PLAINTEXT` | `0` | `1` allows a listener or URL without TLS beyond loopback. Insecure; lab use only |
| `ARCA_HA_IFACES_CONF` | `/etc/arca-firewall/vpp-ifaces.conf` | Interfaces controlled on promote/demote |
| `ARCA_HA_HEARTBEAT_MS` | `1000` | Peer sync interval |
| `ARCA_HA_STANDBY_TIMEOUT_MS` | `3000` | Time without peer sync before trying to acquire |
| `ARCA_HA_LEASE_TTL_SECONDS` | `5` | Witness lease TTL |
| `ARCA_HA_PLUGIN_LEASE_SECONDS` | `3` | VPP plugin forwarding lease |
| `ARCA_HA_FULL_SYNC_SECONDS` | `30` | Interval for full session snapshot resync |
| `ARCA_HA_PATH_TARGETS` | empty | Comma-separated ping targets for path monitoring |
| `ARCA_HA_PATH_INTERVAL_MS` | `1000` | Path probe interval |
| `ARCA_HA_PATH_FAILURES` | `3` | Consecutive path failures before demotion |
| `ARCA_HA_VIRTUAL_MAC` | empty | Fallback virtual MAC when not set per interface |
| `ARCA_HA_MAINTENANCE_FILE` | `/var/lib/arca-firewall/ha-maintenance` | Existence prevents promotion and drains an active node |
| `ARCA_HA_MAINTENANCE` | `0` | `1` forces maintenance mode from the environment |

In HA mode `arca-firewall-vpp-ifaces.service` creates the configured VPP host
interfaces in the down state without addresses; promotion/demotion is owned by
the HA manager.

## Authentication and TLS

### Token

Peer sync (`/ha/sync`, `/ha/status`) and every witness lease call require
`Authorization: Bearer <token>`; anything else is answered with `401`. Tokens
are compared in constant time. Use one secret for the pair: `ARCA_HA_TOKEN` on
both nodes and `ARCA_WITNESS_TOKEN` on every witness.

```sh
openssl rand -hex 32
sudo chmod 600 /etc/arca-firewall/ha.env
```

With `ARCA_HA_ENABLED=1` the daemon refuses to start while the token is empty
or still the example value `replace-with-a-shared-secret`. It logs
`start HA: ...` naming the setting and exits; the node stays fenced (plugin
lease expired, data interfaces down). The same applies to the TLS checks below.

### TLS

- `ARCA_HA_TLS_CERT` and `ARCA_HA_TLS_KEY` make the peer sync listener serve
  HTTPS only (TLS 1.2 or later).
- `ARCA_HA_TLS_CA` verifies the certificates behind the `https://` peer and
  witness URLs. It holds either the CA certificate that issued them or the
  server certificates themselves (pinning). Without it the system roots are
  used.
- A server certificate must list the address or name used in the URL as a
  subject alternative name.
- Client certificates are not used; the token authenticates the caller.
- Certificates are read when the daemon or witness starts. Restart it after
  replacing them.

HA does not start when traffic would leave the host unencrypted: a listener
that is not on a loopback address without a certificate, or an `http://` peer
or witness URL to a non-loopback host. The default listener `:9443` is not a
loopback address, so a two-node pair needs the TLS files. HTTP on loopback
addresses, for example through a local tunnel, needs no TLS.

`ARCA_HA_INSECURE_PLAINTEXT=1` lifts this check. The daemon then logs a
`WARNING` line for every unencrypted endpoint at startup, and the token and the
complete configuration, including any secrets in it, cross the network in
cleartext. Use it only in a lab, on a link where every host is trusted, or
while both nodes are being moved from a release that only speaks HTTP.

Changing between HTTP and HTTPS is a coordinated change: a node's listener and
the peer's `ARCA_HA_PEER` switch together, and a witness and the URLs that
point at it switch together. Sync is interrupted until both nodes use the same
transport, and a node that cannot reach a quorum of witnesses stops forwarding.
Plan it as a maintenance window.

One private CA for the pair and its witnesses:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -days 825 -subj "/CN=arca-ha-ca" -keyout ha-ca.key -out ha-ca.pem
# Repeat for each node and witness with its own address.
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=fw-a" -keyout ha-key.pem -out fw-a.csr
printf 'subjectAltName=IP:192.0.2.1\n' > fw-a.ext
openssl x509 -req -in fw-a.csr -CA ha-ca.pem -CAkey ha-ca.key -CAcreateserial \
  -days 825 -extfile fw-a.ext -out ha-cert.pem
```

Install `ha-cert.pem`, `ha-key.pem` (mode 600) and `ha-ca.pem` under
`/etc/arca-firewall/` on each host and keep `ha-ca.key` offline. `ha.env` on
`fw-a`:

```
ARCA_HA_ENABLED=1
ARCA_HA_NODE_ID=fw-a
ARCA_HA_PREFERRED=active
ARCA_HA_TOKEN=<output of openssl rand -hex 32>
ARCA_HA_LISTEN=192.0.2.1:9443
ARCA_HA_PEER=https://192.0.2.2:9443
ARCA_HA_WITNESS=https://192.0.2.100:9500,https://192.0.2.101:9500,https://192.0.2.102:9500
ARCA_HA_TLS_CERT=/etc/arca-firewall/ha-cert.pem
ARCA_HA_TLS_KEY=/etc/arca-firewall/ha-key.pem
ARCA_HA_TLS_CA=/etc/arca-firewall/ha-ca.pem
```

## Witness service

Run one or more `arcafw-witness` instances on third hosts or management
networks reachable by both firewall nodes. For quorum redundancy deploy an odd
number (for example three) of independent witness instances and list all their
base URLs in `ARCA_HA_WITNESS` on both nodes. The package installs
`/usr/bin/arcafw-witness` and an optional `arcafw-witness.service` unit.
Configure each witness in `/etc/arca-firewall/witness.env` (see
`/usr/share/doc/arca-firewall/witness.env.example`): the shared token, the
address the nodes reach and the TLS files.

```sh
sudo cp /usr/share/doc/arca-firewall/witness.env.example /etc/arca-firewall/witness.env
sudoedit /etc/arca-firewall/witness.env
sudo systemctl enable --now arcafw-witness
```

| Flag | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `--listen` | `ARCA_WITNESS_LISTEN` | `127.0.0.1:9500` | Listen address. Set the address the nodes reach |
| `--token` | `ARCA_WITNESS_TOKEN` | none | Shared bearer token (same value as `ARCA_HA_TOKEN`). Required |
| `--ttl` | none | `5s` | Lease TTL for a request that does not ask for one. Requests are capped at six times this value |
| `--tls-cert`, `--tls-key` | `ARCA_WITNESS_TLS_CERT`, `ARCA_WITNESS_TLS_KEY` | empty | PEM certificate and key; the witness then serves HTTPS only |
| `--insecure-plaintext` | `ARCA_WITNESS_INSECURE_PLAINTEXT=1` | off | Allows a non-loopback listen address without TLS. Insecure; lab use only |

The witness refuses to start, with exit status 2 and without a systemd restart,
when the token is missing or still the example value, or when the listen
address is not a loopback address and neither TLS nor `--insecure-plaintext` is
configured. The packaged unit therefore stays down until `witness.env` provides
a token, and listens only on `127.0.0.1:9500` until `ARCA_WITNESS_LISTEN` is
set. With `--insecure-plaintext` it logs a `WARNING` line at startup.

The witness exposes:

- `POST /lease/acquire` (`{"node":"fw-a","ttl_seconds":5}`)
- `POST /lease/renew`
- `POST /lease/release`
- `GET /lease/status` (`POST` is also accepted)
- `GET /healthz` (no token required)

Lease calls require `Authorization: Bearer <token>`; acquire, renew and release
take a JSON body of at most 4 KiB. `ttl_seconds` of `0` or absent selects
`--ttl`. A larger request is granted, up to six times `--ttl` (30 s with the
default); the reply's `expires_unix_ms` carries the granted expiry and the node
follows it. A negative value or one above 86400 is answered with `400`. Keep
`ARCA_HA_LEASE_TTL_SECONDS` at or below the cap.

## Operations

- `arcafwctl show system status` shows HA role, lease expiry or last peer sync,
  witness/quorum counts (`HA witnesses: N quorum=Q held=H`) and maintenance
  state.
- Prometheus metrics include `arca_firewall_ha_active` (1 active, 0 standby)
  when HA is enabled.
- Apply configuration changes on the active node. The standby receives them on
  the next heartbeat and persists them in `/var/lib/arca-firewall/state.json`
  and `/etc/arca-firewall/config.json`.
- A daemon crash restarts through systemd (`Restart=on-failure`); if the node
  recovers before its witness lease expires it may reclaim leadership without a
  failover. Use `systemctl stop arca-firewalld` to test a planned failover.
- When HA settings are refused (token, TLS, unreadable certificate or
  `ha-sync.json`), `journalctl -u arca-firewalld` shows `start HA: ...` and the
  daemon exits with the node fenced; systemd retries the start. Correct
  `ha.env` and restart the daemon.

## Verification

The gate entry `ha` (two VPP instances in one virtual machine) passed in the
gate of release 1.0.0 (commit `d8abdc3`), with the published packages: the
first round trip through the other node came 4,972.908 ms after the manager
was killed on Debian 12 and 4,973.196 ms on Debian 13
([state of the evidence](feature-matrix.md#state-of-the-evidence)). The lab runs in the subsections below
were made at the release named in each and have not been repeated since
(`NOT_RUN`).
The token, TLS and configuration-sequence checks are covered by Go unit tests
(L1) only.

### Two-node lab run

Run at v0.7 on Debian 13 amd64 with VPP 26.10 using two firewall VMs, a trust
and an untrust host, and a separate witness VM:

- Two-node startup with preferred active/standby roles; only the active node had
  data interfaces up and forwarded IPv4 HTTPS, UDP SNAT and ICMPv6.
- Active-to-standby session synchronization: sessions observed on the standby
  had matching original/translated endpoints and expiry.
- Configuration commit on the active node was synchronized and persisted on the
  standby node.
- Planned failover (`systemctl stop arca-firewalld` on active): standby became
  active within the lease/timeout window (~5s), forwarding recovered, and an
  existing TCP session established through the old active node remained usable
  after failover.
- Abrupt daemon kill (`kill -9`): systemd restarted the daemon and the node
  re-acquired leadership.
- Witness outage: both nodes demoted and transit traffic was blocked
  (fail-closed). Restarting the witness allowed a node to acquire the lease and
  restore forwarding.
- VPP restart on the active node: `arca-firewall-vpp-ifaces` recreated the host
  interfaces, the daemon re-applied policy, the node re-acquired the lease and
  HTTPS recovered.

### Quorum and maintenance tests

Go tests in `internal/ha` cover:

- 3-witness quorum acquisition and renewal; losing one witness keeps the active
  node forwarding with quorum 2/3, and losing a second witness demotes it
  fail-closed.
- A simulated partition where the old active loses quorum on two witnesses and
  a standby cannot take over until those leases expire; the test verifies the
  two nodes are never active simultaneously.
- Maintenance mode draining an active node (plugin lease 0, interfaces down,
  leases released), blocking promotion while the file exists, and resuming
  promotion after removal.
- Environment parsing for comma-separated witness URLs and maintenance settings.

The rolling-upgrade procedure above should be run on the lab HA pair to record
interruption (`HA last interruption` and traffic probes) for each node upgrade;
the automated state-machine tests do not replace that lab measurement.

### Automatic takeover (Experimental)

Run at v0.49.2.

**Third-VM witness and shared endpoints (L3/L4)**: `132d536` plus working changes, VPP `26.10.0-58~g939f95e2d`, plugin `d0ac4079`. One Manager and VPP each on Debian 12.15 and 13.8 (zero workers, mock interface operations, preloaded policy). A third Debian 13 VM on the same Proxmox host ran one witness and both endpoints. Isolated namespaces distributed IPv4 Ethernet frames to both firewalls over SSH. VPP leases gated forwarding. Both endpoints kept the original TCP connection and UDP sockets.

| Active → standby | Manager kill request to first reverse UDP receipt | Old UDP/TCP delta | New UDP/TCP delta |
|---|---:|---:|---:|
| 13 → 12 | 4.298 s | 0 / 0 | 67 / 4 |
| 12 → 13 | 4.485 s | 0 / 0 | 67 / 4 |

One trial each. One UDP probe at 3.3 s was intentionally blocked. After takeover the test verified one reverse UDP packet and 33 round trips, plus reverse and forward TCP data without reconnecting. SNAT ports: UDP 45000, TCP 45001. Timing includes SSH and promotion checks. MAC learning, GARP, switch convergence, VM power loss and multiple-witness partitions: NOT_RUN.

Provide `socat` and noninteractive sudo on all VMs. Add `vpp-shared-pair.py` and `./ethtool` to the firewall files below. Stage `vpp-shared-pair.py`, `witness` and `./ethtool` on the third VM. Use fresh private directories for each run and remove them afterwards.

```sh
python3 scripts/vpp-shared-run.py user@active /tmp/lab-a user@standby /tmp/lab-b user@witness /tmp/lab-w
```

**Separate VMs (L3/L4)**: Debian 12.15 and 13.8 on one Proxmox host, six vCPUs and 8 GiB each. Same plugin and leases as below, one VPP and manager per VM. The standby VM hosted the witness. SSH Unix socket forwarding carried sync and election traffic. From active manager kill to SSH confirmation of the first reverse UDP delivered through the synchronized SNAT mapping: 4.796 s for 12 → 13, 4.814 s for 13 → 12 (independent trials). Old node dropped probes at 3.3 s and after promotion, session increment zero. New node increment 67: one reverse packet and 33 round trips. Each VM had local virtual endpoints. Shared L2 convergence, VM power loss and an independent third witness host: NOT_RUN.

Install `socat` and provide noninteractive lab sudo on both VMs. For each run stage `vpp-api-traffic.sh`, `vpp-pair.py`, `arca_fw_plugin.so`, `af.test`, `ha.test`, `witness` and optionally `ethtool` in fresh private directories. Example:

```sh
python3 scripts/vpp-remote-pair.py user@active /tmp/lab-a user@standby /tmp/lab-b
```

`132d536` plus working changes, VPP 26.10 plugin `d0ac4079`, two zero-worker VPP instances, two HA Manager processes and one real witness per VM. Rounding lease expiry up to seconds allowed forwarding at 3.3 s. The fix uses a 64-bit monotonic millisecond deadline. After session sync the active manager was killed. A UDP probe at 3.3 s was dropped. After election (5 s witness TTL), 33 round trips used SNAT port 45000 with zero old-session increment. Kill to first successful round trip: Debian 12 5.035 s, Debian 13 4.783 s (one each, L3/L4). Mock interface controller and preloaded policy. Separate hosts, multi-witness partitions and TCP continuity remain outside this test.

```sh
go test -c -o ha.test ./internal/ha
go build -o witness ./cmd/arcafw-witness
sudo env VPP_TEST_PAIR=1 VPP_TEST_WITNESS=./witness VPP_TEST_HA=./ha.test bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

## Known limitations

- HA is active/standby for two nodes; there is no preemption and no
  three-node firewall cluster. Redundant witnesses provide quorum for the two
  firewall nodes, not additional forwarding nodes.
- Witnesses are required for forwarding: a node needs a majority of configured
  witnesses to be active. An even number of witnesses requires all of them for
  quorum; use an odd count (for example 3) to tolerate one failure. A witness
  outage beyond `N - quorum` stops forwarding by design.
- Management-plane filtering is node-local: both nodes need the management
  permit rule for TCP/9443 (and the same management configuration).
- Virtual MAC is configured per interface in `vpp-ifaces.conf` (or via the
  fallback environment variable); upstream hosts/switches may still need
  gratuitous ARP/neighbor refresh for immediate convergence. VRRP is not
  implemented.
- `source-nat interface` translates to the address that VPP holds on the
  output interface, so both nodes need the same addresses in
  `vpp-ifaces.conf`. A session that the standby received is not closed when
  an interface address is removed. This kind of rule has not been run on an
  HA pair. See [NAT](nat.md#source-nat-to-the-interface-address).
- Incremental sync sends new/removed/structurally changed sessions; remaining
  timeouts and packet/byte counters are not updated on every heartbeat and are
  refreshed by the periodic full sync (`ARCA_HA_FULL_SYNC_SECONDS`).
- Path monitoring uses the host `ping` command and requires the daemon user to
  be able to execute it; probe failures demote the active node by design.
- During a pending `commit confirmed`, only the committed configuration is
  synchronized.
- Replay protection covers configuration only; session snapshots and deltas
  carry no sequence.
- The token and the TLS files are read at start. Rotating them requires a
  restart of the daemon or witness, and the token must change on both nodes and
  all witnesses together.
- A node compares the lease expiry granted by a witness with its own clock.
  When the clocks differ, a node can treat its lease as valid after the witness
  has granted the lease to the peer, so both nodes forward for that time. Keep
  nodes and witnesses time-synchronized.
- The token has no minimum length, and failed attempts are neither limited nor
  delayed. Use a long random value, for example from `openssl rand -hex 32`.
- The default `ARCA_HA_LISTEN` is `:9443`, which listens on every address. Set
  the node's address on the HA link.
