# Active/standby HA (v0.7, updated v0.30)

English | [日本語](ha.ja.md)

v0.7 adds active/standby high availability with witness-based leader leasing,
configuration synchronization and session synchronization between two
arca-firewall nodes. v0.18 adds incremental session/configuration sync,
virtual MAC support and path monitoring. v0.30 adds redundant witnesses with
majority quorum, maintenance mode and rolling-upgrade procedures.

## Components

- **Two firewall nodes** with identical VPP data interfaces and
  `/etc/arca-firewall/vpp-ifaces.conf`. Each node runs `arca-firewalld` with
  `ARCA_HA_ENABLED=1`.
- **Witness services** (`arcafw-witness`) reachable by both nodes. Each witness
  grants one renewable lease at a time. v0.30 supports multiple independent
  witnesses configured as a comma-separated `ARCA_HA_WITNESS` list (recommend
  an odd number, for example 3). A node becomes active only while it holds a
  majority quorum (`floor(N/2)+1`) of witness leases; losing one witness keeps
  forwarding when quorum remains, while losing quorum demotes the node
  fail-closed. A single witness URL remains supported (quorum 1).
- **Management-plane rule** permitting HA sync TCP port 9443 on the `mgmt` zone:

  ```
  set policy mgmt local allow-ha-sync match protocol tcp destination-port 9443 then permit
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

## Maintenance mode and rolling upgrades (v0.30)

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

## Configuration and session synchronization

- The active node sends a JSON payload (`/ha/sync`, bearer token) to the peer
  on each heartbeat (default 1s). Configuration is sent only when it changes
  (or on a full sync). Sessions are synchronized incrementally:
  - Initial sync, periodic full sync (`ARCA_HA_FULL_SYNC_SECONDS`, default 30s)
    and recovery after a peer sync failure send a full session snapshot
    (`full: true`, `vppctl arca-fw import sessions`).
  - Subsequent heartbeats send only a delta (`sessions_delta`): `SYNC` lines
    for new or structurally changed sessions and `DEL` lines for removed
    sessions (`vppctl arca-fw sync sessions`). Changes limited to the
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
| `ARCA_HA_LISTEN` | `:9443` | Peer sync listener address |
| `ARCA_HA_PEER` | empty | Peer base URL, e.g. `http://192.0.2.2:9443` |
| `ARCA_HA_WITNESS` | empty | Comma-separated witness base URLs, e.g. `http://192.0.2.100:9500,http://192.0.2.101:9500,http://192.0.2.102:9500` (single URL remains valid) |
| `ARCA_HA_TOKEN` | empty | Shared bearer token for sync and witness |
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

## Witness service

Run one or more `arcafw-witness` instances on third hosts or management
networks reachable by both firewall nodes. For quorum redundancy deploy an odd
number (for example three) of independent witness instances and list all their
base URLs in `ARCA_HA_WITNESS` on both nodes. The package installs
`/usr/bin/arcafw-witness` and an optional `arcafw-witness.service` unit.
Configure the same shared token in each witness's
`/etc/arca-firewall/witness.env` (`ARCA_WITNESS_TOKEN=...`, see
`/usr/share/doc/arca-firewall/witness.env.example`).

```sh
sudo cp /usr/share/doc/arca-firewall/witness.env.example /etc/arca-firewall/witness.env
sudoedit /etc/arca-firewall/witness.env
sudo systemctl enable --now arcafw-witness
```

The witness exposes:

- `POST /lease/acquire` (`{"node":"fw-a","ttl_seconds":5}`)
- `POST /lease/renew`
- `POST /lease/release`
- `POST /lease/status`
- `GET /healthz`

Requests require `Authorization: Bearer <ARCA_HA_TOKEN>` when a token is
configured. The witness uses plain HTTP; deploy it on an isolated management
network or behind a TLS-terminating proxy.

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

## Verification (v0.7)

Verified on Debian 13 amd64 with VPP 26.10 using two firewall VMs, a trust and
an untrust host, and a separate witness VM:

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

## Verification (v0.30 additions)

Automated HA tests cover:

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

## Release candidate HA continuity matrix (v0.41)

The v0.41 validation report publishes the HA continuity matrix covering active
daemon/VPP failures, witness loss/quorum loss, peer sync failure, path monitor
failure, maintenance/rolling upgrade, configuration sync and session failover
with the expected behavior and test/guide evidence. See
[release-candidate.md](release-candidate.md).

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
- Incremental sync sends new/removed/structurally changed sessions; remaining
  timeouts and packet/byte counters are not updated on every heartbeat and are
  refreshed by the periodic full sync (`ARCA_HA_FULL_SYNC_SECONDS`).
- Path monitoring uses the host `ping` command and requires the daemon user to
  be able to execute it; probe failures demote the active node by design.
- During a pending `commit confirmed`, only the committed configuration is
  synchronized.
