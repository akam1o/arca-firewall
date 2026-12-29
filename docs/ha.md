# Active/standby HA (v0.7)

English | [日本語](ha.ja.md)

v0.7 adds active/standby high availability with witness-based leader leasing,
configuration synchronization and session synchronization between two
arca-firewall nodes.

## Components

- **Two firewall nodes** with identical VPP data interfaces and
  `/etc/arca-firewall/vpp-ifaces.conf`. Each node runs `arca-firewalld` with
  `ARCA_HA_ENABLED=1`.
- **Witness service** (`arcafw-witness`) reachable by both nodes. The witness
  grants one renewable lease at a time and prevents split brain when a node is
  partitioned or frozen. The witness is required: if it is unreachable, no node
  forwards traffic (fail-closed).
- **Management-plane rule** permitting HA sync TCP port 9443 on the `mgmt` zone:

  ```
  set policy mgmt local allow-ha-sync match protocol tcp destination-port 9443 then permit
  ```

  This rule is needed on both nodes because `to-zone local` traffic is filtered
  by the Linux nftables management plane.

## Lease and fencing

- On startup an HA node sets the VPP plugin lease to expired and brings its VPP
  data interfaces down (standby, fail-closed).
- A node becomes active only after the witness grants it a lease. Promotion
  brings the VPP interfaces up/addresses back, then sets a short plugin lease
  (`ARCA_HA_PLUGIN_LEASE_SECONDS`, default 3s). The daemon refreshes the plugin
  lease while it remains active.
- If the witness lease cannot be renewed or the daemon stops/freezes, the
  plugin lease expires and the VPP prerouting nodes drop transit traffic. A
  demoted node also brings its VPP data interfaces down.
- `ARCA_HA_PREFERRED=active` makes a node try to take the lease first at
  startup; `standby` waits for `ARCA_HA_STANDBY_TIMEOUT_MS` (default 3s) before
  trying. There is no preemption: a recovered preferred node stays standby
  while the peer holds the lease.

## Configuration and session synchronization

- The active node sends a JSON payload (`/ha/sync`, bearer token) to the peer
  on each heartbeat (default 1s) containing the committed configuration and the
  active session snapshot from the VPP plugin.
- The standby applies the synchronized configuration through the same
  validation/apply/persist path as commit, and replaces its session table with
  the active snapshot (`vppctl arca-fw import sessions <file>`).
- The VPP plugin exports/imports IPv4 and IPv6 sessions including NAT
  translation endpoints, remaining timeout and reply state
  (`vppctl arca-fw export sessions` / `import sessions <file>`).
- A session that was established through the active node remains usable after
  failover to the standby node.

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
| `ARCA_HA_WITNESS` | empty | Witness base URL, e.g. `http://192.0.2.100:9500` |
| `ARCA_HA_TOKEN` | empty | Shared bearer token for sync and witness |
| `ARCA_HA_IFACES_CONF` | `/etc/arca-firewall/vpp-ifaces.conf` | Interfaces controlled on promote/demote |
| `ARCA_HA_HEARTBEAT_MS` | `1000` | Peer sync interval |
| `ARCA_HA_STANDBY_TIMEOUT_MS` | `3000` | Time without peer sync before trying to acquire |
| `ARCA_HA_LEASE_TTL_SECONDS` | `5` | Witness lease TTL |
| `ARCA_HA_PLUGIN_LEASE_SECONDS` | `3` | VPP plugin forwarding lease |

In HA mode `arca-firewall-vpp-ifaces.service` creates the configured VPP host
interfaces in the down state without addresses; promotion/demotion is owned by
the HA manager.

## Witness service

Run `arcafw-witness` on a third host or management network reachable by both
firewall nodes. The package installs `/usr/bin/arcafw-witness` and an optional
`arcafw-witness.service` unit. Configure the shared token in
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

- `arcafwctl show system status` shows HA role, lease expiry or last peer sync.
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

## Known limitations

- HA is active/standby for two nodes; there is no preemption and no multi-node
  quorum.
- The witness is required for forwarding; a witness outage stops traffic on
  both nodes by design.
- Management-plane filtering is node-local: both nodes need the management
  permit rule for TCP/9443 (and the same management configuration).
- HA promotion brings VPP interfaces up with the node's own interface MAC.
  Upstream hosts/switches may need gratuitous ARP/ARP refresh (or a shared MAC
  configuration) before traffic switches over; VRRP is not implemented.
- Session synchronization runs on the heartbeat interval and transfers the
  current session table; very large session tables increase sync overhead.
- During a pending `commit confirmed`, only the committed configuration is
  synchronized.
