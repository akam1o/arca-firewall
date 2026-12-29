# arca-firewall roadmap

English | [日本語](ROADMAP.ja.md)

arca-firewall aims to provide zone-based stateful filtering on Linux. The first use case is an internal network where clients can initiate outbound HTTPS connections and receive replies, while new inbound connections are blocked.

The project is in design. Milestones through v0.6 target standalone deployments. The proposed sequence adds HA, IPsec VPN, NETCONF and Suricata integration starting with v0.7. Release dates, performance targets and v1.0 release criteria remain open.

## Milestones

| Stage | Scope | Exit criteria |
| --- | --- | --- |
| Feasibility study | Session tracking and policy updates in VPP | Reproduce the two-zone tests and record the data plane decision and limitations. |
| v0.1 | Stateful IPv4 filtering, `arcafwctl`, automatic configuration recovery | Pass the traffic and recovery tests below. |
| v0.2 | Address books, application sets, policy diagnostics | Identify the winning rule and decision reason when rules overlap. Reject undefined references before applying changes. |
| v0.3 | IPv4 SNAT, DNAT and static NAT | Show original and translated addresses and ports in one session. Preserve existing flows and log new translation failures when ports run out. |
| v0.4 | IPv6, ICMPv6 and dual stack | Pass the v0.1 traffic tests over IPv6 and verify neighbor discovery and path MTU discovery. |
| v0.5 | Session start and close logs, Prometheus, configuration backup and restore | Monitor permit, deny and session counts. Restore the configuration on a second host and pass the same traffic tests. |
| v0.6 | Stability testing for standalone deployments | Test installation, upgrades, downgrade, failure recovery and sustained load on each supported platform. Publish results, known limits and compatibility policies for CLI and configuration. |
| v0.7 | Active/standby HA and session sync | Preserve synchronized TCP connections and NAT mappings across failover and prevent split-brain forwarding. |
| v0.8 | Site-to-site IPsec VPN (IKEv2) | Preserve connections during rekeying and prevent cleartext transmission of protected traffic when the tunnel goes down. |
| v0.9 | NETCONF | Share configuration locks with the CLI and automatically roll back unconfirmed changes on timeout. |
| v0.10 | Suricata IDS/IPS integration | Verify IDS detection, IPS blocking and forwarding behavior when inspection stops. |

## Feasibility study: evaluating VPP

Place one host in `trust` and one in `untrust`. Route both directions through the firewall. Use static routes with NAT disabled to isolate policy decisions and session tracking.

1. Check whether existing VPP features distinguish replies to permitted connections from new connections in the reverse direction. Repeat with multiple workers.
2. Delete a permit rule under load. Record session invalidation, rejection of new connections and packet handling during the update. Restart the data plane and verify that forwarding stays disabled until policy is restored.
3. Record CPU, NIC, worker count, packet size and rule count. Measure throughput, new connections per second, concurrent sessions and p99 latency.

VPP is the first candidate. If its existing features fall short of the v0.1 criteria, compare a VPP plugin with Linux nftables and conntrack using the same tests. Document the decision and remaining limitations before implementation.

## v0.1 acceptance tests

`arca-firewalld` persists configuration. `arcafwctl` supports interactive and single-command use. Separate rules govern transit traffic and management access to the firewall itself.

### Traffic and sessions

- Assign interfaces to zones. Evaluate each source and destination zone pair in first-match order. Deny unmatched traffic and forwarding from unassigned interfaces.
- Permit only TCP/443 from `trust` to `untrust`. Verify at both endpoints that connections and replies pass while new reverse connections and TCP/80 are blocked.
- Test UDP and ICMP Echo with separate rules. Allow matching replies while the session is active and reject late replies after expiry.
- Commit the removal of a permit rule and verify that affected sessions expire. When the session table fills, reject and count new flows that cannot be tracked.
- Check rule hit counts with `arcafwctl show security policies`. Inspect endpoints, protocol, matching rule and expiry with `arcafwctl show security flow session`.

### Configuration changes and recovery

1. Edit the candidate in `configure`. Inspect `show | compare` and run `commit check`. Forwarding must remain unchanged.
2. Apply a change that blocks management access with `commit confirmed 5`. Without a confirming `commit` within five minutes, verify automatic restoration of the last confirmed configuration and reconnect.
3. Repeat with a CLI disconnect and with a daemon restart during the confirmation window. Verify rollback by the original deadline. If the daemon starts after expiry, recover from the confirmed configuration.
4. Confirm a change before the deadline and verify persistence across restarts. Simulate a partial apply failure and verify restoration of the previous configuration. If restoration fails, stop forwarding and log the failure.

## Acceptance tests for v0.7 through v0.10

| Feature | Scope | Exit criteria |
| --- | --- | --- |
| Active/standby HA and session sync | Replicate confirmed configuration, sessions and NAT mappings to the standby. | Stop the active node, verify that synchronized TCP connections retain their NAT mappings and measure the interruption. Disconnect the sync link and verify that both nodes never forward simultaneously. |
| Site-to-site IPsec VPN (IKEv2) | Assign route-based tunnels to zones and apply policy to decrypted traffic. | Keep permitted TCP connections alive during rekeying. Verify that protected traffic cannot leave in cleartext when the tunnel goes down. |
| NETCONF | Share the candidate configuration with the CLI and support locking, validation, `confirmed-commit` and rollback. | Verify that a NETCONF lock prevents conflicting CLI edits. Let an unconfirmed change expire and verify that both interfaces show the same restored configuration. |
| Suricata IDS/IPS integration | Correlate IDS alerts with sessions and matching rules before adding inline IPS blocking. | Log the same test traffic in both modes, allowing it in IDS mode and blocking it in IPS mode. Stop the inspection process and verify that the firewall follows the configured failure policy and raises an alert. |
