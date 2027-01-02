# Configuration drift (v0.49.6 candidate)

English | [日本語](configuration-drift.ja.md)

## Operation

These operational commands are specific to arca-firewall. `show` compares active intent, including a pending confirmed commit. Use `show | compare` for uncommitted candidate changes.

```text
show system configuration-drift
request system reconcile
request system reconcile confirm <64-character review digest>
show system configuration-drift
show system audit limit 20
```

1. `in-sync` means matching content, `drift` means a difference and `unknown` means comparison failed. The report identifies targets and hashes. Inspect the changes using the tools below. Stop if external edits should be kept.
2. `request system reconcile` previews the report. After review, supply its `Review digest` with `confirm`. Repair requires enabled RBAC and administrator privileges. A changed digest, unknown state, shared lock, candidate edits, pending confirmation, standby or fail-closed state blocks repair.
3. Repair reapplies changed targets sequentially and verifies all targets without creating a revision. There is no cross-backend transaction. On failure, check the audit log for completed targets and review again. Pause external writers during repair.

| Target | Comparison and scope |
|---|---|
| `vpp` | `vppctl arca-fw show config-digest` returns SHA-256 of the last successfully loaded plugin input. Compare with current rendered intent. Whitespace and comments count. External VPP interface, route and session changes are outside this check. |
| `nftables` | Normalize desired rules in a private network namespace and compare with `nft -s list table inet arca_fw_local`, excluding counter values. Requires permission to run `unshare --net`. Repair replaces the managed table. |
| `frr-file` / `frr-running` | When enabled, compare rendered FRR configuration with its file and use the packaged `/usr/lib/frr/frr-reload.py --test` to detect live differences. The observed live hash fingerprints the diff. Inspect `vtysh -c 'show running-config'`. Dedicate FRR to this manager: repair rewrites and reloads the whole managed file. |

## Evidence

Verified SHA-256 and extracted [CI packages for 40d6d60](https://github.com/akam1o/arca-firewall/actions/runs/52870229308). Debian 12/13 amd64, four vCPUs and 8 GiB each, VPP 26.10.0-58~g939f95e2d, AF_PACKET V2, two workers, FRR 8.4.4 / 10.3. Use disposable Linux VMs with FRR and frr-pythontools installed and host FRR stopped. Set `PLUGIN` and `DAEMON` to the extracted artifacts.

```sh
go test -race ./...
go test -c -o daemon.test ./internal/daemon
go test -c -o dp.test ./internal/dataplane
sudo env VPP_TEST_MANAGEMENT=1 VPP_TEST_DRIFT=1 VPP_TEST_FRR=1 VPP_TEST_WORKERS=2 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh "$PLUGIN" "$DAEMON"
for b in 0 1; do
  sudo env VPP_TEST_BRIDGE=$b VPP_TEST_WORKERS=2 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh "$PLUGIN" ./dp.test
done
```

- L1/L2: completion, RBAC, locks, candidate and pending conflicts, standby, unknown state, apply and verification failures and audit persistence passed. Fixed a race reading mock HA interfaces and reran race tests successfully.
- L3: both systems detected and repaired equal-count VPP permit→deny, nftables drop→reject and static FRR next-hop `.2`→`.3` changes (running and file tested separately). Viewer and stale reviews were rejected and audited. Generated binding CI tests and live socket comparisons of stats, sessions and QoS passed.
- L4 per OS: nine management UDP probes, six deliveries and three denials with one rule hit each. External deny blocked delivery; repair restored single delivery. Separate IPv4/IPv6 tests delivered 8 of 16 routed and 12 of 22 bridged probes, with the remaining probes blocked as expected. The initial bridge test failed because the TCP helper was missing; it passed after staging the helper.
- FRR 10.3 ran with mgmtd and the system hostname. A different hostname can leave residual drift after reload. `SKIP`: IaC. `NOT_RUN`: HA takeover, dynamic routing recovery, physical NICs and sustained load. These recovery scenarios remain Experimental.
