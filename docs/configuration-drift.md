# Configuration drift and reconciliation

English | [日本語](configuration-drift.ja.md)

The daemon renders the active configuration into three backends: the firewall plugin in VPP, the nftables table for `to-zone local` traffic and, when routing is enabled, FRR. `show system configuration-drift` checks whether each backend still holds what the daemon rendered. `request system reconcile` writes the rendered state back to the backends that differ. Both commands are specific to arca-firewall; Junos SRX has no equivalent. The support status is listed in the [feature matrix](feature-matrix.md).

## Commands

```text
show system configuration-drift
request system reconcile
request system reconcile confirm <review-digest>
show system audit [limit <n>]
```

| Command | Role when RBAC is enabled | Effect |
|---|---|---|
| `show system configuration-drift` | `read-only` | Prints the comparison. Changes nothing. |
| `request system reconcile` | `admin` | Prints the same comparison. Changes nothing. |
| `request system reconcile confirm <review-digest>` | `admin` | Re-applies the backends that differ, then compares again. |

- `<review-digest>` is the 64-character value printed on the `Review digest:` line. `confirm` must be written in full; `system` and `reconcile` may be abbreviated.
- `request system reconcile confirm` is refused when RBAC is disabled (`reconcile requires RBAC enabled`). See [history and RBAC](history-rbac.md) for roles.
- Every `request system reconcile` call, including a refused one, is written to the audit log with its result. `show system audit` lists the entries.

## What is compared

Both sides of each comparison are SHA-256 fingerprints. The output never contains configuration text, because the rendered configuration can include secrets.

| Target | Expected | Observed |
|---|---|---|
| `vpp` | Plugin configuration rendered from the active configuration. | `vppctl arca-fw show config-digest`: the fingerprint of the configuration file that the plugin loaded last. |
| `nftables` | The rendered ruleset, loaded into a private network namespace and listed with `nft -s list table inet arca_fw_local`. | The same listing on the host. `missing` when the table does not exist. |
| `frr-file` | FRR configuration rendered from the active configuration. | The file named by `routing frr config-file` (default `/etc/frr/frr.conf`). `missing` when the file does not exist. |
| `frr-running` | The same rendered FRR configuration. | Result of `/usr/lib/frr/frr-reload.py --test` against the running FRR: no pending line means in sync. |

The `frr-file` and `frr-running` rows appear only with `routing frr enabled true`.

The `vpp` target covers what the plugin loads from its configuration file: flow limits and timeouts, interface-to-zone bindings, bridge-domain membership, zone protection, screens, policies, NAT rules, policy-based routes and inline inspection settings. The following state is outside the comparison:

- VPP interfaces, addresses, L2 bridge settings in VPP itself and routes
- IPsec, WireGuard, NAT64 and NPTv6 objects created through `vppctl`
- Sessions, NAT port allocations, counters and block lists
- nftables rules outside the table `inet arca_fw_local`
- Counters in the nftables listing (the listing is stateless)

## Reviewing drift

```text
arca-fw> show system configuration-drift
vpp: drift expected=cea23dd4b87e8b00d19fb9ccaaef93e97353c7353e2070f3baf05aeb3995dff4 observed=604cee807f644af47487bf2bbab442b94212ac5119f36f995f78e9e4694dae8c
nftables: in-sync
Review digest: 17ef6b010359ffb0913b9841b40af1f96ed587cd5a0174a1ccfe407d6cd8f642
```

Each target prints one line:

| Line | Meaning |
|---|---|
| `<target>: in-sync` | Expected and observed fingerprints are equal. |
| `<target>: drift expected=<sha256> observed=<sha256\|missing>` | The backend differs from the rendered state. |
| `<target>: unknown <reason>` | The comparison could not be made. |

The `Review digest:` line appears only when at least one target has drifted and no target is `unknown`. The digest covers the active configuration and every line of the report, so it changes when either changes.

Reasons for `unknown`:

| Reason | Cause |
|---|---|
| `cannot read active plugin digest` | `vppctl arca-fw show config-digest` failed or returned no fingerprint, for example because VPP is stopped. |
| `cannot stage desired rules`, `cannot normalize nftables in private network namespace` | The daemon could not load the rendered ruleset with `unshare --net` and `nft`. |
| `cannot read managed nftables table` | `nft` failed on the host for a reason other than a missing table. |
| `cannot read managed FRR file` | The FRR configuration file exists but cannot be read. |
| `cannot compare FRR running configuration`, `unrecognized FRR diff output` | `/usr/lib/frr/frr-reload.py --test` failed or printed something other than a line diff. |
| A reason from [`show system capabilities`](capabilities.md), such as `zebra not running` | FRR is not usable, so the running configuration cannot be read. |

Before reconciling, find out why the backend changed. Typical causes are a manual `vppctl arca-fw load` or `update`, a manual `nft` or `vtysh` change, or an edited FRR configuration file. The fingerprints show that a difference exists, not what it is. To see the content, compare the backend by hand, for example `nft -s list table inet arca_fw_local` or `vtysh -c 'show running-config'`.

## Reconciling

```text
arca-fw> request system reconcile confirm 17ef6b010359ffb0913b9841b40af1f96ed587cd5a0174a1ccfe407d6cd8f642
reconciled vpp; verified in-sync
```

The daemon accepts the confirmation only when all of the following hold. Otherwise it changes nothing and returns the error shown.

| Condition | Error |
|---|---|
| RBAC is enabled and the user has the `admin` role | `reconcile requires RBAC enabled`, `permission denied: …` |
| No `commit confirmed` is waiting for confirmation | `configuration conflict: confirmed commit pending; confirm or roll back first` |
| Nobody holds the configuration lock | `configuration conflict: configuration is locked by <owner>` |
| The candidate equals the committed configuration | `configuration conflict: uncommitted candidate changes` |
| The daemon is not fail-closed | `cannot reconcile while fail-closed` |
| With HA, the node is active | `cannot reconcile on standby` |
| The committed configuration passes commit validation | The validation error, for example `missing dependencies: …` |
| No target is `unknown` | `unknown backend state; review configuration-drift` |
| The digest equals the digest of a comparison made at this moment | `stale or missing review digest; run show system configuration-drift` |

The last condition means that a digest is valid only while neither the configuration nor any backend changes after the review. When it is rejected, review the new report and use its digest.

The daemon then re-applies only the drifted targets, in the order of the report:

| Target | Action |
|---|---|
| `vpp` | Writes the rendered plugin configuration to `/run/arca-firewall/vpp.conf` and runs `vppctl arca-fw update` on it. |
| `nftables` | Replaces the table `inet arca_fw_local` with the rendered ruleset in one `nft -f` transaction. |
| `frr` (for `frr-file` and `frr-running`) | Rewrites the FRR configuration file and runs the configured `routing frr reload-command` with `--reload`. |

After the last target it compares again. The result is one of:

| Output | Meaning |
|---|---|
| `reconciled <targets>; verified in-sync` | Every target is in sync. |
| `<target> reconcile failed; applied=[…]; recheck configuration-drift` | Applying a target failed. Targets listed in `applied` have already been changed; later targets have not. |
| `verification failed after applying […]; recheck configuration-drift` | The targets were applied but the comparison still reports drift or `unknown`. |

After either error, run `show system configuration-drift` again and resolve the cause before a new attempt. Applied targets are not rolled back.

Reconciliation does not change the candidate, the committed configuration or the commit history; no revision is created. It does not re-create VPP interfaces, routes or IPsec, WireGuard, NAT64 and NPTv6 objects.

## Effect on traffic

- `vpp`: the plugin parses the new file while forwarding continues, then swaps the configuration under the VPP worker barrier, which pauses forwarding briefly. Sessions whose policy or NAT rule is missing or different in the new configuration are closed (`rule-removed`, `rule-changed`, `nat-removed`, `nat-changed`); all other sessions and their counters continue. Packets held for an inline IPS verdict are discarded. QoS class counters and token buckets, and the rate limiters of zone protection and screens, start again from their initial state.
- `nftables`: `to-zone local` rules are replaced atomically. Rule counters in the table restart from zero. Existing conntrack entries are kept.
- `frr`: `frr-reload.py` applies the difference between the running and the rendered configuration. Routing sessions are affected according to the lines that differ.

A comparison alone does not interrupt forwarding. Its probes (`vppctl`, `nft`, `frr-reload.py --test`) are each stopped after one second.

## Limitations

- Drift is detected only when one of the commands runs. There is no periodic check, alarm or metric. `show security dataplane consistency` also marks its `Configuration generation` line with `(drift)` when the plugin fingerprint differs; see [data-plane health](dataplane-health.md).
- The expected state is rendered when the command runs. The daemon re-applies policies with a scheduler every five seconds, so a report taken within that interval after a schedule boundary can show `vpp` drift that disappears without action.
- A VPP restart is handled separately: every five seconds the daemon checks that its configured VPP interfaces and the plugin configuration are present and restores them. Reconciliation is not the tool for that case, because it restores neither interfaces nor tunnels.
- The `frr-running` comparison always uses `/usr/lib/frr/frr-reload.py`, even when `routing frr reload-command` names another program. It is `unknown` on hosts where that file is absent.
- Reconciliation acts on the local node only and is refused on an HA standby node. Review each node separately.
- The release gate does not exercise these commands against a real VPP, nftables or FRR. They are covered by unit tests with simulated backends. `scripts/vpp-api-traffic.sh` can run them against a private VPP instance with `VPP_TEST_MANAGEMENT=1 VPP_TEST_DRIFT=1`, but that run is not part of the gate.
