# Management consistency

English | [日本語](management-consistency.ja.md)

## Resolving conflicts

CLI, Web UI, NETCONF and gRPC share the candidate. NETCONF holds the engine mutex across partial read, merge and storage. REST full and partial updates and gNMI Set write directly to committed configuration. A shared lock, uncommitted edits or pending confirmation blocks even identical direct writes with HTTP 409 or gNMI `Aborted`. RBAC denial returns HTTP 403 or `PermissionDenied`.

1. Check `GET /api/v1/system` for the lock and pending confirmation. Review `show | compare` in the owning session. Disconnecting releases a CLI lock but preserves candidate changes, except after `configure exclusive`, which discards them. A `configure private` session does not take the lock and its edits are not candidate changes for the other interfaces: a REST or gNMI write succeeds while it is open, and its commit merges with that write or is refused on a conflict. A private commit is refused while the lock is held or the shared candidate has uncommitted changes.
2. For ordinary edits, `commit` applies changes and `rollback 0` discards them. Avoid automatically discarding another operator's work.
3. After `commit confirmed`, an authorized operator can confirm with `commit`, cancel with plain `rollback`, or let the timer roll back. Reads and `commit check` remain available, and the candidate can be edited; the edits are not in operation until the next `commit`, which also confirms, and a repeated `commit confirmed` applies them and starts the time again. The timer and plain `rollback` discard the uncommitted edits. Backup restore, REST writes and gNMI `Set` are refused during that interval.
4. Release the lock, fetch the current configuration and review the diff before retrying automation. Configuration checks include the CLI's inline IPS evaluator and PKI requirements.

```text
configure
set security zones security-zone lab
show | compare
commit check
commit confirmed 2
commit
exit
```

## Evidence

[CI for a7dedc6](https://github.com/akam1o/arca-firewall/actions/runs/52863223421): Debian 12/13 amd64, four vCPUs and 8 GiB each, VPP 26.10.0-58~g939f95e2d, two workers, AF_PACKET V2. The lab verified each DEB against its CI checksum and ran the extracted daemon and plugin in isolated namespaces.

| Level | Expected and observed results |
|---|---|
| L1/L2 | Local `go test -race ./...` passed. All 16 concurrent edits survived. Ten conflicting operations preserved deadline, candidate, committed state, apply count and revision. A missing evaluator blocked application. |
| L3 | On both systems, wrote via the CLI Unix socket, Web UI HTTPS API, NETCONF/SSH, REST, gRPC and gNMI. All six agreed on hostname, zones and policy order. Read-only denial, CLI/Web/NETCONF lock conflicts, pending conflicts and confirmation passed. |
| L3 IaC | Terraform 1.13.5 with the bundled provider: two applies with empty follow-up plans (revision 10→10). Two ansible-core 2.19.5 module runs: 11→11, `changed=true` then `false`. |
| L4 | One IPv4 UDP datagram to port 41000 per step. One delivery after each IaC tool, under lock, after cancellation, restore and daemon restart. Pending and REST deny each produced zero deliveries and one first-rule hit. No fallback hits. Per OS: 8 sent, 6 received, 2 denied. Restore and restart preserved the configuration hash, address-book reference and rule order. |

The first generic counter assertion failed because explicit denies did not increment `show errors`. The rerun checked `arca-fw show rules` deltas and independent reception. Established permitted sessions can bypass rule lookup.

## Reproduction

```sh
go test -race ./internal/daemon -run '^TestManagement'
bash scripts/management-iac.sh
go test -c -o mgmt.test ./internal/daemon
sudo env VPP_TEST_MANAGEMENT=1 VPP_TEST_WORKERS=2 VPP_TEST_DAEMON="$PWD/mgmt.test" \
  ARCA_TEST_IAC=1 ARCA_PROVIDER_DIR="$PWD/provider" \
  ARCA_ANSIBLE_MODULE="$PWD/integrations/ansible/plugins/modules/arca_firewall_config.py" \
  bash scripts/vpp-api-traffic.sh "$PLUGIN_SO" "$DAEMON"
```

Use a dedicated Linux VM for the last command. Set `PLUGIN_SO` and `DAEMON` to the extracted plugin and `arca-firewalld`. Install VPP, nftables, iproute2, ethtool, OpenSSL, Terraform, Python 3 and ansible-core. Build the provider with `go -C integrations/terraform-provider-arca-firewall build -o "$PWD/provider/terraform-provider-arca" .`. Omitting `ARCA_TEST_IAC` skips the IaC phase.

`NOT_RUN`: browser interaction, external authentication, IaC during HA takeover, exhaustive schema round trips and physical NICs. The lab used local identities to exercise authorization. IaC remains Experimental.
