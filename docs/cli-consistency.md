# Junos-style CLI consistency (v0.48.4)

English | [日本語](cli-consistency.ja.md)

v0.49.6 adds [operational drift review and confirmed repair](configuration-drift.md). The existing `show system c` and `show system co` abbreviations still select commit history.

Since v0.49.4, [while confirmation is pending](management-consistency.md), use `commit` to confirm or plain `rollback` to cancel. `rollback 0` is rejected during this interval.

v0.48.4 records the shared CLI behavior with arca-router and verifies
navigation, candidate editing, configuration round trips and rollback. The
shared arca-router CLI tests were run against the local arca-router checkout
(`cmd/arca`: `TestInteractiveEditPaths`, `TestInteractiveCompletionAndHelp`,
`TestConfirmedCommitCLI`, `TestRecovery`) and passed; arca-firewall runs its
matching acceptance tests through `scripts/cli-consistency-validation.sh`.

## Shared behavior

| Area | arca-firewall | arca-router | Notes |
| --- | --- | --- | --- |
| Navigation | `edit <path>`, `up`, `top`; separate `[edit ...]` prompt line; `?` and Tab completion; unambiguous abbreviations | Same shared hierarchy navigation | arca-firewall uses shared schema plus SRX-specific hierarchies (zones, policies, NAT, IPsec, QoS, DHCP, PKI) |
| Candidate editing | Relative `set`/`delete`/`activate`/`deactivate`/`insert`/`rename` under the edit path; `load set|merge|override <file|terminal>`; `save <file>`; `show | compare`; `run show`; pipes (`match`/`except`/`count`) | Same editing/navigation model | `show configuration | display set` output can be loaded back with `load override`; rule order and active state are preserved |
| Configuration round trip | `show | display set` -> `load override` -> `commit` produces no diff; values, policy order and inactive state preserved | Same round-trip model for shared hierarchies | arca-firewall includes additional SRX/feature hierarchies in the same round trip |
| Rollback | `rollback 0` discards edits; `rollback N` loads revision N into candidate only; `rollback load N` is accepted as an alias for candidate-only load; `rollback rescue` loads rescue candidate | `rollback 0` discards edits; `rollback load N` loads revision into candidate only; `rollback N` (N > 0) applies immediately | **Product difference:** arca-firewall keeps `rollback N` candidate-only for safety; both products accept `rollback load N` as candidate-only |
| Confirmed commit | `commit confirmed [minutes]` defaults to 10 minutes when omitted; deadline/previous config persist across disconnect/restart; NETCONF confirmed-commit supported | `commit confirmed [minutes]` defaults to 10 on persistent SQLite; deadline survives disconnect/restart; etcd/NETCONF confirmed-commit unsupported | **Product difference:** arca-firewall supports NETCONF confirmed-commit and has no etcd backend |
| Completion | `commit confirmed ?` includes `10`, `1`, `5`; `rollback ?` includes `load`, `rescue`; `rollback load ?` lists revisions | Equivalent completion for shared commands | Completion uses live candidate names for zones/interfaces/policies etc. |

## Verification

`scripts/cli-consistency-validation.sh` runs:

- arca-firewall shared schema/normalization/context tests
- `arcafwctl` interactive shell tests (prompt context, `up` for named levels,
  relative `edit`, `load set terminal`, `save`, failed `commit and-quit`)
- daemon CLI consistency tests: `rollback load N` candidate-only behavior,
  `commit confirmed` default 10 minutes, and `show | display set` ->
  `load override` round trip preserving policy order/inactive state plus QoS and
  DHCP configuration
- when `../arca-router/cmd/arca` is present, the matching arca-router shared CLI
  tests (otherwise prints `SKIP` for the comparison run)

The local v0.48.4 verification ran both suites successfully.

## Known differences

- arca-firewall's `rollback N` for N > 0 is candidate-only (matching its
  long-standing v0.13.1 behavior), while arca-router's `rollback N` applies
  immediately. Use `rollback load N` for portable candidate-only rollback.
- arca-firewall supports SRX-specific security hierarchies and `rollback rescue`,
  while arca-router has routing-instance, EVPN, SQLite/etcd and upgrade/backup
  workflows not present in arca-firewall.
- Both products share the Junos-style `edit`/`up`/`top`, completion, `show |
  compare`, `load`, `save`, `commit confirmed` and candidate/commit model, but
  their underlying data-plane application and management APIs differ.
