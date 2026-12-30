# Junos SRX-style CLI (v0.13)

English | [日本語](cli.ja.md)

v0.13 adds a hierarchical configuration workflow modeled on Junos SRX. The
existing short-form commands remain available as compatibility aliases.

## Interactive mode

`arcafwctl` starts in operational mode (`arca-fw>`). Enter configuration mode
with `configure` (`arca-fw#`). The configuration hierarchy can be navigated
with:

```
arca-fw# edit security zones
arca-fw# [edit security zones] edit security-zone trust
arca-fw# [edit security zones security-zone trust] set interface eth1
arca-fw# [edit security zones security-zone trust] up
arca-fw# [edit security zones] top
arca-fw# [edit] exit
```

- `edit <path>` enters a hierarchy path (relative paths are appended to the
  current context; absolute paths are accepted).
- `up` removes the last path element; `top` returns to the top of
  configuration mode.
- Inside a context, `set`/`delete`/`activate`/`deactivate`/`insert`/`rename`
  are relative to that context. For example, in
  `edit security policies from-zone trust to-zone untrust policy allow-web`,
  `set match protocol tcp` is equivalent to the full top-level command.
- Tab completes commands, keywords and configured values (zones, interfaces,
  address books, applications, application sets and policies). `?` lists the
  candidates and descriptions for the current position.
- Up/Down recall history; Left/Right, Home/End, Backspace/Delete and
  Ctrl-A/E/K/U/W edit the current line.

## Configuration hierarchy

```
set security zones security-zone <name> [interface <iface>]
delete security zones security-zone <name> [interface <iface>]

set security address-book <name> address <ip-or-cidr>
delete security address-book <name> [address <ip-or-cidr>]

set applications application <name> [term <term>] protocol <proto> [destination-port <port>]
delete applications application <name>
set applications application-set <name> application <application-name>
delete applications application-set <name> [application <application-name>]

set security policies from-zone <src> to-zone <dst> policy <name> match <criteria>
set security policies from-zone <src> to-zone <dst> policy <name> then <permit|deny>
delete security policies from-zone <src> to-zone <dst> policy <name> [match [field...] | then]
activate|deactivate security policies from-zone <src> to-zone <dst> policy <name>
insert security policies from-zone <src> to-zone <dst> policy <name> before|after [policy] <other>
rename security policies from-zone <src> to-zone <dst> policy <old> to [policy] <new>

set security nat <snat|dnat|static> <name> ...
set security ipsec profile <name> ...
set security flow session-limit <n>
set security flow timeout <tcp-established|tcp-unreplied|udp|icmp> <seconds>
```

`match` accepts `protocol`, `destination-port`, `application`,
`application-set`, `source-address`, `source-address-book`,
`destination-address` and `destination-address-book`. `match` and `then` are
edited independently: setting one does not replace the other. Deleting a
specific `match` field clears only that field; deleting `match` clears all
match criteria; deleting `then` clears the action.

Policies are evaluated in configuration order within each from-zone/to-zone
pair. `insert` moves a policy relative to another policy in the same pair.
Deactivated policies remain in the configuration with status `inactive` and
are skipped during policy matching and data-plane rendering.

## Display, compare and load

```
arca-fw# show configuration | display set
arca-fw# show | compare
arca-fw# run show security policies
```

- `show configuration | display set` renders the candidate (configuration mode)
  or active configuration (operational mode) as `set`/`deactivate` lines.
- `show | compare` shows the diff between candidate and committed configuration.
- In configuration mode, `show security policies` displays the candidate table
  (including `STATUS`), while `run show security policies` displays the active
  operational table.

`load` reads a local file from the CLI host and sends its set-format lines to
the daemon:

- `load set <file>` replaces the candidate with the file contents.
- `load override <file>` replaces the candidate with the file contents.
- `load merge <file>` applies the file contents on top of the current
  candidate (existing policies keep their order; new policies are appended).

Loading is syntax-checked as each line is applied; use `commit check` before
`commit`. The output of `show configuration | display set` can be loaded back
into an empty candidate with `load set` and preserves policy order, activation
state and decisions.

## Commit, rollback and locks

The candidate configuration, shared CLI/NETCONF lock, `commit check`, `commit`,
`commit confirmed <minutes>`, `rollback`, automatic rollback on disconnect and
daemon restart behave as in previous releases. `load` and edit commands require
the shared configuration lock when another session holds it. `exit` in
configuration mode releases the lock.

## Legacy shorthand

The short-form commands documented in earlier releases (`set zone`,
`set interface ... zone ...`, `set address-book`, `set application`,
`set application-set`, `set policy ... match ... then ...`, `set nat`,
`set ipsec`, `set suricata`, `set management`, `set flow`, and their `delete`
forms) remain supported and produce the same configuration model as the SRX
hierarchy.

## Differences from Junos SRX

- Address-book entries are flat address/CIDR values (no named address entry
  level).
- Policy order is stored as a single ordered list; first-match is applied
  within each zone pair.
- `load set` and `load override` both replace the candidate; `load merge`
  merges set lines into the current candidate. Files are read on the CLI host.
- `edit`, `up`, `top`, Tab completion, `?` and line editing are implemented in
  the `arcafwctl` client; the daemon receives complete configuration commands.
- Inactive policies are still syntax/validation checked at commit time; they
  are skipped when matching flows and when rendering VPP/nftables rules.
