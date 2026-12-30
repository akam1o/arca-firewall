# Configuration history, audit logs, RBAC and gRPC (v0.19)

English | [日本語](history-rbac.ja.md)

v0.19 adds configuration revision history, audit logging with secret
redaction, role-based access control across management interfaces and a gRPC
management API.

## Configuration history

```
commit comment <text>
show system commit
rollback 0
rollback 1
show | compare rollback 1
save /tmp/fw.set
load merge terminal
```

- Every successful `commit` (including a confirmed commit when it is
  committed) records a revision with timestamp, author, comment and committed
  configuration. `commit comment <text>` attaches a comment; plain `commit`
  uses `commit`.
- `show system commit` lists revisions newest first: revision `0` is the
  current committed configuration, `1` is the previous revision, and so on.
- `rollback 0` discards pending candidate edits (same as `rollback`).
- `rollback N` loads revision `N` into the candidate; inspect it with
  `show | compare` (against current committed) or `show | compare rollback N`
  (candidate against revision `N`) before committing.
- Restoring a JSON backup (`restore`) also records a revision.
- Revisions are persisted in the daemon state file (last 100 kept) and are
  loaded on restart. An initial revision is seeded when upgrading older state.
- `save <file>` on `arcafwctl` writes the candidate/active configuration in
  set format; `load merge terminal` imports set-format lines atomically.

## Audit logs

```
show system audit [limit N]
```

- Mutating CLI commands (`set`, `delete`, `activate`, `deactivate`, `insert`,
  `rename`, `configure`, `commit`, `rollback`), `load`/`restore`, NETCONF RPCs
  and gRPC commands are recorded with timestamp, author, action, outcome and
  detail. Authorization denials are recorded as errors.
- Secret values such as `pre-shared-key`, `psk`, `password`, `token` and
  `secret` are replaced with `********` in audit details before storage and
  display.
- The last 1000 entries are kept in the daemon state file.
- Author identity: `arcafwctl --user <name>` (default `$USER`), NETCONF SSH
  username, and gRPC `user` field or `x-arca-user` metadata.

## Role-based access control

```
set system rbac enabled true
set system rbac default-role read-only
set system rbac user alice role admin
set system rbac user bob role operator
set system rbac user carol role read-only
delete system rbac user bob
delete system rbac
```

Roles:

- `read-only`: `show`, `run show`, `help`, `backup`, `exit`, `quit`, `save`
- `operator`: read-only plus `configure`, `set`, `delete`, `activate`,
  `deactivate`, `insert`, `rename`, `load`, `rollback`, `validate`
- `admin`: all actions, including `commit` and `restore`

When RBAC is disabled (default) all users are allowed. When enabled, users not
listed in `users` receive `default-role` (default `read-only`). RBAC is
enforced by the CLI Unix socket server, NETCONF RPCs, the gRPC API and the Web UI (which additionally denies all Web changes while RBAC is disabled).

## gRPC API

`arca-firewalld --grpc-addr 127.0.0.1:9444` (default; empty disables) exposes
the gRPC service:

- Service: `arca.firewall.v1.Firewall`
- Method: `Execute`
- Request/response: `google.protobuf.Struct`

Request fields:

- `line` (string): CLI-equivalent command (e.g. `show system status`,
  `commit comment api`, `load merge`, `restore`)
- `mode` (string): `operational` or `configure`
- `context` (list of strings): configuration hierarchy context for scoped
  `show`
- `content` (string): content for `load ...` or `restore`
- `user` (string): author/RBAC identity; falls back to `x-arca-user` metadata
  and then `grpc`

Response fields: `ok` (bool), `output` (string), `error` (string), `user`
(string). Command errors are returned in `error` with `ok: false`.

The service uses standard protobuf `Struct` messages and gRPC's default
protobuf codec; server reflection is not registered.

## Limitations

- Revision history and audit logs are node-local and not synchronized by HA.
- RBAC configuration lives in the firewall configuration and is committed like
  other configuration; when enabled, ensure an admin user exists before
  committing RBAC changes.
- gRPC uses plaintext HTTP/2 and trusts the caller-supplied user identity;
  bind it to loopback (default) or a protected management network/proxy. TLS,
  authentication tokens, reflection and streaming RPCs are not implemented.
- NETCONF author is the SSH username; password/key authentication remains the
  existing single credential configuration.
