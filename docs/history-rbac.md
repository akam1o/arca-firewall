# Configuration history, audit logs, RBAC and gRPC (v0.19, updated v0.31)

English | [日本語](history-rbac.ja.md)

v0.19 adds configuration revision history, audit logging with secret
redaction, role-based access control across management interfaces and a gRPC
management API. v0.31 adds external authentication (RADIUS, TACACS+, OIDC),
scoped API tokens, mTLS client certificates and revocation checks, all mapped
to RBAC roles.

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

- `read-only`: `show`, `run show`, `help`, `exit`, `quit`, `save`
- `operator`: read-only plus `configure`, `set`, `delete`, `activate`,
  `deactivate`, `insert`, `rename`, `load`, `rollback`, `validate`
- `admin`: all actions, including `commit`, `restore`, `backup` and
  `request system configuration rescue save`

When RBAC is disabled (default) all users are allowed. When enabled, users not
listed in `users` receive `default-role` (default `read-only`). RBAC is
enforced by the CLI Unix socket server, NETCONF RPCs, the gRPC API and the Web UI (which additionally denies all Web changes while RBAC is disabled).

## Rescue configuration and secret redaction (v0.43)

- `request system configuration rescue save` (admin, `configure` token scope)
  writes the committed configuration as a checksummed, mode-0600 rescue bundle
  to `--rescue` (default `/var/lib/arca-firewall/rescue.json`).
- `rollback rescue` (operator, requires the shared configuration lock) verifies
  the rescue checksum/validation and stages it as the candidate without
  applying; `commit` (admin) then restores the known-good management access.
  Missing/corrupt/invalid rescue files leave the candidate unchanged.
- `backup` now requires admin (`restore` scope) because the backup bundle
  contains secrets needed for restore.
- Secret redaction is verified across CLI (`show configuration`, `| display
  set/json/xml`, compare), Web UI, REST (unless admin `include_secrets`), gNMI
  Get, gRPC and NETCONF get/get-config. NETCONF `edit-config` still accepts
  secrets for configuration input.

## External authentication, API tokens and mTLS (v0.31)

External identities are configured under `system auth` and mapped to RBAC roles
(`read-only`, `operator`, `admin`). User-specific mappings take precedence over
group mappings, which fall back to `system rbac user` and `default-role`.

```
set system auth radius server 192.0.2.10 port 1812 secret <secret> timeout 3
set system auth radius group-role netops role operator
set system auth radius user-role alice role admin

set system auth tacacs server 192.0.2.11 port 49 secret <secret> timeout 3
set system auth tacacs group-role netops role operator

set system auth oidc provider corp issuer https://idp.example.com \
    client-id arca-fw client-secret <secret> jwks-url https://idp.example.com/jwks \
    username-claim preferred_username groups-claim groups
set system auth oidc provider corp group-role netops role operator

set system auth mtls ca /etc/arca-firewall/client-ca.pem crl /etc/arca-firewall/client-ca.crl
set system auth mtls group-role netops role operator

set system auth api-token ci token <secret> role operator scope read scope configure \
    expires-at 2030-01-01T00:00:00Z
set system auth api-token ci revoked
```

- **RADIUS** (`system auth radius server ...`): PAP Access-Request over UDP
  (default port 1812). `Filter-Id` and `Class` attributes are treated as group
  names and mapped through `group-role`; `user-role` maps exact usernames.
- **TACACS+** (`system auth tacacs server ...`): ASCII login over TCP (default
  port 49), including GETDATA password continuation. Returned message tokens
  and configured `user-role`/`group-role` entries map to RBAC roles.
- **OIDC** (`system auth oidc provider <name> ...`): bearer JWT verification
  using RS256/RS384/RS512 and the provider JWKS (explicit `jwks-url` or OpenID
  discovery). Issuer, audience (`client-id`), expiry/not-before, username claim
  and groups claim are verified; groups/users map to roles.
- **mTLS** (`system auth mtls ca <file> [crl <file>]`): HTTPS servers request
  client certificates with `VerifyClientCertIfGiven`; the presented certificate
  must verify against the configured CA for client-auth usage. CN (or email/
  serial) is the username and Organization/OrganizationalUnit/URI hosts are
  groups. If `crl` is configured, every request reloads the CRL and rejects
  revoked certificate serials (fail-closed if the CRL cannot be read).
- **Scoped API tokens** (`system auth api-token <name> ...`): bearer tokens
  compared in constant time. `role` sets the RBAC role; optional `scope` values
  (`read`, `configure`, `commit`, `restore`, `*`) further restrict actions
  (for example a `role admin` token with only `read,configure` cannot commit or
  restore). `expires-at` enforces RFC3339 expiry; `set ... revoked` (or
  `delete system auth api-token <name>`) rejects the token immediately.
- **API servers**: REST and Web UI accept local users-file Basic auth, external
  RADIUS/TACACS+ Basic auth, Bearer API tokens/OIDC and client certificates
  (when mTLS is configured). gRPC accepts `authorization: Bearer <token>` and
  `authorization: Basic <base64>` metadata when external auth is configured;
  without external auth it retains the legacy trusted `user`/`x-arca-user`
  behavior for compatibility. Scoped tokens require the `read` scope for GET/
  Web views; state-changing engine paths enforce the remaining scopes.
- `show configuration | display set` and NETCONF XML round-trip the `auth`
  configuration; human/API/audit output masks secrets and tokens.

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
- gRPC uses plaintext HTTP/2; bearer/Basic external auth is available when
  configured, but gRPC TLS/mTLS, reflection and streaming RPCs are not
  implemented. Bind gRPC to loopback (default) or a protected management
  network/proxy. Without external auth gRPC trusts the caller-supplied user
  identity for backward compatibility.
- OIDC uses bearer JWT validation only (no interactive browser/code flow or
  token introspection); revocation relies on short token expiry. API token
  revocation and mTLS CRL revocation are checked on every request. mTLS CA
  files are loaded at server start; CRL files are reloaded per request.
- External auth applies to REST, Web UI and gRPC API authentication. CLI Unix
  socket and NETCONF keep their existing local/SSH credential model.
- NETCONF author is the SSH username; password/key authentication remains the
  existing single credential configuration.
