# Configuration history, audit logs, RBAC and gRPC

English | [日本語](history-rbac.ja.md)

This guide covers configuration revision history, audit logging with secret
redaction, role-based access control across management interfaces and the gRPC
management API, together with external authentication (RADIUS, TACACS+, OIDC),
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
  While a `commit confirmed` waits for confirmation, revision `0` is the
  configuration it applied and the committed revisions start at `1`.
- `rollback 0` discards pending candidate edits (same as `rollback` when no
  `commit confirmed` waits for confirmation).
- `rollback N` loads revision `N` into the candidate; inspect it with
  `show | compare` (against current committed) or `show | compare rollback N`
  (candidate against revision `N`) before committing.
- Restoring a JSON backup (`restore`) also records a revision.
- Revisions are persisted in the daemon state file (last 100 kept) and are
  loaded on restart. An initial revision is seeded when upgrading older state.
- `save <file>` on `arcafwctl` writes the candidate/active configuration in
  set format; `load merge terminal` imports set-format lines or the
  curly-brace format atomically.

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
- Author identity: `arcafwctl --user <name>` (default `$USER`), the NETCONF SSH
  username, and for gRPC and gNMI the authenticated API token (`token:<name>`)
  or external user.
- CLI socket peers: on Linux the daemon reads the peer credentials of each
  connection. root and the daemon's own account may name the author with
  `--user`; any other local account that can open the socket is always
  recorded and authorized under its own OS account name. A `token:<name>`
  author is rejected on the CLI socket, because token identities exist only
  after API token authentication.
- A command of a user who is bound to a logical system is recorded with
  `[logical-system <name>]` in front of the detail.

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
enforced by the CLI Unix socket server, NETCONF RPCs, the gRPC and gNMI APIs,
REST and the Web UI. The Web UI, REST, gRPC and gNMI additionally deny every
configuration change while RBAC is disabled; over gRPC only `show`, `run show`,
`help` and `exit` remain available in that state.

A login class binds a user to a [logical system](logical-systems.md):

```
set system login class ls1-admin logical-system LS1
set system login user alice class ls1-admin
```

The role of such a user applies inside the logical system, which the user
manages from the CLI only. `system login` holds the binding and nothing else:
it has no password, key or permission statement.

## Rescue configuration and secret redaction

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

## External authentication, API tokens and mTLS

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
  (default port 1812). `secret` is mandatory. Every Access-Request carries a
  Message-Authenticator attribute (RFC 3579), and a reply is accepted only when
  both its Response Authenticator and its own Message-Authenticator verify
  against the secret. Any other reply is discarded, and the attempt fails when
  no valid reply arrives within `timeout`. The RADIUS server must therefore
  send Message-Authenticator in Access-Accept and Access-Reject (the
  Blast-RADIUS mitigation, CVE-2024-3596). `Filter-Id` and `Class` attributes
  are treated as group names and mapped through `group-role`; `user-role` maps
  exact usernames.
- **TACACS+** (`system auth tacacs server ...`): ASCII login (RFC 8907) over
  TCP (default port 49). `secret` is mandatory: packet bodies are obfuscated
  with it, and a reply is rejected when it is marked unobfuscated or when its
  version, type, session ID, sequence number or lengths do not match the
  session. The username is sent in the START packet and the password in answer
  to GETPASS. TACACS+ obfuscation does not protect integrity, so use a secret
  of at least 16 characters and keep the server on a trusted management
  network. Words in the message and data of a PASS reply are treated as group names;
  they and the configured `user-role`/`group-role` entries map to RBAC roles.
- **OIDC** (`system auth oidc provider <name> ...`): bearer JWT verification
  using RS256/RS384/RS512 and the provider JWKS (explicit `jwks-url` or OpenID
  discovery). `client-id` is mandatory and must appear in the token `aud`
  claim. `exp` is mandatory; `nbf` and `iat` are accepted with up to 60 seconds
  of clock skew. `issuer` and `jwks-url` must be `https` URLs without embedded
  credentials (`http` is accepted only for loopback hosts); the discovery
  document must name the configured issuer, and keys are not fetched from a
  discovered or redirected URL that fails the same rule. Issuer, username
  claim and groups claim are verified; groups/users map to roles.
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
  (when mTLS is configured). gRPC and gNMI require `authorization: Bearer
  <token>` (API token or OIDC) or `authorization: Basic <base64>` (RADIUS/
  TACACS+) metadata on every RPC and reject everything with `Unauthenticated`
  while neither is configured. Scoped tokens require the `read` scope for GET/
  Web views; state-changing engine paths enforce the remaining scopes.
- A role resolved by an external provider (RADIUS, TACACS+, OIDC, mTLS) is
  honoured for 5 minutes after the authentication that produced it and is
  renewed by every authenticated request. An external account whose name
  starts with `token:` is denied.
- Set commands and NETCONF XML express the complete `auth` configuration as
  input. `show configuration` in every display form, NETCONF `get-config`,
  the REST and Web output and the audit log mask secrets and tokens, so a
  configuration with secrets is copied with `arcafwctl backup` and `restore`.

## gRPC API

The gRPC service is disabled by default. It listens only when `--grpc-addr`
(or `ARCA_GRPC_ADDR`) is set:

| Flag | Environment variable | Meaning |
| --- | --- | --- |
| `--grpc-addr` | `ARCA_GRPC_ADDR` | Listen address, for example `127.0.0.1:9444`. Empty (default) disables gRPC. |
| `--grpc-tls-cert` | `ARCA_GRPC_TLS_CERT` | TLS certificate (PEM). |
| `--grpc-tls-key` | `ARCA_GRPC_TLS_KEY` | TLS private key (PEM). |

With the packaged unit, set the variables in `/etc/arca-firewall/web.env` and
restart `arca-firewalld`. The certificate and key must be given together. With
them the listener serves TLS 1.2 or later and picks up replaced files on the
next connection. Without them the listener is plaintext and is accepted only
on a loopback address: the daemon refuses to start with a non-loopback (or
wildcard) `--grpc-addr` and no certificate. The [gNMI server](gnmi.md) follows
the same rules with `--gnmi-addr`.

Every request must carry `authorization: Bearer <token>` or `authorization:
Basic <base64(user:password)>` metadata. Requests without valid credentials,
and all requests while no API token or external authentication is committed,
fail with gRPC status `Unauthenticated`. The command runs as the authenticated
identity; a `user` request field or `x-arca-user` metadata is ignored.

```
set system rbac enabled true
set system auth api-token automation token <secret> role admin
commit
```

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

Response fields: `ok` (bool), `output` (string), `error` (string), `user`
(string, the authenticated identity). Command and authorization errors are
returned in `error` with `ok: false`.

The service uses standard protobuf `Struct` messages and gRPC's default
protobuf codec; server reflection is not registered.

## Limitations

- Revision history and audit logs are node-local and not synchronized by HA.
- RBAC configuration lives in the firewall configuration and is committed like
  other configuration; when enabled, ensure an admin user exists before
  committing RBAC changes.
- gRPC and gNMI do not use TLS client certificates as an identity, and gRPC
  reflection and streaming RPCs are not implemented. A plaintext loopback
  listener exposes the bearer token to local processes that can capture
  loopback traffic; use TLS when other users share the host.
- Peer credentials of the CLI socket are read on Linux only. On other
  platforms the socket file permissions are the only control over who may
  name an author.
- A candidate change is refused when it leaves a RADIUS or TACACS+ server
  without a `secret`, an OIDC provider without a `client-id`, or an OIDC
  `issuer`/`jwks-url` that is not `https` (loopback hosts excepted). Give
  `secret` in the same `set` statement as the server, and `client-id` in the
  same statement as `issuer`. A configuration saved without these values
  still loads at startup, but logins through the affected server or provider
  fail and further edits are refused until the entry is completed or deleted.
- RADIUS replies without Message-Authenticator are never accepted and there is
  no setting to relax this, so a RADIUS server that cannot send the attribute
  cannot be used. Each server is asked once per login (no retransmission).
  Access-Challenge, RADIUS over TLS, TACACS+ over TLS and the TACACS+
  PAP/CHAP authentication types are not implemented.
- Basic credentials are offered to each configured RADIUS server and then each
  TACACS+ server until one accepts them; a rejection by one server does not
  stop the remaining servers from being asked.
- OIDC uses bearer JWT validation only (no interactive browser/code flow or
  token introspection); revocation relies on short token expiry. API token
  revocation and mTLS CRL revocation are checked on every request. mTLS CA
  files are loaded at server start; CRL files are reloaded per request.
- External auth applies to REST, Web UI, gRPC and gNMI authentication. CLI Unix
  socket and NETCONF keep their existing local/SSH credential model.
- NETCONF author is the SSH username; password/key authentication remains the
  existing single credential configuration.
