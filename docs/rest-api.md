# REST API, Terraform and Ansible (v0.24, updated v0.39)

English | [日本語](rest-api.ja.md)

v0.24 adds an authenticated HTTPS REST API for declarative configuration
management, plus Terraform provider and Ansible module integrations. Applying
an identical configuration is a no-op, and invalid updates leave the running
configuration, candidate, pending deadline and data plane untouched.

## Enabling the REST API

The REST API is disabled by default. Enable it with `--rest-addr` and provide
TLS certificate/key files and a users file (the same format as the Web UI):

```
arca-firewalld --rest-addr 127.0.0.1:9445 \
  --rest-tls-cert /etc/arca-firewall/web-tls.crt \
  --rest-tls-key /etc/arca-firewall/web-tls.key \
  --rest-users /etc/arca-firewall/web_users
```

- HTTPS (TLS 1.2+) is mandatory and authentication uses local users-file Basic
  auth or configured external auth (RADIUS/TACACS+ Basic, Bearer API tokens/OIDC,
  optional mTLS client certificates); `Start` refuses to listen without a
  certificate/key and at least one local user or configured external auth.
- The users file (mode 0600) has one `username:<bcrypt hash>` entry per line
  (`#` comments allowed). The format, the handling of legacy plaintext and
  `sha256:<hex>` entries and the start-up warnings are those of the
  [Web UI](web-ui.md) users file; warnings are logged with the prefix
  `REST API users file:`.
- Failed logins are throttled per source (one IPv4 address, or one IPv6 /64)
  and per user name: the fifth failure starts a 30-second lockout that doubles
  with each further failure up to 15 minutes. Locked-out requests get `429`
  with a `Retry-After` header and their credentials are not checked. Invalid
  API tokens count against the source; client-certificate logins are not
  throttled. The start of each lockout is logged and recorded in the audit log
  as `rest-login`. The rules are those of the [Web UI](web-ui.md), but the two
  servers count separately.
- The API is stateless: it sets no cookie and keeps no session, and credentials
  are verified on every request. Responses carry
  `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- An API token whose scopes allow neither validation nor commit can only use
  `GET`; any other method is answered with `403` before the request body is
  read.
- Request bodies are limited to 8 MiB; a larger body is answered with `413`.
- The Debian service passes `ARCA_REST_ADDR`, `ARCA_REST_TLS_CERT`,
  `ARCA_REST_TLS_KEY` and `ARCA_REST_USERS` (defaults point at the Web UI
  certificate/users; see `web.env.example`).
- Configuration writes and validation require RBAC to be enabled
  (`set system rbac enabled true`). Reads work for any authenticated user.
  Validation requires `operator` or `admin`; applying configuration requires
  `admin`.
- Secrets are redacted by default (`set` output); `GET /api/v1/config?include_secrets=true`
  returns the full JSON config and unredacted set output only for an
  RBAC-enabled `admin`.

## Endpoints

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/health` | Liveness (`{"status":"ok"}`) |
| GET | `/api/v1/status` | System/dashboard summary, config hash and revision |
| GET | `/api/v1/config` | Committed config: `hash`, `revision`, redacted `set`; add `?include_secrets=true` as admin for full `config`/`set` |
| PUT | `/api/v1/config` | Idempotently validate and apply a complete configuration |
| POST | `/api/v1/validate` | Validate a proposed configuration without changing anything |
| GET/PUT/DELETE | `/api/v1/config/zones/{name}` | Read/add/delete one zone via partial apply (v0.39) |
| GET/PUT/DELETE | `/api/v1/config/policies/{from}/{to}/{name}` | Read/upsert/delete one policy via partial apply (v0.39) |
| GET | `/api/v1/sessions` | Active/recently ended sessions (optional `source`, `protocol`, `limit` query) |
| GET | `/api/v1/policies` | Running policies with hits/diagnostics |
| GET | `/api/v1/nat` | Running NAT rules with attempts |
| GET | `/api/v1/zones` | Zone matrix (enabled permit/total rule counts) |
| GET | `/api/v1/network` | Configured interfaces and zones |
| GET | `/api/v1/system` | Device/HA/pending/lock/RBAC status |
| GET | `/api/v1/audit` | Recent audit entries (newest first) |

### Configuration request format

`PUT /api/v1/config` and `POST /api/v1/validate` accept either a wrapper or a
raw JSON config:

```json
{
  "format": "json",
  "config": {"schema_version": 1, "hostname": "fw1", "zones": ["trust"], "interfaces": {"eth1": "trust"}},
  "comment": "terraform apply",
  "dry_run": false
}
```

```json
{"format": "set", "content": "set system hostname fw1\nset zone trust\nset interface eth1 zone trust"}
```

- `format: "json"` takes a complete configuration object (also accepted as the
  raw request body without a wrapper).
- `format: "set"` applies SRX-style `set`/`delete` commands to a fresh default
  configuration (complete desired configuration).
- `comment` is recorded as the revision comment when the configuration changes.
- `dry_run: true` (or `?dry_run=true`) runs validation and returns the
  `ValidateResult` without applying.

### Idempotency and invalid updates

- The server normalizes the proposed configuration and compares it with the
  committed configuration. If identical (and no pending confirmed commit is
  active), it returns `{"changed":false,"hash":"...","revision":N,"message":"no changes"}`
  without a data-plane apply, new revision or candidate change.
- Invalid configuration is validated before any mutation: the server returns
  HTTP 400 (`configuration check failed: ...` with the configuration path and
  reason) and leaves the committed configuration, candidate, pending deadline,
  revisions and running data plane intact.
- If applying a valid configuration fails in the data plane, the previous
  configuration is restored using the same fail-safe path as `commit`; the
  committed configuration and revision are not updated.
- Since v0.49.4, a shared lock, uncommitted candidate edits or a pending confirmed
  commit block direct writes (HTTP 409), including identical reapplication.
  Resolve the [configuration conflict](management-consistency.md) before retrying.
- A valid changed update applies atomically, records a revision with the authenticated username and comment, and
  returns `{"changed":true,"hash":"...","revision":N,"message":"configuration applied","diff":"..."}`
  (diff redacted).
- Actions and failures are recorded in the audit log (`commit`/`validate`
  actions with author, time and outcome).

### Individual resources (v0.39)

`GET/PUT/DELETE /api/v1/config/zones/{name}` and
`GET/PUT/DELETE /api/v1/config/policies/{from}/{to}/{name}` mutate one object
through the same validation/apply path while preserving unrelated
configuration and policy order. PUT accepts a policy JSON body plus optional
`comment` and `expected_hash`; DELETE accepts optional `comment` and
`expected_hash` (also accepted as `If-Match` header or `?expected_hash=`
query). PUT of an already-identical object is an idempotent `changed:false`
no-op. If `expected_hash`/`If-Match` does not match the current committed
configuration hash, the request fails with HTTP 409 conflict and does not
mutate state. GET returns `{exists, hash, revision, ...}` (with the `policy`
object for policies); a missing object returns `exists:false` rather than 404.

### Status codes

- `200`: success (including `changed:false` and validation results)
- `400`: malformed JSON/config, unsupported format, or invalid configuration
- `401`: missing or invalid credentials
- `403`: RBAC disabled for writes/validation, insufficient role, or a token
  scope that does not allow the request
- `409`: stale `expected_hash`/`If-Match` or other configuration conflict
- `413`: request body larger than 8 MiB
- `429`: too many failed logins from this source or for this user; retry after
  the number of seconds in `Retry-After`
- `500`: data-plane apply/persist failure

## Examples

```sh
# Read status and redacted config
curl -u admin:secret https://127.0.0.1:9445/api/v1/status
curl -u admin:secret https://127.0.0.1:9445/api/v1/config

# Validate (does not change running configuration)
curl -u admin:secret -X POST https://127.0.0.1:9445/api/v1/validate \
  -H 'Content-Type: application/json' \
  -d '{"format":"json","config":{"hostname":"fw1","zones":["trust"],"interfaces":{"eth1":"trust"}}}'

# Idempotent apply: second identical request returns changed:false
curl -u admin:secret -X PUT https://127.0.0.1:9445/api/v1/config \
  -H 'Content-Type: application/json' \
  -d '{"format":"json","config":{"hostname":"fw1","zones":["trust"],"interfaces":{"eth1":"trust"}},"comment":"deploy"}'
```

## Terraform provider

Source: `integrations/terraform-provider-arca-firewall/` (standalone Go module).

- Resource `arca_firewall_config` with `configuration` (JSON string or
  `format = "set"` commands), `comment`, computed `hash`/`revision`/`diff`.
- Individual resources `arca_firewall_zone` (name) and `arca_firewall_policy`
  (name/from_zone/to_zone plus match/action/log/inspect fields) use the partial
  REST endpoints and preserve unrelated configuration and policy order. They
  support optional `expected_hash` for optimistic conflict rejection and expose
  computed `hash`/`revision`; deleting an individual resource deletes only that
  object.
- Create/Update calls `PUT /api/v1/config`; identical configuration is a
  no-op (`changed:false`). Invalid updates fail and do not change state or the
  server. JSON semantic equality is suppressed in plans.
- Read uses `GET /api/v1/config?include_secrets=true` to detect drift.
- `terraform destroy` only removes state (retains firewall configuration).
- Data source `arca_firewall_config` reads running configuration.

Build: `cd integrations/terraform-provider-arca-firewall && go build -o terraform-provider-arca .`
See its `README.md` and `examples/main.tf`.

## Ansible modules

Source: `integrations/ansible/` (collection `akam1o.arca_firewall`).

- `arca_firewall_config`: applies a complete JSON or set-format configuration
  through `PUT /api/v1/config`; returns `changed`, `hash`, `revision`, `diff`.
  Check mode calls `POST /api/v1/validate` and reports `changed`/`diff` without
  applying; invalid configuration fails without changing the server.
- `arca_firewall_info`: reads status, config, sessions, policies, NAT rules,
  zone matrix, network, system or audit entries.

See `integrations/ansible/README.md` and `playbooks/example.yml`.

## Verification (v0.24)

- REST API tests cover HTTPS/auth, config GET (redacted/secret admin), PUT
  JSON/raw JSON/set formats, dry-run validation, invalid JSON/config status
  codes, permission mapping and read endpoints.
- Daemon tests cover RBAC on REST reads/writes, secret redaction, invalid
  update leaving committed/candidate/pending/data plane intact, idempotent
  reapply producing no apply call or revision, valid apply recording a revision
  and diff, apply-failure restore, and RBAC-disabled denial.
- Terraform provider tests cover semantic JSON/set diff suppression, resource
  Create/Read/Update error safety, Delete no-op and data source read against a
  TLS REST test server, plus individual zone/policy CRUD, idempotent reapply
  and `expected_hash` conflict rejection.
- Ansible module Python files are syntax-checked (`py_compile`).

## Limitations

- REST API supports full-configuration declarative `PUT /api/v1/config` plus
  individual zone and policy resources (v0.39); other object types and
  candidate lock/edit/commit-confirmed workflows remain in CLI/NETCONF/Web UI/
  gRPC.
- REST API uses HTTPS with local/external Basic auth, Bearer API tokens/OIDC and
  optional mTLS; interactive OAuth login and server-side sessions are not
  implemented. Token scope/role and CRL revocation are enforced per request.
- Terraform provider requires an RBAC admin credential for reads with secrets
  and writes; `destroy` does not reset firewall configuration.
- Ansible modules require Python Ansible runtime and the REST API enabled; no
  dedicated collection tests with a live `ansible-playbook` are bundled.
