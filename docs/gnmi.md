# gNMI management API (v0.39)

English | [日本語](gnmi.ja.md)

Since v0.49.4, Set returns `Aborted` for [configuration conflicts](management-consistency.md) and `PermissionDenied` for RBAC denial. Read the current configuration again before retrying.

The gNMI server reads and updates the arca-firewall configuration over gRPC
using OpenConfig-style paths. It is disabled by default: it listens only when
`--gnmi-addr` (or `ARCA_GNMI_ADDR`) is set. Every RPC must be authenticated
through the same API token and external authentication service as the gRPC
API, and `Set` additionally requires RBAC to be enabled.

## Supported RPCs

- `Capabilities`: advertises the embedded `arca-firewall` YANG model (revision
  `2026-12-31`) and `JSON`, `JSON_IETF` and `PROTO` encodings.
- `Get`: returns JSON_IETF values for requested paths.
- `Set`: atomically applies `delete`, `replace` and `update` operations using
  the same validation/apply/rollback path as CLI commits. Identical
  reapplication is an idempotent no-op.
- `Subscribe`: supports `ONCE` and `POLL` snapshot subscriptions (sends the
  current values followed by a sync response); streaming updates are not
  implemented.

## Paths

| Path | Get | Set/Delete |
| --- | --- | --- |
| `/config` | Full configuration JSON | Replace full configuration (JSON) |
| `/zones` | Zone list | - |
| `/zones/<name>` | `{name, exists}` | Add/ensure zone; delete removes it |
| `/interfaces` | Interface to zone map | - |
| `/interfaces/<name>` | `{name, zone, exists}` | Set zone (JSON string or `{"zone":"..."}`); delete removes mapping |
| `/policies` | Policy list | - |
| `/policies/<from>/<to>/<name>` | `{policy, exists}` | Upsert/delete one policy (JSON policy body) |

Paths may use legacy `element` fields or `elem` with a `name`/`id` key, for
example `/zones/name=trust`. Invalid paths or values return gRPC
`InvalidArgument`; validation/apply failures return `FailedPrecondition`.
Partial zone/policy changes preserve unrelated configuration and policy order.

## Enabling the listener

| Flag | Environment variable | Meaning |
| --- | --- | --- |
| `--gnmi-addr` | `ARCA_GNMI_ADDR` | Listen address, for example `127.0.0.1:9339`. Empty (default) disables gNMI. |
| `--gnmi-tls-cert` | `ARCA_GNMI_TLS_CERT` | TLS certificate (PEM). |
| `--gnmi-tls-key` | `ARCA_GNMI_TLS_KEY` | TLS private key (PEM). |

With the packaged unit, set the variables in `/etc/arca-firewall/web.env` and
restart `arca-firewalld`. The certificate and key must be given together. With
them the listener serves TLS 1.2 or later and picks up replaced files on the
next connection. Without them the listener is plaintext and is accepted only
on a loopback address: the daemon refuses to start with a non-loopback (or
wildcard) `--gnmi-addr` and no certificate.

## Authentication

Every RPC, including `Capabilities`, must carry `authorization` metadata:

- `authorization: Bearer <token>` with an API token (`set system auth
  api-token <name> token <secret> role <role>`) or an OIDC token, or
- `authorization: Basic <base64(user:password)>` verified by the configured
  RADIUS or TACACS+ servers.

Requests without valid credentials fail with `Unauthenticated`. While neither
an API token nor external authentication is committed, every request fails
with `Unauthenticated`; the listener does not fall back to anonymous access.
The caller's identity is always the authenticated one (`token:<name>` or the
external user name). `x-arca-user` metadata is ignored.

`Get` and `Subscribe` need the `show` action (read-only role, `read` scope).
`Set` needs the `commit` action (admin role, `commit` scope) and is refused
with `PermissionDenied` while `system rbac enabled` is false, as for REST
configuration changes. A plaintext loopback listener exposes the bearer token
to every local process that can capture loopback traffic; use TLS when other
users share the host.

## Verification (v0.39)

- Tests start a real gNMI gRPC server and verify Capabilities, Get, Set
  update/replace/delete for zones/policies/interfaces, idempotent reapply,
  full `/config` get, ONCE Subscribe + sync, and `InvalidArgument` for
  unsupported paths.
- Daemon tests verify `GNMIApply` idempotency, validation failure safety and
  revision/apply behavior.
- Tests over a real loopback listener verify that RPCs without credentials,
  with a wrong, revoked or unconfigured token are rejected with
  `Unauthenticated` before reaching the engine, that `x-arca-user` does not
  change the identity, that read-only and operator tokens cannot `Set`, that
  an admin token can, that `Set` is refused while RBAC is disabled, and that a
  non-loopback address without a certificate does not start.

## Limitations

- gNMI streaming subscriptions are not implemented (ONCE/POLL snapshots only).
- Path coverage is limited to `/config`, `/zones`, `/interfaces` and
  `/policies`; other configuration sections use CLI/NETCONF/REST.
- `Get /config` returns the committed configuration with secret fields redacted
  (PSKs, private keys, passwords, tokens), so access must still be restricted
  like NETCONF.
- TLS client certificates are not used as an identity; mTLS client
  authentication applies to the REST API only.
