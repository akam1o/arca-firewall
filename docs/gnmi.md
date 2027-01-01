# gNMI management API (v0.39)

English | [日本語](gnmi.ja.md)

Since v0.49.4, Set returns `Aborted` for [configuration conflicts](management-consistency.md) and `PermissionDenied` for RBAC denial. Read the current configuration again before retrying.

v0.39 adds a gNMI server over gRPC for reading and updating the arca-firewall
configuration using OpenConfig-style paths. It is enabled by `--gnmi-addr`
(default `127.0.0.1:9339`; pass an empty value to disable) and uses the same
shared RBAC/auth service as the gRPC API when external authentication is
configured.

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

## Authentication

When the auth service is configured, provide `authorization: Bearer <token>`
or `authorization: Basic <base64>` metadata (or `x-arca-user` for trusted
local setups). RBAC/scope checks use the same `show`/`commit` actions as the
gRPC API. Restrict the listener to loopback or a protected management network.

## Verification (v0.39)

- Tests start a real gNMI gRPC server and verify Capabilities, Get, Set
  update/replace/delete for zones/policies/interfaces, idempotent reapply,
  full `/config` get, ONCE Subscribe + sync, and `InvalidArgument` for
  unsupported paths.
- Daemon tests verify `GNMIApply` idempotency, validation failure safety and
  revision/apply behavior.

## Limitations

- gNMI streaming subscriptions are not implemented (ONCE/POLL snapshots only).
- Path coverage is limited to `/config`, `/zones`, `/interfaces` and
  `/policies`; other configuration sections use CLI/NETCONF/REST.
- `Get /config` returns the committed configuration with secret fields redacted
  (PSKs, private keys, passwords, tokens), so access must still be restricted
  like NETCONF.
