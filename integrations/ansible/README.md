# Ansible modules for arca-firewall

Ansible modules using the authenticated HTTPS REST API:

- `akam1o.arca_firewall.arca_firewall_config`: idempotently apply a complete
  configuration (JSON object/string or `format: set` commands). Calls
  `PUT /api/v1/config`; identical configuration returns `changed=false`.
  Check mode calls `POST /api/v1/validate` and reports `changed`/`diff` without
  applying. Invalid configuration fails without changing the running config.
- `akam1o.arca_firewall.arca_firewall_info`: read status, configuration,
  sessions, policies, NAT rules, zone matrix, network, system or audit entries.
  `include_secrets: true` returns passwords and keys in the task result; the
  module refuses it unless the task also sets `no_log: true`.

## Install

The collection is not published on Ansible Galaxy and is not attached to
releases. Copy it from a checkout of the same version as the firewall:

```
mkdir -p ~/.ansible/collections/ansible_collections/akam1o
cp -R integrations/ansible ~/.ansible/collections/ansible_collections/akam1o/arca_firewall
```

Then use `akam1o.arca_firewall.arca_firewall_config` as in
`playbooks/example.yml`.

## Usage

The REST API must be enabled on `arca-firewalld` with TLS, users and RBAC
(`--rest-addr`, `--rest-tls-cert`, `--rest-tls-key`, `--rest-users`). Writes
require an RBAC `admin` user. Set `validate_certs: false` only for lab
self-signed certificates. See [REST API docs](../../docs/rest-api.md).

## Tests

`python3 -m py_compile plugins/modules/*.py` validates module syntax. Module
behavior (idempotency, invalid-update safety, check mode) is exercised against
the REST API server by the Go tests in `internal/restapi` and
`internal/daemon/rest_test.go`.
