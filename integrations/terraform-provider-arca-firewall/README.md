# Terraform provider for arca-firewall

This provider manages the complete firewall configuration through the
idempotent arca-firewall REST API (`PUT /api/v1/config`).

## Build and install

The provider is not published in the Terraform Registry and no provider binary
is attached to releases. Build it from a checkout of the same version as the
firewall and point Terraform at the directory that holds the binary:

```
cd integrations/terraform-provider-arca-firewall
mkdir -p "$HOME/.terraform.d/arca"
go build -o "$HOME/.terraform.d/arca/terraform-provider-arca" .
```

`~/.terraformrc` (use the absolute path of that directory):

```
provider_installation {
  dev_overrides {
    "local/arca" = "/home/you/.terraform.d/arca"
  }
  direct {}
}
```

Configurations then name the provider as `source = "local/arca"`, as in
[examples/main.tf](examples/main.tf). With a development override Terraform
uses the binary directly; `terraform init` is not needed for this provider and
`plan`/`apply` print a warning that the override is in effect.

## Provider configuration

| Argument | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `endpoint` | `ARCA_REST_ENDPOINT` | `https://127.0.0.1:9445` | REST API base URL |
| `username` | `ARCA_REST_USERNAME` | (required) | REST Basic auth user (RBAC admin) |
| `password` | `ARCA_REST_PASSWORD` | (required) | REST Basic auth password (sensitive) |
| `insecure_skip_verify` | - | `false` | Skip TLS verification (lab only) |
| `ca_cert` | - | - | Additional PEM CA certificate path |

The REST API server must be enabled on `arca-firewalld` with TLS and RBAC
enabled (`--rest-addr`, `--rest-tls-cert`, `--rest-tls-key`, `--rest-users`).
Configuration writes require an RBAC `admin` user. See [REST API docs](../../docs/rest-api.md).

## Resource: `arca_firewall_config`

- `configuration` (required): complete configuration as JSON (default) or
  SRX-style `set` commands (`format = "set"`).
- `comment` (optional): revision comment when the configuration changes.
- Computed: `hash`, `revision`, `diff` (redacted).

Create/Update calls `PUT /api/v1/config`. Reapplying an identical
configuration returns `changed: false` and produces no data-plane apply or new
revision. Invalid configurations are rejected by the server with HTTP 400 and
leave the running configuration and Terraform state unchanged. JSON
formatting/key-order differences are suppressed semantically in Terraform
plans.

`terraform destroy` only removes the resource from Terraform state; it
intentionally leaves the firewall configuration intact to avoid accidental
lockout. Use `terraform import arca_firewall_config.main <hash>` to import the
current configuration.

## Data source: `arca_firewall_config`

Reads the running configuration (`format = "json"` or `"set"`) with `hash` and
`revision`.
