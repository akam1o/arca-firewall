#!/usr/bin/env bash
# Run from the repository root. The test owns its loopback REST endpoint and state.
set -euo pipefail
if [[ $# == 0 ]]; then
  command -v terraform >/dev/null
  python3 -c 'import ansible.module_utils.basic'
  export ARCA_PROVIDER_DIR
  ARCA_PROVIDER_DIR=$(mktemp -d)
  trap 'rm -rf "$ARCA_PROVIDER_DIR"' EXIT
  go -C integrations/terraform-provider-arca-firewall build -o "$ARCA_PROVIDER_DIR/terraform-provider-arca" .
  ARCA_TEST_IAC=1 go test -count=1 -v -run '^TestManagementIaC$' ./internal/daemon
  exit
fi
dir=$2
endpoint=$3
[[ $endpoint == https://127.0.0.1:* ]]
case "$1" in
  terraform)
    export TF_CLI_CONFIG_FILE="$dir/terraform.rc" CHECKPOINT_DISABLE=1
    cat >"$TF_CLI_CONFIG_FILE" <<EOF
provider_installation {
  dev_overrides { "local/arca" = "$ARCA_PROVIDER_DIR" }
}
EOF
    cat >"$dir/main.tf" <<EOF
terraform {
  required_providers {
    arca = { source = "local/arca" }
  }
}
provider "arca" {
  endpoint = "$endpoint"
  username = "admin"
  password = "pw"
  insecure_skip_verify = true
}
resource "arca_firewall_config" "matrix" {
  configuration = file("config.json")
}
EOF
    terraform -chdir="$dir" apply -input=false -auto-approve -no-color >/dev/null
    terraform -chdir="$dir" plan -input=false -detailed-exitcode -no-color
    ;;
  ansible)
    module=${ARCA_ANSIBLE_MODULE:-../../integrations/ansible/plugins/modules/arca_firewall_config.py}
    python3 - "$dir/config.json" "$endpoint" <<'PY' | python3 "$module"
import json, sys
with open(sys.argv[1]) as f:
    print(json.dumps({"ANSIBLE_MODULE_ARGS": dict(endpoint=sys.argv[2], username="admin",
          password="pw", validate_certs=False, configuration=json.load(f))}))
PY
    ;;
  *) exit 2 ;;
esac
