#!/usr/bin/python
# -*- coding: utf-8 -*-

DOCUMENTATION = r'''
---
module: arca_firewall_info
short_description: Query arca-firewall REST API status and configuration
description:
  - Read-only module for status, configuration, sessions, policies, NAT rules,
    zone matrix, network interfaces, system info or audit entries.
options:
  endpoint:
    description: REST API base URL.
    type: str
    default: https://127.0.0.1:9445
  username:
    description: REST API basic auth username.
    type: str
    required: true
  password:
    description: REST API basic auth password.
    type: str
    required: true
    no_log: true
  section:
    description: Data to retrieve.
    type: str
    choices: [status, config, sessions, policies, nat, zones, network, system, audit]
    default: status
  include_secrets:
    description:
      - Include full config secrets (requires RBAC admin).
      - The secrets are part of the task result, so the module refuses this
        option unless the task sets C(no_log=true).
    type: bool
    default: false
  validate_certs:
    description: Verify the REST API TLS certificate.
    type: bool
    default: true
  ca_path:
    description: Optional CA bundle path.
    type: path
  timeout:
    description: HTTP timeout in seconds.
    type: int
    default: 30
'''

EXAMPLES = r'''
- name: Read firewall status
  akam1o.arca_firewall.arca_firewall_info:
    endpoint: https://127.0.0.1:9445
    username: ansible
    password: "{{ vault_arca_password }}"
  register: fw

- name: Read running configuration (admin)
  akam1o.arca_firewall.arca_firewall_info:
    endpoint: https://127.0.0.1:9445
    username: ansible
    password: "{{ vault_arca_password }}"
    section: config
    include_secrets: true
  no_log: true
  register: fw_config
'''

RETURN = r'''
data:
  description: Decoded REST API response.
  type: dict
'''

import json

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.urls import open_url


def main():
    module = AnsibleModule(
        argument_spec=dict(
            endpoint=dict(type="str", default="https://127.0.0.1:9445"),
            username=dict(type="str", required=True),
            password=dict(type="str", required=True, no_log=True),
            section=dict(type="str", choices=["status", "config", "sessions", "policies", "nat", "zones", "network", "system", "audit"], default="status"),
            include_secrets=dict(type="bool", default=False),
            validate_certs=dict(type="bool", default=True),
            ca_path=dict(type="path"),
            timeout=dict(type="int", default=30),
        ),
        supports_check_mode=True,
    )
    section = module.params["section"]
    if section == "config" and module.params["include_secrets"] and not module.no_log:
        module.fail_json(msg="include_secrets puts passwords and keys in the task result; set no_log: true on this task")
    if section == "status":
        path = "/api/v1/status"
    elif section == "config":
        path = "/api/v1/config"
        if module.params["include_secrets"]:
            path += "?include_secrets=true"
    elif section == "nat":
        path = "/api/v1/nat"
    else:
        path = "/api/v1/" + section
    url = module.params["endpoint"].rstrip("/") + path
    try:
        resp = open_url(
            url,
            method="GET",
            headers={"Accept": "application/json"},
            url_username=module.params["username"],
            url_password=module.params["password"],
            force_basic_auth=True,
            validate_certs=module.params["validate_certs"],
            ca_path=module.params["ca_path"] or None,
            timeout=module.params["timeout"],
        )
        data = json.loads(resp.read().decode("utf-8") or "{}")
    except Exception as exc:
        module.fail_json(msg="REST API GET %s failed: %s" % (path, exc))
        raise
    module.exit_json(changed=False, data=data)


if __name__ == "__main__":
    main()
