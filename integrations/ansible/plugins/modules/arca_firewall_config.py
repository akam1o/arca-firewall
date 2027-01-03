#!/usr/bin/python
# -*- coding: utf-8 -*-

DOCUMENTATION = r'''
---
module: arca_firewall_config
short_description: Idempotently apply the complete arca-firewall configuration
description:
  - Calls the arca-firewall REST API C(PUT /api/v1/config) with a complete
    configuration in JSON or SRX-style set format.
  - Reapplying an identical configuration returns C(changed=false).
  - Invalid configurations are rejected by the server without changing the
    running configuration.
options:
  endpoint:
    description: REST API base URL.
    type: str
    default: https://127.0.0.1:9445
  username:
    description: REST API basic auth username (RBAC admin).
    type: str
    required: true
  password:
    description: REST API basic auth password.
    type: str
    required: true
    no_log: true
  configuration:
    description: Complete configuration. JSON object/string when I(format=json),
      or set-command text when I(format=set).
    type: raw
  content:
    description: Set-command text (alias for configuration when format=set).
    type: str
  format:
    description: Configuration format.
    type: str
    choices: [json, set]
    default: json
  comment:
    description: Revision comment recorded when configuration changes.
    type: str
    default: ansible apply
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
- name: Apply firewall configuration from a JSON file
  akam1o.arca_firewall.arca_firewall_config:
    endpoint: https://127.0.0.1:9445
    username: ansible
    password: "{{ vault_arca_password }}"
    configuration: "{{ lookup('file', 'firewall-config.json') | from_json }}"
    comment: ansible apply

- name: Apply SRX-style set commands
  akam1o.arca_firewall.arca_firewall_config:
    endpoint: https://127.0.0.1:9445
    username: ansible
    password: "{{ vault_arca_password }}"
    format: set
    content: |
      set system host-name fw1
      set zone trust
      set interface eth1 zone trust
'''

RETURN = r'''
changed:
  description: True when the configuration differed and was applied.
  type: bool
hash:
  description: Server-side hash of the committed configuration.
  type: str
revision:
  description: Configuration revision index.
  type: int
diff:
  description: Redacted configuration diff.
  type: str
message:
  description: Server message.
  type: str
'''

import json

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.urls import open_url


def request(module, method, path, payload=None):
    url = module.params["endpoint"].rstrip("/") + path
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        resp = open_url(
            url,
            method=method,
            data=data,
            headers=headers,
            url_username=module.params["username"],
            url_password=module.params["password"],
            force_basic_auth=True,
            validate_certs=module.params["validate_certs"],
            ca_path=module.params["ca_path"] or None,
            timeout=module.params["timeout"],
        )
        body = resp.read()
        return resp.getcode(), json.loads(body.decode("utf-8") or "{}")
    except Exception as exc:
        body = ""
        code = getattr(exc, "code", None)
        if hasattr(exc, "read"):
            try:
                body = exc.read().decode("utf-8")
            except Exception:
                body = ""
        msg = str(exc)
        if body:
            try:
                parsed = json.loads(body)
                msg = parsed.get("error") or msg
            except Exception:
                msg = body
        module.fail_json(msg="REST API %s %s failed: %s" % (method, path, msg), status_code=code)
        raise


def build_payload(module):
    fmt = module.params["format"]
    cfg = module.params["configuration"]
    content = module.params["content"]
    if fmt == "set":
        text = content if content is not None else cfg
        if not isinstance(text, str) or not text.strip():
            module.fail_json(msg="format=set requires non-empty content or configuration string")
        return {"format": "set", "content": text, "comment": module.params["comment"]}
    if content is not None and cfg is None:
        cfg = content
    if cfg is None:
        module.fail_json(msg="configuration is required")
    if isinstance(cfg, str):
        try:
            cfg = json.loads(cfg)
        except Exception as exc:
            module.fail_json(msg="configuration is not valid JSON: %s" % exc)
    if not isinstance(cfg, dict):
        module.fail_json(msg="format=json requires a JSON object configuration")
    return {"format": "json", "config": cfg, "comment": module.params["comment"]}


def main():
    module = AnsibleModule(
        argument_spec=dict(
            endpoint=dict(type="str", default="https://127.0.0.1:9445"),
            username=dict(type="str", required=True),
            password=dict(type="str", required=True, no_log=True),
            configuration=dict(type="raw"),
            content=dict(type="str"),
            format=dict(type="str", choices=["json", "set"], default="json"),
            comment=dict(type="str", default="ansible apply"),
            validate_certs=dict(type="bool", default=True),
            ca_path=dict(type="path"),
            timeout=dict(type="int", default=30),
        ),
        supports_check_mode=True,
    )
    payload = build_payload(module)
    if module.check_mode:
        _, res = request(module, "POST", "/api/v1/validate", payload)
        result = dict(
            changed=bool(res.get("changed", False)),
            valid=bool(res.get("valid", False)),
            diff=res.get("diff", ""),
        )
        if not res.get("valid", False):
            module.fail_json(msg=res.get("error", "configuration validation failed"), **result)
        module.exit_json(**result)
    _, res = request(module, "PUT", "/api/v1/config", payload)
    module.exit_json(
        changed=bool(res.get("changed", False)),
        hash=res.get("hash", ""),
        revision=res.get("revision", 0),
        diff=res.get("diff", ""),
        msg=res.get("message", ""),
    )


if __name__ == "__main__":
    main()
