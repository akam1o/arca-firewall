# Web UI mockups (v0.23.0, updated v0.40.0)

[日本語](web-ui.ja.md) · [Roadmap](../ROADMAP.md)

In v0.49.5, Dashboard → [System capabilities](capabilities.md) shows dependencies for the active configuration. Use `commit check` for the candidate.

v0.23.0 implements this Web UI: traffic investigation, candidate editing, comparison, validation and commits share the same configuration engine as the CLI and NETCONF. v0.40 adds structured configuration editors, candidate impact review and flow tracing with related events. Addresses and measurements in the mockup are illustrative.

## Running the Web UI

The Web UI is disabled by default. Enable it with `--web-addr` and provide TLS
certificate/key files and a users file:

```
arca-firewalld --web-addr 127.0.0.1:9443 \
  --web-tls-cert /etc/arca-firewall/web-tls.crt \
  --web-tls-key /etc/arca-firewall/web-tls.key \
  --web-users /etc/arca-firewall/web_users
```

- HTTPS (TLS 1.2+) is mandatory and authentication uses local users-file Basic
  auth or configured external auth (RADIUS/TACACS+ Basic, Bearer API tokens/OIDC,
  optional mTLS client certificates); `Start` refuses to listen without a
  certificate/key and at least one local user or configured external auth.
- The users file (mode 0600) has one `username:password` or
  `username:sha256:<hex>` entry per line (`#` comments allowed).
- The Debian service passes `ARCA_WEB_ADDR`, `ARCA_WEB_TLS_CERT`,
  `ARCA_WEB_TLS_KEY` and `ARCA_WEB_USERS` (see `web.env.example`).
- Sessions use an HttpOnly/Secure/SameSite cookie and a per-session CSRF token.
  Mutating requests require the CSRF token even for administrators.
- Web changes require RBAC to be enabled (`set system rbac enabled true`) and an
  appropriate role: `operator` for lock/edit/compare/commit check, `admin` for
  commit/commit confirmed/confirm. Reads are available to any authenticated
  user; RBAC-disabled sessions can inspect but all Web changes are denied.
- Candidate edits use the shared CLI/NETCONF configuration lock (`web-<session>`
  owner) and `load merge` semantics; Compare/Commit Check/Commit return and
  verify the server-side candidate hash, rejecting stale application after the
  candidate changes. Secrets are redacted in candidate/committed/diff output.
- Pending confirmed commits are shown on every page with the server deadline,
  countdown and confirm action; rollback/confirmation behavior uses the existing
  daemon pending-commit timer and persisted state.

## Trace traffic from the dashboard

![Dashboard, session details and candidate comparison with commit controls](web-ui.svg)

1. **Dashboard** shows device identity, HA role, session utilization, traffic and threat counts. Select a top source to open **Monitor → Sessions** filtered by that IP.
2. Filter by zone, source, destination, protocol, port or policy. Search and paginate on the server. Select a row to inspect original and translated endpoints, policy, NAT rule and traffic volume in a side panel.
3. Open **View Policy** or **View NAT Rule** to inspect the running configuration. Restore filters and selection on return. Indicate when a session has ended.
4. **Security → Zone Matrix** links to policies for each zone pair. Cells count enabled permit rules; individual flow decisions are separate. **Network** shows interfaces and **System** shows device information and HA synchronization.

## Change the candidate

Acquire the shared lock in **Configuration** and apply SRX-style `set` / `delete` commands to the candidate. Saving edits leaves forwarding unchanged. Use the same candidate and configuration engine as the CLI and NETCONF.

| Action | Expected result |
| --- | --- |
| Compare | Diff the candidate against the committed configuration. Redact secrets on the server. |
| Commit Check | Validate the candidate and report the affected path and reason on failure. Preserve the running configuration and any pending deadline. |
| Commit Confirmed ▼ | Review the changes and timeout in minutes before temporary application. Show the deadline, countdown and confirmation action on every page. |
| Commit | Normally apply the reviewed candidate. When confirmation is pending, explicitly label the action as confirming the temporarily applied change and confirm that change. |

```text
Pending confirmation  04:32 left  ·  Automatic rollback at 14:35 UTC    [Compare] [Commit]
```

## Structured editors and impact review (v0.40)

The **Configuration** page provides structured editors in addition to raw
`set`/`delete` commands; every editor applies generated CLI-equivalent commands
to the shared candidate (requiring the shared lock, RBAC `operator`/`admin`,
CSRF token and optional `expected_hash` optimistic check):

- **Policy order**: select a policy and move it `up` or `down` within its
  from-zone/to-zone pair. The server generates
  `insert security policies ... policy <name> before|after policy <neighbor>`
  using the candidate policy order; moving past the first/last policy is
  rejected.
- **Addresses**: add/delete entries in an address book
  (`set/delete security address-book <name> address <cidr>`) or global named
  addresses (`set/delete security address-book global address <name>
  address <cidr>` or `dns-name <fqdn>` using a `dns:` prefix in the form).
- **NAT**: save/delete `snat`, `dnat`, `static`, `twice` or `hairpin` rules via
  `set/delete security nat ...`; updating an existing rule replaces it
  (delete + set) so removed fields do not persist. Existing candidate rules
  are listed for reference.
- **Diff and impact**: Compare shows the redacted candidate diff; the
  Configuration page and `GET /api/configuration` include `impact` from the
  v0.38 policy impact analysis (`config.AnalyzePolicyImpact`) covering policy
  changes, representative test-flow decision changes, affected active sessions
  and management-access warnings. Commit/Commit Confirmed still require the
  reviewed candidate hash; stale hashes are rejected with HTTP 409/400.
- Structured editor JSON endpoints: `POST /api/configuration/policy-move`,
  `POST /api/configuration/address`, `POST /api/configuration/nat` accept the
  same fields as the HTML forms (JSON or form encoded) and return the updated
  snapshot.

## Traffic trace and related events (v0.40)

- **Trace** (`/trace` and `POST /api/trace`) accepts from-zone, to-zone,
  protocol, source/destination addresses and optional source/destination ports.
- It shows the committed and candidate policy/NAT decision side by side
  (`action`, winning rule, reason, NAT rule/kind and translated endpoints),
  matching active/recently ended sessions, and related events: session
  start/close events, Suricata alerts matching the flow, and recent audit
  entries referencing the matched rule/NAT or endpoints.
- Session detail includes a **Trace this flow** link pre-populated from the
  selected session; the trace page links matching sessions back to the session
  view.

## Permissions and acceptance tests

- Require authenticated HTTPS on the management network. Deny Web changes when [RBAC](history-rbac.md) is disabled. `read-only` can inspect, `operator` can also edit, compare and validate, and `admin` can also apply and confirm. Authorize Commit Check as `validate` without granting apply rights.
- Enforce permissions and CSRF protection on the server independently of visible controls. Reject direct writes by viewers, edits under another session's lock and attempts to apply a candidate changed since comparison. Audit the actor, time and outcome.
- Temporarily apply a change that disconnects management for five minutes. Verify that the daemon rolls back on time even after browser disconnect. Restore the countdown from the server deadline on reconnect. Verify that changes confirmed in time survive restart.
