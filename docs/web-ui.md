# Web UI mockups (v0.23.0)

[日本語](web-ui.ja.md) · [Roadmap](../ROADMAP.md)

These mockups and acceptance criteria describe planned behavior. Addresses and measurements are illustrative. v0.23.0 covers both traffic investigation and editing and committing candidate configuration.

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

## Permissions and acceptance tests

- Require authenticated HTTPS on the management network. Deny Web changes when [RBAC](history-rbac.md) is disabled. `read-only` can inspect, `operator` can also edit, compare and validate, and `admin` can also apply and confirm. Authorize Commit Check as `validate` without granting apply rights.
- Enforce permissions and CSRF protection on the server independently of visible controls. Reject direct writes by viewers, edits under another session's lock and attempts to apply a candidate changed since comparison. Audit the actor, time and outcome.
- Temporarily apply a change that disconnects management for five minutes. Verify that the daemon rolls back on time even after browser disconnect. Restore the countdown from the server deadline on reconnect. Verify that changes confirmed in time survive restart.
