# System capabilities

English | [日本語](capabilities.ja.md)

`show system capabilities` reports whether the components that configurable features depend on are present on this host: VPP plugins, FRR and the inline IPS evaluator. `commit check`, `commit` and `commit confirmed` run the same checks and reject a configuration that needs a missing component. The command is specific to arca-firewall; Junos SRX has no equivalent. The support status of the features themselves is listed in the [feature matrix](feature-matrix.md).

## Command

```text
arca-fw> show system capabilities
Feature        Status       Required  Setting                              Reason
firewall       available    true      security policies                    arca_fw_plugin.so loaded
AF_PACKET      available    false     interfaces                           af_packet_plugin.so loaded
LACP           available    false     interfaces aggregated-ether-options  lacp_plugin.so loaded
IKEv2          available    true      security ipsec                       ikev2_plugin.so loaded
WireGuard      available    false     security wireguard                   wireguard_plugin.so loaded
NAT64          unavailable  false     security nat64                       nat64_plugin.so not loaded
NPTv6          unavailable  false     security nptv6                       set npt66 binding unavailable
FRR            unavailable  false     routing frr enabled                  routing frr reload-command not executable
Inline IPS     unavailable  false     suricata verdict-command             evaluator missing or not executable
```

- The command takes no arguments and always prints these nine rows. `show system capabilities | display json` and `| display xml` return the same rows in structured form.
- In operational mode it evaluates the active configuration. While a `commit confirmed` is waiting for confirmation, that is the configuration being confirmed. In configure mode it evaluates the candidate, so a change can be checked before `commit check`.
- The `read-only` role is sufficient. The command changes neither the candidate nor any lock.
- The Web UI dashboard shows the same rows for the active configuration under "System capabilities".

| Column | Meaning |
|---|---|
| `Feature` | Dependency being checked. |
| `Status` | `available` or `unavailable` on this host. |
| `Required` | `true` when the evaluated configuration uses the feature. `firewall` is always required. |
| `Setting` | Configuration hierarchy that makes the feature required. |
| `Reason` | Result of the check. |

JSON output uses the fields `name`, `setting`, `required`, `available` and `reason`:

```json
[
  {
    "name": "firewall",
    "setting": "security policies",
    "required": true,
    "available": true,
    "reason": "arca_fw_plugin.so loaded"
  }
]
```

## Detection

Every check is a read-only probe. Commands run by the daemon (`vppctl`, `vtysh`) are stopped after one second. The FRR reload command and the IPS verdict command are looked up but never executed.

| Feature | Required when | Check |
|---|---|---|
| `firewall` | Always | `arca_fw_plugin.so` appears in `vppctl show plugins`. |
| `AF_PACKET` | An interface is attached to VPP as an AF_PACKET (`host-…`) interface | `af_packet_plugin.so` is loaded. |
| `LACP` | A bond (`interfaces … aggregated-ether-options`) is configured | `lacp_plugin.so` is loaded. |
| `IKEv2` | An IPsec profile or local key is configured under `security ipsec` | `ikev2_plugin.so` is loaded. |
| `WireGuard` | An active interface is configured under `security wireguard` | `wireguard_plugin.so` is loaded. |
| `NAT64` | `security nat64` is configured | `nat64_plugin.so` is loaded. |
| `NPTv6` | A binding is configured under `security nptv6` | `vppctl help set npt66 binding` describes the command. A loaded NAT66 plugin alone does not satisfy this check. |
| `FRR` | `routing frr enabled true` | The reload command (`routing frr reload-command`, default `/usr/lib/frr/frr-reload.py`) is found and executable, and `vtysh -c 'show daemons'` lists `zebra` plus the daemons the configuration needs: `staticd` for static routes, `bgpd` for BGP, `ospfd` for OSPF and `bfdd` when BFD is enabled globally or on a static route, BGP neighbor or OSPF interface. |
| `Inline IPS` | `suricata enabled true` with `suricata mode inline` | The file named by `suricata verdict-command` exists, is not a directory and has an execute bit. |

Reasons for the plugin rows are `<file> loaded`, `<file> not loaded` or `cannot read VPP plugin list (vppctl show plugins)`. The last one appears on every plugin row when `vppctl show plugins` fails or returns no plugin, which usually means VPP is not running.

The FRR row lists every failed condition, separated by commas: `routing frr reload-command not executable`, `vtysh -c 'show daemons' failed` or `<daemon> not running`.

## Effect on commit

A row with `Required` `true` and `Status` `unavailable` blocks `commit check`, `commit` and `commit confirmed`. The error names the setting and the reason of each such row:

```text
arca-fw# commit check
error: configuration check failed: missing dependencies: security nat64: nat64_plugin.so not loaded; routing frr enabled: routing frr reload-command not executable
```

The same validation runs for REST, gNMI and Web UI commits, for `restore` and for `request system reconcile confirm`. Nothing is applied when it fails.

| Message contains | Cause | Action |
|---|---|---|
| `security policies: cannot read VPP plugin list (vppctl show plugins)` | VPP is stopped or its CLI socket is unreachable. No commit is accepted in this state. | `systemctl status vpp`, then retry. |
| `security policies: arca_fw_plugin.so not loaded` | VPP runs without the firewall plugin. | Check the `plugins` section of the VPP startup configuration and restart VPP. |
| `security nat64: nat64_plugin.so not loaded` (likewise `ikev2_plugin.so`, `wireguard_plugin.so`, `lacp_plugin.so`, `af_packet_plugin.so`) | The VPP startup configuration does not load the plugin. | Enable the plugin, restart VPP and confirm with `vppctl show plugins`. |
| `security nptv6: set npt66 binding unavailable` | The running VPP does not provide the `set npt66 binding` command. | Remove the NPTv6 bindings or run a VPP build that provides the command. |
| `routing frr enabled: …` | FRR is not installed, a required daemon is not running or the reload command is missing. | Install FRR, enable the listed daemons in `/etc/frr/daemons`, start FRR and check `vtysh -c 'show daemons'`. |
| `suricata verdict-command: suricata inline IPS evaluator "<path>" is missing: …` | The verdict command does not exist. | Install the command or correct the path. |
| `suricata verdict-command: suricata inline IPS evaluator "<path>" is not executable` | The path is a directory or has no execute bit. | Correct the path or the file mode. |

Inline mode without any `suricata verdict-command` is rejected earlier, by configuration validation, with `suricata mode inline requires verdict-command (missing IPS evaluator)`.

Optional features that the configuration does not use never block a commit, whatever their status.

## Limitations

- `available` means that the dependency is present, not that the feature works. A loaded IKEv2 plugin does not show that a tunnel is established, a running `bgpd` does not show that a session is up, and an executable verdict command does not show that it returns verdicts.
- The check runs when the command or a commit runs. A plugin or daemon that disappears afterwards is not reported until the next check. There is no alarm or metric for capabilities.
- The table shows the summary `evaluator missing or not executable` for the inline IPS row. The specific cause appears only in the commit error.
- The FRR check reads the daemon list only. It does not validate the FRR configuration or its version.
- The release gate does not run this command against a real VPP. The checks are covered by unit tests with simulated `vppctl` and `vtysh` output.
