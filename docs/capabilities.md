# Device capabilities (v0.49.5 candidate)

English | [日本語](capabilities.ja.md)

Operational mode and Dashboard → System capabilities inspect the active configuration, including pending confirmation. Configuration mode inspects the candidate. This diagnostic is specific to arca-firewall.

```text
show system capabilities
show system capabilities | display json
show system capabilities | display xml
configure
set routing frr enabled true
show system capabilities
commit check
```

An `unavailable` row with `Required=true` blocks application. For example, for `security nat64: nat64_plugin.so not loaded`, check `vppctl show plugins`, enable the required plugin and repeat validation. Unused optional features do not block commits. An unreadable VPP list blocks application because the firewall plugin is mandatory.

- Firewall, AF_PACKET, LACP, IKEv2, WireGuard and NAT64 use the loaded plugin list. NPTv6 checks help for `set npt66 binding`.
- FRR checks the reload executable and `vtysh -c 'show daemons'` for zebra and, as configured, staticd, bgpd, ospfd and bfdd.
- Inline IPS checks for a registered evaluator or executable mode bits. Diagnostics never invoke the evaluator or reload command. Availability does not guarantee routing convergence or successful verdicts.

## Evidence

The lab verified SHA-256 and extracted [CI packages for 74adeff](https://github.com/akam1o/arca-firewall/actions/runs/52866255648) on Debian 12/13 amd64, four vCPUs and 8 GiB each, VPP 26.10.0-58~g939f95e2d, two workers, AF_PACKET V2. On a dedicated Linux VM set `PLUGIN` and `DAEMON` to the extracted plugin and daemon paths.

```sh
go test -race ./...
go test -c -o cap.test ./internal/daemon
sudo env VPP_TEST_MANAGEMENT=1 VPP_TEST_WORKERS=2 VPP_TEST_DAEMON="$PWD/cap.test" bash scripts/vpp-api-traffic.sh "$PLUGIN" "$DAEMON"
```

- L1/L2: completion, abbreviation, JSON/XML, malformed plugin output, missing and restored FRR daemons passed.
- L3: all nine CLI rows matched the viewer's HTTPS dashboard HTML on both systems. `commit check` and `commit` identified the setting and reason for missing NAT64, FRR and IPS evaluator dependencies. The running hash and revision stayed unchanged. Validation after `rollback 0` and six-interface regression checks passed.
- L4 per OS: seven IPv4 UDP datagrams sent. One delivery each after diagnostics, under lock, after cancellation, restore and restart. Pending and REST deny each produced zero deliveries and one deny hit. Zero fallback hits.
- `SKIP`: live IaC omitted. `NOT_RUN`: healthy live FRR, traffic for every optional feature, browser interaction and physical NICs. Individual FRR daemon detection remains Experimental.
