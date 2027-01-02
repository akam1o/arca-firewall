# システムの機能診断

[English](capabilities.md) | 日本語

`show system capabilities` は、設定できる各機能が依存する部品（VPP プラグイン、FRR、インライン IPS の判定コマンド）がこのホストにあるかを表示します。`commit check`、`commit`、`commit confirmed` も同じ検査を実行し、不足している部品を必要とする設定を拒否します。arca-firewall 独自のコマンドで、Junos SRX に対応するものはありません。各機能のサポート状況は[機能対応表](feature-matrix.ja.md)を参照してください。

## コマンド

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

- 引数はなく、常にこの 9 行を表示します。`show system capabilities | display json` と `| display xml` は同じ行を構造化形式で返します。
- 運用モードでは稼働中の設定を評価します。`commit confirmed` の確定待ちの間は、確定待ちの設定が対象です。設定モードでは候補設定を評価するので、`commit check` の前に変更を確認できます。
- `read-only` ロールで実行できます。候補設定とロックは変更しません。
- Web UI のダッシュボードは、稼働中の設定に対する同じ行を「System capabilities」に表示します。

| 列 | 意味 |
|---|---|
| `Feature` | 検査対象の依存部品です。 |
| `Status` | このホストで `available`（利用可）か `unavailable`（利用不可）かを示します。 |
| `Required` | 評価した設定がその機能を使う場合に `true` です。`firewall` は常に必須です。 |
| `Setting` | その機能を必須にする設定階層です。 |
| `Reason` | 検査結果です。 |

JSON 出力のフィールドは `name`、`setting`、`required`、`available`、`reason` です。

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

## 検出方法

検査はすべて読み取り専用です。デーモンが実行するコマンド（`vppctl`、`vtysh`）は 1 秒で打ち切ります。FRR の reload コマンドと IPS の判定コマンドは存在を確認するだけで、実行しません。

| 機能 | 必須になる条件 | 検査内容 |
|---|---|---|
| `firewall` | 常に必須 | `vppctl show plugins` に `arca_fw_plugin.so` がある。 |
| `AF_PACKET` | AF_PACKET（`host-…`）インターフェースとして VPP に接続するインターフェースがある | `af_packet_plugin.so` がロードされている。 |
| `LACP` | ボンド（`interfaces … aggregated-ether-options`）を設定している | `lacp_plugin.so` がロードされている。 |
| `IKEv2` | `security ipsec` に IPsec プロファイルまたはローカル鍵を設定している | `ikev2_plugin.so` がロードされている。 |
| `WireGuard` | `security wireguard` に有効なインターフェースを設定している | `wireguard_plugin.so` がロードされている。 |
| `NAT64` | `security nat64` を設定している | `nat64_plugin.so` がロードされている。 |
| `NPTv6` | `security nptv6` にバインディングを設定している | `vppctl help set npt66 binding` がコマンドの説明を返す。NAT66 プラグインがロードされているだけでは満たしません。 |
| `FRR` | `routing frr enabled true` | reload コマンド（`routing frr reload-command`、既定値 `/usr/lib/frr/frr-reload.py`）が存在して実行可能であり、`vtysh -c 'show daemons'` に `zebra` と設定に必要なデーモンがある。静的経路には `staticd`、BGP には `bgpd`、OSPF には `ospfd`、BFD を全体または静的経路・BGP ネイバー・OSPF インターフェースで有効にした場合は `bfdd` が必要です。 |
| `Inline IPS` | `suricata enabled true` かつ `suricata mode inline` | `suricata verdict-command` のファイルが存在し、ディレクトリではなく、実行ビットがある。 |

プラグインの行の `Reason` は `<ファイル> loaded`、`<ファイル> not loaded`、`cannot read VPP plugin list (vppctl show plugins)` のいずれかです。最後のものは `vppctl show plugins` が失敗するかプラグインを 1 つも返さない場合に、プラグインの全行に表示されます。多くの場合、VPP が動作していません。

FRR の行は、満たしていない条件をカンマ区切りですべて表示します。内容は `routing frr reload-command not executable`、`vtysh -c 'show daemons' failed`、`<デーモン> not running` です。

## commit への影響

`Required` が `true` で `Status` が `unavailable` の行があると、`commit check`、`commit`、`commit confirmed` は失敗します。エラーには該当する各行の設定と理由が含まれます。

```text
arca-fw# commit check
error: configuration check failed: missing dependencies: security nat64: nat64_plugin.so not loaded; routing frr enabled: routing frr reload-command not executable
```

REST、gNMI、Web UI からの commit、`restore`、`request system reconcile confirm` でも同じ検証を実行します。失敗した場合は何も反映されません。

| メッセージに含まれる文字列 | 原因 | 対処 |
|---|---|---|
| `security policies: cannot read VPP plugin list (vppctl show plugins)` | VPP が停止しているか、CLI ソケットに接続できません。この状態では commit はすべて拒否されます。 | `systemctl status vpp` で確認してから再実行します。 |
| `security policies: arca_fw_plugin.so not loaded` | VPP がファイアウォールのプラグインなしで動作しています。 | VPP 起動設定の `plugins` セクションを確認し、VPP を再起動します。 |
| `security nat64: nat64_plugin.so not loaded`（`ikev2_plugin.so`、`wireguard_plugin.so`、`lacp_plugin.so`、`af_packet_plugin.so` も同様） | VPP 起動設定がそのプラグインをロードしていません。 | プラグインを有効にして VPP を再起動し、`vppctl show plugins` で確認します。 |
| `security nptv6: set npt66 binding unavailable` | 動作中の VPP に `set npt66 binding` コマンドがありません。 | NPTv6 のバインディングを削除するか、このコマンドを備えた VPP を使います。 |
| `routing frr enabled: …` | FRR が未導入か、必要なデーモンが動作していないか、reload コマンドがありません。 | FRR を導入し、表示されたデーモンを `/etc/frr/daemons` で有効にして FRR を起動し、`vtysh -c 'show daemons'` で確認します。 |
| `suricata verdict-command: suricata inline IPS evaluator "<パス>" is missing: …` | 判定コマンドが存在しません。 | コマンドを配置するか、パスを修正します。 |
| `suricata verdict-command: suricata inline IPS evaluator "<パス>" is not executable` | パスがディレクトリであるか、実行ビットがありません。 | パスまたはファイルのモードを修正します。 |

`suricata verdict-command` を設定せずに inline モードにした場合は、これより前の設定検証で `suricata mode inline requires verdict-command (missing IPS evaluator)` として拒否されます。

設定で使っていないオプション機能は、状態にかかわらず commit を妨げません。

## 制限事項

- `available` は依存部品があることを示すだけで、機能が動作することは示しません。IKEv2 プラグインがロードされていてもトンネルが確立しているとは限らず、`bgpd` が動作していてもセッションが確立しているとは限りません。判定コマンドが実行可能でも、判定を返すとは限りません。
- 検査はコマンドまたは commit の実行時に行います。その後にプラグインやデーモンがなくなっても、次の検査まで報告されません。機能診断に対応する警報やメトリクスはありません。
- 表のインライン IPS の行には要約の `evaluator missing or not executable` を表示します。具体的な原因は commit のエラーにだけ表示されます。
- FRR の検査はデーモンの一覧だけを読みます。FRR の設定内容やバージョンは検証しません。
- リリース判定試験では、このコマンドを実 VPP に対して実行していません。検査は `vppctl` と `vtysh` の出力を模擬した単体試験で確認しています。
