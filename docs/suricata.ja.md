# Suricata EVE JSON 連携（v0.10、v0.22 更新）

[English](suricata.md) | 日本語

v0.10 では、Suricata の EVE JSON ログ（`eve.json`）を追尾してアラートを取り込み、
必要に応じてアラートの送信元アドレスを VPP データプレーンで一定時間ブロックする
機能を追加しました。v0.22 では、検知フローを遮断するインライン IPS モードと、
検査障害時の転送ポリシー・通知を追加しました。

## 設定

Suricata 連携はファイアウォール設定で行います:

```
arca-fw# set suricata enabled true
arca-fw# set suricata eve-log /var/log/suricata/eve.json
arca-fw# set suricata mode ips
arca-fw# set suricata failure-policy drop
arca-fw# set suricata block-alerts false
arca-fw# set suricata block-timeout 300
arca-fw# commit
```

| 設定 | 既定値 | 意味 |
| --- | --- | --- |
| `enabled` | `false` | EVE JSON 取り込みを有効化 |
| `eve-log` | `/var/log/suricata/eve.json` | Suricata EVE JSON ログの絶対パス |
| `block-alerts` | `false` | アラート送信元 IP を自動ブロック（IDS／IPS 両モード） |
| `block-timeout` | `300` | 送信元／フローブロックの有効時間（秒、1〜86400） |
| `mode` | `ids` | `ids` は記録し `block-alerts` 指定時のみ送信元を遮断。`ips` は検知した 5-tuple フローを遮断 |
| `failure-policy` | `pass` | `ips` モードで検査が利用できない場合の転送方針。`pass`（フェイルオープン）または `drop`（フェイルクローズ） |

`delete suricata` でセクション全体を既定値に戻し、
`delete suricata <enabled|eve-log|block-alerts|block-timeout|mode|failure-policy>`
で個別に戻せます。

同じ設定は JSON（`suricata` オブジェクト）および NETCONF XML
（`<suricata enabled="..." eve-log="..." block-alerts="..." block-timeout="..." mode="..." failure-policy="..."/>`）
でも利用できます。

Suricata 本体はパッケージに同梱しません（`Suggests: suricata`）。Suricata が設定した
パスへ EVE JSON アラートを出力するよう構成してください。デーモンはファイルが最初に
利用可能になった時点で末尾から追尾し（過去の履歴イベントは再生しません）、不完全な行を
処理し、ファイルの切り詰め／ローテーション時は先頭から読み直します。

## アラート取り込みとブロック

- `event_type` が `alert` または `drop` の EVE イベントのみ処理します。
- タイムスタンプ、シグネチャ、シグネチャ ID、カテゴリ、重要度、アクション、
  送信元／宛先 IP・ポート、プロトコル、フロー ID、入力インターフェースを取り込みます。
- アラートはログ出力され（`suricata alert ...`）、メモリに直近 200 件を保持して
  `show security suricata` で表示し、Prometheus メトリクスで集計します。
- `mode ids`（既定）: アラートを記録・集計します。`block-alerts true` の場合は
  アラート送信元 IP（IPv4/IPv6）を `block-timeout` 秒間 VPP `arca_fw` プラグインの
  動的ブロックリストへ追加します。v0.10 と同じ IDS 動作で、遮断しない限り同じ通信は
  継続します。
- `mode ips`: 記録に加え、アラートの 5-tuple（プロトコル、送信元／宛先 IP・ポート）を
  `block-timeout` 秒間プラグインのフローブロックリストへ追加し、一致するフローと
  後続パケットを IPv4/IPv6 prerouting で破棄します。`block-alerts true` を併用すると
  送信元 IP 全体も遮断できます。
- 同一送信元／フローの再アラートで期限を更新し、期限切れは自動的に解除します。
- プラグインは IPv4/IPv6 の prerouting でセッション検索前にブロックリストの
  送信元／フローを破棄します。ブロック中は既存セッションの通信も破棄されます。

## 検査障害時の扱い

`ips` モードでは、設定された EVE ログを開いて stat・読み取りできるかを監視します。
ログが存在しない／読めない場合は検査利用不可として扱います:

- デーモンは `suricata inspection unavailable: <理由>`（復旧時は
  `suricata inspection available`）をログ出力し、
  `arca_firewall_suricata_inspection_failures_total` を加算し、
  `show security suricata`／`show system status`／Prometheus に状態を表示します。
- `failure-policy pass`（既定）は検査利用不可でも通常転送を維持します（フェイルオープン）。
- `failure-policy drop` は VPP プラグインの検査ドロップゲート
  （`arca-fw inspection drop`）を設定し、ログが再び読めるまで IPv4/IPv6 の通過通信を
  すべて破棄します（フェイルクローズ）。IDS モードではドロップゲートを適用しません。

## 状態とメトリクス

- `arcafwctl show security suricata` でモード、障害時方針、検査状態、設定、直近
  アラート、ブロック中の送信元とフローを表示します。
- `arcafwctl show system status` は有効時に Suricata のモード／検査状態とアラート／
  ブロック／フロー件数を表示します。
- VPP CLI: `vppctl arca-fw show blocks`、`vppctl arca-fw show flow-blocks`、
  `vppctl arca-fw show inspection` でプラグイン状態を表示します。
- Prometheus メトリクス:
  - `arca_firewall_suricata_alerts_total{signature="...",category="...",severity="..."}`
  - `arca_firewall_suricata_blocked_sources`
  - `arca_firewall_suricata_blocks_total`
  - `arca_firewall_suricata_blocked_flows`
  - `arca_firewall_suricata_flow_blocks_total`
  - `arca_firewall_suricata_inspection_healthy`
  - `arca_firewall_suricata_inspection_failures_total`
  - `arca_firewall_suricata_mode{mode="ids|ips"}`

## 検証結果（v0.22）

- 自動テストで、IDS モードが記録のみ行いフローブロックを追加せず通すこと、IPS モードが
  検知フローをブロックすること、`block-alerts` の送信元ブロックが引き続き機能すること、
  IPS モードかつ `failure-policy drop` の場合のみ検査状態の変化がドロップゲートを
  切り替えること、フローブロックが期限切れになることを確認しました。
- Watcher テストで EVE ログの利用可否がエンジンへ通知されることを確認しました。
- プラグインの変更（CIDR 対応送信元ブロック、フローブロックリスト、検査ドロップ
  ゲート）は VPP 26.10 ヘッダでビルド確認済みです。

## 既知の制約

- 連携は引き続き EVE ログ駆動です。Suricata 本体がミラー／TAP などで通信を検査する
  必要があり、arca-firewall は Suricata の同梱や VPP 通信のミラーを行いません。
- 「インライン IPS」は EVE アラートを観測した後に検知 5-tuple（必要なら送信元 IP）を
  遮断する方式で、パケットを保持して Suricata の同期判定を待つ方式ではありません。
  検知遅延は Suricata のアラート出力とデーモンの 500ms EVE ポーリング間隔に依存します。
- 検査状態は EVE ログの利用可否・読み取り可否に基づき、Suricata プロセスの
  ハートビートではありません。ログが読める状態で停止していても利用可能と判定されます。
- ブロックはメモリ上のみで、デーモン／VPP 再起動をまたいだ永続化や HA 同期は行いません。
- プラグインの送信元ブロックリストは IPv4/IPv6 アドレスと CIDR を最大 4096 件保持し、
  超過時はデーモンがエラーをログ出力します。フローブロックは最大 1024 件です。
- 遮断判定は送信元／フローベースで、シグネチャ別・重要度別のフィルタは未対応です。
