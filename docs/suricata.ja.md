# Suricata EVE JSON 連携（v0.10）

[English](suricata.md) | 日本語

v0.10 では、Suricata の EVE JSON ログ（`eve.json`）を追尾してアラートを取り込み、
必要に応じてアラートの送信元アドレスを VPP データプレーンで一定時間ブロックする
機能を追加しました。

## 設定

Suricata 連携はファイアウォール設定で行います:

```
arca-fw# set suricata enabled true
arca-fw# set suricata eve-log /var/log/suricata/eve.json
arca-fw# set suricata block-alerts true
arca-fw# set suricata block-timeout 300
arca-fw# commit
```

| 設定 | 既定値 | 意味 |
| --- | --- | --- |
| `enabled` | `false` | EVE JSON 取り込みを有効化 |
| `eve-log` | `/var/log/suricata/eve.json` | Suricata EVE JSON ログの絶対パス |
| `block-alerts` | `false` | アラート送信元 IP を自動ブロック |
| `block-timeout` | `300` | 送信元ブロックの有効時間（秒、1〜86400） |

`delete suricata` でセクション全体を既定値に戻し、
`delete suricata <enabled|eve-log|block-alerts|block-timeout>` で個別に戻せます。

同じ設定は JSON（`suricata` オブジェクト）および NETCONF XML
（`<suricata enabled="..." eve-log="..." block-alerts="..." block-timeout="..."/>`）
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
- `block-alerts true` の場合、アラート送信元 IP（IPv4/IPv6）を
  `block-timeout` 秒間 VPP `arca_fw` プラグインの動的ブロックリストへ追加します。
  同一送信元の再アラートで期限を更新し、期限切れは自動的に解除します。
- プラグインは IPv4/IPv6 の prerouting でセッション検索前にブロックリストの送信元を
  破棄します。ブロック中は既存セッションの通信も破棄されます。
- ブロックはメモリ上のみで、デーモン／VPP 再起動時に消えます。プラグインの
  ブロックリスト上限は 1024 エントリです。

## 状態とメトリクス

- `arcafwctl show security suricata` で設定、直近アラート、ブロック中の送信元と期限を
  表示します。
- `arcafwctl show system status` は有効時に Suricata のアラート／ブロック件数を表示します。
- VPP CLI: `vppctl arca-fw show blocks` でアクティブなブロックを表示します。
- Prometheus メトリクス:
  - `arca_firewall_suricata_alerts_total{signature="...",category="...",severity="..."}`
  - `arca_firewall_suricata_blocked_sources`
  - `arca_firewall_suricata_blocks_total`

## 検証結果（v0.10）

Debian 13 amd64、v0.10.0 パッケージ、VPP 26.10 で確認しました。

- `eve-log /var/log/suricata/eve.json`、`block-alerts true`、`block-timeout 5` で
  Suricata 連携を有効化。
- 送信元 `10.10.1.10` の Suricata EVE アラートを追記すると、デーモンがアラートを
  ログ出力し、メトリクスを加算し、`show security suricata` にアラートとブロック送信元を
  表示。
- `vppctl arca-fw show blocks` に `BLOCK 10.10.1.10` が表示され、`10.10.1.10` からの
  ファイアウォール経由 HTTPS が破棄された。
- 5 秒のタイムアウト後に `suricata unblock source` がログ出力され、ブロックリストが
  空になり、HTTPS 通信が復旧した。

## 既知の制約

- 連携は IDS／ログ駆動（EVE JSON 追尾）であり、インライン IPS ではありません。
  Suricata 本体がミラー／TAP などで通信を検査する必要があり、arca-firewall は
  Suricata の同梱や VPP 通信のミラーを行いません。
- すべての `alert`/`drop` イベントを同様に扱い、自動ブロックのシグネチャ別・重要度別
  フィルタは未対応です。
- ブロックはメモリ上のみで、デーモン／VPP 再起動をまたいだ永続化や HA 同期は行いません。
- プラグインのブロックリスト上限は 1024 件で、超過時はデーモンがエラーをログ出力します。
- ブロック判定は送信元 IP ベースで、宛先・ポート・シグネチャなどのアラート情報は記録
  のみで判定には使用しません。
