# 脅威情報フィード（v0.22）

[English](threat-feeds.md) | 日本語

v0.22 では、外部の IP／CIDR 脅威情報フィードを取り込む機能を追加しました。フィードの
エントリは VPP `arca_fw` プラグインの送信元ブロックリストへ登録し、設定した間隔で
更新します。ダウンロードや解析に失敗した場合は前回の正常なエントリを保持します。

## 設定

```
arca-fw# set security threat-feed badhosts url https://192.0.2.10/badhosts.txt interval 3600
arca-fw# set security threat-feed localfeed url /var/lib/arca-firewall/local-feed.txt
arca-fw# commit
arca-fw# show security threat-feed
```

| 項目 | 既定値 | 意味 |
| --- | --- | --- |
| `url` | （必須） | `http://`、`https://`、`file://` URL またはローカル絶対パス |
| `interval` | `3600` | 更新間隔（秒、1〜86400） |

`set threat-feed <name> ...` は `set security threat-feed ...` の短縮エイリアスとして
利用できます。削除は `delete security threat-feed <name>` です。フィード名は英数字と
アンダースコアを使用します。

同じ設定は JSON（`threat_feeds` オブジェクト）および NETCONF XML
（`<threat-feeds><feed name="..." url="..." interval="..."/></threat-feeds>`）でも
利用できます。

## フィード形式

プレーンテキストで 1 行 1 エントリ:

```
# bad hosts
192.0.2.10
198.51.100.0/24
2001:db8:10::/64 ; trailing comment
```

- 空行と `#`／`;` から始まるコメント（行末コメントを含む）は無視します。
- 各エントリは有効な IPv4/IPv6 アドレスまたは CIDR である必要があります。不正な行が
  あると更新全体を失敗させるため、壊れた応答で正常データを置き換えることはありません。
- エントリが 0 件の更新も失敗として扱います。
- ダウンロード／読み取りは 8 MiB まで、HTTP は 15 秒タイムアウトで HTTP 200 を要求します。

## 更新動作と前回データの保持

- コミット／起動時、デーモン状態ファイルに保存された前回の正常エントリを直ちに
  プラグインへ適用します。
- デーモンは期限の来たフィードを定期更新します（毎秒確認し、各フィードの `interval` に
  従います）。成功時はエントリを置き換えて状態ファイルへ保存し、
  `threat-feed <name> updated: N entries` をログ出力してプラグインのブロックリストを
  再同期します。
- 取得または解析に失敗した場合は前回のエントリを保持したまま有効にします。デーモンは
  `threat-feed <name> update failed (retaining N entries): ...` をログ出力し、
  `show security threat-feed` にエラーを記録し、失敗メトリクスを加算します。デーモン
  再起動後も保存済みの前回正常エントリが適用されます。
- 設定からフィードを削除すると、次回同期以降そのキャッシュは適用されません
  （キャッシュ自体は診断用に状態へ残りますが有効ではありません）。

## 状態とメトリクス

- `arcafwctl show security threat-feed` で URL、間隔、エントリ数、最終成功、最終試行、
  更新／失敗回数、直近エラーを表示します。
- `arcafwctl show system status` で設定済みフィード数とエントリ数を表示します。
- `vppctl arca-fw show blocks` でアクティブなプラグインブロック（単一 IP と CIDR）を
  表示します。
- Prometheus メトリクス:
  - `arca_firewall_threat_feed_entries{feed="..."}`
  - `arca_firewall_threat_feed_updates_total{feed="...",result="success|error"}`
  - `arca_firewall_threat_feed_last_success_timestamp{feed="..."}`

## Suricata との関係とプラグイン上限

- フィードエントリと Suricata の送信元ブロックはプラグインの送信元ブロックリストを
  共有します。プラグインは IPv4/IPv6 アドレスと CIDR を最大 4096 件保持します（v0.22）。
- フィードのブロックは送信元アドレス単位で、IPv4/IPv6 prerouting のセッション検索前に
  適用されます。ブロック中は既存セッションの通信も破棄されます。
- Suricata のフローブロック（IPS モード）は別の 1024 件のフローブロックリストです。

## 検証結果（v0.22）

- 単体テストでフィード解析（コメント、IPv4/IPv6、CIDR、不正／空入力）、HTTP／ファイル
  取得、失敗処理を確認しました。
- エンジンテストで、成功時にエントリが登録されること、失敗／不正更新時に前回の正常
  エントリを保持してエラーを記録すること、次の成功更新で置き換わること、メトリクス／
  表示、デーモン再起動時にキャッシュが適用されることを確認しました。
- プラグインの CIDR ブロック解析とフローブロックリストは VPP 26.10 ヘッダでビルド
  確認済みです。

## 既知の制約

- フィードはブロックリスト専用です（許可リスト、スコア、エントリ単位の期限なし）。
  掲載中のエントリは送信元アドレスを遮断します。
- フィード内容はプレーンテキストの IP／CIDR のみで、JSON/STIX や署名付きフィードは
  未対応です。
- フィード状態はローカルのデーモン状態ファイルに保存し、HA 同期は行いません
  （各ノードが独立して更新します）。
- 更新失敗時の保持はメモリとローカル状態ファイルのみで、過去バージョンの履歴管理は
  ありません。
- HTTP リダイレクトは Go 標準クライアントの動作に従います。カスタム TLS CA 設定は
  ファイアウォール設定から指定できません。
