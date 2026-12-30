# IPFIX・Syslog・通信量上位・パケット診断・CLI 出力（v0.17）

[English](telemetry.md) | 日本語

v0.17 ではフローエクスポート、セッションログ、通信量の可視化、パケット処理の診断、
機械可読／詳細な CLI 出力を追加しました。

## IPFIX・Syslog 設定

```
set telemetry ipfix collector 192.0.2.50 port 4739 protocol udp source-id 1 interval 30
set telemetry syslog host 192.0.2.60 port 514 protocol udp facility local0
delete telemetry ipfix
delete telemetry syslog
show system telemetry
```

- IPFIX はアクティブセッションを定期的（既定 30 秒、`interval` 1〜3600）に UDP または
  TCP でコレクタへエクスポートします。テンプレート 256（IPv4）／257（IPv6）を送信し、
  送信元・宛先アドレス、ポート、プロトコル、パケット／バイト数、変換後 IPv4 端点、
  終了時刻、ルールキーを含めます。
- Syslog は RFC5424 形式でセッション開始／終了イベントを UDP または TCP で送信します。
  ファシリティは `kern`、`user`、`mail`、`daemon`、`auth`、`syslog`、`local0`〜`local7`
  に対応し、イベント種別、ルール、変換前後の端点、終了理由を含むためセッションと
  対応付けできます。
- `show system telemetry` で稼働中のエクスポータ設定を表示します。

## セッション表示と通信量上位

```
show security flow session
show security flow session summary
show security flow session top-talkers 10
show security flow session protocol tcp destination-port 443 source-prefix 192.0.2.0/24
```

- セッション表に VPP プラグインが収集したセッションごとの `PACKETS`／`BYTES` を表示
  します。
- フィルタ: `source-prefix <cidr>`、`destination-prefix <cidr>`、
  `source-port <port>`、`destination-port <port>`、`protocol <proto>`。
- `summary` はルール・プロトコル別にセッション数／パケット数／バイト数を集計します。
- `top-talkers [N]` は送信元アドレス別にバイト数降順で集計します（既定 10 件）。

## ポリシー詳細と絞り込み

```
show security policies from-zone trust to-zone untrust
show security policies detail from-zone trust to-zone untrust
```

`detail` は説明、スケジュール、ログ指定、一致件数、診断状態を表示し、
`from-zone`／`to-zone` で表を絞り込みます。

## パケット処理の診断

```
show security packet-trace in-interface host-eth1 to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
show security flow trace from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
```

トレースは送信元詐称、DNAT／静的 NAT／SNAT、適用ポリシーを予測し、実際のアクティブ
セッション（ルール、変換後端点、カウンタ、有効期限）と比較して一致するかを表示します。

## 表示形式と no-more

```
show security policies | display json
show security flow session | display json
show security policies | display xml
show security flow session | display xml
show security policies | no-more
show configuration | display json
show configuration | display xml
```

`| display json` と `| display xml` はポリシー、ポリシー診断、フローセッション、NAT、
アドレス帳、アプリケーション、ゾーン保護、設定に対応します。`| no-more` は CLI が
ページングを行わないため何もしない指定として受け付けます。

## 制約

- VPP プラグインはセッションごとのパケット数・バイト数を記録し、IPFIX は現在のセッション
  スナップショットをエクスポートします。完全な NetFlow/IPFIX のバイフローやテンプレート
  ライフサイクル交渉、サンプリングは未実装です。
- IPFIX のテンプレート／データセットは毎回のエクスポートで送信し、テンプレート更新
  タイマーやオプションテンプレートは未対応です。
- Syslog はセッションイベントとログを送信します。設定監査／コミットログは v0.19 の
  監査ログ（`show system audit`、[history-rbac.ja.md](history-rbac.ja.md) 参照）で
  提供します。
- パケット診断は設定ポリシー／NAT と観測セッションテーブルを使用し、VPP の FIB／隣接
  情報から実際の出力経路までは表示しません。
- 構造化出力は上記コマンドに対応し、未対応の show コマンドに `display json`／`display xml`
  を付けると明示的なエラーを返します。
