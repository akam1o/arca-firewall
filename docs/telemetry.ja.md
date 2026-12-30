# IPFIX・Syslog・通信量上位・パケット診断・SNMPv3・キャプチャ・サポートバンドル（v0.17、v0.32 更新）

[English](telemetry.md) | 日本語

v0.17 ではフローエクスポート、セッションログ、通信量の可視化、パケット処理の診断、
機械可読／詳細な CLI 出力を追加しました。v0.32 では読み取り専用 SNMPv3/USM エージェント、
対象とサイズを限定した PCAP キャプチャ、秘密情報と PCAP を除外したサポートバンドルを
追加しました。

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

## SNMPv3 エージェント（v0.32）

```
set system snmp enabled true
set system snmp listen 127.0.0.1:1161
set system snmp engine-id 80001f8880a1b2c3d4e5f6
set system snmp v3 user monitor auth-protocol SHA-256 auth-password <認証パスワード> \
    priv-protocol AES priv-password <暗号化パスワード> security-level authPriv
```

- 組み込みエージェントは読み取り専用 SNMPv3 で、USM ユーザーに対応します。
  `security-level` は `noAuthNoPriv`、`authNoPriv`、`authPriv`、認証プロトコルは
  `SHA`（HMAC-SHA-96）と `SHA-256`（HMAC-SHA-256-128）、暗号化は `AES`
  （AES-128-CFB）です。パスワードは 8 文字以上必要です。
- 対応 PDU: GetRequest、GetNextRequest、GetBulkRequest、エンジン探索 Report。
  エンタープライズ `1.3.6.1.4.1.32473` 配下の OID で次を公開します:
  - `.1.1.0` sysDescr、`.1.2.0` sysName、`.1.3.0` バージョン、
    `.1.4.0` HA 有効、`.1.5.0` HA アクティブ
  - `.2.1.0` アクティブセッション、`.2.2.0` セッション上限、
    `.2.3.0` デフォルト破棄、`.2.4.0` セッション上限破棄、
    `.2.5.0` NAT 失敗、`.2.6.0` ポリシー数、`.2.7.0` ゾーン数、
    `.2.8.0` ルート数
- 値は `show system status` と Prometheus メトリクスと同じ稼働設定・カウンタを
  使用するため、SNMP ポーリング結果を CLI 出力と照合できます。人間向け表示・API・
  監査ログでは SNMP パスワードを伏せます。

## パケットキャプチャ（v0.32）

```
capture interface host-eth1 protocol tcp source 192.0.2.0/24 destination 198.51.100.0/24 \
    port 443 max-packets 500 max-bytes 1048576 snaplen 128 duration 10 file web.pcap
```

- `capture` は指定インターフェース（または `zone` を `vpp-ifaces.conf` と設定ゾーン
  から単一インターフェースへ解決）で `tcpdump` を実行し、プロトコル、送信元／宛先
  CIDR、ポートで絞り込みます。
- 上限: `max-packets`（既定 1000、最大 100000）、`max-bytes`（既定 1 MiB、最大
  100 MiB）、`snaplen`（既定 128）、`duration` 秒（既定 10、最大 300）。生成 PCAP は
  パケット境界でのみ切り詰め、パケット数・バイト上限を適用します。
- ファイルは `/var/lib/arca-firewall/captures/` に 0600 で書き込みます
  （`file <name>` は単純ファイル名）。`capture` には admin ロールが必要です。
  `tcpdump` の導入が必要です（Debian パッケージでは `Suggests: tcpdump`）。

## サポートバンドル（v0.32）

```
arcafwctl support-bundle /tmp/arca-support.tar.gz
arcafwctl support-bundle /tmp/arca-support.tar.gz include-captures
arcafwctl support-bundle /tmp/arca-support.tar.gz include-secrets
```

- デーモンが `manifest.json`、`config.set`、`config.render`、`status.txt`、
  `audit.json`、必要に応じて `sessions.txt` を含む tar.gz を作成し、CLI が応答を
  デコードしてローカルへ 0600 で書き込みます。
- **秘密情報とパケットキャプチャは既定で除外**されます。`config.set`、
  `config.render`、status、audit は伏せ字化され、キャプチャディレクトリのファイルは
  含まれません。`include-captures` で `captures/*.pcap` を明示的に追加し、
  `include-secrets` で伏せ字なしの set 設定を含めます（RBAC 有効な admin のみ）。
- サポートバンドル生成は監査ログに記録され、manifest に inclusion フラグとファイル
  一覧を記録します。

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
- SNMPv3 は読み取り専用の Get/GetNext/GetBulk と USM SHA/SHA-256・AES-128-CFB に
  対応します。SNMPv1/v2c、SET、トラップ、追加 MIB は未実装です。
- パケットキャプチャはホストの `tcpdump` コマンドを使用し、指定した Linux／VPP ホスト
  インターフェースで取得します（VPP グラフ内では取得しません）。キャプチャファイルは
  デーモンホストのキャプチャディレクトリに残るため、別途 `scp` などで取得します。
