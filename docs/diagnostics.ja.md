# データプレーン診断（v0.48.24）

[English](diagnostics.md) | 日本語

v0.48.24 では、既知の通信に対して破棄理由、適用ルール、NAT 変換、ワーカー別件数を
照合するため、フロー破棄統計、上限付きフロートレース、ワーカー別パケットカウンタを
追加します。

## コマンド

```
set security flow traceoptions file <path> [match <regex>] [records <n>] [duration <seconds>] [max-size <bytes>]
delete security flow traceoptions
show security flow drop-statistics
show security flow traceoptions
```

- `security flow traceoptions` はファイルパス、任意の正規表現一致フィルタ、レコード数
  （既定 100、最大 10000）、時間（秒、既定 60、最大 86400）、最大出力バイト数（既定
  65536、1024～10485760）を設定します。セッション開始／終了イベント（および
  `RecordFlowTrace` API）は、時間・対象・件数・サイズ上限内のみ記録され、ファイルは
  モード 0600 で書き込まれます。`show security flow traceoptions` は設定、記録数／
  バイト数／切り詰め状態と記録を表示します。
- `show security flow drop-statistics` はデフォルト破棄、セッション上限破棄、NAT 変換
  失敗、ゾーン破棄カウンタ、Suricata インライン破棄／判定失敗／タイムアウト、VPP
  プラグインのワーカー／シャード／パケット／ロック／インラインカウンタ（ワーカー別
  パケット数を含む）を表示します。
- ワーカー別パケットカウンタ: VPP プラグインは VPP ワーカーインデックスごとにパケット
  観測数を記録し（`show datapath` の `WORKER <i> packets=<n>`）、
  `ParseVPPShowDatapath`／`DatapathStats` が解析して
  `arca_firewall_vpp_worker_packets_total{worker="i"}` を公開します。

## v0.48.25 の実検証状況

- v0.48.25 の Binary API と IPS の実検証状況は [vpp-binary-api.ja.md](vpp-binary-api.ja.md)
  と [suricata.ja.md](suricata.ja.md) に記録し、ローカルでは L3/L4 が `NOT_RUN` のため
  両方とも Experimental です。

## 検証と制限

- テストはトレースのスコープ正規表現、件数切り詰め、最大バイト、期限切れ、ファイル
  出力、ゾーン／デフォルト／NAT／ワーカーカウンタを含む破棄統計、ワーカー別パーサ／
  メトリクスを確認します。
- 既知の通信に対する破棄理由・適用ルール・NAT 変換・ワーカー別件数の実 L4 検証は
  Debian／VPP ラボホストが必要です。ホスト非依存検証は偽データプレーンカウンタと
  パーサ／ソースフックテストを使用します。
