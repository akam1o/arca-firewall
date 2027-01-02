# データプレーン整合性とリソース警報（v0.49.8）

[English](dataplane-health.md) | 日本語

参照権限で運用モードから実行できます。候補設定やロックを変更しません。

```text
> show security dataplane consistency
Configuration generation: 1 (in-sync)
Session index: ok errors=0
NAT port ownership: ok errors=0
IPS queue: ok errors=0
HA sync: disabled
Sessions: 2/100000
NAT claims: 0 peak=0/65536
IPS peak: buffers=0/64 queue=0/64

> show system alarms
No active resource alarms
```

- 設定世代は VPP プロセス内の読み込み・更新成功回数です。再起動でリセットされ、同じ内容の再適用でも増加します。稼働設定の SHA-256 がデーモンの期待値と異なる場合は `drift`、未適用は `unloaded` です。差分は `show system configuration-drift` で確認してください。
- セッションは占有ビット・件数・変換前後の往復キーとスロット世代を、NAT は IP・プロトコル・VRF・ポートごとの予約と所有数を照合します。`errors` は検査違反数です。IPS は保留スロットの所有・バイト数と判定キューの割り当てを確認します。検査は修復やセッション削除を行いません。
- HA の `current` は待機タイムアウト内に現用側で同期成功応答を受信、または待機側で同期処理に成功した状態です。全セッションの内容一致までは保証しません。`never` は未同期、`stale` は期限切れ、`full-sync-pending` は全件再同期待ち、`no-peer` は現用側の同期先未設定です。

`show system alarms` は SRX の装置全体の警報とは範囲が異なり、現在のデータプレーン使用率を照会時に判定します。80% 以上で `WARNING`、95% 以上で `CRITICAL`、80% 未満で表示が消えます。履歴や通知はありません。取得失敗時はエラーを返します。

```text
WARNING sessions 16/20 (80%)
CRITICAL ips-queue 64/64 (100%)
```

セッションは設定上限、NAT はアドレス・プロトコル・VRF ごとのポート範囲（CGNAT ブロックを含む）、IPS は転送ワーカーごとの保留・再投入枠と判定ワーカーごとのキューを使用します。`peak` は現在最も使用率が高い区分です。NAT 予約がない場合はポート空間全体を `0/65536` と表示します。IPS バッファは VPP 全体のメモリプールとは異なります。

両コマンドは VPP のワーカーバリア内で全件を検査します。転送が一時停止するため、障害調査時に使用し、高頻度のポーリングは避けてください。

## 配布候補の検証

[検証手順](release-validation.ja.md)の L3 で設定更新成功・失敗、実索引の競合、セッションと NAT の 16/20 → 19/20 → 0、L4 で IPS の実 UDP 保留 52/64 → 64/64 → 0、設定更新後の未配送、HA の両ノードの同期状態を確認します。結果は同じコミットと DEB に対応する `lab-evidence.json` を参照してください。最大規模での停止時間、物理 NIC と長時間負荷は未評価です。
