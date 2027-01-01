# VPP 処理範囲と並列性能の棚卸し（v0.48.8、v0.48.10 更新）

[English](vpp-coverage.md) | 日本語

本書は IPv4・IPv6 のルーティング／ブリッジ別に、パケット処理の主体、ロック、
同期 I/O、未対応機能を整理し、VPP ワーカー数 0・1・2・4 の基準値取得手順を定義します。

## 処理範囲マトリクス

| 経路 | VPP ノード／機能 | 処理主体・状態 | ロック／直列化 | 同期 I/O・ブロック | 未対応／注意点 |
| --- | --- | --- | --- | --- | --- |
| ルーティング IPv4 | `arca-fw-prerouting`（`ip4-unicast`） | パケットワーカー。セッション所有シャード（64）とシャード別ルール／NAT／ゾーン／Screen カウンタ | パケットごとのシャードスピンロック。セッションインデックス参照／追加／削除は短時間の `hash_lock`。新規 SNAT 割り当て／解放のみ `nat_port_lock` | インライン IPS 判定（`inline_verdict_allow`）をシャードロック保持中に呼び出す（v0.48.9 で非同期分離予定）。判定ソケットの connect／write／read は `inspection-timeout` までブロック | QoS マーキング／ポリシングは prerouting で実行。キュー型シェーピングとブリッジ QoS は未実装。DHCP／RA ソケットは VPP プラグイン外 |
| ルーティング IPv4 postrouting | `arca-fw-postrouting`（`ip4-output`） | パケットワーカー。所有シャード | シャードスピンロック。リロード時は設定ロック＋全シャードロック | 新規検査フローで同じ同期 IPS 判定 | NAT 書き換え／DNAT。キュー型 QoS スケジューリングなし |
| ルーティング IPv6 | `arca-fw-prerouting-v6`／`postrouting-v6` | パケットワーカー。所有シャード（family 6） | シャードスピンロック。セッションインデックスに `hash_lock`。NAT ポートロックなし | 同じ同期 IPS 判定 | prerouting で QoS DSCP 書き換え／ポリシング。IPv6 NAT なし（NAT64／NPTv6 は別機能） |
| ブリッジ IPv4 | `arca-fw-l2-ip4`（`l2-output-ip4`） | パケットワーカー。所有シャード（family 4） | シャードスピンロック。セッションインデックスに `hash_lock` | 同じ同期 IPS 判定 | L2 ブリッジ経路では QoS 分類／マーキング／ポリシングを適用しない。ブリッジドメイン QoS なし |
| ブリッジ IPv6 | `arca-fw-l2-ip6`（`l2-output-ip6`） | パケットワーカー。所有シャード（family 6） | シャードスピンロック。セッションインデックスに `hash_lock` | 同じ同期 IPS 判定 | L2 ブリッジ経路では QoS を適用しない。ブリッジドメイン QoS なし |
| 設定／CLI | `arca-fw load/update/show/...` | メインスレッド／CLI | `fw_main.lock`。リロードは 64 シャードを固定順でロック。`show rules` は 1 シャードずつスナップショット。`show sessions`／export はシャード別ロック | CLI はロック保持中パケット処理を一時停止。`show sessions` はセッション配列を割り当て／コピー | 統計参照はコミットと競合し得る。シャード別カウンタの CLI 内訳なし |
| 共有状態 | `session_hash`、`nat_port_hash`、イベントログ、動的ブロック、QoS クラス | ワーカー間共有プラグイン状態 | `hash_lock`（短時間）、`nat_port_lock`（新規 SNAT）、`event_lock`、`qos_lock`、`fw_main.lock` | インライン判定ソケット I/O | QoS クラスのトークンバケットは `qos_lock` 共有でワーカー間の合計レートを維持。QoS 無効時も `qos_apply` を呼ぶ（v0.48.10 で最適化） |
| 外部サービス | Suricata EVE tailer／判定サーバ、DHCP／IPv6／RA、PKI 再読み込み、FRR／ルーティング | Go デーモンのコントロールプレーン（VPP ワーカー外） | Engine ミューテックス、デーモンソケット RPC | EVE ポーリング 500ms、判定 Unix ソケットはデーモン goroutine、DHCP／PKI／ルーティングは Go ランタイム | VPP プラグインは Suricata、DHCP、RA、証明書管理を同梱しない |

## セッション・NAT・QoS の並列化（v0.48.10）

- セッションインデックスの参照／追加／削除は、フローキーのハッシュで選択する 64 本の
  ストライプ `hash_locks` を使用し、単一のグローバル `hash_lock` による直列化を解消
  しました。
- NAT ポート所有は変換後 IP／プロトコル／VRF で選択する 64 本のストライプ
  `nat_port_locks` と原子的な回転開始ヒントを使用し、異なるプール間の競合を減らしつつ
  同一プール／VRF 内のポート一意性を維持します。
- QoS はクラス／クラシファイア未設定時に `qos_enabled` フラグで分類とロックを省略
  します（`qos_apply` 呼び出し前と内部で確認）。有効時はクラスのトークンバケットを
  `qos_lock` 共有で保護し、ワーカー間の合計クラスレートを維持します。
- 設定リロードは一貫した状態のため引き続き全シャードロックを固定順で取得し、統計参照は
  シャード別スナップショットを使用します。テストは並行する設定コミット／ロールバックと
  セッション／Suricata／メトリクス参照を実行します。

## 検索と段階的期限回収（v0.48.13）

- ゾーンペア別ルール候補インデックスで先頭一致走査を絞り込み、シャード別クリーンアップ
  カーソルがパケット処理中に期限切れセッションを上限バッチで段階的に回収します。

## QoS の並列化（v0.48.14）

- 分類は不変設定上でロックなし、クラス別スピンロックがトークンバケット／カウンタを
  保護し、ワーカー間の合計クラスレート維持と無関係クラスの分離を実現します。

## データプレーン監視と性能測定（v0.48.15）

- プラグインは VPP ワーカー数（`vlib_num_workers()`）とセッションシャード数
  （`ARCA_NUM_SHARDS=64`）を区別し、パケット数、ロック待ち回数／マイクロ秒、IPS
  判定カウンタを `vppctl arca-fw show datapath` の `DATAPATH` 行で公開します。
- Go の `dataplane.ParseVPPShowDatapath`／`VPPDataPlane.DatapathStats` がスナップ
  ショットを解析し、デーモン Prometheus メトリクスとして `arca_firewall_vpp_workers`、
  `..._vpp_session_shards`、`..._vpp_packets_total`、`..._vpp_lock_waits_total`、
  `..._vpp_lock_wait_seconds_total`、インライン判定カウンタ、判定遅延メトリクスを
  公開します。
- `scripts/vpp-performance-baseline.sh` は通信生成コマンド失敗または出力にスループット／
  測定値がない場合に `FAIL`（非ゼロ終了）とし、VPP がない場合は `SKIP`／未実施のまま
  とします。

## 読み取り専用 VPP Binary API（v0.48.16）

- VPP CLI との統計／セッション比較、再起動時再接続のための
  `VPPBinaryReader`／`VPPBinaryMonitor`／`CompareVPPBinaryWithCLI`／
  `CLIStatsFromVPPOutput` を追加しました。[vpp-binary-api.ja.md](vpp-binary-api.ja.md)
  を参照してください。

## データプレーン統計の精度（v0.48.19）

- `show datapath` はパケット観測数とロック取得・競合を分離しました。`packets` は
  各転送ノード（ルーティング IPv4／IPv6 の prerouting/postrouting、ブリッジ L2
  IPv4／IPv6）でパケットごとに 1 回増え、`lock_acquisitions` はシャードロック取得
  ごと、`lock_waits`／`lock_wait_us` は競合した取得のみを記録します。複数ノードを
  通過する通信や所有シャード切替を含めてパケット数とロック数を照合できます。
- Go の `DatapathStats`／`ParseVPPShowDatapath` と Prometheus は
  `lock_acquisitions`／`arca_firewall_vpp_lock_acquisitions_total` を `packets`／
  `lock_waits` と分けて公開し、テストは既知のパケット／ロック数を照合します。

## プラグインの機能別分割（v0.48.21）

- セッション、NAT、QoS、IPS、統計、読み取り専用 API のモジュールヘッダとロック／
  バッファ所有を [vpp-modules.ja.md](vpp-modules.ja.md) に文書化し、`arca_fw.c` は
  ABI 互換のため単一翻訳単位を維持しつつ `arca_fw_modules.h` を読み込みます。

## VPP 初回パケット保持の統合（v0.48.23）

- ルーティング／ブリッジの IPv4／IPv6 検査経路が `ips_first_packet_gate` と上限付き
  初回パケットバッファ集計を使用し、Go パイプラインテストが 4 経路の許可／拒否の
  一度だけ動作を確認します。

## データプレーン診断（v0.48.24）

- `show security flow drop-statistics`、上限付き `security flow traceoptions`、
  ワーカー別パケットカウンタ（`show datapath` の `WORKER` 行と Prometheus）を追加しました。
  [diagnostics.ja.md](diagnostics.ja.md) を参照してください。

## 基準値取得条件

目標性能と測定条件は [ROADMAP.ja.md](../ROADMAP.ja.md) と
[performance.ja.md](performance.ja.md) に定義されています:

- 同一ハードウェアで VPP ワーカー数 **0（メインスレッドのみ）、1、2、4** を、一貫した
  RX キュー配置方針で比較する。
- ワーカー別パケット数、ロック待ち時間、スループット、新規接続／秒、損失、p99 遅延を
  記録する。
- コミット、セッション一覧、HA 同期、遅延 IPS 判定の影響を別々に測定する。
- 往復が別ワーカーに届く通信で、セッション／NAT ポートの一意性とクラス別合計レートが
  ワーカー数倍にならないことを確認する。設定変更／期限切れ後の古い判定で転送を再開しない。

## 基準値取得手順

`scripts/vpp-performance-baseline.sh` はラボホストで実行するとホスト非依存情報とライブ VPP
基準値を収集します:

```
scripts/vpp-performance-baseline.sh --report-dir build/vpp-baseline
```

- `vppctl`／VPP 接続がない場合は `SKIP` を表示し、ライブ基準値を未実施としてレポートに
  記録します（ホスト非依存検証には影響しません）。
- ラボホストでは VPP バージョン、インターフェース／ワーカー配置、`arca-fw show rules`、
  任意の `ARCA_BASELINE_TRAFFIC_CMD` 出力を記録し、JSON と Markdown レポートを出力します。
  ワーカー数 0／1／2／4 ごとに実行し、レポートを配布候補とともに保管します。

## 検証

- `internal/dataplane/vpp_coverage_test.go` は `vpp-plugin/arca_fw.c` にルーティング／
  ブリッジの IPv4／IPv6 フック、ロック／I/O フック、QoS フックが存在し、本書が対象経路と
  ワーカー条件を記載していることを確認します。
- ローカルの v0.48.8 検証ホストには VPP がないため、ライブ基準値測定は `SKIP`／未実施と
  報告し、上記手順で Debian／VPP ラボホストにて取得する必要があります。
