# VPP プラグインの機能別分割（v0.48.21）

[English](vpp-modules.md) | 日本語

v0.48.21 では、単一コンパイル単位と動作を維持しつつ、VPP プラグインの責務を文書化
したモジュールへ段階的に分割します:

| モジュール | ヘッダ | 責務 | ロック所有 | バッファ所有 |
| --- | --- | --- | --- | --- |
| Sessions | `vpp-plugin/arca_fw_sessions.h` | パケットのセッション検索／作成、シャードセッション、回収カーソル | シャード別ロック、ストライプ `hash_locks`、リロード時は全シャードを固定順 | シャード別セッション配列 |
| NAT | `vpp-plugin/arca_fw_nat.h` | SNAT／DNAT／static／CGNAT 書き換え、ポート所有 | 変換後 IP／プロトコル／VRF 別 `nat_port_locks`、原子的 `nat_port_hint` | なし（パケット内書き換え） |
| QoS | `vpp-plugin/arca_fw_qos.h` | 分類、DSCP マーキング、クラス別ポリシング／レート制限 | ロックなし分類、共有トークンバケット／カウンタにクラス別 `qos_class_locks` | なし（DSCP 書き換え） |
| IPS | `vpp-plugin/arca_fw_ips.h` | インライン判定キャッシュ／キュー、判定ワーカー、上限付き初回パケットバッファ | 判定ハッシュ／キャッシュ／保留に `verdict_mu`、外部 I/O 中シャードロックなし | 上限付き初回パケットバッファ（64 パケット／256 KiB）、上限付き判定キュー／キャッシュ、リロード時 `verdict_gen` で消去 |
| Statistics | `vpp-plugin/arca_fw_stats.h` | シャード別／グローバルカウンタ、`show rules`／`show qos`／`show datapath` | シャード別スナップショット、クラス別 QoS ロック、原子的データプレーンカウンタ | なし |
| API | `vpp-plugin/arca_fw_api.h`、`arca_fw.api` | 読み取り専用バイナリ API メッセージ／ハンドラ、GoVPP 互換リーダー | CLI と同じスナップショット規則、GoVPP モニターが一括読み取りを直列化 | API 応答メッセージのみ |

`vpp-plugin/arca_fw_modules.h` が各モジュール所有ヘッダを包含し、`arca_fw.c` から
読み込まれます。分割は段階的で、ABI 互換のためコンパイル済みプラグインは単一の
翻訳単位を維持します。

## ロックとバッファの所有規則

- 転送ワーカーは外部 IPS 判定ソケット I/O 中にシャードロックを保持しません。判定
  ワーカーがソケット I/O を所有し、上限付きキュー／キャッシュと初回パケットバッファで
  通信します。
- セッション索引参照はストライプハッシュロック、NAT ポート所有は IP／プロトコル／VRF
  別ストライプ、QoS レート制御はクラス別ロックを使用し、分類は不変設定を参照します。
- 設定リロードは全シャードロックを固定順で取得し、モジュール状態を更新して新しい
  判定世代で IPS バッファ／キャッシュを消去します。
- 監視／API 参照はスナップショットのみで転送状態を変更しません。

## 検証と分割前後の比較

- `internal/dataplane/vpp_modules_test.go` はモジュールヘッダの所有／ロック／バッファ
  記載、`arca_fw.c` のモジュールマップ読込、本書の所有表を確認します。
- 分割前後の判定・変換同等性は `TestPolicyFirstMatchAndNATTranslationEquivalence`
  （先頭一致・NAT 変換）、`TestRenderVPPConfigQoSAndPluginHooks`、プラグインソース
  フックテストで回帰確認します。
- 分割前後の転送性能は Debian／VPP ラボホストで `scripts/vpp-performance-baseline.sh`
  を 0／1／2／4 ワーカー条件で実行して比較します。ローカルホストには VPP がないため、
  ライブ比較は `SKIP`／未実施として報告し、成功を主張しません。

