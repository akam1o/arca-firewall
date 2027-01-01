# アーキテクチャ

[English](architecture.md) | 日本語

転送データプレーンは VPP の `arca_fw_plugin`、管理プレーンは Linux です。

```
arcafwctl（対話形式 / 単発コマンド）
    │ Unix ソケット /run/arca-firewall/arcafw.sock 上の JSON
    ▼
arca-firewalld
    ├── 候補設定（set/delete/rollback で編集）
    ├── 確定済み設定 + 確定待ちコミット
    ├── 永続状態 /var/lib/arca-firewall/state.json
    ├── 確定済み設定 /etc/arca-firewall/config.json
    ├── 任意の HA マネージャ（Witness リース、:9443 ピア同期）
    └── データプレーン
          ├── VPP arca_fw_plugin（VPP 26.10）
          │     ├── ip4-unicast prerouting: セッション + DNAT/静的 NAT 内向き
          │     ├── ip4-output postrouting: ポリシー、セッション、SNAT/静的 NAT 外向き
          │     └── l2-output-ip4/ip6: 透過ブリッジのポリシー + セッション
          └── Linux 管理プレーン（nftables テーブル inet arca_fw_local）
```

## 設定モデル

- `address_books` は名前付きの IPv4/IPv6 アドレス・CIDR リストです。
- `applications` はプロトコルと宛先ポートの組、`application_sets` は名前付き
  アプリケーションの集合です。ポリシーは `application` で参照します。
- ゾーンはインターフェースの名前付きグループです。予約名 `local` は装置自身を表し、
  ポリシーの宛先ゾーンとしてのみ使用します。
- `interfaces` はインターフェースを 1 つのゾーンに割り当てます。転送ポリシー・NAT が
  使うインターフェースは VPP インターフェース名（例: `host-eth1`）、管理用は
  Linux インターフェース名（例: `eth0`）です。
- `nat_rules` は SNAT、DNAT、静的 NAT ルールを定義します。
- `policies` は順序付きリストで、送信元・宛先ゾーンの組の中で最初に一致したルールを
  適用します。転送ルールは VPP、`to-zone local` ルールは Linux 管理プレーンへ適用します。
- `flow` はセッションテーブル上限と TCP/UDP/ICMP の期限を設定します。
- ポリシーとアプリケーションは `tcp`、`udp`、`icmp`、`icmpv6`、`any` に対応し、
  TCP/UDP ポリシーはアドレス条件がなければ IPv4/IPv6 の両方に一致します。

`commit` と `commit check` で検証し、未定義のゾーン・アドレス帳・アプリケーション・
アプリケーションセット参照、不正なプロトコル・ポート・アドレス、NAT パラメータ、
重複ポリシー、不正な上限はデータプレーンに触れる前に拒否します。

## VPP プラグインへの対応

- デーモンはテキスト設定（`FLOW`、`IFACE`、`RULE`、`SNAT`、`DNAT`、`STATIC`）を
  生成し、`vppctl arca-fw load <file>` で原子的に読み込みます。
- `arca-fw-prerouting`（`ip4-unicast`）は 5 タプルでセッションを検索します。
  確立済みの順方向パケットには順方向 NAT、応答パケットには逆方向 NAT を適用します。
  DNAT／静的 NAT 内向きに一致する新規フローはルート検索前に宛先を変換し、
  保留セッションを作成します。
- IPv6 は `ip6-unicast` の `arca-fw-prerouting-v6` と `ip6-output` の
  `arca-fw-postrouting-v6` で同じ先頭一致ポリシー・セッション処理を行います。
  ICMPv6 エラー（タイプ 1〜4）は PMTUD/ND のため通過させ、IPv6 セッションも
  同じ 40 バイト bihash に格納します。
- `arca-fw-postrouting`（`ip4-output`）は新規フローの先頭一致ゾーンペアポリシーを
  評価し（送信元は変換前、宛先は DNAT 後）、セッションを作成して SNAT／静的 NAT
  外向き変換と送信元・ポート・チェックサムの書き換えを行います。
- SNAT ポート範囲はプロトコル・送信元 IP ごとに未使用ポートを割り当てます。
  枯渇時は新規フローを破棄し、既存セッションは維持して変換失敗件数を加算します。
- `vppctl arca-fw show rules` はルール一致件数、NAT 試行回数、全体統計
  （デフォルト破棄、セッション上限破棄、NAT 失敗、アクティブセッション、上限）を返します。
- `vppctl arca-fw show sessions` は変換前後の両端、プロトコル、適用ルール、残り有効期限を
  返します。
- 設定再読み込み時は、許可ルールと NAT ルールが残っているセッションを維持し、
  削除されたルールのセッションを削除します。

## 管理プレーンと復旧

- `to-zone local` ポリシー（IPv4/IPv6）は conntrack mark を使った Linux nftables テーブル
  `inet arca_fw_local` として描画します。装置自身が開始した通信は mark `0x1` を
  付与して応答を許可します。
- `commit` は検証・原子的適用の後に確定済み設定を更新します。
- `commit confirmed N` は候補を適用し、期限と直前の確定済み設定を永続化します。
  期限内に確定しなければ期限に直前の設定を復元します。
- デーモン起動時は最初にフェイルクローズ用の VPP 設定（ルール・インターフェースなし）を
  読み込み、永続化されたポリシーを復元するまで転送を拒否します。
- 適用失敗時は直前の設定を復元します。復元にも失敗した場合はフェイルクローズ設定を
  維持し、重大エラーを記録・ログ出力します。
- デーモンは NAT 失敗カウンタを監視し、新たな変換失敗をログ出力します。

## 可観測性とバックアップ

- VPP プラグインはセッションの開始・終了イベント（timeout、rule-removed、
  config-reload、tcp-close、tcp-reset）をリングに保持します。デーモンは毎秒取得して
  ログ出力し、直近イベントを `show system events` 用に保持します。
- `arca-firewalld` は `--metrics-addr`（既定 `127.0.0.1:9101`）で Prometheus
  テキストメトリクスを公開します。ポリシー別一致／判定、デフォルト／管理破棄、
  セッション上限破棄、NAT 変換失敗、アクティブセッション数／上限を含みます。
- `arcafwctl backup <file>` は確定済み設定を JSON バンドル（形式・バージョン・
  チェックサム・設定）として出力します。`restore` は形式・バージョン・チェックサムと
  設定検証を行い、コミットと同じ失敗時復元動作で原子的に適用し、永続化して
  確定待ちコミットを解除します。

## NAT プール・Twice NAT・ヘアピン NAT（v0.20）

- `internal/config` に `NATPools` と SNAT の `TranslateSourcePool`、送信元・宛先を
  同時変換する NAT ルール種別 `twice`／`hairpin` を追加しました。検証でプールの
  アドレス／ポート範囲、未定義プール、単一送信元とプールの排他、必須変換を確認します。
- `RenderVPPConfig` はプール SNAT に `SNAT_POOL`、twice／hairpin に `TWICE` を
  出力します。VPP プラグインはプールをルールごとの IPv4 アドレスリストとして解析し、
  空き変換ポートを持つ最初のプールアドレス／ポートを割り当て（ポート範囲なしでは
  送信元ポートを維持）、プール枯渇時は既存セッションを維持したまま新規変換を失敗させて
  `nat_failures` を加算します。
- Twice／hairpin ルールはプリルーティング（ポリシー評価前）で宛先変換、ポスト
  ルーティング（許可後）で送信元変換を同じセッションエントリで行い、双方向変換を
  提供します。`TraceFlow` もプール／twice／hairpin の変換を予測します。

## IPS 評価器検証と Suricata 対応範囲（v0.44）

- `validateSuricataConfig` は Suricata が `inline` モードで有効な場合に
  `verdict-command` を必須とし、`Engine.validateInlineEvaluatorLocked` が
  `commit check`／コミット／confirmed commit でコマンドの存在と実行権限を確認します
  （テストで `VerdictEvaluator` を注入した場合はパス確認を省略）。
- `scripts/suricata-live-validation.sh` は実機 Suricata のバイナリ／ルールと任意の
  pcap EVE アラート再生を検証します。新規フロー判定は VPP プラグイン＋デーモン判定
  ソケット＋`verdict-command` が担い、パケット／ストリーム検査は Suricata 本体の
  EVE／アラート経路です（同梱・ミラーなし）。

## 管理権限と復旧用設定（v0.43）

- `Engine.requestCommandLocked` が `request system configuration rescue save` を
  実装します。admin 限定（`configure` トークンスコープ）・監査対象で、確定済み設定を
  チェックサム付き `backupBundle` として `RescuePath`（モード 0600）へ保存します。
- `rollback rescue` は復旧用バンドルの形式／バージョン／SHA-256 と設定検証を確認して
  から候補を置き換えます。共有設定ロックを守り、即時適用は行いません。ファイルが
  存在しない／破損／不正な場合は候補を変更しません。
- `Config.RedactedClone` は読み取り／表示用に秘密フィールドを消去します。CLI の
  show configuration／display set／compare、gNMI `GNMIConfig`、NETCONF
  `get`／`get-config`、構造化 CLI 出力で伏せ字を使用します（Web／REST／gRPC は既に
  対応）。`backup` は復元用バンドルに秘密情報を含むため admin 限定です。

## データプレーンの差分適用と統計取得（v0.42）

- `arca_fw` プラグインは全体 `load` と差分 `update` を区別します。リロード時に
  旧ルール／NAT テーブルをスナップショットし、`update` では変更のないルール／NAT の
  カウンタを引き継ぎ、削除または定義が変更されたルール／NAT に該当するセッション
  だけを削除します（NAT ポート所有を解放）。影響のないセッション、NAT 変換、
  カウンタは維持されます。
- `VPPDataPlane.Apply` は初回適用後は `update`、初回／フェイルクローズ／復旧は
  `load` を使用し、`SyncPolicyRoutes` は差分更新を使用します。
- `show rules`、`show sessions`、`export sessions` は全シャードロックを取得しません。
  ルール／NAT カウンタは短いシャード別ロックで集計し、セッションはシャードごとに
  コピーしてロック解放後に整形・出力します。設定リロードとカウンタスナップショットは
  プラグイン設定ロックとシャードロックを一定順序で使用します。

## Web UI エディターと通信分析（v0.40）

- `internal/webui` に構造化候補エディターのエンドポイント
  （`/configuration/policy-move`、`/configuration/address`、`/configuration/nat`
  と `/api/configuration/*`）を追加しました。RBAC／CSRF／任意の `expected_hash` を
  検証し、候補スナップショットから CLI 同等の `insert`／`set`／`delete` コマンドを
  生成して `Engine.WebApply` を呼ぶため、ロック・監査・候補の意味論が CLI／NETCONF
  経路と一致します。
- `Engine.WebSnapshot` はアドレス帳、グローバル名前付きアドレス、候補ポリシー／NAT
  ルール、v0.38 の `config.AnalyzePolicyImpact` レポート（コミット前の差分＋影響
  レビュー）を含みます。
- `Engine.WebTrace`（`/trace`、`POST /api/trace`）は `Config.TraceFlow` で確定済み／
  候補設定の判定を評価し、一致するアクティブ／終了済みセッション、直近のセッション
  イベント、Suricata アラート、関連する監査ログを関連付けます。セッション詳細から
  事前入力済みトレースへ移動できます。

## YANG・NETCONF 部分更新・gNMI・個別リソース（v0.39）

- `internal/yang` は `arca-firewall.yang`（モジュール `arca-firewall`、名前空間
  `urn:arca-firewall:config:1.0`、リビジョン `2026-12-31`）を組み込み、NETCONF
  ケイパビリティを公開します。NETCONF hello で広告します。
- `internal/netconf/partial.go` は生の `<config>` XML をノード木へ解析し、
  `hostname`、`zones`、`interfaces`、`policies` に部分 `edit-config` 操作
  （`merge`、`replace`、`create`、`delete`、`remove`、`none`）を適用します。CLI
  編集と同じ `config` 正規化・検証を使い、無関係な設定を保持し、競合する
  create/delete を拒否し、merge は冪等です。操作／default-operation 未指定時は
  従来の全体置換を維持します。
- `internal/gnmi` は `github.com/openconfig/gnmi` を使い gRPC 上で gNMI の
  `Capabilities`、`Get`、`Set`、ONCE／POLL `Subscribe` を実装します。パスは
  `/config`、`/zones`、`/interfaces`、`/policies` に対応し、`Set` は
  `Engine.GNMIApply` に委譲して CLI と同等の検証で原子的に適用し、同一内容の
  再適用は no-op です。
- REST 個別エンドポイント（`/api/v1/config/zones/{name}` と
  `/api/v1/config/policies/{from}/{to}/{name}`）は `Engine.RESTPartialApply` を
  呼び、`expected_hash`／`If-Match` による楽観的競合拒否（HTTP 409）、無関係な
  設定／順序の保持、共通の検証・適用・ロールバック・リビジョン経路を使用します。
  Terraform プロバイダーはこれらのエンドポイントを使う `arca_firewall_zone` と
  `arca_firewall_policy` リソースを追加します。

## 日英文書索引と機能対応表（v0.49.1）

- [docs/README.ja.md](README.ja.md) で導入・設定・運用／復旧・自動化・リファレンスの
  目的別に全ガイドを整理し、[feature-matrix.ja.md](feature-matrix.ja.md) で
  現行候補の結果と過去の測定結果を分離して L3/L4 実通信未実施の機能を
  `Experimental` と明記します。[cli-comparison.ja.md](cli-comparison.ja.md) と
  [deployment-examples.ja.md](deployment-examples.ja.md) で CLI 対照表と検証済み
  構成例を公開します。

## 自動ビルドと配布（v0.49.0）

- GitHub Actions は Go 競合検出テスト、Debian 12/13 の VPP プラグインビルド、
  パッケージ作成・導入、実 API スモークテストを実行し、タグワークフローがチェックサム、
  CycloneDX SBOM、ライセンスレビュー、検証報告書、Sigstore 署名をまとめます。
  [release-automation.ja.md](release-automation.ja.md) を参照してください。

## 実装・検証範囲の棚卸し（v0.48.26）

- [feature-review.ja.md](feature-review.ja.md) が各機能を設定から観測まで追跡し、
  検証区分・未接続箇所を記録します。ラボ前提の機能は実 L3/L4 合格まで Experimental
  です。

## VPP Binary API と IPS の統合（v0.48.25）

- 生成 API ハンドラを `arca_fw.api.c` と `setup_message_id_table()` でプラグイン
  メッセージ ID オフセット付きで登録し、QoS モニターに再接続／CLI 比較を追加します。
- IPS ゲートは保留／拒否を区別し、時刻付き上限付きワーカー別保持スロットとタイムアウト
  回収を行います。ラボの L3/L4 検証合格まで両機能は Experimental です。

## データプレーン診断（v0.48.24）

- `security flow traceoptions` はファイル／match／records／duration／max-size を制限し、
  `show security flow drop-statistics` は破棄／NAT／ゾーン／ワーカーカウンタを表示します。
  VPP プラグインはワーカー別パケット観測数を記録し `show datapath` と Prometheus で
  公開します。

## VPP 初回パケットゲート（v0.48.23）

- ルーティング／ブリッジ IPv4／IPv6 経路が上限付き初回パケット保存／解放／回収を
  行う `ips_first_packet_gate` を呼び、元ワーカーで転送を再開します。

## 読み取り専用 VPP Binary API ビルド統合（v0.48.22）

- CMake が `arca_fw.api` バインディングを生成して読み取り専用 API ハンドラをコンパイルし、
  GoVPP 互換リーダーが QoS スナップショット取得と CLI 比較を提供します。

## VPP プラグインの機能別分割（v0.48.21）

- モジュール所有ヘッダ（`arca_fw_sessions.h`、`nat.h`、`qos.h`、`ips.h`、`stats.h`、
  `api.h` を `arca_fw_modules.h` に集約）がモジュール別のロックとバッファを文書化し、
  `arca_fw.c` は単一翻訳単位を維持します。

## IPS 判定経路の索引化（v0.48.20）

- VPP プラグインは判定キャッシュと保留要求をフローキーハッシュバケットで索引化し、
  重複要求を抑止し、ワーカー起動失敗時は同期 I/O フォールバックなしで障害方針を
  適用します。

## データプレーン統計の精度（v0.48.19）

- プラグインのパケットカウンタは各転送ノード通過ごとに増加し、シャードロック取得数／
  競合は別カウンタとして `show datapath`、Go `DatapathStats`、Prometheus で公開します。

## GoVPP と実 VPP の接続（v0.48.18）

- `vpp-plugin/arca_fw.api` は読み取り専用の統計／セッション／QoS メッセージを定義し、
  `arca_fw_api_handlers.c` は生成 API ハンドラ骨格を持ちます。Go の
  `VPPBinaryRPC`／`VPPRPCReader` は注入した GoVPP 互換 RPC トランスポートを
  `VPPBinaryReader` に適合させます。

## 初回パケット転送再開と古い判定（v0.48.17）

- `FirstPacketPipeline` は `AsyncVerdictQueue` と `FirstPacketBuffer` を組み合わせ、
  一度だけの許可再開、拒否破棄、満杯／タイムアウト回収、世代ベースの古い判定無効化
  （`Reset`／`Reload`）を実現します。

## 読み取り専用 VPP Binary API（v0.48.16）

- `VPPBinaryReader`／`VPPBinaryMonitor` は読み取り専用のバイナリ API 統計／セッション
  取得と再起動時再接続を管理し、`CompareVPPBinaryWithCLI` と
  `CLIStatsFromVPPOutput` がバイナリ結果を VPP CLI スナップショットと比較します。

## データプレーン監視とベンチマーク（v0.48.15）

- VPP プラグインの `show datapath` はワーカー数、シャード数、パケット数、ロック待ち
  回数／マイクロ秒、インライン判定カウンタを報告し、Go の
  `ParseVPPShowDatapath`／`DatapathStats` とデーモン Prometheus が
  `arca_firewall_vpp_*` メトリクスを公開します。ベンチマークスクリプトは通信生成失敗や
  測定値欠落を拒否します。

## QoS の並列化（v0.48.14）

- `qos_apply` は不変設定からロックなしで分類し、選択クラスのみ
  `qos_class_locks[idx]` でトークンバケットのポリシング／レートとカウンタを保護します。
  クラス別共有バケットでワーカー間の合計レートを維持し、無関係クラスは競合しません。

## ポリシー・NAT 検索と段階的期限回収（v0.48.13）

- VPP 設定ロード時にゾーンペア別候補リスト `pair_rule_head`／`rule_next` を構築し、
  パケット検索は該当ゾーンペアのみを先頭一致順に走査します。
- シャード別 `cleanup_cursor` と `fw_sessions_cleanup_step` がパケット処理中に期限切れ
  セッションを上限バッチで回収します。回帰テストは非一致ルール追加後の先頭一致／NAT
  同等性を確認します。

## IPS 判定の並列化（v0.48.12）

- `AsyncVerdictQueue` は複数バックグラウンドワーカー、保留／キャッシュ索引による重複
  抑止に対応し、`Submit` は非ブロッキング、ワーカー 0 は障害方針へ飽和します。VPP
  プラグインは 4 個の判定 pthread を起動します。

## IPS 初回パケット保持（v0.48.11）

- `suricata.FirstPacketBuffer` はフローごとの初回パケットをパケット数、バイト数、待ち
  時間で制限します。`OnVerdict` は許可ペイロードを一度だけ返却し拒否時は破棄、
  `Expire`／`Clear` はタイムアウト／リロードで回収します。VPP プラグインは上限付き
  バッファ定数／集計フックとリロード時消去を追加します。

## セッション・NAT・QoS の並列処理（v0.48.10）

- セッションインデックス操作はフローキーで選択する 64 本のストライプ `hash_locks`、
  NAT ポート所有は IP／プロトコル／VRF で選択する 64 本の `nat_port_locks` と回転する
  原子的割り当てヒントを使用します。
- `qos_enabled` により QoS 未設定時はパケット経路と `qos_apply` で分類／ロックを省略し、
  有効時は `qos_lock` 共有のクラス別トークンバケットでワーカー間の合計レートを維持します。
  並行設定更新／統計参照テストがエンジン同期を確認します。

## 非同期 IPS 判定分離（v0.48.9）

- VPP パケット経路は `inline_verdict_async` を呼び、キャッシュヒットは即時返却、
  それ以外は上限付きキュー（256）へ登録して専用 pthread ワーカーが処理します。
  保留中フローはセッションを作成せず保留し、転送ワーカーは外部 I/O 中にシャード
  ロックを保持せず短い判定ミューテックスだけを取得します。
- キュー満杯は障害方針を適用して `inline_queue_drops` を増やし、設定リロードは
  `verdict_gen` を進めてキャッシュ／キューを消去し旧世代の処理中結果を破棄します。
  `internal/suricata.AsyncVerdictQueue` が遅延／障害／タイムアウト／満杯／並行動作を
  モデル化・テストします。

## VPP 処理範囲と並列基準値（v0.48.8）

- `docs/vpp-coverage.ja.md` はルーティング／ブリッジ別 IPv4／IPv6 ノード、シャード／
  ハッシュ／NAT／QoS ロック、同期インライン判定 I/O、未対応機能を整理します。
- `scripts/vpp-performance-baseline.sh` は VPP 情報、`show rules`、任意の通信出力、基準値
  条件を JSON／Markdown レポートへ記録し、VPP がない場合はスキップします。
  `internal/dataplane/vpp_coverage_test.go` がプラグインフックと文書範囲を確認します。

## リリース検証の自動化（v0.48.7）

- `scripts/release-validation.sh` は各チェックの必須フラグ、状態（`PASS`／`FAIL`／
  `SKIP`／`NOT RUN`）、所要時間、理由、コマンドを記録し、Python で環境情報と
  `release_ready` を含む JSON、JUnit XML、Markdown レポートを生成します。
- 必須チェックはすべて `PASS` が必要で、スキップ／失敗／欠落がある場合は
  `release_ready=false`、阻止一覧、非ゼロ終了となります。任意のラボスクリプトは
  スキップ可能です。Makefile ターゲットと自己試験でレポート生成と阻止動作を確認します。

## QoS 実測と対応範囲（v0.48.6）

- `internal/qos` のパケット別結果はキューに入ったパケットでもクラス／入力・出力 DSCP
  メタデータを保持し、テストは未マーキング IPv4／IPv6 の一致クラスマーキングと未一致
  DSCP 保持を確認します。
- VPP `arca_fw` はルーティング IPv4／IPv6 の DSCP マーキングとトークンバケットの
  ポリシング／レート制限を適用します。キュー型シェーピング／優先度スケジューリングと
  ブリッジ QoS は VPP では未実装です（`docs/qos.ja.md` に記載）。Go エンジンはキュー
  処理／シェーピング／優先度／遅延をモデル化します。
- `scripts/qos-live-validation.sh` は任意の iperf3 スループット、受信側 DSCP 取得、
  DSCP マーキングプローブを追加します。

## エンドツーエンド DHCP 応答サーバ（v0.48.5）

- `dhcp.UDP4Responder` は `net.PacketConn` で DHCPv4 パケットを解析し、ハンドラ
  （デーモンサーバまたはリレイ）を呼び出して応答を送信元へ返します。
- デーモンのエンドツーエンドテストは、arca-firewall 自身を応答サーバとして実 UDP の
  クライアント／サーバ交換、`giaddr`／オプション 82 リレイ転送、更新、再起動永続化、
  DHCPv6-PD／RA プレフィックス更新を確認します。

## Junos 風 CLI の整合性（v0.48.4）

- `rollback load <revision>` を `rollback <revision>` の候補読み込み専用エイリアス
  として追加しました。arca-firewall では安全性のため `rollback <revision>` も候補のみ
  です。`commit confirmed` は分省略時を既定 10 分とします。
- 補完は `rollback load` とリビジョン候補、`commit confirmed` の既定値／分数候補を
  返します。
- 共通 CLI 受入テストと `scripts/cli-consistency-validation.sh` が階層移動、候補編集、
  set 出力往復（ポリシー順序／inactive 状態、QoS、DHCP）、ロールバック、確定付き
  コミットを検証し、文書に arca-router との動作差を記録します。

## IPS 検査範囲とタイミング（v0.48.3）

- `HandleSuricataAlert` は EVE 通知タイムスタンプからフロー／送信元遮断適用までの
  検知後遮断遅延（last/max/avg/count）を記録し、Prometheus ゲージ／カウンタを公開します。
- `handleInlineVerdict` は allow／drop／失敗／タイムアウトカウンタに加えて同期判定の
  評価遅延（last/max）を記録します。障害方針の動作は変更せず pass／drop をテストします。
- `scripts/suricata-live-validation.sh` は PCAP 再生時間、EVE 通知タイムスタンプ、
  任意の判定コマンドアダプターの allow／drop 出力と遅延を検証し、文書で新規フロー判定と
  パケット／ストリーム検査を分けて記載します。

## VPP データプレーンへの QoS 適用（v0.48.2）

- `RenderVPPConfigAt` は `config.QoSConfig` から `QOS_LINE`、`QOS_DEFAULT`、
  `QOS_CLASS`、`QOS_CLASSIFIER` を出力します。
- VPP プラグインは QoS クラス／クラシファイアを解析・保持し、ロード時にクラス参照を
  解決して IPv4/IPv6 パケットを分類、IPv4 TOS／IPv6 traffic-class の DSCP を書き換え
  （IPv4 チェックサム更新）、クラス別トークンバケットのポリシング／レート制限を適用し、
  `vppctl arca-fw show qos` でパケット／バイト／破棄を表示します。設定リロードで
  QoS 実行時トークン／カウンタを初期化します。
- `scripts/qos-live-validation.sh` は実機 VPP の QoS 状態を確認し、任意で受信側 DSCP
  値／プローブを実行し、VPP 利用不可時はスキップします。

## DHCP・IPv6 永続化と実通信検証（v0.48.1）

- `dhcp.Runtime.Snapshot`／`Restore` は有効な DHCPv4 リースと DHCPv6-PD 委譲
  プレフィックスを保存・復元し、`Server.RestoreLeases` は期限切れ・プール外を除外、
  `PDClient.RestorePrefixes` は更新タイマーを再開します。
- デーモン状態に `dhcp.server_leases`／`dhcp.pd_prefixes` を保存し、起動時に設定適用後
  復元し、DHCP／PD メッセージ処理時に永続化します。
- `scripts/dhcp-ipv6-live-validation.sh` は実 `dnsmasq`／`dhclient` を使った任意の
  ネットワーク名前空間スモークテストを実行し、利用不可時はスキップします。

## PKI と証明書管理（v0.48）

- `config.PKIConfig` は信頼する CA バンドル／CRL とローカル証明書／秘密鍵ペアを
  warn-days とサービス紐付け付きで `security pki` 配下に保持し、検証と
  set／human／JSON／NETCONF XML 往復に対応します。
- `internal/pki` は PEM／DER 証明書と CRL を解析し、中間 CA を含むチェーン検証、
  CRL 署名と `thisUpdate`／`nextUpdate` 検証、失効シリアルと期限切れ／未到達証明書の
  拒否、鍵ペア一致、期限通知、ファイル内容による更新検出を行います。
- `Engine.validatePKILocked` は `commit check`／コミット時に無効／期限切れ／失効 PKI を
  拒否し、`PollPKI` は通知と更新イベントをログに記録して登録済み管理 TLS 再読み込み
  （`webui`／`restapi` の `ReloadTLS`）と IPsec／VPN 再接続
  （`VPPDataPlane.ReconnectVPN`）を実行します。`show security pki` は CA／証明書状態、
  通知、再読み込みカウンタを表示します。mTLS クライアント認証も同じ pki チェーン／CRL
  検証を使用します。

## QoS とトラフィック制御（v0.47）

- `config.QoSConfig` は line-rate、既定転送クラス、転送クラス（キュー、優先度、
  DSCP マーキング、シェーパ、ポリサー、キュー上限）、クラシファイア（プロトコル、
  宛先ポート、CIDR、DSCP、対象クラス）を `class-of-service` 配下に保持し、検証と
  set／human／JSON／NETCONF XML の往復に対応します。
- `internal/qos.Engine` は設定をスナップショットし、クラシファイアを名前順に評価して
  分類し、送出 DSCP マーキング／保持、クラス別トークンバケットポリシング、キュー上限、
  line-rate 上限付きクラス別シェーピング、優先度スケジューリングを実行します。
  `Process` はパケット別結果とクラス別スループット／遅延／破棄／DSCP レポートを返します。
- デーモンの `show class-of-service`（`show security qos` エイリアス）は設定済み
  クラス／クラシファイアを表示し、`Engine.RunQoSSimulation` は稼働設定に対して
  状態を変更せずパケットを評価します。VPP データプレーンの QoS オフロードは未実装で、
  Go エンジンを強制・レポートモデルとして使用します。

## DHCP と IPv6 アドレッシング（v0.46）

- `config.ServicesConfig` は DHCPv4 サーバー／リレイ／クライアント、DHCPv6-PD
  クライアント、ルーター広告を `system services` 配下に保持し、プール／サブネット、
  ライフタイム、インターフェース、`pd-client` 参照を検証します。set／human／JSON／
  NETCONF XML で往復します。
- `internal/dhcp` は DHCPv4 パケットの marshal／parse、リースサーバー
  （DISCOVER/OFFER/REQUEST/ACK/NAK/RELEASE/DECLINE、T1 更新、期限切れ）、リレイ転送
  （giaddr、ホップ、オプション 82）、クライアント状態機械、DHCPv6-PD の
  Solicit/Advertise/Request/Reply/Renew（IA_PD／IAPREFIX）、テスト用委譲サーバー、
  委譲プレフィックスから導出したプレフィックスオプション付き ICMPv6 ルーター広告の
  marshal／parse を実装します。
- `dhcp.Runtime` は有効設定に合わせてサービスを再構成し、未変更のサーバー／PD 状態を
  保持します。`Engine.syncRuntimeLocked` から適用され、デーモンメソッドが
  サーバー／リレイ／PD 処理を提供し、`show system dhcp`／`show system
  router-advertisement` が実行時状態を表示します。

## ポリシー回帰テスト（v0.45）

- `config.PolicyTest` は `Config.PolicyTests` に名前付きフローを保持し、
  `set security regression-test <name> ... expect <permit|deny>` で設定します。
  set／human／JSON／NETCONF の設定経路で保存・往復でき、ゾーン、プロトコル、
  アドレス、ポート、期待判定を検証します。
- `Config.RunPolicyTests` は候補設定に対して `Config.MatchFlow` で全テストを評価し、
  稼働状態を変更せずにテスト名・期待判定・実際の判定・一致ルール・フローを返します。
  `commit check detail` は影響分析にレポートを追加し、不一致時は一覧をエラーとして
  返します。通常の `commit check` と `commit` は検証／適用のみを維持します。

## ポリシー変更の影響分析（v0.38）

- `config.AnalyzePolicyImpact` は `Config.MatchFlow` を使い、ポリシーから導出した
  代表的なテストフロー、データプレーンの `Session` レコードから変換したアクティブ
  セッション、確定済みの有効な `to-zone local` 許可ポリシーから導出した管理アクセス
  試験フローについて、確定済み設定と候補設定の判定を比較します。
- `commit check detail` は候補設定を検証後、設定を適用・変更せずに分析を実行します。
  レポートには追加／削除／変更／順序変更されたポリシー、判定が変わるテストフロー、
  拒否または別ルール一致となる影響アクティブセッション、候補ポリシー判定や
  `management allowed-sources` の絞り込みによる管理アクセス喪失リスクを表示します。
  通常の `commit check` は検証のみのコマンドとして維持します。
- 分析は読み取り専用の参考情報で、コミット抑止や状態永続化は行いません。

## Suricata 同期型インライン IPS（v0.37）

- `config.SuricataConfig` に `InspectionTimeout`（ms）、`VerdictSocket`、
  `VerdictCommand` を追加し、`mode inline`（エイリアス `sync`／`synchronous`／
  `inline-ips`）をリアクティブな `ids`／`ips` と併存させます。`config.Policy.Inspect`
  は `then inspect` または `then permit inspect` で設定し、許可ポリシー限定として
  検証します。
- `RenderVPPConfig` は `INLINE_SOCKET`、`INLINE_TIMEOUT_MS`、`INLINE_FAILURE`、
  有効な検査対象許可ポリシーの `INSPECT_RULE <rule-key>` を出力します。`arca_fw`
  プラグインはルールごとの `inspect` フラグと同期ソケット設定を解析します。検査対象
  ルールに一致する新規フロー（IPv4／IPv6 ルーティング postrouting と L2 ブリッジ
  経路）では Unix ソケットへ `CHECK <family> <proto> <src> <sport> <dst> <dport>
  <from-zone> <to-zone> <rule-key>` を送信し、タイムアウトまで待って `DROP` なら
  セッションを作成せずパケットを破棄します。ソケット失敗／タイムアウトは
  `INLINE_FAILURE` に従い、プラグインカウンタは `show inline` で表示します。
- `internal/suricata.VerdictServer` がデーモン所有の Unix ソケットで要求を受け付けます。
  デーモンは一致ポリシーが有効な検査対象許可ポリシーであることを確認し、注入された
  `VerdictEvaluator` または `verdict-command` を実行する `CommandEvaluator`（標準入力
  JSON、標準出力 allow/drop）で評価し、タイムアウト／エラー時に
  `failure-policy pass|drop` を適用します。カウンタは `show security suricata` と
  `arca_firewall_suricata_verdict_*` メトリクスで公開し、サーバはコミット時の有効
  モード／ソケットに応じて起動・停止します。
- 検査状態（`SuricataInspectionOK`）は引き続き EVE の利用可否を表し、リアクティブ
  `ips` と同期 `inline` の両方で `failure-policy drop` 時にプラグインの検査ドロップ
  ゲートを適用します。

## NAT64・NPTv6・CGNAT（v0.36）

- `config.NAT64`（`security nat64`）は IPv6 プレフィックス、IPv4 プール、
  内側／外側インターフェース、静的 BIB エントリ、`DNS64` フラグを保持します。
  `VPPDataPlane.reconcileNAT64` は変更・削除されたエントリを削除して
  `nat64 add prefix`、`nat64 add pool address`、`nat64 add static bib`、
  `set interface nat64 in <inside> out <outside>` を適用し、適用済みフラグで
  未変更設定を省略します。`NAT64SynthesizeIPv6`／`NAT64ExtractIPv4` は
  32/40/48/56/64/96 のプレフィックス長で RFC 6052 埋め込みを実装します。
- `config.NPTv6Binding`（`security nptv6 binding`）はゾーン割り当て済み
  インターフェース、インターフェースごとに 1 バインド、IPv6 プレフィックス
  1..64 かつ相互に異なることを検証し、`set npt66 binding interface <iface>
  internal <prefix> external <prefix>` で反映し、削除時は VPP から削除します。
- `config.CGNATRule`（`security cgnat rule`）は IPv4 内側 CIDR、順序付き外側
  プール、ブロックサイズ 1..64512 を検証します。`Mapping` はポート
  1024..65535 上で決定的なラウンドロビンブロックを計算し、`BlocksPerOutsideIP`
  と総容量を返します。容量を超えるホストは枯渇として扱います。
  `RenderVPPConfig` は `CGNAT <name> <from> <to> <inStart> <inEnd> <outStart>
  <outEnd> <blockSize>` を出力します。`arca_fw` プラグインは最大 128 ルールを
  解析し、送信ポリシー処理で SNAT より先に適用し、NAT ポートテーブルでホスト
  ブロック内のポートを確保し、ブロック／ポート枯渇時に `nat_failures` を加算
  します。
- `show security nat64|nptv6|cgnat` とメトリクス
  （`arca_firewall_nat64_enabled`、`arca_firewall_nptv6_bindings`、
  `arca_firewall_cgnat_rules`）が状態を公開します。NAT64／NPTv6 は VPP の
  `nat64`／`npt66` プラグインに依存し、DNS64 合成は外部リゾルバが行います。

## WireGuard・IKEv2 リモートアクセス（v0.35）

- `config.WireGuardInterface`（`security wireguard interface`）と
  `config.WireGuardPeer`（`security wireguard peer`）が VPP WireGuard
  インターフェースとピアを定義します。`VPPDataPlane.reconcileWireGuard` は
  インターフェースを作成（`wireguard create ...`）し、リネーム・アドレス・MTU・
  up 化、有効ピアの追加（allowed IP 付き）、`ip route add <allowed-ip> via
  <iface>` ルート登録を行います。失効／無効ピアは有効ビューから除外し、ピア
  変更時は失効ピアとルートを含めない構成でインターフェースを再作成します。
  インターフェースは `IFACE <name> <zone>` として描画され、ゾーンポリシーが
  送信元アドレスでクライアント別アクセス制御を行います。
- `config.IKERemoteAccess`（`security ike remote-access`）は `ra_<name>` 有効
  IPsec プロファイル（トンネル `ipsec-ra_<name>`、クライアント別リモート ID、
  セレクタ、任意のクライアント別 PSK 上書き）を導出します。VPP IKEv2 の
  既存 reconcile 経路を再利用し、失効時は有効プロファイルから除外して VPP
  プロファイル、ルート、トンネルを削除し SA を切断します。スプリット／フル
  トンネルは `local-subnet` の保護プレフィックスまたは `0.0.0.0/0`／`::/0` で
  表現します。
- `show security wireguard`、`show security ike remote-access`、メトリクス
  （`arca_firewall_wireguard_interfaces`、`arca_firewall_wireguard_peers`、
  `arca_firewall_ike_remote_access_clients`）が有効／失効状態を公開します。

## マルチ WAN・ポリシーベースルーティング（v0.34）

- `config.WANLink`（`routing-options wan-link`）がアップリンクのインターフェース、
  ゲートウェイ、任意の ICMP プローブとしきい値、優先度、一意な VPP FIB テーブル
  （省略時は 1000 以降を自動割り当て）を保持します。`config.PolicyBasedRoute`
  （`routing-options policy-based-route`）は送信元ゾーン、送信元／宛先、プロトコル、
  宛先ポートに一致して WAN リンクを選択します。
- `routing.WANMonitor` が失敗／成功しきい値と間隔に従って回線状態を追跡します。
  `Engine.PollWAN`（コミット／起動後にも呼び出し）がプローブし、同一ファミリの正常
  WAN へのフォールバックを含む有効 PBR ルールを計算して
  `DataPlane.SyncPolicyRoutes` を呼び、WAN 別とメインテーブルのデフォルトルートを
  `SyncRoutes` へ統合します。`show security wan` と Prometheus メトリクスが回線
  状態、プローブ数、有効 PBR 数を公開します。
- `VPPDataPlane.SyncPolicyRoutes` は
  `PBR <from-zone|any> <src-csv> <dst-csv> <proto> <port> <table>` 行を含むプラグイン
  設定を再描画します。VPP プラグインは `PBR` を順序付きルールとして解析し、IPv4／
  IPv6 prerouting フィーチャノードでルート検索前に
  `sw_if_index[VLIB_TX]` を選択 FIB テーブルへ設定し、選択テーブルをセッションの
  `pbr_table` に保存します。確立済みの順方向パケットは固定されたセッションテーブルを
  使用し、逆方向パケットは通常の逆セッション／戻り経路検索を使用します。固定
  セッションの経路を維持するため、有効な WAN のテーブルデフォルトルートは保持し、
  メインデフォルトルートは最も優先度の高い正常 WAN に従います。HA セッション同期は
  `pbr_table` を任意の 16 番目のトークンとして運びます。

## 透過型ブリッジファイアウォール（v0.33）

- `config.BridgeDomain` が一意な VPP ドメイン ID（`1..16777215`）とゾーン割り当て
  済みメンバーインターフェースを持つ名前付き透過 L2 ブリッジドメインを保持します。
  CLI、スキーマ、JSON／NETCONF XML、人間向け表示・set 表示が `bridge-domain` に
  対応します。
- `VPPDataPlane.reconcileInterfaces` が適用時に `set interface l2 bridge <iface>
  <domain-id>` でメンバーを接続し、削除メンバーを `set interface l3 <iface>` で
  切り離します。`RenderVPPConfig` は `BRIDGE <name> <id> <members>` を出力します。
  VPP 再起動後はインターフェースとプラグイン設定とともにブリッジ所属を復旧します。
- VPP プラグインは `arca-fw-l2-ip4`／`arca-fw-l2-ip6` ノードを `l2-output-ip4`／
  `l2-output-ip6` フィーチャアークへ登録し、設定読み込み時にインターフェースで有効化
  します。ノードは Ethernet（任意の VLAN タグを含む）と IPv4／IPv6 ヘッダーを解析し、
  入力側／出力側ブリッジメンバーのゾーンで先頭一致ポリシー、Screen、共有ステートフル
  セッションを評価します。ARP／非 IP フレームと IPv6 ND（ICMPv6 タイプ 133〜136）／
  ICMPv6 エラー（タイプ 1〜4）を許可し、ブリッジ通信には NAT を適用しません。

## SNMPv3・パケットキャプチャ・サポートバンドル（v0.32）

- `internal/snmp` は読み取り専用 SNMPv3/USM UDP エージェント（SHA/SHA-256 認証、
  AES-128-CFB 暗号化、Get/GetNext/GetBulk/探索 Report）を実装します。
  `config.SNMPConfig`（`system snmp`）が待ち受けアドレス、エンジン ID、USM
  ユーザーを保持します。デーモンはコミット時に `syncRuntimeLocked` でエージェントを
  更新し、`Engine.SNMPData` が CLI ステータス／Prometheus カウンタと整合する
  `1.3.6.1.4.1.32473` 配下の OID を公開します。
- `internal/capture` は対象を絞った `tcpdump` 実行を組み立て、パケット境界でのみ
  PCAP を書き換えてパケット数・バイト上限を適用します。`Engine.captureLocked` は
  ゾーン／インターフェース解決、キャプチャディレクトリへの 0600 書き込みを行い、
  admin 権限を要求します。
- `Engine.SupportBundle` は manifest、伏せ字済み設定／status／audit／sessions を含む
  tar.gz を作成します。秘密情報とキャプチャファイルは既定で除外し、
  `include-secrets` は RBAC 有効な admin のみ許可、`include-captures` は明示的に
  キャプチャを追加します。`arcafwctl support-bundle` がデコードしてローカルへ
  書き込みます。

## 外部認証・API トークン・mTLS（v0.31）

- `internal/config` は `system auth` 配下に `AuthConfig` を追加します。RADIUS／
  TACACS+ サーバーとユーザー／グループのロール対応、OIDC プロバイダ（issuer／
  client／JWKS／クレームとロール対応）、mTLS の CA／CRL とロール対応、権限限定 API
  トークン（ロール、スコープ、有効期限、失効）を保持します。
- `internal/auth.Service` はリクエストごとに稼働設定を読みます。RADIUS PAP（UDP、
  Filter-Id／Class グループ）、TACACS+ ASCII ログイン（TCP、GETDATA 継続）、
  OIDC RS256/384/512 JWT の JWKS 検証（issuer／audience／有効期限）、mTLS 証明書の
  CA 検証とリクエストごとの CRL 再読み込み、定数時間の API Bearer トークン照合を
  行います。解決したロールとスコープはエンジン（`SetExternalIdentity`／
  `token:<name>`）へ渡し、`Engine.authorizeLocked` がロール順位とスコープを検査します。
- REST／Web の HTTPS サーバーは mTLS 設定時にクライアント証明書を要求し
  （`VerifyClientCertIfGiven`）、ローカル／外部 Basic、Bearer トークン／OIDC、mTLS を
  受け付けます。gRPC は外部認証設定時に Bearer／Basic メタデータを受け付け、未設定時
  のみ従来の信頼された識別子を維持します。トークン失効・有効期限切れ・CRL 失効後の
  リクエストは拒否されます。

## 設定履歴・監査ログ・RBAC・gRPC（v0.19）

- `Engine` は設定 `Revision` と `AuditEntry` をデーモン状態ファイルへ永続化します。
  成功した commit は実行者・コメント付きでリビジョンを追加し、`rollback 0` は候補を
  破棄、`rollback N` は過去リビジョンを候補へ読み込み、`show | compare rollback N`
  はそのリビジョンとの差分を表示します。
- CLI／NETCONF／gRPC の変更操作は、実行者・操作・結果・伏せ字済み詳細（pre-shared-key、
  パスワード、トークン、シークレットをマスク）で監査エントリを記録します。
  `show system commit` と `show system audit` で履歴を表示します。
- `RBACConfig`（`set system rbac ...`）がユーザー、ロール（`read-only`、`operator`、
  `admin`）、既定ロールを定義します。`Engine.Authorize` を
  `ExecuteForAuthorContext`、NETCONF RPC、gRPC API で適用し、実行者は
  `arcafwctl --user`／`$USER`、NETCONF SSH ユーザー名、gRPC の request `user`／
  `x-arca-user` メタデータから取得します。
- `internal/grpcapi` は標準 protobuf `Struct` のリクエスト／レスポンスで
  `arca.firewall.v1.Firewall/Execute` を提供します（既定待ち受け `127.0.0.1:9444`、
  `--grpc-addr` で変更・無効化）。リクエストは同じ
  `ExecuteForAuthorContext`／`LoadForAuthor`／`RestoreForAuthor` 経路へ渡します。

## 冗長 Witness・メンテナンスモード・ローリング更新（v0.30）

- `ARCA_HA_WITNESS` は Witness ベース URL のカンマ区切りを受け付けます。
  `Config.WitnessURLs` を正規化し、マネージャが過半数クォーラム `len/2+1` を
  計算します。取得はクォーラム数の許可が必要で、失敗時の部分許可は解放します。
  更新は各 Witness の `/lease/renew` を試し、再起動・失効した Witness には
  `/lease/acquire` をフォールバックします。クォーラムを失うと降格します。
- 降格と停止は先に転送を停止（`SetLease(0)`、インターフェースダウン）してから
  到達可能な Witness リースを解放します。新しいアクティブも同じ Witness 群の
  過半数を必要とするため、分断で 2 台が同時に転送することはありません。
- メンテナンスモードは `ARCA_HA_MAINTENANCE` または
  `ARCA_HA_MAINTENANCE_FILE`（既定 `/var/lib/arca-firewall/ha-maintenance`）の
  存在で判定します。有効な間、アクティブはドレイン／降格してリースを解放し、
  スタンバイは取得をスキップします。ステータスに Witness／クォーラム／保持数と
  メンテナンス状態を表示します。ローリング更新手順は `docs/ha.ja.md` に記載します。

## HA 差分同期・仮想 MAC・経路監視（v0.18）

- HA 同期ペイロードは任意の設定（ハッシュ変化時のみ送信）、全体セッションフラグ、
  `SYNC` 更新と `DEL` 削除からなる差分 `sessions_delta` を運びます。初回同期、定期
  全体同期（`ARCA_HA_FULL_SYNC_SECONDS`）、失敗後復旧では全体スナップショットを送信し、
  ピア同期失敗時は全体再同期フラグを立てます。
- VPP プラグインは無関係なセッションを維持したまま更新・削除を適用する
  `arca-fw sync sessions <file>` を追加しました。Go データプレーンの `SyncSessions`
  とエンジンが HA 差分を転送します。
- `vpp-ifaces.conf`／セットアップスクリプト／HA インターフェース制御が
  `virtual-mac <mac>`（または `ARCA_HA_VIRTUAL_MAC` フォールバック）に対応し、昇格時に
  適用します。
- HA マネージャは `ARCA_HA_PATH_INTERVAL_MS` 間隔で `ARCA_HA_PATH_TARGETS` を ICMP
  ping で監視し、`ARCA_HA_PATH_FAILURES` 回連続失敗で Witness リースを解放して降格
  します。スタンバイは自身の経路が異常な間は取得を抑制します。ステータスに経路状態と
  直近のリーダー中断時間を表示します。

## IPFIX・Syslog・通信量上位・パケット診断（v0.17）

- `internal/config` に IPFIX コレクタ／Syslog レシーバの `telemetry` 設定と、
  詐称・ポリシー前後 NAT・ゾーンペアポリシー判定を予測する `TraceFlow` を追加しました。
- `internal/telemetry` が RFC5424 Syslog 送信と最小 IPFIX エクスポータ
  （テンプレート 256/257、変換前後端点、パケット／バイト数、終了時刻、ルールキーを
  含むデータセット）を実装します。
- VPP プラグインはセッション別パケット／バイトカウンタを記録し `SESSION` 行へ追加し、
  Go データプレーンは旧 12 フィールドと新 14 フィールドの両方を解析します。デーモンは
  稼働設定からテレメトリを構成し、`PollEvents` のセッションイベントで Syslog を送信し、
  監視ループから `ExportTelemetry` で現在セッションを IPFIX エクスポートします。
- CLI 表示拡張: ポリシー `detail` とゾーン絞り込み、セッションのプレフィックス／ポート／
  プロトコル絞り込み、`summary`、`top-talkers`、パケット診断の予測と観測セッション比較、
  `| display json`／`| display xml` 構造化表示、`| no-more` の無視処理。

## DoS 対策・レート制限・送信元詐称対策（v0.16）

- `internal/config` にゾーン単位の `ZoneProtection` 設定（最大セッション数、
  セッション／パケットのトークンバケットのレート・バースト、anti-spoof、許可送信元
  プレフィックス／参照）を `security zones security-zone <zone> protection` 配下に
  追加しました。`RenderVPPConfig` は `ZONE_PROTECT <zone> <max> <rate> <burst>
  <packet-rate> <packet-burst> <anti> <allowed-csv>` 行を出力します。
- VPP プラグインはゾーンごとの保護状態、アクティブセッション数、秒単位のトークン
  バケットを保持します。anti-spoof と packet-rate はプリルーティングで新規フロー
  パケットに適用し、max-session と session-rate はポストルーティングで新規セッション
  確定時に適用します。既存セッションはレートバケット対象外で、ゾーン別破棄を個別に
  計上します。
- `arca-fw show rules` は `ZONE <zone> <session-drops> <rate-drops> <packet-drops>
  <spoof-drops> <active-sessions>` 行を出力し、Go データプレーンが
  `zone:<zone>:<reason>` カウンタへ解析します。`show security zones protection` が
  設定とカウンタを表示し、Prometheus は
  `arca_firewall_zone_drops_total{zone,reason}` を公開します。

## VLAN・LACP ボンド・VRF（v0.15）

- `internal/config` は VLAN サブインターフェース（`VLANs`）、LACP ボンド
  （`Bonds`）、VRF（`VRFs` テーブル ID）、インターフェース VRF 割り当て
  （`InterfaceVRFs`）をモデル化します。標準の `interfaces` 階層が `vlan`、
  `lacp mode ... members`、`zone`、`vrf` と削除コマンドを提供し、検証で VRF
  テーブル重複、VLAN の親／ID 重複、ボンドメンバー重複、ゾーン未割り当てを拒否します。
- `RenderVPPConfig` は VRF 所属インターフェースに
  `IFACE <iface> <zone> <vrf-table>` を出力します（それ以外は 3 フィールド）。
  VPP `arca_fw` プラグインは任意の VRF フィールドを解析してインターフェースごとに
  保持し、40 バイトのセッションキーに VRF を含め、セッションごとに順方向・逆方向の
  VRF ID を記録します。SNAT ポート割り当ても送信元 VRF ごとに分離します。HA
  セッション同期は VRF ID を含み、旧スナップショットも互換受理します。
- `vpp-ifaces.conf`、`arca-firewall-vpp-ifaces.sh`、HA の
  `VPPInterfaceController` が `vlan <id>` サブインターフェースと `bond`
  宣言／メンバー追加に対応し、VPP の `create sub-interfaces`、`create bond`、
  `bond add` コマンドを使用します。既存のホストインターフェース／rx-queues の
  挙動を維持します。

## SRX ポリシーモデル・DNS・スケジュール・診断（v0.14）

- `internal/config` にグローバル名前付きアドレス（静的アドレスと `dns-name` を持つ
  `NamedAddress`）、`AddressSet`、毎日の `Schedule`、ポリシーの `description`／
  `scheduler-name`／ログ指定、組み込みアプリケーション（`arca-https`、`arca-http`、
  `arca-ssh`、`arca-dns`、`arca-icmp`）を追加しました。
- ポリシーは `SourceAddressRefs` / `DestinationAddressRefs` で名前付きアドレスや
  セット（`[ a b ]` リストを含む）を参照し、解決時に名前付きアドレス、DNS 結果、
  アドレスセットを具体的な CIDR へ展開して `MatchFlow`、VPP ルール描画、Linux
  nftables 管理セットに使用します。
- `Engine` は commit／起動時に DNS を解決し、`RefreshDynamic` を定期的（監視ループで
  5 秒ごと）に実行します。解決済み DNS 結果またはスケジュールの有効状態が変化すると、
  確定済み設定の定義を変えずに稼働設定を再適用します。スケジュール状態は描画時に評価
  します（`RenderVPPConfigAt`、`RenderLocalRulesetAt`）。
- `Config.PolicyDiagnostics` はポリシーを inactive、shadowed（同じゾーンペアの先行
  ポリシーに包含）、unused（一致 0 件）、used に分類し、
  `show security policies diagnostics` / `show security policy-diagnostics` で
  シャドウ元と理由を含む表を表示します。ポリシーのログ指定は `PollEvents` で明示的な
  `session-init` / `session-close` ログ行を追加します。

## Junos SRX 風 CLI（v0.13）

- v0.13.1 では論理階層単位の `up`/`top` とプロンプト前の `[edit ...]` 表示、
  現在階層に限定した `show`/`show | display set` 描画
  （`Config.RenderSubtree`/`RenderSetSubtree`）、既存候補へ原子的に適用する
  `load set`/`load set terminal`（`load override` は置換）、標準 `interfaces` と
  一意な省略入力の解決、成功時のみロックを解放する `commit and-quit`、
  `show`/`run show` の出力パイプライン（`match`・`except`・`count`）を追加しました。
  クライアントは編集コンテキストを show 要求と共に送り、デーモンが限定表示と
  出力フィルタを適用します。

- `internal/config` に SRX 階層（`security zones security-zone`、
  `security policies from-zone ... to-zone ... policy`、`security address-book`、
  `applications`）を実装し、従来の短縮構文を互換エイリアスとして維持します。
  ポリシーは追加任意フィールド `inactive` を持ち、無効ポリシーはポリシー判定、
  VPP／nftables 描画、メトリクス、セッション理由表示から除外されます。
- `SetPolicyActiveCommand`、`InsertPolicyCommand`、`RenamePolicyCommand` は順序付き
  ポリシーリストを操作し、`match` と `then` は個別に編集・削除できます。
  `RenderSet` は `set`/`deactivate` 行を出力し、`ApplyConfigContent` が
  `load set|merge|override` 用に読み込みます。
- `internal/cli` が文脈依存補完（`Tab`、`?`）、`edit` コンテキストでの相対コマンド
  連結、`up`/`top` 移動、履歴編集付き raw ターミナル行エディタを提供します。
  `arcafwctl` が対話コンテキストを管理し、完全なコマンドをデーモンへ送ります。
- エンジンは設定モードからの運用表示 `run show ...`、`show configuration | display set`、
  activate/deactivate/insert/rename、set 形式読み込みの `LoadFor` を追加し、
  `show security policies` で候補と稼働の状態を表示します。共有 CLI／NETCONF ロックと
  commit／rollback の挙動は従来どおりです。

## VPP マルチワーカー対応（v0.12、v0.29 でシャード化）

- `arca_fw` プラグインはパケット経路の可変状態を 64 シャード（`ARCA_NUM_SHARDS`）へ
  分割します。各シャードはスピンロック、セッション配列／フリーリスト、アクティブ
  セッション数、ルール／NAT ヒットカウンタ、ゾーン保護のトークンバケット／破棄カウンタ、
  Screen 状態を保持します。グローバルなセッションインデックス（短時間の `hash_lock`）が
  各フローキーを `(所有シャード、インデックス、世代)` へ対応付け、順方向／逆方向パケットが
  同じ所有シャードへ到達するようにし、古いエイリアスは世代チェックで拒否します。
- パケットノードはロック外で解析し、パケットタプルからホームシャードを選んで設定検査と
  検索のためロックを取得し、必要なら所有シャードへ切り替えます。確立済みパケットは
  シャードロック下でシャード別状態のみ更新します。SNAT ポートの一意性はグローバルな
  NAT ポート所有ハッシュと新規割り当て／解放時のみのロックで維持します。設定リロードと
  CLI 操作は全シャードロックを昇順取得し、グローバルなアクティブセッション数とゾーン別
  アクティブセッション数はアトミックカウンタを使用します。`show rules` はシャード別
  カウンタを集計し `SHARDS 64` を表示します。
- 時刻は現在の VPP スレッドの `vlib_time_now(vlib_get_main())` から取得します。
- `vpp-ifaces.conf` で任意の `rx-queues <n>`（セットアップスクリプトと HA インターフェース
  制御）に対応し、ホストインターフェース RX キューを VPP ワーカーへ分散できます。
  ワーカー数別のラボ測定結果と v0.29 の設計は `docs/performance.ja.md` を参照してください。

## 管理制御・ESP フィルタ・ロック（v0.11）

- 任意の `management.allowed_sources` は `inet arca_fw_local` の nftables
  インターバルセットと新規管理接続の破棄ルールとして描画され、NETCONF SSH サーバでも
  SSH ハンドシェイク前に検査されます。
- `arca_fw` プラグインは設定された IPsec プロファイルから `IPSEC_LOCAL <local>
  <remote>` ディレクティブを受け取ります。ローカル IPsec ESP ペアは転送ポリシーを
  バイパスし、通過 ESP（IP プロトコル 50）はゾーンポリシーで評価され、
  `protocol esp` で一致指定できます。セッションはプロトコル `esp` として記録されます。
- 候補設定は共有ロック（`Engine.AcquireLock` / `ReleaseLock`）を持ち、CLI 接続
  （`cli-<id>`、`configure` で取得し `exit` または切断で解放）と NETCONF セッション
  （`netconf-<sid>`、`<lock>` で取得し `<unlock>` または切断で解放）で共有されます。
  変更操作はロックを検査し、ロックエラー／`lock-denied` を返します。
- デーモンのリモートサブネット IPsec ルートはトンネルインターフェースを指し、
  トンネル停止時は破棄（`dpo-drop`）になるため、保護対象通信が平文へフォールバック
  しません。

## Suricata 連携（v0.10、v0.22 拡張）

- `internal/suricata` が設定された Suricata EVE JSON ファイルを追尾し、
  `alert`/`drop` イベントを解析して `Engine.HandleSuricataAlert` を呼びます。
  v0.22 では EVE ログの利用可否・読み取り可否もエンジンへ通知します。
- エンジンは直近 200 件のアラート、シグネチャ／カテゴリ／重要度別カウンタ、期限付き
  送信元ブロックマップ、IPS モードの 5-tuple フローブロックマップをメモリに保持します。
  期限切れはデーモンの監視ループが削除し、`vppctl arca-fw clear blocks`／`block` と
  `arca-fw clear flow-blocks`／`block-flow` で VPP プラグインへ反映します。
- VPP `arca_fw` プラグインは最大 4096 件の IPv4/IPv6 送信元プレフィックス（アドレス／
  CIDR）と最大 1024 件のフローブロックを保持し、IPv4/IPv6 の prerouting でセッション
  検索前に一致パケットを破棄します。ブロックはメモリ上のみで、VPP／デーモン再起動時に
  消えます。`inspection drop|pass` はフェイルクローズ IPS の転送ゲートを制御します。
- `show security suricata` は設定、検査状態、直近アラート、ブロック送信元／フローを
  表示し、メトリクスはアラート件数、ブロック中送信元／フロー数、検査状態を公開します。
- `suricata` 設定セクション以前の v0.1〜v0.8 の旧バックアップチェックサムは、
  v0.9 以前の JSON レイアウトで検証します。

## NETCONF（v0.9）

- `internal/netconf` が SSH サブシステム `netconf` と RFC 6242 チャンクフレーミングを
  実装します。許可公開鍵（`netconf_authorized_keys`）および／または
  `ARCA_NETCONF_PASSWORD` で認証します。
- RPC はエンジンのメソッドに対応します: `get`/`get-config` は running/candidate
  データストアを読み、`edit-config` は検証後に候補を置換、`validate` は候補を検証、
  `commit` と confirmed `commit` は `arcafwctl` と同じ `commitLocked` の適用・永続化・
  ロールバック経路を使用、`discard-changes` は候補を戻し、`cancel-commit` は確定待ち
  コミットをロールバックします。
- 設定は名前空間 `urn:arca-firewall:config:1.0` の XML として表現します。
  `edit-config` は候補全体を置換し、startup データストア、サブツリーフィルタは
  未実装です。候補の `<lock>`/`<unlock>` は CLI の設定ロックと共有されます（v0.11）。

## FRR 連携・BGP・OSPF・BFD・共通経路設定（v0.25、v0.28）

- `config.RoutingConfig` が FRR プロセス設定（設定ファイル、リロードコマンド、ルート
  同期）、BGP（ローカル AS／ルーター ID／ネイバー／ネットワーク）、OSPF（ルーター ID、
  ゾーン割り当て済みインターフェース／エリア）、BFD タイマーを保持します。BGP
  パスワードは描画設定で伏せ字、監査／Web 出力でも伏せ字になります。
- `internal/routing` が FRR 設定を描画し、`show ip route json`／IPv6 出力を選択された
  BGP／OSPF／OSPFv3／IS-IS ルートへ解析します。`RouteTable` は学習／変更／撤回ルートを
  追跡します。
- `VPPDataPlane.Apply` は生成 FRR 設定を原子的に書き込み（0600）、内容変更時のみ
  `<reload-command> --reload <config-file>` を実行します（失敗時は既存のフェイルセーフ
  適用／復元経路を使用）。`ReadRoutes` は `vtysh` へ問い合わせ、`SyncRoutes` は管理
  パスを `ip route del/add <prefix> [table <id>] via <next-hop> <interface> [weight
  <n>] [preference <n>]` で VPP FIB へ同期し、IPsec ルートには触れません。
- `Engine.PollRouting` はデーモン監視ループで実行され、設定済み静的ルートと学習した
  動的ルートをマージし、next-hop のインターフェース・VRF テーブル・ファイアウォール
  ゾーンを解決して、学習／変更／撤回イベントをログ・集計し、エラーを記録し、
  ルートテーブルを VPP へ同期します。VPP ルートがアクティブな出力インターフェースを
  指すため、収束後のゾーンペアポリシーはアクティブルートのゾーンに従います。
  `show security routing`、`show route`、`show bgp summary` とルーティング Prometheus
  メトリクスで状態を公開します。

## REST API・Terraform・Ansible（v0.24）

- `internal/restapi` が `--rest-addr`（既定で無効）で HTTPS 専用 REST API を提供し、
  TLS 証明書／鍵とユーザーファイルによる HTTP Basic 認証を必須とします。宣言的な
  完全設定エンドポイント（`PUT /api/v1/config`、`POST /api/v1/validate`）、
  status／config 読み取り、監視読み取り（sessions、policies、NAT、zones、network、
  system、audit）を公開します。
- `daemon.Engine` に `RESTConfig`、`RESTValidate`、`RESTApply` を追加しました。
  正規化した提案設定を確定設定と比較し、同一の適用はデータプレーン適用や新規
  リビジョンなしで `changed:false` を返します。検証は変更前に実行するため、無効な
  更新は確定／候補／確定待ち／稼働状態を変更しません。データプレーン適用失敗時は
  既存の復元経路を使用します。有効な変更は確定待ちを解除し、リビジョンを記録し、
  状態を永続化して監査します。
- REST の書き込み／検証は RBAC 有効が必要（適用は `admin`、検証は `operator`）、
  読み取りは認証済みユーザーなら可能です。完全な config／set 出力は
  `include_secrets=true` を指定した RBAC 有効な admin にのみ返し、それ以外は秘密情報を
  伏せます。
- `integrations/terraform-provider-arca-firewall` は REST API を使う独立した
  Terraform Plugin SDK v2 モジュールで、`arca_firewall_config` リソース／データソースを
  提供します。同一設定は no-op、JSON 差分は意味的に比較し、Read でドリフト検出、
  destroy は state のみ削除します。
- `integrations/ansible` に `akam1o.arca_firewall` モジュール
  `arca_firewall_config`（JSON／set 適用、validate による check mode、冪等な changed
  結果）と `arca_firewall_info` を追加しました。

## Web UI（v0.23）

- `internal/webui` が `--web-addr`（既定で無効）で HTTPS 専用の Web UI と JSON API を
  提供し、TLS 証明書／鍵とユーザーファイル（平文または sha256）による HTTP Basic
  認証を必須とします。
- ブラウザーセッションは HttpOnly/Secure/SameSite Cookie とセッションごとの CSRF
  トークンを使用し、変更ルートはすべてサーバー側で CSRF を検証します。RBAC は表示
  制御と独立してサーバー側で検証し、RBAC 無効時は Web 変更を拒否します。ロールは
  ロック・編集・比較・検証を `operator`、適用・確定を `admin` に対応付けます。
- `daemon.Engine` は `WebSnapshot`（ダッシュボード、ポリシー／NAT 追跡と終了状態を
  含むセッション、ポリシー、NAT ルール、ゾーンマトリクス、インターフェース、
  システム／HA、監査、秘密情報を伏せた候補／確定／差分、候補ハッシュ）と
  `WebLock`／`WebUnlock`／`WebApply`／`WebCheck`／`WebCommit` を公開します。
- 候補編集は CLI／NETCONF と共有するロックと `load merge` 相当を使用します。
  Commit Check は `validate` として認可し、Commit はエンジンロック下でレビュー済み
  候補ハッシュを原子的に検証するため、比較後に変更された候補は拒否されます。操作と
  拒否は監査ログへ記録します。
- 確定待ちの一時適用は既存のデーモンタイマーと永続化状態を利用し、全画面に期限・
  残り時間を表示します。ブラウザー切断後やデーモン再起動後もロールバック／確定を
  維持します。

## Suricata IPS・脅威情報フィード（v0.22）

- `internal/suricata` は引き続き EVE JSON を追尾し、Watcher は EVE ログの
  利用可否・読み取り可否をエンジンへ通知します（`SetSuricataInspectionHealth`）。
- `config.SuricataConfig` に `mode`（`ids`/`ips`）と `failure_policy`
  （`pass`/`drop`）を追加しました。IPS モードの `HandleSuricataAlert` は
  `block-timeout` 期限付きの 5-tuple フローブロックを登録し（`SetFlowBlocks`）、
  `block-alerts` は引き続き送信元ブロックを追加します。
- エンジンは検査状態を保持し、IPS モードかつ `failure-policy drop` で検査利用不可の
  場合に VPP プラグインの検査ドロップゲート（`SetInspectionPolicy`）を適用します。
  状態変化はログ、メトリクス、`show security suricata`／`show system status` に
  反映します。
- `config.ThreatFeeds` と `internal/threatfeed` がプレーンテキストの IPv4/IPv6/CIDR
  フィードを取得・解析します。`Engine.PollThreatFeeds` は期限の来たフィードを更新し、
  前回の正常エントリをデーモン状態へ保存し、取得／解析失敗時は保持して通知し、
  プラグインの送信元ブロックリストを同期します。
- `arca_fw` プラグインの送信元ブロックリストは IPv4/IPv6 プレフィックス（CIDR、最大
  4096 件）を保持し、IPv4/IPv6 prerouting で確認する 1024 件の 5-tuple フローブロック
  リストと、インライン検査フェイルクローズ時に通過通信を破棄する `inspection_drop`
  ゲートを追加しました。

## IPsec（v0.8、v0.21・v0.28.1 拡張）

- `config.Config` は従来の `IPsecProfiles` に加え、v0.28.1 の `security ike`
  （`IKEProposals`、`IKEPolicies`、`IKEGateways`）と `security ipsec`
  （`IPsecProposals`、`IPsecPolicies`、`IPsecVPNs`）階層を保持します。
  プロポーザルとポリシーは再利用可能で、`EffectiveIPsecProfiles()` が各 VPN を
  バインド先 `st<N>.0` トンネルインターフェースとゲートウェイから local／remote
  アドレスとゾーンを解決して従来プロファイルと同じモデルへ変換します。
- 各有効プロファイルは VPP の IKEv2 プラグインと IPsec プラグインで適用します。
  従来プロファイルでは IPIP トンネルを作成して `ipsec-<profile>` にリネームし、
  VPN では interfaces 管理のバインド先トンネル（`bind-interface st0.0` なら `st0`）を
  使用し、必要に応じて決定的なアドレスを割り当て、`arca_fw` プラグインでゾーンへ
  割り当て、IKEv2 プロファイル（PSK または RSA 署名／証明書、IPv4/IPv6 ID・
  トラフィックセレクタ、responder、プロポーザル変換、任意の `disable natt`／
  `udp-encap`）を設定し、各リモートセレクタのルートをトンネルのみ経由で追加します
  （WAN への平文フォールバックなし）。
- `set ipsec local-key <file>` は VPP のグローバルローカル秘密鍵を設定します
  （`set ikev2 local key`）。証明書プロファイルは `auth rsa-sig cert-file` で相手の
  PEM 証明書を設定し、VPP 26.10 はその公開鍵で相手の RSA 署名を検証します。
- VPP 26.10 のプロファイルはローカル／リモート各 1 範囲の TS のみ保持します。複数の
  `local-subnet`/`remote-subnet` ペアはプロファイル用の最小包含 CIDR に正規化し、
  設定された各リモートセレクタのルートを追加します。
- 既定の変換方式は AES-CBC-256 + HMAC-SHA2-256-128（IKE は modp-2048 も）で、
  プロポーザル階層から対応する暗号化／整合性／DH アルゴリズムを選択できます。
  パッケージは `vpp-crypto-engines` に依存します。
- コミット時、変更のない有効 IPsec プロファイルの IKEv2 SA は維持し、変更・削除された
  プロファイルは削除して再作成します。VPN を削除しても interfaces 管理のバインド先
  トンネルは維持します。プラグイン設定に `IFACE <tunnel> <zone>` と
  `IPSEC_LOCAL <local> <remote>`（IPv4 または IPv6）を含め、保護対象通信に
  ゾーンポリシーを適用します。
- `arca_fw` プラグインはローカル生成パケット、同一インターフェースの IKE UDP
  500/4500 レスポンス、ローカル端点ペアの ESP（プロトコル 50）／ESP-in-UDP
  （UDP 4500）を IPv4／IPv6 の postrouting でバイパスし、ローカル終端の IPsec 通信を
  可能にします（内側パケットはゾーンポリシーを通ります）。

## HA（v0.7）

- `internal/ha` が Witness リースによるアクティブ／スタンバイ管理を実装します。
  各ノードは期限切れのプラグインリースとダウン状態の VPP データインターフェースで
  起動します。Witness リースを取得したノードのみが昇格し、VPP インターフェースと
  アドレスを復元して短い転送リースを設定します。アクティブ中はデーモンが更新します。
- Witness リースの更新失敗、デーモン停止、フリーズ時は VPP プラグインのリースが
  失効し、prerouting が転送パケットを破棄します。降格ノードはインターフェースも
  ダウンさせます。
- アクティブはハートビートごとに確定済み設定とセッションスナップショットを
  `POST /ha/sync` でスタンバイへ送信します。スタンバイは通常の検証・適用・永続化経路で
  設定を適用し、`vppctl arca-fw import sessions` でセッションテーブルを置き換えます。
- プラグインは `vppctl arca-fw lease <秒|off>`、`export sessions`、
  `import sessions <file>` に対応します。スナップショットには IPv4/IPv6 の変換前後
  両端、プロトコル、ルール、残り有効期限、応答状態を含みます。
- HA 設定は環境変数（`/etc/arca-firewall/ha.env`）から読み込みます。管理プレーンは
  ノードローカルのため、両ノードの `mgmt -> local` ポリシーで `tcp/9443` を許可する
  必要があります。

## 試験用フック

障害注入検証のため、デーモンは `--hooks-dir`（既定 `/run/arca-firewall`）のファイルを
確認します。`fail-apply` は次の適用を 1 回失敗させ、`fail-restore` はその後の復元を
失敗させます。
