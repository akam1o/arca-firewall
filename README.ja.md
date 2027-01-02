# arca-firewall

English | [日本語](README.ja.md)

**arca-firewall** は VPP ベースのデュアルスタック IPv4/IPv6 ゾーン単位ステートフル
ファイアウォールです。IPv4 の SNAT、DNAT、静的 NAT に対応し、`arca-firewalld` が設定の永続化・候補設定とコミット・
自動復旧を、`arcafwctl` が対話形式と単発コマンドを提供します。

転送データプレーンは VPP 26.10 の `arca_fw_plugin` プラグインです。管理インターフェースは
Linux に残し、`to-zone local` ポリシーは Linux nftables の管理プレーンで適用します。
目的別ドキュメント索引（導入・設定・運用／復旧・自動化・リファレンス）は
[docs/README.ja.md](docs/README.ja.md)、機能ごとのサポート区分と制約は
[docs/feature-matrix.ja.md](docs/feature-matrix.ja.md)、CLI 対照表は
[docs/cli-comparison.ja.md](docs/cli-comparison.ja.md)、構成例は
[docs/deployment-examples.ja.md](docs/deployment-examples.ja.md)、
データプレーンの採用理由と制約は [docs/feasibility.ja.md](docs/feasibility.ja.md)、
実装構成は [docs/architecture.ja.md](docs/architecture.ja.md) を参照してください。

## 機能

### ステートフル検査と運用

- インターフェースのゾーン割り当て、送信元・宛先ゾーンごとの先頭一致ポリシー、
  未一致・ゾーン未割り当て通信の拒否。
- 転送ポリシーと管理通信ポリシー（`to-zone local`）の分離。
- TCP、UDP、ICMP/ICMPv6 Echo のステートフル検査とセッション有効期限の設定。
- IPv6・デュアルスタック転送、ICMPv6、近隣探索（ND）、経路 MTU 探索（ICMPv6
  Packet Too Big）。
- ルールごとの一致件数（`show security policies`）と、変換前後の両端・プロトコル・
  適用ルール・有効期限・判定理由を含むセッション表示（`show security flow session`）。
- 許可ルール削除のコミットで既存セッションを失効。
- セッションテーブル上限の設定。追跡できない新規通信を拒否し、拒否件数を記録。
- `configure` での候補編集（Junos SRX 風の階層、`edit`・`up`・`top`、Tab 補完、`?`、
  相対 `set`/`delete`）、`show | compare`、`show configuration | display set`、
  `load set|merge|override`、`commit check`、`commit check detail`、`commit`、`commit confirmed <分>`、`rollback`。
- 確定待ちの自動ロールバックは CLI 切断、デーモン再起動、停止中の期限超過に対応。
- 適用失敗時は直前の設定を復元し、復元にも失敗した場合は転送を停止して障害を記録。

### アドレス帳・アプリケーションセット・ポリシー診断

- IPv4/IPv6 アドレス・CIDR をまとめた名前付きアドレス帳
  （`source-address-book` / `destination-address-book`）。
- プロトコルと宛先ポートを持つ名前付きアプリケーションとアプリケーションセット。
  アプリケーションセット参照ポリシーは含まれるアプリケーションのいずれかに一致。
- `show security policy-match ...` で適用ルール、判定理由、一致条件、先頭一致順の
  全一致ルールを表示。
- `show security flow session` に `REASON` 列を追加。
- 未定義参照は `commit check` / `commit` で適用前に拒否。

### 可観測性とバックアップ

- VPP プラグインがセッション開始・終了イベントを記録し、デーモンがログ出力します
  （journald）。直近のイベントは `arcafwctl show system events` で確認できます。
- Prometheus メトリクスを既定で `http://127.0.0.1:9101/metrics` に公開します
  （`arca-firewalld` の `--metrics-addr`）。ポリシー別の許可・拒否件数、デフォルト／
  管理破棄、セッション上限破棄、NAT 変換失敗、アクティブ／上限セッション数を
  含みます。
- `arcafwctl backup <file>` は確定済み設定を形式バージョンとチェックサム付きの
  JSON バンドルとして出力します。
- `arcafwctl restore <file>` はバックアップを検証して原子的に適用し、再起動後も
  維持します（別ホストへの復元にも利用可能）。

### Junos SRX 風 CLI（v0.13）

- `edit`・`up`・`top` による階層コンテキストと、相対 `set`/`delete`/`activate`/
  `deactivate`/`insert`/`rename` 操作。`up` は名前を含む論理階層単位で戻り、
  `[edit ...]` は入力プロンプトの前の行に表示。
- `security zones`、`security policies`、`security address-book`、`applications` での
  文脈依存 Tab 補完と `?`、履歴呼び出しと行編集。
- `match` と `then` を個別に編集する `set`/`delete`、ポリシー順序と有効状態を管理する
  `insert`・`activate`・`deactivate`・`rename`。
- 設定モードの `show` と `show | display set` は現在の階層に限定され、相対コマンドを
  同じ階層で再適用しても差分なし。
- `load set` と `load set terminal` は既存候補設定へ原子的に適用し、`load override` は
  候補設定全体を置換。
- ゾーンの標準キーワードは `interfaces`（`interface` はエイリアス）。一意に決まる省略
  入力を受け付ける。
- `commit and-quit` はコミット成功時だけ設定モードを終了。`show`/`run show` は
  `match`・`except`・`count` のパイプを連結可能。
- 既存の短縮構文は互換エイリアスとして維持。構文と SRX との差異は
  [docs/cli.ja.md](docs/cli.ja.md) を参照。

### SRX ポリシーモデル・アドレスセット・DNS・スケジュール・診断（v0.14）

- グローバルアドレス帳（`security address-book global`）に名前付きアドレス、
  `dns-name`、`address-set` を定義し、ポリシーから名前やリスト
  （`source-address [ office-a office-b ]`、`any`）で直接参照可能。
- `arca-https` などの組み込みアプリケーションを定義なしで利用可能。
- DNS 解決結果を定期的に更新し、解決結果やスケジュール状態の変化時にデータプレーンを
  再適用。
- 毎日のスケジュール（`set security schedules ...`）と曜日指定。`scheduler-name`、
  `description`、`then log session-init`、`then log session-close` を個別に編集可能。
- `show security policies diagnostics` でシャドウ、未使用、無効、有効／使用中ルールを
  区別して表示。
- 構文・動作・制約は [docs/policies.ja.md](docs/policies.ja.md) を参照。

### VLAN・LACP ボンド・VRF（v0.15）

- `set interfaces <parent> vlan <id> [unit <name>] [zone <zone>]` による
  VLAN サブインターフェースのゾーン割り当て。
- `set interfaces <bond> lacp mode <active|passive|on> members <iface>...` による
  LACP／集約ボンドとゾーン・VRF 割り当て。VPP インターフェースセットアップスクリプトと
  HA 制御が VLAN サブインターフェースとボンドを作成。
- `set vrf <name> table <id>` と `set interfaces <iface> vrf <name>` による VRF。
  VPP プラグインはセッションキーに VRF テーブルを含め、アドレスが重複する空間を分離し、
  応答を正しい VRF へ対応付け。
- 設定と制約は [docs/network.ja.md](docs/network.ja.md) を参照。

### DoS 対策・レート制限・送信元詐称対策（v0.16）

- `security zones security-zone <zone> protection` 配下のゾーン単位設定:
  `max-sessions`、`session-rate`/`session-burst`、`packet-rate`/`packet-burst`、
  `anti-spoof`、`allowed-source`。
- 既存セッションは新規セッション／パケットのレートバケット対象外で、超過や詐称の
  新規フローを破棄してゾーン別に計上。
- `show security zones protection` と Prometheus
  `arca_firewall_zone_drops_total{zone,reason}` でゾーン別破棄カウンタを公開。
- 設定と制約は [docs/dos.ja.md](docs/dos.ja.md) を参照。

### IPFIX・Syslog・通信量上位・パケット診断（v0.17）

- `telemetry` 配下で IPFIX フローエクスポートと RFC5424 Syslog セッションログを設定し、
  `show system telemetry` で設定を表示。
- VPP プラグインのセッション別パケット／バイトカウンタとセッション表示の `summary`、
  `top-talkers`、プレフィックス／ポート／プロトコル絞り込み、`display json`／
  `display xml`／`no-more` に対応。
- ポリシー表の `detail` と `from-zone`／`to-zone` 絞り込み。
- パケット診断（`show security packet-trace` / `show security flow trace`）で
  詐称・NAT・ポリシー判定を予測し、観測セッションと比較。
- 構文と制約は [docs/telemetry.ja.md](docs/telemetry.ja.md) を参照。

### HA 差分同期・仮想 MAC・経路監視（v0.18）

- HA 同期は設定を変更時のみ送信し、セッションを差分同期（`vppctl arca-fw sync
  sessions` による `SYNC`/`DEL`）します。初回、定期（`ARCA_HA_FULL_SYNC_SECONDS`）、
  同期失敗後の復旧時は全体スナップショットを再送します。
- `vpp-ifaces.conf` の `virtual-mac <mac>`（またはフォールバックの
  `ARCA_HA_VIRTUAL_MAC`）でアクティブ／スタンバイのデータインターフェースに仮想 MAC を
  設定可能。
- 経路監視（`ARCA_HA_PATH_TARGETS`、間隔、失敗回数）でアクティブの経路障害時に Witness
  リースを解放して降格し、スタンバイ側の経路が異常な間は取得を抑制。
- `show system status` に経路監視状態と直近の中断時間を表示。
- 設定と制約は [docs/ha.ja.md](docs/ha.ja.md) を参照。

### 設定履歴・監査ログ・RBAC・gRPC（v0.19）

- `commit comment <text>`、`show system commit`、`rollback 0`/`rollback N`、
  `show | compare rollback N`、`save <file>` によるリビジョン履歴（デーモン状態へ永続化）。
- `show system audit [limit N]` で CLI／NETCONF／gRPC の実行者・操作・結果・詳細を
  記録し、シークレット値を伏せて表示。
- `set system rbac ...` による `read-only`／`operator`／`admin` ロールを CLI／
  NETCONF／gRPC 全体で適用。
- `127.0.0.1:9444` で gRPC 管理 API（`arca.firewall.v1.Firewall/Execute`、
  `google.protobuf.Struct`）を提供。
- 詳細と制約は [docs/history-rbac.ja.md](docs/history-rbac.ja.md) を参照。

### データプレーン診断（v0.49.8 配布候補）

`show security dataplane consistency` で設定世代・索引・NAT 所有・IPS・HA を確認し、`show system alarms` でリソース警報を表示します。[診断方法と制約](docs/dataplane-health.ja.md)

### 検証プロファイル（v0.49.7）

`release` プロファイルで CI と Debian 12/13 両パッケージの実測値を確認した場合のみ公開できます。[検証プロファイルの使い方](docs/release-validation.ja.md)

### 設定と稼働状態の差分検知（v0.49.6）

`show system configuration-drift` で VPP、nftables、FRR の管理対象を照合します。`request system reconcile` で差分を確認し、管理者が確認値を指定して復旧できます。[対象範囲と復旧手順](docs/configuration-drift.ja.md)

### 装置の機能診断（v0.49.5）

`show system capabilities` と Web UI の Dashboard で、利用可否・必須条件・理由を確認できます。[診断例と検証範囲](docs/capabilities.ja.md)

### 管理経路間の整合性（v0.49.4）

- REST・gNMI の書き込みは、共有ロック中、候補設定の編集中、`commit confirmed` の確定待ちに競合を返します。自動化で再試行する前に[競合の解消手順](docs/management-consistency.ja.md)を確認してください。
- NETCONF の部分編集を一括処理し、各経路の設定検証にインライン IPS 判定器と PKI の確認を追加しました。

### VPP と HA の改善（v0.49.3）

- GoVPP による統計取得・差分同期、設定のダブルバッファ化、IPS 初回パケットの保持・再投入を実装しました。
- Debian 12 の VPP と別 VM の [TRex](docs/vpp-binary-api.ja.md) を使い、V2 で 128k・256k pps の定常転送と設定変更中の転送を測定しました。計 12 試行で送信した 1,152 万パケットをすべて受信しました。
- [第三 VM の Witness を使った HA 試験](docs/ha.ja.md)では、切り替え後も既存の TCP 接続と UDP ソケットで通信できました。検証が残る機能は Experimental です。
- 新規 AF_PACKET ホストインターフェースの既定は V2 です。既存ポートは再作成まで変わりません。VPP 既定（26.10 では V3）に戻す場合は `/etc/arca-firewall/vpp.env` に `ARCA_VPP_AF_PACKET=default` を設定してください。

### 日英文書と機能対応表（v0.49.1）

- 導入、設定、運用・復旧、自動化、リファレンスの目的別ドキュメント索引を
  [docs/README.ja.md](docs/README.ja.md)／[docs/README.md](docs/README.md) に
  整理しました。
- 機能ごとのサポート区分、検証環境、L0～L6 結果、HA 結果、制約を現行候補と過去測定に
  分離して [docs/feature-matrix.ja.md](docs/feature-matrix.ja.md)／
  [docs/feature-matrix.md](docs/feature-matrix.md) に公開し、必要な実通信試験を
  終えていない機能を `Experimental` と明記しました。
- CLI 対照表（`arcafwctl`・Junos SRX・`arca-router`）を
  [docs/cli-comparison.ja.md](docs/cli-comparison.ja.md) に、検証済みの構成例を
  [docs/deployment-examples.ja.md](docs/deployment-examples.ja.md) に公開しました。
- バージョンを `0.49.1` に更新しました。

### 自動ビルドとリリース配布（v0.49.0）

- Debian 12／13 の CI ワークフローで、競合検出付き Go テスト、生成 API／GoVPP
  バインディングによる VPP プラグインビルド、Debian パッケージの作成・導入、実 VPP
  API スモークテストを実行するようにしました。
- GitHub Releases 自動化（`scripts/release-artifacts.sh`）を追加し、`SHA256SUMS`、
  `release-manifest.json`、CycloneDX SBOM、ライセンスレビュー、検証報告書を生成し、
  CI で Sigstore 署名を行います。
- ライセンスレビュー／SBOM スクリプト、文書、リリース検証チェックを追加しました。
  実際の GitHub Actions 実行とキーレス署名はローカルでは `NOT_RUN` です。
- バージョンを `0.49.0` に更新しました。

### 実装・検証範囲の棚卸し（v0.48.26）

- v0.49.1 の機能対応表向けに、設定入力・検証／適用・観測・検証区分・未接続箇所・
  残課題・サポート区分をまとめた機能追跡表を
  [docs/feature-review.ja.md](docs/feature-review.ja.md)（日英）に追加しました。
- ローカルの L3/L4 は `NOT_RUN`／`SKIP` と記録し、v0.48.25 の Binary API、IPS、
  診断は **Experimental** のまま維持しました。空実装／TODO はありませんでしたが、
  ビルド対象外の生成 API とモデル／モック依存を明記しました。
- 文書網羅テストを追加し、リリース検証文書を更新しました。

### VPP Binary API と IPS の統合状況（v0.48.25）

- 生成 `arca_fw.api.c`／`setup_message_id_table()` とプラグインメッセージ ID オフセットで
  読み取り専用 VPP 26.10 Binary API ハンドラを登録し、QoS 再接続／CLI 比較とライブ検証
  スクリプトを追加しました。
- IPS 判定の保留／拒否を区別し、時刻付きの上限付きワーカー別保持スロットとタイムアウト
  回収、ルーティング／ブリッジ IPv4／IPv6 の UDP／TCP SYN ライブ検証フックを追加しました。
- 両機能は **Experimental** と明記し、ローカルでは実 L3/L4 検証が `NOT_RUN` です。
  Debian／VPP ラボのスクリプトが必要です。

### データプレーン診断（v0.48.24）

- `show security flow drop-statistics`、上限付き `security flow traceoptions`
  （file／match／records／duration／max-size、0600 出力）、ワーカー別パケットカウンタ
  （`show datapath` の `WORKER` 行＋Prometheus）を追加しました。
- 診断、トレース上限、パーサ、メトリクスのテストを追加し、文書とバージョンを
  0.48.24 に更新しました。

### IPS 初回パケット保持の VPP 統合（v0.48.23）

- IPv4／IPv6 のルーティング／ブリッジ検査経路が上限付きバッファの保存／解放／回収を
  行う初回パケットゲートを呼び、許可判定で元のワーカーから一度だけ転送再開するように
  しました。
- ルーティング／ブリッジ IPv4／IPv6 の UDP／TCP SYN パイプラインテストとプラグイン
  ソースフックテストを追加し、文書とバージョンを 0.48.23 に更新しました。

### 読み取り専用 VPP Binary API の実接続（v0.48.22）

- CMake に `arca_fw.api` 生成と `arca_fw_api_handlers.c` コンパイルを統合し
  （`API_FILES`、`ARCA_FW_HAVE_GENERATED_API`）、読み取り専用の統計／セッション／
  QoS ハンドラマーカーを追加しました。
- GoVPP 互換 QoS リーダー（`arca_fw_qos_dump`）とバイナリ／CLI 比較テスト用の
  QoS パーサを追加し、文書とバージョンを 0.48.22 に更新しました。

### VPP プラグインの機能別分割（v0.48.21）

- セッション、NAT、QoS、IPS、統計、読み取り専用 API のモジュール所有ヘッダ
  （`vpp-plugin/arca_fw_*.h`、`arca_fw_modules.h` を `arca_fw.c` から読み込み）を追加し、
  単一翻訳単位／ABI を維持しつつロックとバッファの所有者を文書化しました。
- 所有表と分割前後の比較手順（判定／変換回帰テストとラボ性能基準値）をまとめた
  `docs/vpp-modules.ja.md` を追加し、モジュールソースフックテストとバージョン
  0.48.21 を追加しました。

### 判定経路の索引化とワーカー障害方針（v0.48.20）

- VPP の判定キャッシュと処理中要求をフローキーハッシュバケットと連結リストで索引化し、
  重複要求を抑止して再利用／リロード時にリンク解除するようにしました。
- ワーカー起動失敗時は転送ワーカーの同期 I/O にフォールバックせず、設定済み障害方針を
  直接適用するようにし、ソースフックと Go のワーカー 0 テストを追加しました。
- 文書とバージョンを 0.48.20 に更新しました。

### データプレーン統計の精度（v0.48.19）

- `show datapath`／`DatapathStats`／Prometheus でノード別パケット観測数とシャード
  ロック取得数・競合を分離しました（`arca_firewall_vpp_lock_acquisitions_total`）。
- カウンタ照合テストを追加し、文書とバージョンを 0.48.19 に更新しました。

### GoVPP と実 VPP の接続（v0.48.18）

- 読み取り専用の統計／セッション／QoS メッセージ定義 `vpp-plugin/arca_fw.api` と、
  生成 API ラボビルド向けハンドラ骨格 `arca_fw_api_handlers.c` を追加しました。
- 注入 RPC トランスポート上の GoVPP 互換 `VPPBinaryRPC`／`VPPRPCReader` アダプターと、
  API 定義・RPC 呼び出し・セッション変換のテストを追加しました。
- 文書とバージョンを 0.48.18 に更新しました。実 VPP 26.10 の GoVPP 検証はラボ前提で、
  ローカルホストでは `SKIP` です。

### 初回パケット保持と転送再開（v0.48.17）

- 非同期判定キューと上限付き初回パケットバッファを組み合わせた
  `FirstPacketPipeline` を追加し、UDP／TCP SYN の一度だけの許可転送、拒否時の破棄、
  キャッシュ済み転送、満杯／タイムアウト／リロード時の回収、世代リセットによる古い
  判定の無効化を実装しました。
- 一度だけの転送再開、拒否、キャッシュ済み転送、リロード時の古い判定処理のテストを
  追加し、文書とバージョンを 0.48.17 に更新しました。

### 読み取り専用 VPP Binary API（v0.48.16）

- 読み取り専用の `VPPBinaryReader`／`VPPBinaryMonitor` アダプター（読み取り失敗時の
  再接続付き）、バイナリ／CLI の統計・セッション比較（件数一致でも内容不一致を検出）、
  CLI スナップショット変換を追加しました。
- 同等性、シミュレート転送と並行する一括読み取り、VPP 再起動シミュレーション後の
  再接続のテストを追加し、`scripts/vpp-binary-api-validation.sh`（GoVPP／VPP がない
  場合は `SKIP`）と文書を追加してバージョンを 0.48.16 に更新しました。

### データプレーンの監視と性能測定（v0.48.15）

- ワーカー数とセッションシャード数、パケット数、ロック待ち、IPS 判定カウンタを報告する
  `vppctl arca-fw show datapath` を追加し、Go パーサとデーモン Prometheus メトリクス
  （`arca_firewall_vpp_*`）、判定遅延メトリクスを追加しました。
- `scripts/vpp-performance-baseline.sh` は通信生成失敗や測定値欠落時にベンチマークを
  拒否するようにしました。
- パーサ／メトリクス／ソースフックテストを追加し、文書とバージョンを 0.48.15 に更新
  しました。

### QoS の並列化（v0.48.14）

- QoS 分類（不変設定上でロックなし）とクラス別レート制御（`qos_class_locks`）を分離し、
  ワーカー間の合計クラストークンバケット上限を維持しつつ無関係クラスを分離しました。
- Go QoS 並行テストとプラグインソースフックテストを追加し、文書とバージョンを
  0.48.14 に更新しました。

### ポリシー・NAT 検索とセッション期限管理（v0.48.13）

- VPP プラグインにゾーンペア別ルール候補インデックスを追加し、ルール順序を維持しつつ
  先頭一致検索を絞り込みました。
- パケット処理中に上限バッチとカーソルで期限切れセッションを段階的に回収する処理を
  追加しました。
- 先頭一致ポリシー／NAT 変換の同等性回帰テストとプラグインソースフックテストを追加し、
  文書とバージョンを 0.48.13 に更新しました。

### IPS 判定の並列化（v0.48.12）

- `AsyncVerdictQueue` を複数判定ワーカー、フロー索引による重複抑止、非ブロッキング登録に
  対応させ、並行ワーカー、重複抑止、遅延判定、ワーカー起動失敗時の障害方針飽和をテスト
  しました。
- VPP プラグインは上限付きキュー／キャッシュを共有する 4 個の判定 pthread を起動し、
  ソースフックテストを追加しました。文書とバージョンを 0.48.12 に更新しました。

### IPS 初回パケット保持（v0.48.11）

- UDP データグラム／TCP SYN の一度だけの許可配送、拒否時の未配送、満杯時の破棄、
  タイムアウト、設定変更時の消去を検証する上限付き `FirstPacketBuffer` モデル／テストを
  追加しました。
- VPP プラグインソースに上限付き初回パケットバッファの定数／フックとリロード時の消去を
  追加し、文書とバージョンを 0.48.11 に更新しました。

### セッション・NAT・QoS の並列化（v0.48.10）

- セッションのグローバルハッシュロックをフローキーで選択する 64 本のストライプ
  ハッシュロックへ置き換え、NAT ポート所有ロックも変換後 IP／プロトコル／VRF の
  ストライプと原子的回転割り当てヒントへ変更しました。
- QoS 無効時は `qos_enabled` フラグで分類／ロックを省略し、有効時はクラス別
  トークンバケット共有でワーカー間の合計クラスレートを維持します。
- プラグイン並列処理のソースフックテストと並行コミット／ロールバック＋セッション／
  Suricata／メトリクス参照テストを追加し、英語・日本語の VPP 範囲／性能、アーキテクチャ、
  互換性、README、ロードマップ文書を更新してバージョンを 0.48.10 に更新しました。

### IPS 判定待ちと転送ワーカーの分離（v0.48.9）

- VPP パケット経路のブロッキングなインライン判定ソケット I/O を、専用 pthread
  ワーカーが処理する上限付き非同期判定キュー／キャッシュへ置き換えました。転送
  ワーカーは短い判定ミューテックスだけを取得し、外部判定中にシャードロックを保持
  しません。
- 保留中フローはキャッシュされた allow／drop 判定まで保留し、確立済みセッションと
  検査対象外通信は影響を受けません。遅延・障害・キュー満杯時は障害方針を適用し
  （`INLINE_QUEUE pending/queue_drops`）、設定リロードは判定世代を進めてキャッシュ／
  キューを消去し、古い判定による転送再開を防ぎます。
- 遅延、障害、タイムアウト、満杯、並行する無関係フローのための
  `internal/suricata.AsyncVerdictQueue` モデル／テストとプラグインソースフックテストを
  追加し、英語・日本語文書、README、ロードマップを更新してバージョンを 0.48.9 に
  更新しました。

### VPP 処理範囲と並列性能の棚卸し（v0.48.8）

- ルーティング／ブリッジ別の IPv4／IPv6 処理主体、共有ロック、同期 I/O、未対応機能、
  ワーカー数 0／1／2／4 の基準値取得条件と手順をまとめた
  `docs/vpp-coverage.ja.md` を追加しました。
- ラボホストで VPP 基準値情報・統計・任意の通信出力を収集し JSON／Markdown レポートを
  出力する `scripts/vpp-performance-baseline.sh` を追加しました（VPP がない場合は `SKIP`）。
- プラグインフックと文書を確認する `internal/dataplane/vpp_coverage_test.go` を追加しました。
  ローカルホストには VPP がないためライブ基準値収集は未実施です。
- 英語・日本語文書、README、ロードマップを更新し、バージョンを 0.48.8 に更新しました。

### リリース判定の自動化（v0.48.7）

- `scripts/release-validation.sh` を拡張し、必須・任意チェックを集計して環境、個別結果
  （状態／所要時間／理由）、集計、阻止チェック、`release_ready` を JSON、JUnit XML、
  Markdown で出力するようにしました。
- 必須の `FAIL`／`SKIP`／`NOT RUN`／欠落は公開を阻止して非ゼロ終了し、任意のラボ
  チェック（DHCP／IPv6 RA、QoS、Suricata）は `SKIP` を報告しても公開を阻止しません。
- `make release-validation`、`make release-validation-selftest`、
  `scripts/release-validation-selftest.sh` を追加し、必須スキップ／失敗時に `NOT READY`
  と非ゼロ終了になることを確認しました。[docs/release-validation.ja.md](docs/release-validation.ja.md)
  を参照してください。
- 英語・日本語文書、README、ロードマップを更新し、バージョンを 0.48.7 に更新しました。

### QoS 実測と対応範囲（v0.48.6）

- VPP と Go の QoS 対応範囲を文書化しました。ルーティング IPv4/IPv6 の DSCP マーキングと
  トークンバケットのポリシング／レート制限は VPP で適用し、VPP のキュー型シェーピング／
  優先度スケジューリングとブリッジ QoS は未実装、Go エンジンはキュー処理／シェーピング／
  遅延をモデル化します。
- 未マーキングの IPv4／IPv6 通信テストを追加し、一致クラスが設定 DSCP を受け取り、
  未一致通信が元の DSCP を保持することを確認しました。
- `scripts/qos-live-validation.sh` に任意の `iperf3` スループット測定、受信側 DSCP 取得、
  DSCP マーキングプローブを追加しました（VPP／ラボツールがない場合は `SKIP`）。
- キューに入ったパケットの QoS 結果メタデータを修正しました。
- 英語・日本語の QoS、アーキテクチャ、互換性、README、ロードマップ文書を更新し、
  バージョンを 0.48.6 に更新しました。

### DHCP・IPv6 RA のエンドツーエンド試験（v0.48.5）

- `dhcp.UDP4Responder` と、arca-firewall 自身を実 UDP の DHCPv4 サーバとして起動し
  別クライアントで取得・リレイ転送・更新・エンジン再起動後のリース永続化・
  DHCPv6-PD 変更の LAN RA 反映を確認するデーモンエンドツーエンドテストを追加しました。
- 英語・日本語の DHCP、アーキテクチャ、互換性、README、ロードマップ文書を更新し、
  バージョンを 0.48.5 に更新しました。

### Junos 風 CLI の整合性（v0.48.4）

- 候補のみのリビジョン読み込みの互換エイリアスとして `rollback load <N>` を追加しました
  （arca-firewall では `rollback N` も引き続き候補のみ）。
- `commit confirmed` は分省略時に既定 10 分となり、arca-router と揃いました。補完には
  既定値とリビジョン候補を含めました。
- 階層移動、候補編集、設定の往復（set 出力 -> `load override`、ポリシー順序／有効状態、
  QoS／DHCP）、ロールバック、既定の確定付きコミットの共通 CLI 整合性テストを追加し、
  `scripts/cli-consistency-validation.sh` と製品差を記録した
  [docs/cli-consistency.ja.md](docs/cli-consistency.ja.md) を追加しました。
- 英語・日本語文書、README、ロードマップを更新し、バージョンを 0.48.4 に更新しました。

### IPS 検査範囲とタイミング（v0.48.3）

- 検知後遮断のタイミング指標（EVE 通知タイムスタンプから遮断適用まで）と同期インライン
  判定の遅延指標を `show security suricata` と Prometheus に追加しました。
- `scripts/suricata-live-validation.sh` を拡張し、PCAP 再生時間と EVE 通知タイムスタンプ
  検証、任意の同期判定アダプター実行（`--adapter`／`ARCA_SURICATA_VERDICT_ADAPTER`）に
  よる判定・遅延確認に対応しました。Suricata／アダプターがない場合は `SKIP` を表示します。
- 検知後遮断タイミング、インライン判定タイミング、障害方針 drop のデーモンテストを追加し、
  新規フロー判定とパケット／ストリーム検査の対応範囲を [docs/suricata.ja.md](docs/suricata.ja.md)
  に分けて記載しました。
- 英語・日本語文書、README、ロードマップを更新し、バージョンを 0.48.3 に更新しました。

### VPP データプレーンへの QoS 適用（v0.48.2）

- QoS ポリシーを VPP プラグイン設定（`QOS_LINE`、`QOS_DEFAULT`、`QOS_CLASS`、
  `QOS_CLASSIFIER`）へ出力し、プラグイン側の IPv4/IPv6 分類、DSCP 書き換え
  （IPv4 TOS／IPv6 traffic class、IPv4 チェックサム更新）、トークンバケットによる
  レート／ポリシング適用、`vppctl arca-fw show qos` のクラス別パケット／バイト／破棄
  統計を追加しました。
- 実機 VPP の QoS 状態確認と任意の受信側 DSCP 取得／プローブ用の
  `scripts/qos-live-validation.sh` を追加しました（VPP／ラボ前提条件がない場合は
  `SKIP`）。
- データプレーン出力とプラグインソースフックテストを追加しました。
  [docs/qos.ja.md](docs/qos.ja.md) を参照してください。
- 英語・日本語文書、README、ロードマップを更新し、バージョンを 0.48.2 に更新しました。

### DHCP・IPv6 実通信検証とリース永続化（v0.48.1）

- DHCPv4 リースと DHCPv6-PD 委譲プレフィックスをデーモン状態に保存し、再起動後に
  復元するようにしました。期限切れリースは無視され、復元リースは更新可能、復元された
  PD プレフィックスは LAN ルーター広告に引き続き反映されます。
- root と `ip`、`dnsmasq`、`dhclient` が利用可能な環境向けに
  `scripts/dhcp-ipv6-live-validation.sh` を追加しました（DHCPv4 取得／更新と IPv6 RA
  プレフィックス観測）。ラボ前提条件がない場合は `SKIP` を表示します。
- ランタイムのスナップショット／復元とデーモン再起動永続化テストを追加しました。
  [docs/dhcp.ja.md](docs/dhcp.ja.md) を参照してください。
- 英語・日本語文書、README、ロードマップを更新し、バージョンを 0.48.1 に更新しました。

### PKI と証明書管理（v0.48）

- `security pki` 設定として信頼する CA バンドル／CRL とローカル証明書／秘密鍵ペア
  （`set security pki ca|local ...`）を追加し、検証と set／human／JSON／NETCONF XML
  の表示・往復に対応しました。
- `internal/pki` のチェーン／CRL 検証（CA／中間 CA チェーン、期限、CRL 署名／有効性、
  失効シリアル拒否、鍵ペア一致、期限／更新状態）を追加しました。
- `commit check`／`commit` は設定された PKI ファイルを検証し、不足、期限切れ、失効、
  鍵不一致、壊れたチェーンの証明書／CRL を拒否します。mTLS クライアント認証も同じ
  CRL 検証を使用します。
- 期限通知と更新検出、`show security pki` を追加し、管理証明書更新時は新しい接続向けに
  Web UI／REST TLS を再読み込み（`ReloadTLS`）、VPN 証明書更新時は IPsec／VPN
  プロファイルを再接続（`VPPDataPlane.ReconnectVPN`）します。
- チェーン／期限／失効／CRL 検証、期限通知、コミットチェック拒否、管理 TLS 再読み込み、
  VPN 再接続、設定／NETCONF 往復のテストを追加しました。[docs/pki.ja.md](docs/pki.ja.md)
  を参照してください。
- 英語・日本語文書、README、ロードマップを更新し、バージョン情報を 0.48.0 に更新しました。

### QoS とトラフィック制御（v0.47）

- `class-of-service` 設定としてパケット分類、転送クラス、DSCP マーキング、
  トークンバケットポリシング、クラス別シェーピング（`set class-of-service ...`）を
  追加し、検証と set／human／JSON／NETCONF XML の表示・往復に対応しました。
- `internal/qos` エンジンを追加し、分類と DSCP 書き換え、受信ポリシング、キュー上限付き
  クラス別シェーピング、優先度スケジューリングを実行して、混雑時のクラス別
  スループット、遅延、破棄、送出 DSCP 値をレポートします。
- `show class-of-service`（と `show security qos` エイリアス）および稼働設定に対する
  読み取り専用パケット評価の `Engine.RunQoSSimulation` を追加しました。
- 設定速度付近のシェーピング、キューのテール破棄、優先度スケジューリング／遅延、
  トークンバケットポリシング／補充、クラシファイア一致、DSCP マーキング／保持、
  設定・NETCONF 往復、デーモン状態表示のテストを追加しました。[docs/qos.ja.md](docs/qos.ja.md)
  を参照してください。
- 英語・日本語文書、README、ロードマップを更新し、バージョン情報を 0.47.0 に
  更新しました。

### DHCP と IPv6 アドレッシング（v0.46）

- `system services` 設定として DHCPv4 サーバー・リレイ・クライアント、DHCPv6-PD
  クライアント、IPv6 ルーター広告（`set system services ...`）を追加し、検証と
  set／human／JSON／NETCONF XML の表示・往復に対応しました。
- DHCPv4 の割り当てと T1 更新（OFFER/ACK/NAK/RELEASE/DECLINE）、リレイ転送
  （giaddr／オプション 82）と応答配送、DHCPv6-PD クライアント
  （Solicit/Advertise/Request/Reply/Renew）とテスト用の委譲サーバーを実装しました。
- ルーター広告は委譲された DHCPv6-PD プレフィックスから LAN プレフィックス
  オプションを導出します。更新で委譲プレフィックスが変わると生成 RA のプレフィックス
  とライフタイムも更新されます。
- `show system dhcp` と `show system router-advertisement` の状態表示、および
  サーバー／リレイ／クライアントのリース割り当て・更新、プール枯渇、PD 委譲・更新、
  RA プレフィックス変化を確認するテストを追加しました。[docs/dhcp.ja.md](docs/dhcp.ja.md)
  を参照してください。
- 英語・日本語文書、README、ロードマップを更新し、バージョン情報を 0.46.0 に
  更新しました。

### ポリシー回帰テスト（v0.45）

- `set security regression-test <name> ... expect permit|deny` を追加し、期待判定を
  持つ名前付きポリシー試験フローを定義できるようにしました。テストは設定に保存され、
  CLI の set／human、JSON、NETCONF XML の各経路で表示・往復します。
- `commit check detail` は候補設定に対して全ポリシー回帰テストを評価し、テスト名、
  期待判定、実際の判定、一致ルールを表示します。不一致時はフローと説明を表示して
  detail チェックを失敗させますが、候補設定・確定済み設定・稼働状態は変更しません。
  通常の `commit check` と `commit` は変更しません。
- テスト、英語・日本語の CLI、運用、アーキテクチャ、互換性、README、ロードマップ
  文書を更新し、バージョン情報を 0.45.0 に更新しました。

### IPS 評価器と Suricata 連携検証（v0.44）

- `commit check` と `commit`／`commit confirmed` は `suricata mode inline` で
  IPS 評価器が不足している場合を拒否します。`verdict-command` 未設定、存在しない
  パス、実行権限のないファイルは明確な評価器エラーになります。
- 実際の `verdict-command` ヘルパーをデーモン判定ソケット経由で実行するテストを
  追加し（allow／drop、コマンドタイムアウト時の `failure-policy drop`／`pass`、
  失敗カウンタ、状態表示 `Evaluator: command <path>`）を確認します。
- 実機 Suricata の検証用に `scripts/suricata-live-validation.sh` を追加し（`-T`
  ルール検証と任意の pcap による EVE アラート再生）、新規フロー判定とパケット／
  ストリーム検査の対応範囲を [docs/suricata.ja.md](docs/suricata.ja.md) に分けて
  記載しました。ローカル検証ホストには実機 Suricata がありませんでした。
- 英語・日本語の Suricata、アーキテクチャ、互換性、README、ロードマップ文書を
  更新し、バージョン情報を 0.44.0 に更新しました。

### 管理経路の権限統一と復旧用設定（v0.43）

- `request system configuration rescue save`（admin、監査対象）を追加し、確定済み設定を
  チェックサム付き・モード 0600 の復旧用バンドルとして `--rescue`（既定
  `/var/lib/arca-firewall/rescue.json`）へ保存します。
- `rollback rescue`（operator、共有設定ロック）を追加し、復旧用バンドルを検証して
  適用せず候補へ読み込みます。`commit`（admin）で管理アクセスを復旧します。復旧
  ファイルが存在しない／破損／不正な場合は候補を変更しません。
- 管理権限と秘密情報の伏せ字を強化しました。`backup` は復元用の秘密情報を含むため
  admin 限定にし、CLI の `show configuration`、`| display set/json/xml`、compare、
  gNMI Get、NETCONF get/get-config で秘密情報を伏せます（REST／Web／gRPC は既に対応）。
  NETCONF edit-config は設定入力として秘密情報を引き続き受け付けます。
- 英語・日本語の管理、履歴／RBAC、CLI、NETCONF、gNMI、アーキテクチャ、互換性、運用、
  README、ロードマップ文書を更新し、バージョン情報を 0.43.0 に更新しました。

### データプレーンの差分適用と統計取得（v0.42）

- VPP プラグインが差分リロード `vppctl arca-fw update <file>` に対応しました。
  影響のないセッションと NAT 変換／ポート所有を保持し、変更のないルール／NAT の
  カウンタを引き継ぎ、削除または定義が変更されたルール／NAT のセッションだけを
  削除します。`VPPDataPlane.Apply` は初回以降の適用に差分更新を使用し、
  `SyncPolicyRoutes` も差分更新を使用します。
- 統計取得（`show rules`、`show sessions`、`export sessions`）は 64 シャードの
  全ロックを保持せず、シャードごとにスナップショットし、整形・出力前にシャード
  ロックを解放します。監視／HA 同期中のパケット経路のロック競合を減らします。
- プラグイン／データプレーンのテストを追加し、v0.42 と v0.41 の損失／p99 比較手順を
  [docs/performance.ja.md](docs/performance.ja.md) に記載しました。バージョン情報を
  0.42.0 に更新しました。

### リリース候補検証（v0.41）

- ホスト非依存のリリース候補検査（Go テスト／vet／整形、Linux amd64 クロスビルド、
  Terraform／Ansible、シェル構文、差分検査）を行う `scripts/release-validation.sh`
  と、Debian 12／13 ホストで v0.26 の check／load／recovery と任意の更新／切り戻し
  シーケンスを再実施する `scripts/operational-baseline.sh candidate` モードを追加
  しました。
- 自動セキュリティ／互換性結果、性能ベースライン、HA 継続性マトリクス、運用／更新／
  復旧手順をまとめた [docs/release-candidate.ja.md](docs/release-candidate.ja.md) を
  公開しました。v0.41 では設定スキーマやデータプレーン形式の変更はありません。
- 英語・日本語の運用、性能、HA、互換性、README、ロードマップ文書を更新し、バージョン
  情報を 0.41.0 に更新しました。

### Web UI 設定エディターと通信分析（v0.40）

- Web UI に候補設定の構造化エディターを追加しました。ゾーン内のポリシー順序
  （up／down 移動）、アドレス帳／グローバル名前付きアドレス、NAT ルール
  （`snat`／`dnat`／`static`／`twice`／`hairpin`）を編集でき、共有ロック、
  RBAC／CSRF 検査、CLI と同等のコマンド生成、任意の `expected_hash` による古い
  候補の拒否を使用します。
- 設定レビューで、秘密情報を伏せた差分に加えて v0.38 の候補影響分析（ポリシー
  変更、テストフロー判定、影響セッション、管理アクセス警告）を Commit／
  Commit Confirmed 前に確認できます。
- 通信トレース（`/trace` と `POST /api/trace`）を追加し、確定済み設定と候補設定の
  ポリシー／NAT 判定を比較しつつ、一致セッション、セッションイベント、Suricata
  アラート、監査ログを関連付けます。セッション詳細から事前入力済みトレースへ移動
  できます。
- 英語・日本語の Web UI、アーキテクチャ、互換性、運用、README、ロードマップ文書を
  更新し、バージョン情報を 0.40.0 に更新しました。
  [docs/web-ui.ja.md](docs/web-ui.ja.md) を参照してください。

### YANG・NETCONF 部分更新・gNMI・Terraform 個別リソース（v0.39）

- 組み込み YANG モデル（`yang` パッケージ、モジュール `arca-firewall`、リビジョン
  `2026-12-31`）を追加し、NETCONF hello のケイパビリティで広告します。
- NETCONF `edit-config` が `default-operation`（`merge`／`replace`／`none`）と
  要素の `operation` 属性（`merge`／`replace`／`create`／`delete`／`remove`／`none`）
  による部分更新に対応しました。`hostname`、`zones`、`interfaces`、`policies` を
  対象とし、無関係な設定を保持します。操作は CLI と同じ検証・正規化を使用し、
  競合する `create`／`delete` は NETCONF エラーを返します。操作未指定時は従来どおり
  全体置換です。
- gNMI サーバ（`--gnmi-addr`、既定 `127.0.0.1:9339`）を追加し、`Capabilities`、
  `Get`、`Set`、ONCE／POLL `Subscribe` を `/config`、`/zones`、`/interfaces`、
  `/policies` パスで提供します。適用は原子的かつ冪等です。
- REST に個別リソース `GET/PUT/DELETE /api/v1/config/zones/{name}` と
  `/api/v1/config/policies/{from}/{to}/{name}` を追加しました。`expected_hash`／
  `If-Match` による楽観的競合拒否と冪等な再適用に対応します。
- Terraform に `arca_firewall_zone` と `arca_firewall_policy` リソースを追加し、
  無関係な設定とポリシー順序を保持します。
- 英語・日本語の NETCONF、gNMI、REST／Terraform、アーキテクチャ、互換性、運用、
  README、ロードマップ文書を更新し、バージョン情報を 0.39.0 に更新しました。
  [docs/netconf.ja.md](docs/netconf.ja.md)、[docs/gnmi.ja.md](docs/gnmi.ja.md)、
  [docs/rest-api.ja.md](docs/rest-api.ja.md) を参照してください。

### ポリシー変更の影響分析（v0.38）

- `commit check detail` を追加し、候補設定を検証したうえで、確定済み設定と候補設定の
  ポリシー判定を代表的なテストフロー、アクティブセッション、確定済みの
  `to-zone local` 許可ポリシーから導出した管理アクセス試験フローで比較します。
- ポリシー変更（追加／削除／変更／順序変更）、判定が変わるテストフロー、拒否される
  または別ルールに一致するようになるアクティブセッション、候補ポリシーや
  `management allowed-source` の制限により既存の管理アクセスが失われる可能性を
  `Management access: WARNING potential loss of management access` として表示します。
- 分析は読み取り専用で、適用前に実行され、候補設定の確定・変更やコミットの抑止は
  行いません。[docs/cli.ja.md](docs/cli.ja.md) を参照してください。

### Suricata 同期型インライン IPS（v0.37）

- v0.22 の EVE 検知後遮断（`mode ips`）と併存する `set suricata mode inline`
  （エイリアス `sync`、`synchronous`、`inline-ips`）を追加しました。インライン
  モードでは VPP プラグインが新規フローを保持し、Unix ソケット
  （`verdict-socket`、既定 `/run/arca-firewall/suricata-verdict.sock`）経由で
  デーモンへ同期判定を問い合わせます。タイムアウトは `inspection-timeout`
  （既定 1000ms）で設定します。
- ポリシー単位の検査を `then inspect`／`then permit inspect` で指定でき、
  プラグインは検査対象の許可ポリシーに一致する新規フローのみ転送前に判定を
  取得します。`verdict-command` で外部の同期判定ヘルパー（標準入力に JSON、
  標準出力に `allow`/`pass` または `drop`/`deny`）を利用できます。
- 判定タイムアウト、評価器／コマンド失敗、プラグインのソケット失敗に
  `failure-policy pass|drop` を適用し、タイムアウト／失敗カウンタ、
  `show security suricata` の状態、メトリクス
  （`arca_firewall_suricata_verdict_*`、`arca_firewall_suricata_mode{mode="inline"}`）
  を追加しました。
- JSON／NETCONF XML、CLI スキーマ・補完、プラグイン設定／CLI（`show inline`）、
  英語・日本語の Suricata、CLI、アーキテクチャ、互換性、運用、README、
  ロードマップ文書を更新し、バージョン情報を 0.37.0 に更新しました。
  [docs/suricata.ja.md](docs/suricata.ja.md) を参照してください。

### NAT64・NPTv6・CGNAT（v0.36）

```
arca-fw# set security nat64 prefix 64:ff9b::/96
arca-fw# set security nat64 pool 203.0.113.10-203.0.113.12
arca-fw# set security nat64 inside-interface host-eth1
arca-fw# set security nat64 outside-interface host-eth2
arca-fw# set security nat64 dns64
arca-fw# set security nptv6 binding site interface host-eth3 internal fd00:1::/48 external 2001:db8:1::/48
arca-fw# set security cgnat rule cgn1 inside-prefix 10.0.0.0/30 outside-pool 203.0.113.10-203.0.113.11 block-size 64 from-zone inside to-zone outside
arca-fw# commit
arca-fw# show security nat64
arca-fw# show security nptv6
arca-fw# show security cgnat
```

### NAT プール・Twice NAT・ヘアピン NAT（v0.20）

- 名前付き SNAT アドレスプール（`set security nat pool <name> address <ip>`、任意の
  `port-range`）と `translate source-pool <name>`。プール枯渇時は新規フローを破棄して
  変換失敗カウンタを加算し、既存セッションを維持。
- Twice NAT（`set security nat twice ...`）はポリシー評価前に宛先、許可後に送信元を
  変換し、双方向のセッション変換を提供。
- ヘアピン NAT（`set security nat hairpin ...`）で内部クライアントが公開アドレス経由で
  内部サーバへ接続可能。
- パケット診断と `show configuration | display set` が新しい NAT 方式に対応。
- 構文と制約は [docs/nat.ja.md](docs/nat.ja.md) を参照。

### ポリシー変更の影響分析（v0.38）

```
arca-fw# configure
arca-fw# set security policies from-zone trust to-zone untrust policy deny-https match protocol tcp destination-port 443
arca-fw# set security policies from-zone trust to-zone untrust policy deny-https then deny
arca-fw# insert security policies from-zone trust to-zone untrust policy deny-https before policy allow-web
arca-fw# commit check detail
configuration check succeeds
Policy impact analysis (committed -> candidate)
Policy changes: 1
  + added trust/untrust/deny-https (action=deny)
Test flows: 4 evaluated, 1 decision change(s)
  ! trust/untrust/allow-web test flow: permit (trust/untrust/allow-web) -> deny (trust/untrust/deny-https) [...]
Active sessions: 2 checked, 1 affected
  ! tcp 192.0.2.10:40000 -> 198.51.100.10:443 rule=trust/untrust|allow-web: session would be denied by candidate policy ...
Management access: OK (1 probe flow(s) preserved)
```

### Suricata 同期型インライン IPS（v0.37）

```
arca-fw# set suricata enabled true
arca-fw# set suricata eve-log /var/log/suricata/eve.json
arca-fw# set suricata mode inline
arca-fw# set suricata failure-policy drop
arca-fw# set suricata inspection-timeout 1000
arca-fw# set suricata verdict-socket /run/arca-firewall/suricata-verdict.sock
arca-fw# set suricata verdict-command /usr/local/bin/arca-verdict
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web then permit inspect
arca-fw# commit
arca-fw# show security suricata
```

### NAT64・NPTv6・CGNAT（v0.36）

- `security nat64` 設定（IPv6 プレフィックス、既定 `64:ff9b::/96`、IPv4
  プール、内側／外側インターフェース、静的 BIB エントリ、`dns64` フラグ）を
  追加しました。デーモンはプレフィックスを検証し、RFC 6052 の合成／抽出ヘルパーを
  提供し、VPP の NAT64 プラグインへ反映します。
- `security nptv6 binding <name> interface <iface> internal <prefix> external
  <prefix>` 設定を追加し、VPP の `npt66` バインドへ反映します。
- `security cgnat rule <name> inside-prefix <cidr> outside-pool <start>-<end>
  block-size <n> [from-zone] [to-zone]` を追加しました。ポート
  1024..65535 を使った決定的な外側アドレス／ポートブロックのラウンドロビン
  割り当てと、VPP プラグインでの枯渇処理（`nat_failures` 加算）に対応します。
- `show security nat64`、`show security nptv6`、`show security cgnat`、
  メトリクス（`arca_firewall_nat64_enabled`、`arca_firewall_nptv6_bindings`、
  `arca_firewall_cgnat_rules`）、JSON／NETCONF XML 往復、CLI スキーマ・補完、
  英語・日本語の NAT64、CLI、アーキテクチャ、互換性、運用、README、ロードマップ
  文書を追加・更新し、バージョン情報を 0.36.0 に更新しました。
  [docs/nat64.ja.md](docs/nat64.ja.md) を参照してください。

### WireGuard・IKEv2 リモートアクセス VPN（v0.35）

- `security wireguard` 配下に WireGuard インターフェースとピアを追加しました:
  `interface <name> listen-port <port> private-key <key> source-address <ip>
  address <cidr> zone <zone> [mtu <n>] [disabled]` と
  `peer <iface> <peer> public-key <key> endpoint <ip> port <port>
  allowed-ip <cidr>... [preshared-key <key>] [keepalive <n>] [revoked] [disabled]`。
  デーモンは VPP の WireGuard インターフェース／ピアを作成し、ピアごとの
  `allowed-ip` ルートをインターフェース経由で登録します。ピア変更時は
  インターフェースを再作成し、失効ピアとルートを即時削除します。
- `security ike remote-access <name>` で IKEv2 リモートアクセスクライアントを
  追加しました。gateway、ipsec-policy、remote-address、client-id、client-address、
  local-subnet、zone、任意のクライアント別 PSK、revoked／disabled フラグを指定
  できます。各クライアントは `ra_<name>` 有効プロファイル（トンネル
  `ipsec-ra_<name>`）になり、スプリット（`local-subnet` に保護プレフィックス）と
  フル（`0.0.0.0/0` または `::/0`）トンネルに対応します。クライアント別ゾーン／
  ポリシーでアクセス制御し、失効時は VPP プロファイル、ルート、トンネルを削除して
  SA を切断します。
- `show security wireguard`、`show security ike remote-access`、VPN メトリクス
  （`arca_firewall_wireguard_interfaces`、`arca_firewall_wireguard_peers`、
  `arca_firewall_ike_remote_access_clients`）、JSON／NETCONF XML 往復、CLI
  スキーマ・補完、英語・日本語の WireGuard、IPsec、CLI、アーキテクチャ、互換性、
  運用、README、ロードマップ文書を追加・更新し、バージョン情報を 0.35.0 に更新
  しました。[docs/wireguard.ja.md](docs/wireguard.ja.md) と
  [docs/ipsec.ja.md](docs/ipsec.ja.md) を参照してください。

### マルチ WAN・ポリシーベースルーティング（v0.34）

- 複数回線を管理する `routing-options wan-link <name>` 設定を追加しました。
  インターフェース、ゲートウェイ、任意の ICMP ヘルスプローブ、間隔／タイムアウト、
  失敗／成功しきい値、優先度、VPP テーブル、無効化フラグを指定できます。
- `routing-options policy-based-route <name>` で送信元ゾーン、送信元／宛先アドレス
  またはアドレスブック、プロトコル、宛先ポートを条件に `then wan-link <name>` を
  指定できます。ルールは VPP プラグインがルート検索前に設定順で評価します。
- デーモンは WAN リンクをプローブし（既定は対応ホストインターフェース経由の `ping`、
  テストでは差し替え可能）、優先 WAN が正常ならそれを使用し、異常時は同じアドレス
  ファミリの次に優先度の高い正常 WAN へフォールバックします。有効な PBR ルールを
  VPP プラグインへ反映し、各 WAN テーブルとメインテーブルの現用 WAN にデフォルト
  ルートを登録します。
- 確立済みセッションは作成時に保存した WAN テーブル（VPP セッションの
  `pbr_table`、HA セッション同期にも含む）へ固定され、新規フローだけが現在の回線
  状態とポリシーに従います。固定セッションの戻り経路を維持するため各 WAN テーブルの
  デフォルトルートは残し、SNAT 変換はセッションに紐付き、ポート割り当ても送信元 VRF
  ごとに一意です。
- `show security wan`、WAN メトリクス（`arca_firewall_wan_link_healthy`、
  `arca_firewall_wan_probes_total`、`arca_firewall_policy_routes`）、JSON／NETCONF
  XML 往復、CLI スキーマ・補完、英語・日本語のルーティング、CLI、アーキテクチャ、
  互換性、運用、README、ロードマップ文書を更新し、バージョン情報を 0.34.0 に更新
  しました。

### 透過型ブリッジファイアウォール（v0.33）

- ゾーン割り当て済みの VPP インターフェースを透過 L2 ブリッジドメインへ収容し、
  端末の IP アドレスやゲートウェイを変更せずに制御する `bridge-domain` 設定を追加
  しました:
  ```
  set bridge-domain trunk domain-id 100 interface host-eth1 host-eth2
  ```
- デーモンは各ブリッジドメインを VPP の `set interface l2 bridge <iface>
  <domain-id>` で作成し、削除されたメンバーを `set interface l3 <iface>` で切り離し
  ます。ブリッジドメインごとに別の VPP L2 ブリッジとなるため、別ドメインへ配置した
  VLAN サブインターフェースは分離されます。
- VPP プラグインは `l2-output-ip4`／`l2-output-ip6` フィーチャアークでブリッジされる
  IPv4／IPv6 通信に既存のゾーンポリシーとステートフルセッションを適用し、入力側と
  出力側ブリッジメンバーのゾーンを使用します。ARP などの非 IP L2 フレームは通過し、
  近隣探索と PMTUD を維持するため ICMPv6 ND（RS/RA/NS/NA）と ICMPv6 エラーを許可
  します。
- 設定の JSON／NETCONF XML 往復、CLI 表示・補完、VPP 反映、再起動復旧、英語・日本語の
  ネットワーク、CLI、アーキテクチャ、互換性、運用、README、ロードマップ文書を更新し、
  バージョン情報を 0.33.0 に更新しました。

### SNMPv3・パケットキャプチャ・サポートバンドル（v0.32）

- `system snmp`（`enabled`、`listen`、`engine-id`、`v3 user ...`）で読み取り専用
  SNMPv3/USM エージェントを追加しました。SHA/SHA-256 認証、AES-128-CFB 暗号化、
  Get/GetNext/GetBulk/探索に対応し、`1.3.6.1.4.1.32473` 配下の OID で識別情報、
  HA ロール、セッション、破棄、NAT 失敗、ポリシー／ゾーン／ルート数を CLI／
  Prometheus と整合する値で公開します。
- 対象とサイズを限定した PCAP キャプチャ（`capture interface|zone ...`）を追加
  しました。プロトコル／送信元／宛先／ポート絞り込み、max-packets、max-bytes、
  snaplen、duration とパケット境界での切り詰めに対応し、admin 権限でキャプチャ
  ディレクトリへ書き込みます。
- 秘密情報と PCAP を除外したサポートバンドル（`arcafwctl support-bundle <file>`）を
  追加しました。tar.gz に manifest、伏せ字済み設定／status／audit／sessions を含め、
  既定では秘密情報とキャプチャを含めません。`include-captures`／`include-secrets` で
  明示的に追加できます（秘密情報は RBAC 有効な admin のみ）。
- 英語・日本語のテレメトリ、CLI、アーキテクチャ、互換性、運用、README、ロードマップ
  を更新し、`Suggests: tcpdump` を追加、バージョン情報を 0.32.0 に更新しました。

### 外部認証・権限限定 API トークン・mTLS（v0.31）

- RBAC ロールへ対応付ける外部認証の `system auth` 設定を追加しました:
  - RADIUS サーバー（PAP、Filter-Id／Class グループ）と TACACS+ サーバー
    （ASCII ログイン）のユーザー／グループロール対応付け
  - OIDC プロバイダの JWKS／JWT 検証（issuer、audience、有効期限、ユーザー名／
    グループクレーム）とロール対応付け
  - mTLS クライアント CA／CRL と CN／グループのロール対応付け。失効シリアルは
    リクエストごとに拒否
  - `read`／`configure`／`commit`／`restore` スコープ、任意の RFC3339 有効期限、
    即時失効を持つ権限限定 API Bearer トークン
- REST／Web／gRPC API 認証がローカル資格情報、外部 RADIUS／TACACS+、API トークン、
  OIDC JWT、（HTTPS の REST／Web では）mTLS クライアント証明書を受け付けます。
  スコープ付きトークンは表示に read、変更操作に各スコープを要求し、失効したトークン／
  CRL は即時拒否します。
- 設定の JSON／NETCONF XML 往復、シークレット伏せ字、英語・日本語の履歴／RBAC、
  REST／Web UI、アーキテクチャ、互換性、運用、README、ロードマップを更新し、
  バージョン情報を 0.31.0 に更新しました。

### 冗長 Witness・メンテナンスモード・ローリング更新（v0.30）

- `ARCA_HA_WITNESS` に独立した Witness のベース URL をカンマ区切りで指定できます。
  ノードは Witness 全体の過半数クォーラム（`floor(N/2)+1`）のリースを保持している間
  だけアクティブになります。1 台の Witness を失ってもクォーラムが残れば転送を継続し、
  クォーラムを失うと先に転送を停止してから到達可能なリースを解放し降格します。
  クォーラム取得失敗時の部分リースは解放します。単一 Witness URL も引き続き利用できます。
- メンテナンスモードは `/var/lib/arca-firewall/ha-maintenance` の存在
  （`ARCA_HA_MAINTENANCE_FILE` で変更可能）または `ARCA_HA_MAINTENANCE=1` で制御します。
  アクティブノードはドレイン／降格してリースを解放し、メンテナンス中のノードは昇格
  しません。`show system status` は Witness／クォーラム／保持数とメンテナンス状態を
  表示します。
- クォーラムを維持し中断時間を記録する 1 ノードずつのローリング更新手順（スタンバイ
  更新、計画切り替え、旧アクティブ更新、確認）を文書化しました。英語・日本語の HA、
  アーキテクチャ、互換性、運用、README、ロードマップを更新し、バージョン情報を
  0.30.0 に更新しました。

### VPP ワーカー別のセッション・NAT・カウンタ分割（v0.29）

- VPP プラグインのパケット経路の可変状態を 64 個のロック保護シャードへ分割しました。
  各シャードはセッション配列／フリーリスト、ルール／NAT ヒットカウンタ、ゾーン保護の
  トークンバケット／破棄カウンタ、Screen 状態を保持します。グローバルなセッション
  インデックスがフローキーを `(所有シャード、インデックス、世代)` へ対応付け、
  双方向セッションの所有権をワーカー間で維持します。
- SNAT ポートの一意性はグローバルな NAT ポート所有ハッシュで維持し、ロックは新規
  割り当て／解放時のみ取得して確立済みパケットでは取得しません。設定リロードと CLI
  操作は全シャードロックを順序取得し、グローバルなセッション／ゾーン上限はアトミック
  カウンタで維持します。`show rules` はシャード別カウンタを集計し `SHARDS 64` を
  表示します。
- 英語・日本語の性能、アーキテクチャ、互換性、運用、README、ロードマップを更新し、
  バージョン情報を 0.29.0 に更新しました。

### IKE と IPsec の設定階層分離（v0.28.1）

- `security ike`（`proposal`、`policy`、`gateway`）と `security ipsec`
  （`proposal`、`policy`、`vpn`）の独立した階層を追加しました。IKE／IPsec の
  プロポーザルとポリシーは複数ゲートウェイ・VPN で再利用できます。
- `security ipsec vpn <name> bind-interface st0.0` で interfaces 管理トンネル
  （`interfaces st0 tunnel ...`）へ VPN をバインドし、1 つ以上の
  `traffic-selector local <cidr> remote <cidr>`、任意のゾーン、プロトコル／ポート
  絞り込み、開始指定に対応します。ゲートウェイの端点アドレスを省略した場合は
  トンネルの送信元／宛先から解決し、両方指定時は一致を検証します。
- 有効 VPN はプロポーザル変換を含めて既存の VPP IKEv2／IPsec プロファイル経路で
  適用し、リモートセレクタのルートはバインド先トンネルのみに追加します（WAN への
  平文フォールバックなし）。VPN 削除時も interfaces 管理の `st0` は維持します。
- `show security ike [proposals|policies|gateways]` を追加し、`show security ipsec`
  にトンネルバインドを表示、JSON／NETCONF XML 往復、共通スキーマの補完・階層表示、
  PSK 伏せ字処理、従来の `security ipsec profile` 互換を維持しました。英語・日本語の
  IPsec、CLI、アーキテクチャ、互換性、README、ロードマップを更新し、バージョン情報を
  0.28.1 に更新しました。

### 共通経路設定階層・ECMP・VRF（v0.28）

- arca-router と共通の経路設定階層を追加しました:
  - `routing-options`（`autonomous-system`、`router-id`、複数 next-hop による ECMP、
    distance、BFD 付き静的ルート）
  - `protocols`（`bgp` のグループ／ネイバー／ネットワーク、`ospf` のエリア／
    インターフェースと passive／metric／priority／BFD、`bfd profile`）
  - `policy-options`（`prefix-list`、from／then を持つ `policy-statement` の term）
  - `routing-instances`（VRF の instance-type、route-distinguisher、VRF target、
    import／export ポリシー、インターフェース、テーブル ID）
- 静的・動的ルートは next-hop IP、出力インターフェース、ECMP パス、VRF テーブル ID を
  VPP FIB へ反映します（`ip route ... table <id> via <next-hop> <interface>
  [weight <n>]`）。静的ルートは FRR 無効時にも同期します。
- FRR 設定描画は IPv4／IPv6 静的ルート、VRF、prefix-list、ポリシー route-map、
  BGP グループ import／export ポリシーの所属ネイバーへの適用、OSPF インターフェースの
  priority／BFD を出力します。
- `show route [terse|<prefix>]`、`show bgp summary`、共通スキーマの補完・階層表示、
  JSON／NETCONF XML 往復、従来の `set routing ...` 互換エイリアスを追加しました。
  英語・日本語の経路設定、CLI、互換性、運用、README、ロードマップを更新し、
  バージョン情報を 0.28.0 に更新しました。

### NAT ルールセット、Security Screen、装置宛て通信（v0.27.1）

- `security nat source|destination|static rule-set <name>` と
  `from zone`／`to zone`、順序付きの `rule <name> match ... then ...`
  （`source-nat pool|address`、`destination-nat pool|address`、
  `static-nat prefix`）を追加しました。各ルールセット内の順序はポリシー
  診断、設定表示、VPP プラグイン評価で保持され、宛先 NAT プールにも対応します。
- 再利用可能な `security screen ids-option <name>` プロファイル（TCP SYN
  flood、land、WinNuke、TCP sync、ICMP ping-of-death／IP sweep／fragment／
  large、UDP flood、IP source-route／tear-drop／unknown-protocol／spoofing）と、
  `security zones security-zone <zone> screen <profile>` によるゾーン割り当てを
  追加し、1 つのプロファイルを複数ゾーンで共有できます。Screen 破棄は
  `show security screen` と Prometheus メトリクスで確認できます。
- ゾーンの `host-inbound-traffic system-services ...` と `protocols ...` 許可を
  追加しました。ローカル nftables ルールは `to-zone local` の許可ポリシーと
  送信元ゾーンの host-inbound 許可の両方を満たす場合だけ許可し、host-inbound を
  設定していないゾーンは従来の動作を維持します。
- 英語・日本語の NAT、DoS／Screen、管理、CLI、互換性、README、ロードマップを
  更新し、バージョン情報を 0.27.1 に更新しました。

### インターフェース管理の統合（v0.27）

- 標準の `interfaces` 階層が arca-router の `interfaces … unit … family …`
  構文に揃い、`unit <n> family inet|inet6 address <cidr>` で IPv4/IPv6
  アドレス、`unit <n> vlan-id <id>` で VLAN ID、`mtu <n>` で MTU を設定できます。
- リンク集約は `set interfaces <member> ether-options 802.3ad ae0` と
  `set interfaces ae0 aggregated-ether-options lacp active|passive|on`
  で設定し、従来の `bond … lacp … members …` や
  `vlan … unit …` 構文も互換エイリアスとして維持します。
- トンネルインターフェース（`st0`、`st1` …）は
  `set interfaces st0 tunnel source <ip> destination <ip>` による IPIP の
  送信元／宛先設定と、unit のアドレス・MTU 設定に対応します。
- デーモンは適用時および起動時に VPP のホストインターフェース、ボンド、
  VLAN サブインターフェース、トンネル、MTU、アドレス、状態を作成・復旧し、
  VPP 再起動後は不足しているインターフェースとゾーン／VRF 割り当てを自動的に
  復元します。`show interfaces [terse|<name>]` で設定済みの MTU、ゾーン、
  アドレスを表示します。詳細は [docs/network.ja.md](docs/network.ja.md) を参照。

### SRX 風 CLI の共通設定スキーマ（v0.26.1）

- 単一の階層スキーマが、全設定階層（`system`、`management`、`telemetry`、
  `routing`、`interfaces`、`vrf`、`applications`、`suricata`、および
  `security` の zones／policies／address-book／schedules／NAT／IPsec／flow／
  threat-feed）で `edit`/`up`/`top`、相対 `set`/`delete`、階層別 `show`、
  Tab 補完、`?`、一意な省略入力、設定表示を共通に制御します。
- `show` と `show | display set` は任意の `[edit ...]` 階層に限定され、
  相対 `show | display set` コマンドを同じ階層で再適用しても差分は生じません。
  名前付きゾーン、ポリシー、インターフェース、NAT／IPsec／ルーティング対象、
  system／RBAC ユーザーまで同様です。
- 既存の短縮構文は互換エイリアスとして維持し、`int` のような曖昧な省略入力は
  引き続き拒否します。階層と使用例は [docs/cli.ja.md](docs/cli.ja.md) を参照。

### 運用ベースラインと文書整理（v0.26）

- Debian 12／13 amd64（VPP 26.10）向けに、短時間の管理／制御プレーンおよび ICMP
  通信負荷、デーモン／VPP 再起動復旧、v0.25↔v0.26 の更新・切り戻し（設定保持）の
  手順と結果を公開。
- 再現用 `scripts/operational-baseline.sh`（`check`、`load`、`recovery`、`upgrade`、
  `downgrade`）を追加し、運用ガイド・結果・制約を
  [docs/operations.ja.md](docs/operations.ja.md) に整理。
- README と各機能ガイドの制約（FRR ルーティング、Suricata IPS、脅威情報フィード、
  Web UI、REST API、NETCONF ロック、Terraform／Ansible）を整合し、対応環境・互換性
  文書を更新。
- v0.26 に設定スキーマ／管理 API の破壊的変更はありません。

### FRR 連携・BGP・OSPF・BFD（v0.25）

- 任意の FRR 連携（`set routing frr ...`）で BGP ネイバー／ネットワーク、OSPF
  インターフェース／エリア、BFD タイマーの FRR 設定を生成し、0600 で原子的に書き込んで
  内容変更時のみ設定済みの `frr-reload.py` 互換コマンドでリロードします。
- デーモン監視ループは `vtysh` の JSON（`show ip route json`／IPv6）から学習した
  動的ルートを読み、学習／変更／撤回を追跡して VPP FIB（`ip route ... via <interface>`）
  へ同期します。
- 出力インターフェースをファイアウォールのゾーンへ対応付けるため、ルート変更・収束後は
  アクティブな出力ゾーンのゾーンポリシーが適用されます。撤回時は管理対象 VPP ルートを
  削除し、IPsec／static ルートは維持します。
- `show security routing` で FRR／BGP／OSPF／BFD 設定、ゾーン付きルート一覧、直近
  エラーを表示し、メトリクスでルート数／変更回数／ルーティング状態を公開します。
- 詳細は [docs/routing.ja.md](docs/routing.ja.md) を参照。

### REST API・Terraform プロバイダー・Ansible モジュール（v0.24）

- 認証付き HTTPS REST API（`--rest-addr`、`--rest-tls-cert`、`--rest-tls-key`、
  `--rest-users`、既定で無効）で宣言的な `PUT /api/v1/config`、検証、status、
  config、sessions、policies、NAT、zones、network、system、audit エンドポイントを
  提供。
- 完全設定の冪等適用: 同一設定の再適用はデータプレーン適用や新規リビジョンなしで
  `changed:false` を返し、無効な更新は確定／候補／確定待ち／稼働設定を変更しません。
  適用失敗時は直前の設定へ復元します。
- RBAC をサーバー側で適用（書き込み／検証は RBAC 有効が必要、適用は admin、検証は
  operator）。秘密情報は admin が `include_secrets=true` を指定しない限り伏せ、操作を
  監査します。
- Terraform プロバイダー（`integrations/terraform-provider-arca-firewall`）:
  `arca_firewall_config` リソース／データソース、JSON の意味的差分抑制、ドリフト検出、
  非破壊的な destroy。
- Ansible コレクションモジュール（`integrations/ansible`）:
  check mode／検証対応の `arca_firewall_config` と `arca_firewall_info`。
- 詳細は [docs/rest-api.ja.md](docs/rest-api.ja.md) を参照。

### Web UI ダッシュボード・セッション表示・候補設定ワークフロー（v0.23）

- 認証付き HTTPS Web UI（`--web-addr`、`--web-tls-cert`、`--web-tls-key`、
  `--web-users`、既定で無効）で、ダッシュボード、サーバー側絞り込み／ページ分割の
  セッションビュー、ポリシー／NAT 追跡リンク、ゾーンマトリクス、ネットワーク、
  システム／HA、監査を表示。
- CLI／NETCONF と共有する設定ロック・エンジンを使った候補設定ワークフロー:
  `set`/`delete` 適用、Compare（秘密情報を伏せた差分）、Commit Check（`validate` で
  認可）、全画面に期限／残り時間を表示する Commit Confirmed、Commit／確定。
- RBAC と CSRF をサーバー側で検証し、RBAC 無効時は Web 変更を拒否。比較後に候補が
  変わった場合の適用を拒否し、操作を監査。確定待ちはブラウザー切断後やデーモン再起動後も
  ロールバック／確定を維持。
- 詳細は [docs/web-ui.ja.md](docs/web-ui.ja.md) を参照。

### Suricata インライン IPS・脅威情報フィード（v0.22）

- Suricata `mode ids|ips`: IDS はアラートを記録し `block-alerts` 指定時のみ送信元を
  遮断、IPS は検知した 5-tuple フローを VPP プラグイン（IPv4/IPv6 prerouting）で
  `block-timeout` 秒間遮断します。
- `failure-policy pass|drop` でインライン検査（EVE ログの利用可否）が不能な場合の
  転送方針を設定。デーモンはログ／通知、`show security suricata`／status／メトリクスで
  状態を表示し、フェイルクローズ IPS ではプラグインの検査ドロップゲートを適用します。
- 脅威情報フィード: `set security threat-feed <name> url <url> [interval <seconds>]`
  で IPv4/IPv6/CIDR リストを取得し、プラグインのブロックリスト（CIDR 対応、最大 4096
  件）へ登録します。前回の正常エントリを保存し、更新／解析失敗時は保持してエラーを
  通知します。
- 詳細は [docs/suricata.ja.md](docs/suricata.ja.md) と
  [docs/threat-feeds.ja.md](docs/threat-feeds.ja.md) を参照。

### IPsec NAT-T・証明書認証・IPv6・複数トラフィックセレクタ（v0.21）

- IPv4/IPv6 の IKEv2 端点とトラフィックセレクタに対応し、IPIP トンネルで
  IPv4-in-IPv6／IPv6-in-IPv4 も扱います。
- NAT トラバーサル（NAT-T）は既定で有効。`nat-traversal false` で無効化し、
  `udp-encap` で ESP over UDP 4500 を強制できます。プラグインは IPv4/IPv6 の
  ローカル ESP と ESP-in-UDP 端点ペアをバイパスします。
- `set ipsec local-key <file>` とプロファイルごとの
  `auth-method rsa-sig certificate <peer-cert>` による証明書（RSA 署名）認証。
- 1 プロファイルに複数の `local-subnet`/`remote-subnet` ペアを設定でき、各リモート
  セレクタをトンネル経由でルーティングします。
- 構文と制約は [docs/ipsec.ja.md](docs/ipsec.ja.md) を参照。

### VPP マルチワーカー対応（v0.12）

- VPP ワーカースレッド下で `arca_fw` プラグイン状態を保護。セッション、NAT ポート
  割り当て、カウンタ、イベント、ブロックリスト、設定リロードを共有スピンロックで保護。
- `vpp-ifaces.conf` の `rx-queues <n>`（HA インターフェース設定でも対応）で
  ホストインターフェース RX キューを VPP ワーカーへ分散。
- ワーカー数別のラボ測定結果は [docs/performance.ja.md](docs/performance.ja.md) を参照。

### 管理制御・ESP フィルタ・共有ロック（v0.11）

- `set management allowed-source <cidr>` で Linux nftables 管理プレーンと NETCONF
  SSH サーバの新規管理接続を送信元制限。
- ゾーンポリシーで通過 ESP に `protocol esp` を指定可能。ローカル IPsec はローカル
  端点ペアにより維持され、トンネル停止時は保護対象通信を破棄して平文流出を防止。
- `arcafwctl configure` と NETCONF `<lock>`/`<unlock>` で候補設定ロックを共有し、
  切断時に自動解放。
- 設定、検証結果、制約は [docs/management.ja.md](docs/management.ja.md) を参照。

### Suricata EVE JSON 連携（v0.10、v0.22 更新）

- Suricata EVE JSON アラートを追尾（`suricata` 設定セクション）してログ出力し、
  `arcafwctl show security suricata` と Prometheus メトリクスで直近アラートを公開。
- VPP プラグインの動的 IPv4/IPv6 ブロックリストと自動期限切れによる任意の送信元
  自動ブロック（`block-alerts` / `block-timeout`）。
- `mode ids|ips` によるインライン IPS フローブロックと、`failure-policy pass|drop`
  による検査障害時の転送方針・通知。
- 設定、検証結果、制約は [docs/suricata.ja.md](docs/suricata.ja.md) を参照。

### NETCONF over SSH（v0.9）

- NETCONF over SSH サーバ（SSH サブシステム `netconf`）で候補／確定済み設定、
  validate、commit、confirmed commit、discard／cancel、close-session RPC を提供。
- SSH 許可鍵（`/etc/arca-firewall/netconf_authorized_keys`）および／または
  `ARCA_NETCONF_PASSWORD` で認証。既定の待ち受けは `127.0.0.1:830`。
- 導入、対応 RPC、設定 XML、制約は [docs/netconf.ja.md](docs/netconf.ja.md) を参照。

### サイト間 IPsec VPN（v0.8、v0.21 更新）

- VPP の IKEv2／IPsec プラグインを使用する IKEv2 サイト間 VPN プロファイル。
  事前共有鍵または証明書（RSA 署名）認証、IPv4/IPv6 端点・セレクタ、NAT-T／UDP
  カプセル化、複数トラフィックセレクタペアに対応。
- プロファイルごとにゾーン割り当て済みのトンネルインターフェース
  （`ipsec-<name>`）を作成し、リモート側トラフィックセレクタをそこへルーティング。
  保護対象通信にも通常のゾーンポリシーを適用。
- `arcafwctl show security ipsec` / `show security ipsec sa` でプロファイルと
  IKEv2 SA の状態を表示。設定、変換方式、VPP 要件、制約は
  [docs/ipsec.ja.md](docs/ipsec.ja.md) を参照。

### アクティブ／スタンバイ HA（v0.7）

- 1 台以上の `arcafw-witness` リースサービス（過半数クォーラム、単一 Witness も対応）、
  メンテナンスモード、ローリング更新手順を備えた 2 ノードのアクティブ／スタンバイ HA
  によるスプリットブレイン防止とフェイルクローズなフェンシング。
- アクティブからスタンバイへ TCP/9443 で設定とセッションを同期し、既存セッションは
  フェイルオーバー後も継続。
- VPP プラグインが短い転送リースを強制し、`arca-firewall-vpp-ifaces` と HA マネージャが
  リース変化に応じて VPP データインターフェースを昇格・降格。
- 導入手順、環境変数、Witness 設定、必要な管理ルール（`tcp/9443`）、検証結果は
  [docs/ha.ja.md](docs/ha.ja.md) を参照。

### IPv4 NAT（IPv4 のみ）

- 送信元ポート範囲を指定できる SNAT（`translate source <ip> [port-range a-b]`）。
- 宛先アドレスとポート変換に対応した DNAT
  （`translate destination <ip> [translate-port <port>]`）。
- 内部ゾーンと外部ゾーンのアドレス間の 1:1 静的 NAT。
- セッション表示で変換前後の送信元・宛先アドレスとポートを同じ行に表示。
- SNAT ポート範囲が枯渇しても既存通信を維持し、新規変換を拒否して変換失敗件数を
  記録（`show security nat` とデーモンログ）。

## ビルド

必要なもの:

- コントロールプレーン用 Go 1.27 ツールチェーン
- VPP 26.10 と `vpp-dev`（ヘッダと CMake プラグインサポート）
- IPsec 用の実行時パッケージ `vpp-crypto-engines`（Debian パッケージの依存関係に含む）
- 管理プレーン用 Linux `nftables` と `conntrack`

```sh
make test
make build          # bin/arca-firewalld、bin/arcafwctl、bin/arcafw-witness（linux/amd64）
make vpp-plugin     # build/vpp-plugin/vpp_plugins/arca_fw_plugin.so
DEBIAN_MAJOR=$(. /etc/os-release; echo "$VERSION_ID") make deb  # VPP 開発ヘッダと dpkg-deb が必要
```

Debian 12/13 amd64 と VPP 26.10 では次のように導入できます:

```sh
. /etc/os-release
sudo dpkg -i "dist/arca-firewall_0.49.8-1.debian${VERSION_ID}_amd64.deb"
sudo cp /usr/share/doc/arca-firewall/vpp-ifaces.conf.example /etc/arca-firewall/vpp-ifaces.conf
sudoedit /etc/arca-firewall/vpp-ifaces.conf /etc/arca-firewall/config.json
sudo systemctl enable --now vpp arca-firewall-vpp-ifaces arca-firewalld
```

`arca-firewall-vpp-ifaces.service` は VPP の起動・再起動後に設定済みの VPP ホスト
インターフェースとアドレスを再作成します。対応環境・更新／切り戻し・互換性方針は
[docs/compatibility.ja.md](docs/compatibility.ja.md)、最新の運用ベースライン手順・結果は
[docs/operations.ja.md](docs/operations.ja.md)（過去の v0.6 安定性検証結果は
[docs/stability.ja.md](docs/stability.ja.md)）、アクティブ／スタンバイ HA の導入と検証は
[docs/ha.ja.md](docs/ha.ja.md)、IPsec VPN の設定は [docs/ipsec.ja.md](docs/ipsec.ja.md)、
NETCONF over SSH は [docs/netconf.ja.md](docs/netconf.ja.md)、Suricata 連携は
[docs/suricata.ja.md](docs/suricata.ja.md)、v0.11 の管理・ESP・ロック制御は
[docs/management.ja.md](docs/management.ja.md)、マルチワーカー性能測定結果は
[docs/performance.ja.md](docs/performance.ja.md) を参照してください。

プラグインを VPP のプラグインディレクトリ（例:
`/usr/lib/x86_64-linux-gnu/vpp_plugins/arca_fw_plugin.so`）へインストールし、VPP を
再起動します。データ NIC は VPP のホストインターフェース（例: `host-eth1`、
`host-eth2`）と IP アドレスをあらかじめ作成し、設定ではその VPP インターフェース名を
ゾーンへ割り当てます。管理 NIC は Linux に残し `mgmt` ゾーンへ割り当てます。

バイナリと `packaging/systemd/arca-firewalld.service` をインストールし、
`/etc/arca-firewall/config.json`（例: `configs/example.json`）を配置してサービスを
起動します。初期設定には管理接続の許可ルールが必要です。

```sh
sudo systemctl enable --now arca-firewalld
sudo arcafwctl show system status
sudo arcafwctl configure
```

## CLI 例

```
arca-fw> configure
arca-fw# set security zones security-zone trust
arca-fw# set security zones security-zone untrust
arca-fw# set security zones security-zone trust interfaces host-eth1
arca-fw# set security zones security-zone untrust interfaces host-eth2
arca-fw# set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443
arca-fw# set security policies from-zone trust to-zone untrust policy allow-https then permit
arca-fw# edit security policies from-zone trust to-zone untrust policy allow-https
[edit security policies from-zone trust to-zone untrust policy allow-https]
arca-fw# set match source-address 192.0.2.0/24
[edit security policies from-zone trust to-zone untrust policy allow-https]
arca-fw# top
[edit]
arca-fw# show | compare
arca-fw# show configuration | display set
arca-fw# commit check
arca-fw# commit
arca-fw# run show security policies
arca-fw# run show security flow session | match allow | count
```

### アドレスセット・DNS・スケジュール・診断（v0.14）

```
arca-fw# set security address-book global address office-a 192.0.2.0/24
arca-fw# set security address-book global address office-b 198.51.100.0/24
arca-fw# set security address-book global address web dns-name app.example.com
arca-fw# set security address-book global address-set office address office-a
arca-fw# set security address-book global address-set office address office-b
arca-fw# set security schedules work daily start-time 09:00 end-time 17:00 days mon tue wed thu fri
arca-fw# set security policies from-zone trust to-zone untrust policy allow-office match application arca-https source-address [ office office-a ]
arca-fw# set security policies from-zone trust to-zone untrust policy allow-office description allow office hours
arca-fw# set security policies from-zone trust to-zone untrust policy allow-office scheduler-name work
arca-fw# set security policies from-zone trust to-zone untrust policy allow-office then permit
arca-fw# set security policies from-zone trust to-zone untrust policy allow-office then log session-init
arca-fw# show security policies diagnostics
```

### VLAN・LACP・VRF（v0.15）

```
arca-fw# set vrf blue table 10
arca-fw# set vrf red table 20
arca-fw# set interfaces host-eth1 vlan 100 unit host-eth1.100 zone trust
arca-fw# set interfaces host-eth2 vlan 100 unit host-eth2.100 zone untrust
arca-fw# set interfaces host-eth1.100 vrf blue
arca-fw# set interfaces host-eth2.100 vrf red
arca-fw# set interfaces bond0 lacp mode active members ens19 ens20 zone trust
arca-fw# set interfaces bond0 vrf blue
```

### DoS 対策・送信元詐称対策（v0.16）

```
arca-fw# set security zones security-zone trust protection max-sessions 1000
arca-fw# set security zones security-zone trust protection session-rate 100
arca-fw# set security zones security-zone trust protection session-burst 200
arca-fw# set security zones security-zone trust protection packet-rate 10000
arca-fw# set security zones security-zone trust protection anti-spoof
arca-fw# set security zones security-zone trust protection allowed-source 192.0.2.0/24
arca-fw# show security zones protection
```

### テレメトリ・通信量上位・パケット診断（v0.17）

```
arca-fw# set telemetry ipfix collector 192.0.2.50 port 4739 protocol udp source-id 1 interval 30
arca-fw# set telemetry syslog host 192.0.2.60 port 514 protocol udp facility local0
arca-fw# show security flow session protocol tcp destination-port 443 source-prefix 192.0.2.0/24
arca-fw# show security flow session summary
arca-fw# show security flow session top-talkers 10
arca-fw# show security policies detail from-zone trust to-zone untrust
arca-fw# show security packet-trace in-interface host-eth1 to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
arca-fw# show security policies | display json
```

### HA 差分同期・仮想 MAC・経路監視（v0.18）

```
# /etc/arca-firewall/vpp-ifaces.conf
ens19 host-ens19 mac 02:00:00:00:00:19 virtual-mac 02:00:00:00:aa:19 10.10.1.1/24

# /etc/arca-firewall/ha.env
ARCA_HA_WITNESS=http://192.0.2.100:9500,http://192.0.2.101:9500,http://192.0.2.102:9500
ARCA_HA_FULL_SYNC_SECONDS=30
ARCA_HA_PATH_TARGETS=192.0.2.1,198.51.100.1
ARCA_HA_PATH_INTERVAL_MS=1000
ARCA_HA_PATH_FAILURES=3

arca-fw> show system status
```

### 設定履歴・監査・RBAC・gRPC（v0.19）

```
arca-fw# commit comment allow office web
arca-fw# show system commit
arca-fw# rollback 1
arca-fw# show | compare rollback 1
arca-fw# show system audit limit 20
arca-fw# set system rbac enabled true
arca-fw# set system rbac user alice role admin
arca-fw# set system rbac user bob role operator
arca-fw# set system rbac user carol role read-only
sudo arcafwctl --user alice save /tmp/fw.set
```

### NAT プール・Twice NAT・ヘアピン NAT（v0.20）

```
arca-fw# set security nat pool web-pool address 198.51.100.1
arca-fw# set security nat pool web-pool address 198.51.100.2
arca-fw# set security nat pool web-pool port-range 40000-40100
arca-fw# set security nat snat snat-pool from-zone trust to-zone untrust protocol tcp destination-port 443 translate source-pool web-pool
arca-fw# set security nat twice twice-web from-zone trust to-zone untrust protocol tcp destination-port 8080 destination-address 203.0.113.10 translate source 192.0.2.1 translate destination 10.0.0.20 translate-port 80
arca-fw# set security nat hairpin hairpin-web from-zone trust to-zone trust protocol tcp destination-port 443 destination-address 198.51.100.10 translate source 192.0.2.1 translate destination 10.0.0.30 translate-port 443
```

### IPsec IPv6・NAT-T・証明書認証・複数セレクタ（v0.21）

```
arca-fw# set ipsec local-key /etc/arca-firewall/ipsec/local.key
arca-fw# set security ipsec profile site6 zone untrust interface host-ens20 local-address 2001:db8:1::1 remote-address 2001:db8:2::1 local-subnet 2001:db8:10::/64 remote-subnet 2001:db8:20::/64 local-subnet 2001:db8:11::/64 remote-subnet 2001:db8:21::/64 auth-method rsa-sig certificate /etc/arca-firewall/ipsec/peer.pem nat-traversal true udp-encap initiator
```

### Suricata IPS・脅威情報フィード（v0.22）

```
arca-fw# set suricata enabled true
arca-fw# set suricata eve-log /var/log/suricata/eve.json
arca-fw# set suricata mode ips
arca-fw# set suricata failure-policy drop
arca-fw# set security threat-feed badhosts url https://192.0.2.10/badhosts.txt interval 3600
arca-fw# commit
arca-fw# show security suricata
arca-fw# show security threat-feed
```

Tab はコマンド・キーワード・設定済みの値を補完し、`?` は候補を一覧表示します。
`set policy trust untrust allow-https match protocol tcp destination-port 443 then permit`
のような従来の短縮構文も互換エイリアスとして利用できます。

設定は set 形式で書き出して読み込めます:

```
arca-fw# show configuration | display set > /tmp/fw.set
arca-fw# load set /tmp/extra.set
arca-fw# load set terminal
set security address-book extra address 192.0.2.0/24
EOF
arca-fw# load override /tmp/fw.set
arca-fw# commit check
arca-fw# commit and-quit
```

単発コマンド:

```sh
sudo arcafwctl 'show | compare'
sudo arcafwctl show security policies
sudo arcafwctl show security flow session
sudo arcafwctl show security nat
sudo arcafwctl show security ipsec
sudo arcafwctl show security suricata
sudo arcafwctl show security address-book
sudo arcafwctl show security applications
sudo arcafwctl show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
sudo arcafwctl show system events
sudo arcafwctl show system status
sudo arcafwctl backup /tmp/arca-firewall-backup.json
sudo arcafwctl restore /tmp/arca-firewall-backup.json
curl -s http://127.0.0.1:9101/metrics | head
sudo arcafwctl set flow timeout udp 30
sudo arcafwctl commit confirmed 5
sudo arcafwctl commit
```

### アドレス帳とアプリケーションセット

```
arca-fw# set security address-book corp-nets address 192.0.2.0/24
arca-fw# set security address-book server-net address 198.51.100.10
arca-fw# set applications application https protocol tcp destination-port 443
arca-fw# set applications application http protocol tcp destination-port 80
arca-fw# set applications application-set web application https
arca-fw# set applications application-set web application http
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web match application-set web source-address-book corp-nets destination-address-book server-net
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web then permit
```

### IPv6 とデュアルスタック

```
arca-fw# set address-book v6-nets address 2001:db8:1::/48
arca-fw# set application icmpv6-echo protocol icmpv6
arca-fw# set policy trust untrust allow-icmpv6 match application icmpv6-echo then permit
arca-fw# set policy trust untrust allow-v6-web match protocol tcp destination-port 443 source-address-book v6-nets then permit
arca-fw# commit check
arca-fw# commit
```

### NAT

```
arca-fw# set nat snat snat-udp from-zone trust to-zone untrust protocol udp destination-port 5000 source-address 192.0.2.10 translate source 198.51.100.1 port-range 40000-40001
arca-fw# set nat dnat dnat-web from-zone untrust to-zone trust protocol tcp destination-port 8080 destination-address 192.0.2.10 translate destination 192.0.2.20 translate-port 80
arca-fw# set nat static static-1 internal-zone trust external-zone untrust internal-address 192.0.2.30 external-address 198.51.100.30
arca-fw# commit check
arca-fw# commit
arca-fw# show security nat
```

## 制約

- IPv6 の NAT/NAPT は未対応です（従来の NAT ルールは IPv4 のみ。
  [docs/nat.ja.md](docs/nat.ja.md) 参照）。NAT64／NPTv6 は VPP の
  `nat64`／`npt66` プラグインに依存し（`npt66` は既定で無効）、DNS64 合成は
  外部リゾルバが行います。CGNAT はホストごとの決定的なポートブロック
  （ポート 1024..65535）を使います（[docs/nat64.ja.md](docs/nat64.ja.md) 参照）。
- IPsec はサイト間 IKEv2 で、プロポーザルにより変換方式を設定できます。プロファイル
  単位の SA ライフタイムと PFS グループは保持・表示しますが、この連携で使用する
  VPP 26.10 の IKEv2 プロファイル CLI では公開していません。IKEv2 クライアント、
  CA チェーン／CRL 検証、複数ローカル鍵、カスタム `ipsec-over-udp` ポートは未対応です。
  VPP 26.10 は各側 1 範囲のトラフィックセレクタのみ交渉するため、複数セレクタペアでは
  包含 CIDR を使い、設定されたリモートセレクタだけをルーティングします
  （[docs/ipsec.ja.md](docs/ipsec.ja.md) 参照）。
- HA は 1 台以上の Witness が必須の 2 ノードアクティブ／スタンバイ構成で、
  プリエンプションや VRRP はありません。Witness 台数が偶数の場合は全台が必要で、
  `N - quorum` を超える Witness 障害時は設計上転送を停止します
  （[docs/ha.ja.md](docs/ha.ja.md) 参照）。
- 統合インターフェース管理（v0.27）は VPP のホストインターフェース、ボンド、VLAN
  サブインターフェース、IPIP トンネル、MTU、アドレスを CLI から設定し、VPP 再起動後に
  インターフェースとゾーン／VRF 割り当てを自動復元します。`vpp-ifaces.conf` と
  `arca-firewall-vpp-ifaces.service` は MAC／RX キュー／HA 状態制御用として引き続き
  利用できますが、同じインターフェースに競合するアドレスを二重設定しないでください。
- `arca_fw_plugin` は VPP ワーカースレッドに対応し、セッション／NAT／カウンタを 64
  シャードに分割します。セッションインデックスには短時間のグローバルロック、新規 NAT
  ポート割り当てにはグローバルなポート所有ロックを使用します。シャード別のロックレス
  カウンタとロックレスなセッションインデックスは今後の課題です
  （[docs/performance.ja.md](docs/performance.ja.md) 参照）。
- FRR 連携は外部プロセスです。デーモンは FRR 設定を生成し設定済みの
  `frr-reload.py` 互換コマンドでリロードします。ルート同期は BGP／OSPF／IS-IS の
  動的ルートと設定済み静的ルートについて、next-hop IP、出力インターフェース、ECMP
  パス、VRF テーブル ID（`ip route ... table <id> via <next-hop> <interface>`）を
  VPP FIB へ反映します。prefix-list と policy-statement は arca-firewall 設定で定義し
  FRR の route-map へ描画します。ルート状態／カウンタはメモリ上のみで HA 同期されません
  （[docs/routing.ja.md](docs/routing.ja.md) 参照）。
- Suricata `mode ips` は従来どおり EVE ログ駆動で、アラート観測後に検知 5-tuple を
  遮断します。`mode inline`（v0.37）はポリシーの `then inspect` 指定に従い、Unix
  ソケット経由の同期判定を設定可能なタイムアウトと `failure-policy pass|drop` で
  適用します。インラインには外部評価器（`verdict-command` または注入した評価器）が
  必要で、Suricata 本体の同梱や通信ミラーはありません。プラグインのソケット呼び出しは
  パケット経路上で `inspection-timeout` に制限されます。検査状態は EVE ログの利用可否・
  読み取り可否に基づき、ブロック／判定状態はメモリ上のみで HA 同期されません。
  脅威情報フィードはプレーンテキストの IP／CIDR ブロックリストでローカル状態
  キャッシュを持ち HA 同期はありません（[docs/suricata.ja.md](docs/suricata.ja.md)、
  [docs/threat-feeds.ja.md](docs/threat-feeds.ja.md) 参照）。
- Web UI／REST API は既定で無効で、HTTPS と認証（ローカル Basic ユーザー、外部
  RADIUS／TACACS+ Basic、Bearer API トークン／OIDC、任意の mTLS クライアント証明書）
  が必要、変更には RBAC 有効が必要です（Web UI は CSRF トークンと共有設定ロックも
  使用）。OIDC の対話的ブラウザログインは未実装です。v0.40 ではポリシー順序、
  アドレス、NAT の構造化エディター、候補影響レビュー、通信トレースを追加しました。
  その他の設定セクションは引き続き生の `set`／`delete` コマンドで編集します。REST は
  完全設定の宣言的 API と個別ゾーン／ポリシーリソースです
  （[docs/history-rbac.ja.md](docs/history-rbac.ja.md)、
  [docs/web-ui.ja.md](docs/web-ui.ja.md)、
  [docs/rest-api.ja.md](docs/rest-api.ja.md) 参照）。
- NETCONF は `urn:arca-firewall:config:1.0` の YANG／XML モデルを使用し、v0.39 で
  組み込み YANG モジュールと `hostname`、`zones`、`interfaces`、`policies` の部分
  `edit-config` 操作を追加しました（操作未指定時は従来どおり全体置換）。startup
  データストア、`<copy-config>`、kill-session、サブツリーフィルタは引き続き未対応です。
  候補の `<lock>`／`<unlock>` は CLI と共有され切断時に解放されます。gNMI（v0.39）は
  Capabilities／Get／Set と ONCE／POLL Subscribe に対応し、ストリーミング購読は未対応
  です（[docs/netconf.ja.md](docs/netconf.ja.md) 参照）。
- 管理プレーン（`to-zone local`）は Linux の nftables と conntrack で適用し、転送・
  NAT 通信は Linux を経由しません。管理送信元許可リストは新規接続に適用され、設定
  ロックはデーモンごとのメモリ上で HA 同期されません
  （[docs/management.ja.md](docs/management.ja.md) 参照）。
- メトリクスエンドポイントは既定でループバックに待ち受け、認証はありません。
  保護された Prometheus ネットワークへ公開する場合は `--metrics-addr 0.0.0.0:9101`
  などを指定してください。
- ポリシー／設定変更は VPP プラグイン設定全体を原子的に再読み込みします（差分適用では
  ありません）。
- Terraform プロバイダーと Ansible モジュールは REST API と RBAC admin 認証情報が
  必要です。v0.39 で部分 REST エンドポイントを使う個別リソース
  `arca_firewall_zone`／`arca_firewall_policy` を追加しました。完全設定リソースの
  `destroy` は state のみ削除してファイアウォール設定を保持し、個別リソースは対象
  オブジェクトのみ削除します。ライブ `ansible-playbook` によるコレクションテストは
  同梱していません（[docs/rest-api.ja.md](docs/rest-api.ja.md) 参照）。
- SNMPv3 は読み取り専用の Get/GetNext/GetBulk（SHA/SHA-256 + AES-128-CFB）のみで、
  SNMPv1/v2c、SET、トラップは未実装です。パケットキャプチャはホストの `tcpdump` を
  使用し、`/var/lib/arca-firewall/captures/` にファイルを書き込みます。サポート
  バンドルは既定で秘密情報とキャプチャを除外し、明示指定は監査ログに記録されます
  （[docs/telemetry.ja.md](docs/telemetry.ja.md) 参照）。
- 透過ブリッジのフィルタリングは NAT を適用せず、ブリッジされる IPv4／IPv6 通信に
  ゾーンポリシーを適用します。ARP などの非 IP フレームと IPv6 ND／ICMPv6 エラーは
  近隣探索を維持するため通過します。VLAN ごとに別々の VLAN サブインターフェースと
  ブリッジドメインを使用してください。プロバイダブリッジ（QinQ）は未対応です
  （[docs/network.ja.md](docs/network.ja.md) 参照）。
- 本連携の WireGuard は IPv4 の外側エンドポイントと IPv4 内側プレフィックスのみ
  対応し、ピアのエンドポイント設定とインターフェースごとに 1 つの内側 CIDR が
  必要です。IKEv2 リモートアクセスは VPP IKEv2 用にクライアントごとの固定公開
  エンドポイント／トンネルを使用します（動的エンドポイントは WireGuard を使用）。
  CA チェーン／CRL 失効は未実装で、失効は `revoked`／`disabled`／削除で行います。
- マルチ WAN のヘルスプローブは既定でホストの `ping` を使用します。`iputils-ping`
  を導入するか、プローバーを差し替えてください。フェイルオーバーは新規フローと
  メインテーブルのデフォルトルートを切り替え、確立済みセッションは期限切れ／TCP
  クローズまで元の WAN に固定されます。WAN ごとの SNAT には選択された出力ゾーンに
  一致するルールが必要です（[docs/routing.ja.md](docs/routing.ja.md) 参照）。
- 運用ベースラインの値は短時間の VM 観測値であり性能保証ではありません。v0.41 の
  リリース候補検証レポートと再現手順は [docs/release-candidate.ja.md](docs/release-candidate.ja.md)
  を参照してください。168 時間連続
  負荷試験は v1.0 公開後の計画です（[docs/operations.ja.md](docs/operations.ja.md)
  参照）。
