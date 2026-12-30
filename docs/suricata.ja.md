# Suricata EVE JSON 連携（v0.10、v0.22・v0.37・v0.44 更新）（v0.48.3 更新）

[English](suricata.md) | 日本語

**IPS 初回配送は Experimental（L4: NOT_RUN）。** 保持データのコピーは VPP のバッファチェーンをたどる。判定完了を契機に元ワーカーで保持パケットを再送なしで転送する経路は未完成。

`scripts/vpp-ips-live-validation.sh` の `ARCA_VPP_IPS_TEST_CMD` は標準出力に JSON 配列を返す。例の 1 行は `{"family":"ipv4","mode":"routed","packet":"udp","verdict":"allow","sent":1,"received":1,"dropped":0}`。`ipv4/ipv6` × `routed/bridged` × `udp/syn` × `allow/deny` の全 16 組を各 1 回計測し、拒否時は受信 0・破棄 1 とする。回収・期限切れは別試験。

v0.10 では、Suricata の EVE JSON ログ（`eve.json`）を追尾してアラートを取り込み、
必要に応じてアラートの送信元アドレスを VPP データプレーンで一定時間ブロックする
機能を追加しました。v0.22 では、EVE アラート観測後に検知フローを遮断するリアクティブ
IPS モードと、検査障害時の転送ポリシー・通知を追加しました。v0.37 では v0.22 の
リアクティブ遮断と併存する同期型インライン IPS モードを追加しました。VPP プラグイン
が検査対象ポリシーに一致する新規フローを保持し、転送前にデーモンへフロー単位の
判定を問い合わせます。

## 設定

Suricata 連携はファイアウォール設定で行います:

```
arca-fw# set suricata enabled true
arca-fw# set suricata eve-log /var/log/suricata/eve.json
arca-fw# set suricata mode ips
arca-fw# set suricata failure-policy drop
arca-fw# set suricata block-alerts false
arca-fw# set suricata block-timeout 300
arca-fw# set suricata inspection-timeout 1000
arca-fw# set suricata verdict-socket /run/arca-firewall/suricata-verdict.sock
arca-fw# set suricata verdict-command /usr/local/bin/arca-verdict
arca-fw# commit
```

| 設定 | 既定値 | 意味 |
| --- | --- | --- |
| `enabled` | `false` | EVE JSON 取り込みとインライン判定処理を有効化 |
| `eve-log` | `/var/log/suricata/eve.json` | Suricata EVE JSON ログの絶対パス |
| `block-alerts` | `false` | アラート送信元 IP を自動ブロック（IDS／リアクティブ IPS） |
| `block-timeout` | `300` | 送信元／フローブロックの有効時間（秒、1〜86400） |
| `mode` | `ids` | `ids` は記録のみ。`ips`（v0.22）は EVE アラート観測後に検知 5-tuple を遮断。`inline`（v0.37、エイリアス `sync`、`synchronous`、`inline-ips`）は新規フローを保持して同期判定 |
| `failure-policy` | `pass` | `ips`／`inline` モードで検査が利用不可・タイムアウト・失敗した場合の転送方針。`pass`（フェイルオープン）または `drop`（フェイルクローズ） |
| `inspection-timeout` | `1000` | 同期判定のタイムアウト（ミリ秒、10〜60000） |
| `verdict-socket` | `/run/arca-firewall/suricata-verdict.sock` | `inline` モードでデーモンがプラグインの判定要求を受け付ける Unix ソケットの絶対パス |
| `verdict-command` | 空 | `inline` モードで必須の外部同期判定ヘルパーの絶対パス（標準入力に JSON、標準出力に `allow`/`pass` または `drop`/`deny`）。`commit check` は未設定／実行不能な評価器を拒否 |

`delete suricata` でセクション全体を既定値に戻し、
`delete suricata <enabled|eve-log|block-alerts|block-timeout|mode|failure-policy|inspection-timeout|verdict-socket|verdict-command>`
で個別に戻せます。

同じ設定は JSON（`suricata` オブジェクト）および NETCONF XML
（`<suricata enabled="..." eve-log="..." block-alerts="..." block-timeout="..." mode="..." failure-policy="..." inspection-timeout="..." verdict-socket="..." verdict-command="..."/>`）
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
- `mode ids`（既定）: アラートを記録・集計します。`block-alerts true` の場合は
  アラート送信元 IP（IPv4/IPv6）を `block-timeout` 秒間 VPP `arca_fw` プラグインの
  動的ブロックリストへ追加します。v0.10 と同じ IDS 動作で、遮断しない限り同じ通信は
  継続します。
- `mode ips`: 記録に加え、アラートの 5-tuple（プロトコル、送信元／宛先 IP・ポート）を
  `block-timeout` 秒間プラグインのフローブロックリストへ追加し、一致するフローと
  後続パケットを IPv4/IPv6 prerouting で破棄します。`block-alerts true` を併用すると
  送信元 IP 全体も遮断できます。
- 同一送信元／フローの再アラートで期限を更新し、期限切れは自動的に解除します。
- プラグインは IPv4/IPv6 の prerouting でセッション検索前にブロックリストの
  送信元／フローを破棄します。ブロック中は既存セッションの通信も破棄されます。

## 同期型インライン IPS（v0.37）

```
arca-fw# set suricata enabled true
arca-fw# set suricata mode inline
arca-fw# set suricata failure-policy drop
arca-fw# set suricata inspection-timeout 1000
arca-fw# set suricata verdict-socket /run/arca-firewall/suricata-verdict.sock
arca-fw# set suricata verdict-command /usr/local/bin/arca-verdict
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web then permit inspect
arca-fw# commit
```

- `mode inline` は v0.22 のリアクティブな `mode ips` と併存します。`ids` と
  リアクティブ `ips` の動作は変更しません。
- ポリシー単位の検査は `then inspect`（または `then permit inspect`）で有効化し、
  許可ポリシーでのみ有効です。`delete ... then inspect` で解除します。非アクティブ
  ポリシーは検査対象外です。`inspect` のないポリシーは判定要求なしで通常転送します。
- `RenderVPPConfig` は `INLINE_SOCKET <path>`、`INLINE_TIMEOUT_MS <ms>`、
  `INLINE_FAILURE <pass|drop>`、検査対象許可ポリシーの `INSPECT_RULE <rule-key>` を
  出力します。`arca_fw` プラグインは IPv4／IPv6 ルーティング postrouting と L2
  ブリッジ経路で、検査対象ルールに一致する新規フローについてデーモンの Unix
  ソケットへ行プロトコルで問い合わせ、設定タイムアウトまで待ってからセッション作成・
  トリガーパケット転送を行います:

  `CHECK <family> <proto> <src> <sport> <dst> <dport> <from-zone> <to-zone> <rule-key>`

  デーモンは `ALLOW` または `DROP` を返し、`DROP` ではプラグインはパケットを破棄して
  セッションを作成しません。
- デーモンは一致したルールが有効な検査対象許可ポリシーであることを確認します。
  判定評価には設定された `VerdictEvaluator`、なければ `verdict-command`（標準入力に
  フローの JSON、標準出力の先頭が `allow`/`pass` または `drop`/`deny`）を使用します。
  評価器もコマンドもない場合は許可として扱います。
- タイムアウトや評価器／コマンド失敗には `failure-policy` を適用します（`pass` は許可、
  `drop` は破棄）。プラグイン側のソケット接続／送信／受信失敗とタイムアウトにも
  `INLINE_FAILURE` で通知した同じ方針を適用します。`inline` モードで EVE ログが
  利用不可の場合、`failure-policy drop` なら既存の検査ドロップゲートも適用します。
- デーモンの判定カウンタは `show security suricata` と Prometheus
  （`arca_firewall_suricata_verdict_requests_total`、`..._allows_total`、
  `..._drops_total`、`..._failures_total`、`..._timeouts_total`、`..._server_up`）で
  公開します。プラグインは `vppctl arca-fw show inline` で checks／allows／drops／
  failures／timeouts を表示します。
- `verdict-command` は同期型 Suricata 判定アダプターとの連携点です。arca-firewall は
  引き続き Suricata 本体の同梱や VPP 通信のミラーを行いません。

## 評価器の検証と Suricata 実機での対応範囲（v0.44）

- `commit check` と `commit`／`commit confirmed` は `suricata mode inline` で
  評価器が利用できない場合を拒否します。`verdict-command` 未設定、存在しないパス、
  実行権限のないファイルは検証エラーになります。テストで `VerdictEvaluator` を注入
  した場合はパスの存在確認を省略しますが、設定検証は `verdict-command` 必須のままです。
- テストでは実際の `verdict-command` をデーモンの Unix 判定ソケット経由で実行し
  （allow／drop）、コマンドタイムアウト時の `failure-policy drop`／`pass`、評価器
  失敗カウンタ、状態表示（`Evaluator: command <path>`）を確認します。v0.37 の注入
  評価器によるタイムアウト／失敗テストも継続します。
- `scripts/suricata-live-validation.sh` は実機 Suricata の `-T` ルール検証と、
  `--pcap`／`ARCA_SURICATA_PCAP` 指定時のトラフィック再生および EVE
  `ARCA LIVE TEST 443` アラート確認を行います。Suricata 未導入時は `SKIP` を表示し、
  ホスト非依存検証を失敗させません。
- 対応範囲を分けて記載します:
  - **転送前の新規フロー判定**（`mode inline`）: arca-firewall の VPP プラグインが
    トリガーパケットを保持し、デーモンの判定サーバへ問い合わせます。判定は
    `verdict-command`／注入評価器から取得します。デーモン／設定テストとプラグイン
    ソースフックテストで確認し、実 VPP 転送は VPP ラボと判定アダプターが必要です。
  - **パケット・ストリーム検査**: Suricata 本体がミラー／TAP／キャプチャ通信を検査して
    EVE アラート／drop を出力します。arca-firewall は Suricata を同梱せず VPP 通信も
    ミラーしません。上記ライブスクリプトと EVE watcher／リアクティブ IPS テストで
    確認し、本リリースのローカル検証ホストには実機 Suricata がありませんでした。

## 実検査カバレッジとタイミング（v0.48.3）

- 検知後遮断のタイミング: `ips` モード（フロー遮断）または `block-alerts true`
  （送信元遮断）で通知を適用した際、EVE 通知タイムスタンプから遮断適用までの遅延を
  記録します。`show security suricata` は last/max/average/count
  （`Reactive blocking latency`）を表示し、Prometheus は
  `arca_firewall_suricata_block_latency_last_ms`、
  `..._block_latency_max_ms`、`..._block_latency_count_total` を公開します。
- 同期新規フローのタイミング: 各インライン判定は評価遅延（`Inline verdict latency:
  last/max` と `arca_firewall_suricata_verdict_latency_last_ms`／`..._max_ms`）を
  allow／drop／失敗／タイムアウトカウンタとともに記録します。障害／タイムアウト時の
  動作は引き続き `failure-policy pass|drop` に従い、両ポリシーをテストで確認します。
- `scripts/suricata-live-validation.sh` は次を実行します:
  - PCAP 再生時間を計測し、`ARCA LIVE TEST 443` の EVE 通知タイムスタンプを検証
  - `--adapter`／`ARCA_SURICATA_VERDICT_ADAPTER` でライブ同期判定アダプターに JSON
    フロー要求を送り、allow／drop／deny 出力（`ARCA_SURICATA_ADAPTER_EXPECT`）と応答
    遅延を確認
  - Suricata またはアダプターが利用できない場合は `SKIP` を表示
- 対応範囲は引き続き分けて記載します:
  - **転送前の新規フロー判定**（`mode inline`）: VPP プラグインがトリガーパケットを
    保持し、デーモン判定サーバへ問い合わせます。判定タイミングと障害方針はデーモン
    テストとライブアダプター確認で検証します。
  - **パケット内容・ストリーム検査**: Suricata 本体がミラー／TAP／キャプチャ通信を
    検査して EVE 通知／drop を出力します。arca-firewall は Suricata を同梱せず VPP
    通信もミラーしません。ライブ Suricata 再生／タイムスタンプ確認と EVE watcher／
    リアクティブ IPS テストで確認します。ホスト非依存検証ホストには実機 Suricata が
    ありません。

## 判定待ちの転送ワーカーからの分離（v0.48.9）

- VPP プラグインは転送パケット経路やシャードロック保持中に同期判定ソケット I/O を
  行わなくなりました。新規検査フローは `inline_verdict_async` を呼び、上限付き判定
  キャッシュを確認して上限付き保留キュー（`ARCA_VERDICT_QUEUE_MAX` 256）へ要求を
  登録し、専用 pthread 判定ワーカーが処理します。
- 転送ワーカーはキャッシュ／キュー参照の短い判定ミューテックスだけを取得します。
  判定保留中はフローを保留し（セッションを作成せずトリガーパケットを転送しない）、
  ワーカーが allow／drop をキャッシュした後に後続パケットがその判定を使用します。
  確立済みセッションと検査対象外通信は判定遅延や障害の影響を受けません。
- 判定評価の遅延／タイムアウト、障害、キュー満杯時は障害方針を適用します。
  `failure-policy drop` は破棄（満杯時含む）、`pass` は障害／満杯時に許可します。
  キュー満杯は `inline_queue_drops` を増やし、`vppctl arca-fw show inline` の
  `INLINE_QUEUE pending=<n> queue_drops=<n>` に表示します。
- 設定リロードは判定世代を進め、判定キャッシュと保留キューを消去し、旧世代の処理中
  結果を破棄するため、設定変更後に古い判定で転送を再開しません。
- `internal/suricata.AsyncVerdictQueue` は上限付きキュー／キャッシュの Go モデルで、
  遅延評価、障害、タイムアウト、満杯、並行する無関係フローのテストを提供します。
  プラグインソースフックテストは非同期ワーカー、キュー／キャッシュ上限、世代リセット、
  パケット経路がブロッキング判定ヘルパーを呼ばないことを確認します。

## IPS 初回パケット保持（v0.48.11）

- `internal/suricata.FirstPacketBuffer` は非同期判定待ちの検査フローの初回パケットを
  上限付き（既定 64 パケット／256 KiB、待ち時間上限設定可）で保持するモデルです。
  許可時は保持した UDP データグラムや TCP SYN を一度だけ返却し、拒否時は破棄し、
  満杯・タイムアウト・設定変更時にバッファを回収します。
- テストは許可時の一度だけの配送、拒否時の未配送、満杯時の破棄／回収、期限切れ、
  設定変更時の消去を確認します。
- VPP プラグインソースに上限付きバッファ定数／フック
  （`ARCA_IPS_BUFFER_MAX_PACKETS`、`ARCA_IPS_BUFFER_MAX_BYTES`、
  `ips_buffer_account`、`ips_buffer_clear`）を追加し、リロード時に保持状態を消去します。

## IPS 判定の並列化（v0.48.12）

- `AsyncVerdictQueue` は複数判定ワーカー（`NewAsyncVerdictQueueWithWorkers`）に対応し、
  保留要求をフローキーで索引化して重複要求を抑止し、キャッシュ参照とワーカー実行を
  分離します。`Submit` は外部 I/O でブロックしません。
- テストは並行ワーカー実行、同一フローの重複抑止（各フロー 1 回評価）、遅延判定時の
  非ブロッキング登録、ワーカー起動失敗（`workers <= 0`）時に転送呼び出し元を
  ブロックせず障害方針へ飽和することを確認します。
- VPP プラグインソースは上限付きキュー／キャッシュを共有する
  `ARCA_VERDICT_WORKERS`（4）個の判定 pthread を起動し、ソースフックテストが
  ワーカー生成を確認します。

## 初回パケット保持と転送再開（v0.48.17）

- `FirstPacketPipeline` は非同期判定キューと上限付き初回パケットバッファを組み合わせ、
  保留中フローの初回 UDP データグラム／TCP SYN を保持し、許可判定では再送なしで一度だけ
  転送を再開し、拒否判定では転送せず破棄します。キャッシュ済み許可は後続パケットを即時
  転送し、満杯／タイムアウト／設定リロードでは保持パケットを回収します。
- `AsyncVerdictQueue.Reset` は判定世代を進めてキャッシュと保留要求を消去し、旧世代の
  処理中結果を破棄します。`FirstPacketPipeline.Reload` は `FirstPacketBuffer.Clear` と
  ともに呼び出し、設定変更後に古い判定で転送を再開しないようにします。
- テストは UDP／TCP SYN の一度だけの許可、拒否時の未配送、キャッシュ済み転送、保留中の
  未再開、リロード時のバッファ回収、古い処理中判定の無効化を確認します。VPP プラグインは
  上限付きバッファフックとリロード時の判定世代リセットを維持します。

## 判定経路の索引化とワーカー起動失敗時の方針（v0.48.20）

- VPP プラグインの判定キャッシュと処理中要求はフローキーハッシュバケット
  （`ARCA_VERDICT_BUCKETS` 256、`verdict_key_hash`、`verdict_cache_buckets`、
  `verdict_pending_buckets`）と連結リストで索引化し、重複要求を抑止します。
  キャッシュ／保留エントリは再利用・リロード時にリンク解除されます。
- 判定ワーカー起動失敗時（`verdict_thread_started == 0`）は
  `inline_verdict_async` が設定済み障害方針を直接適用し（`drop` は破棄、`pass` は
  許可）、checks／failures／drops／allows を加算します。転送ワーカーで同期ソケット
  I/O へフォールバックしません。
- テストは索引化／ワーカー失敗のソースフックと、ワーカー 0 の Go キューが評価器を
  同期呼び出しせず障害方針へ飽和することを確認します。

## VPP 初回パケット保持の統合（v0.48.23）

- IPv4／IPv6 のルーティング・ブリッジ 4 経路すべてが `ips_first_packet_gate` を呼び、
  非同期判定キャッシュ／キューと上限付き初回パケットバッファ集計
  （`ips_buffer_store`、`ips_buffer_release_allowed`、`ips_buffer_reclaim`、
  `ips_buffer_resumed`）を使用します。許可済みキャッシュ判定は元のワーカーで保持
  パケットを一度だけ転送再開し、拒否／保留パケットは転送しません。
- Go パイプラインテストはルーティング／ブリッジの IPv4／IPv6 UDP データグラムと
  初回 TCP SYN の許可／拒否（一度だけ配送／未配送）、満杯／タイムアウト回収、
  リロード時の古い判定無効化を確認します。
- 実 VPP バッファ保持／再投入の L4 検証はラボ前提です。ソースフックテストは 4 経路の
  ゲートと上限付きバッファフックを確認します。

## 初回パケット保持の実統合状況（v0.48.25）

- VPP ゲートは保留（`-1`）、明示拒否（`0`）、許可（`>0`）を区別し、拒否パケットは
  バッファせず転送もせず破棄、保留パケットは上限付きワーカー別スロット
  （`arca_ips_held_t`、64 パケット／256 KiB／1 パケット 2 KiB、タイムアウトは
  `inline_timeout_ms`）に時刻付きで保持し、リロード時は新しい判定世代とともにスロットを
  消去します。
- `ips_buffer_release_allowed` は保持フローを照合して一度だけ解放し、
  `ips_buffer_reclaim_expired_locked` は期限切れスロットを回収し、満杯・リロードの
  カウンタを記録します。
- Go パイプラインテストはルーティング／ブリッジ IPv4／IPv6 の UDP／TCP SYN の
  一度だけ許可・拒否なし、満杯、タイムアウト、リロード時の古い判定無効化を確認します。
- **サポート区分: Experimental。** 実 VPP の L4 検証（元ワーカーでの実バッファ保持／
  再投入、再送なしの一度だけ配送、満杯／期限切れ／設定変更時の回収、ルーティング／
  ブリッジ IPv4／IPv6）はローカルでは **NOT_RUN** で、Debian／VPP ラボと
  `scripts/vpp-ips-live-validation.sh` が必要です。ソースフックと Go モデルのテストは
  実転送の証拠ではありません。

## 検査障害時の扱い

`ips` モードでは、設定された EVE ログを開いて stat・読み取りできるかを監視します。
ログが存在しない／読めない場合は検査利用不可として扱います:

- デーモンは `suricata inspection unavailable: <理由>`（復旧時は
  `suricata inspection available`）をログ出力し、
  `arca_firewall_suricata_inspection_failures_total` を加算し、
  `show security suricata`／`show system status`／Prometheus に状態を表示します。
- `failure-policy pass`（既定）は検査利用不可でも通常転送を維持します（フェイルオープン）。
- `failure-policy drop` は VPP プラグインの検査ドロップゲート
  （`arca-fw inspection drop`）を設定し、ログが再び読めるまで IPv4/IPv6 の通過通信を
  すべて破棄します（フェイルクローズ）。IDS モードではドロップゲートを適用しません。

## 状態とメトリクス

- `arcafwctl show security suricata` でモード、障害時方針、検査状態、設定、直近
  アラート、ブロック中の送信元とフローを表示します。
- `arcafwctl show system status` は有効時に Suricata のモード／検査状態とアラート／
  ブロック／フロー件数を表示します。
- VPP CLI: `vppctl arca-fw show blocks`、`vppctl arca-fw show flow-blocks`、
  `vppctl arca-fw show inspection` でプラグイン状態を表示します。
- Prometheus メトリクス:
  - `arca_firewall_suricata_alerts_total{signature="...",category="...",severity="..."}`
  - `arca_firewall_suricata_blocked_sources`
  - `arca_firewall_suricata_blocks_total`
  - `arca_firewall_suricata_blocked_flows`
  - `arca_firewall_suricata_flow_blocks_total`
  - `arca_firewall_suricata_inspection_healthy`
  - `arca_firewall_suricata_inspection_failures_total`
  - `arca_firewall_suricata_mode{mode="ids|ips|inline"}`
  - `arca_firewall_suricata_verdict_requests_total`
  - `arca_firewall_suricata_verdict_allows_total`
  - `arca_firewall_suricata_verdict_drops_total`
  - `arca_firewall_suricata_verdict_failures_total`
  - `arca_firewall_suricata_verdict_timeouts_total`
  - `arca_firewall_suricata_verdict_server_up`

## 検証結果（v0.22）

- 自動テストで、IDS モードが記録のみ行いフローブロックを追加せず通すこと、IPS モードが
  検知フローをブロックすること、`block-alerts` の送信元ブロックが引き続き機能すること、
  IPS モードかつ `failure-policy drop` の場合のみ検査状態の変化がドロップゲートを
  切り替えること、フローブロックが期限切れになることを確認しました。
- Watcher テストで EVE ログの利用可否がエンジンへ通知されることを確認しました。
- プラグインの変更（CIDR 対応送信元ブロック、フローブロックリスト、検査ドロップ
  ゲート）は VPP 26.10 ヘッダでビルド確認済みです。
- v0.37 のテストでは、インラインモードの設定／検証／往復、判定プロトコル解析、
  Unix ソケットの許可／破棄／不正要求処理、コマンド評価器の許可／破棄／エラー／
  タイムアウト、`INLINE_*`／`INSPECT_RULE` の VPP 設定・プラグインフック、ポリシー
  別判定ルーティング、許可／破棄カウンタ、`failure-policy pass|drop` のタイムアウト・
  評価器失敗、インラインモード解除時の判定サーバ停止を確認します。

## 既知の制約

- `mode ips` は引き続き EVE ログ駆動のリアクティブ方式です。Suricata 本体がミラー／
  TAP などで通信を検査する必要があり、arca-firewall は Suricata の同梱や VPP 通信の
  ミラーを行いません。
- `mode ips` は EVE アラートを観測した後に検知 5-tuple（必要なら送信元 IP）を遮断
  する方式で、パケットを保持して Suricata の同期判定を待つ方式ではありません。
  検知遅延は Suricata のアラート出力とデーモンの 500ms EVE ポーリング間隔に依存します。
- `mode inline` は検査対象の新規フローを同期的に保持しますが、判定は
  `verdict-command` または注入した評価器から取得し、実際の Suricata 判定アダプターは
  外部で用意する必要があります。プラグインのソケット問い合わせはシャードロック保持中に
  実行され、パケット経路を `inspection-timeout` までブロックします。判定キャッシュや
  専用 VPP ワーカーノードは未実装です。判定状態は永続化・HA 同期されません。
- 検査状態は EVE ログの利用可否・読み取り可否に基づき、Suricata プロセスの
  ハートビートではありません。ログが読める状態で停止していても利用可能と判定されます。
- ブロックはメモリ上のみで、デーモン／VPP 再起動をまたいだ永続化や HA 同期は行いません。
- プラグインの送信元ブロックリストは IPv4/IPv6 アドレスと CIDR を最大 4096 件保持し、
  超過時はデーモンがエラーをログ出力します。フローブロックは最大 1024 件です。
- 遮断判定は送信元／フローベースで、シグネチャ別・重要度別のフィルタは未対応です。
