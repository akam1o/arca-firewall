# Suricata EVE JSON 連携（v0.10、v0.22・v0.37・v0.44 更新）（v0.48.3 更新）

[English](suricata.md) | 日本語

**v0.49.2 IPS 初回配送は Experimental。** 元の VPP ワーカーがバッファチェーンのコピーを保持し、許可時に検査ノードへ再投入します。連続負荷、HA 切り替えは NOT_RUN です。

### リアクティブ IPS の実キャプチャ（L4 PASS、Experimental）

```sh
sudo env VPP_TEST_WORKERS=2 VPP_TEST_SURICATA=/usr/bin/suricata bash scripts/vpp-ips-live-validation.sh --sensor ./arca_fw_plugin.so ./af.test ./daemon.test
```

`0fc36aa`＋作業差分、VPP `26.10.0-58~g939f95e2d`、プラグイン SHA-256 `e46d99946981eda6f9e4d5e4b22a8e0d4ad9fe2595ac6b8fb7e6ab567dabee41`。Suricata 7.0.10 が `peer2/eth0` でリアルタイムに受信。Debian 12（0/1/2/4 ワーカー）・13（0/1/2）のルーティングとタグなしブリッジで IPv4/IPv6 UDP を検証しました。検知の契機となる 28 件は全件届き、EVE アラート 28 件（SID 9900002）が発生。フロー遮断反映後の配送は同一フロー 0/28、別ポート 28/28、3 秒の期限後は同一フロー 28/28 でした。各試験のセッション 4 件は CLI と Binary API で一致しました。

修正前の `2b8d917e` は `block-flow` を `block` と解釈し、遮断表が空でした。`arca-fw show flow-blocks` と `arca-fw show datapath` の `flow_block_drops`（各試験 2 件、既定拒否とは別集計）で確認できます。デーモンは `+0000` 形式の EVE 時刻に対応し、VPP 応答までを計測します。ラボでは `PollOnce` と `ExpireSuricataBlocks` を直接呼ぶため、遅延には試験側の待ち時間が含まれます。実センサーによる TCP 検知、プロセス停止検知、インラインのペイロード判定は未検証です。

#### 遮断表の更新失敗と再試行

`show security suricata` の `Block sync pending: sources=false flows=true` はフロー遮断表の反映待ちを示します。表示件数はデーモンの管理値です。監視処理（通常 1 秒周期）は期限切れを除いてから、失敗した表だけを再送します。[API 2.4.0](vpp-binary-api.ja.md) は検証失敗時に旧表を維持します。新規遮断や解除は再試行まで遅れます。旧版の CLI 経路は全消去後に再登録するため、既存の遮断も一時的に失われ得ます。

上記 `sudo env` に `VPP_TEST_BLOCK_RETRY=1` を追加し、追加と期限解除の際に各 1 回、不正な 2 件目を含む要求を送ります。API 2.4.0（`4464a957`）で上記 7 構成のルーティングとブリッジを検証（L4 PASS）。拒否応答は適用 0 件。再試行前の既存フロー 0/28 件配送、反映後の同一フロー 0/28 件配送、検知用・別ポート・解除後は各 28/28 件配送。監視処理を直接呼ぶため再試行間隔は未測定です。送信元表の再試行は `go test ./internal/daemon -run TestBlockRetry`（L2）で確認しました。

### デーモン判定経路の結合試験（L4 PASS、Experimental）

```sh
sudo env VPP_TEST_WORKERS=2 bash scripts/vpp-ips-live-validation.sh --engine ./arca_fw_plugin.so ./af.test ./daemon.test
```

[実通信ラボのバイナリ](vpp-binary-api.ja.md)と `scripts/vpp-ips-command.py` を使います。デーモン試験プロセスで CLI から `then permit inspect` と `failure-policy drop` をコミットし、別プロセスで保存設定を読み込み、本番の Unix ソケットサーバーとコマンド評価器を起動します。専用 VPP には生成設定をそのままロードします。ホスト管理にはモックを使用します。外部コマンドはフローの JSON を検査し、判定を模擬する Python スクリプトです。

`0fc36aa`＋作業差分、VPP `26.10.0-58~g939f95e2d`、プラグイン `2b8d917e`、Debian 12（0/1/2/4 ワーカー）・13（0/1/2）。ルーティングとタグなしブリッジの各経路で IPv4/IPv6 UDP と初回 SYN を送信。`show security suricata` は要求 16、許可 4、拒否 12（明示拒否 4、コマンド異常終了 4、150 ms のタイムアウト 4）。VPP は再投入 4、拒否 8、期限切れ 4、保持残り 0。検査対象外の UDP 2 件は判定要求なしで通過し、CLI と Binary API はセッション 6 件で一致しました。計 252 試行で期待値と一致しました。

### EVE ログの障害と復旧（L4 PASS）

上記 `sudo env` に `VPP_TEST_SURICATA=/usr/bin/suricata` を追加します。上記 7 構成では一時ディレクトリに Suricata 7.0.10 を展開し、`VPP_TEST_SURICATA_LIB` にライブラリのディレクトリを指定しました。配送済みの IPv4 UDP 1 件を PCAP に保存し、Suricata でオフライン解析します。旧ログに未完の行が残っていても、置換後の EVE からアラート（SID 9900001）を 1 件だけ取り込むことを確認しました。

`failure-policy drop` では EVE が利用不能になると、検査対象外のポリシーも含めて全体を遮断します。最初の VPP 書き込みを意図的に失敗させ、次の監視で障害件数を増やさず再試行しました。ルーティング・透過ブリッジ計 14 回の IPv4/IPv6 UDP 配送は、ログ消失前 28/28、再試行後 0/28、復旧後 28/28 でした。試験では `PollOnce` を直接呼び出します。センサー停止後も読み取り可能な通常ファイルが残る場合があり、ファイルの可用性だけではプロセスの稼働を判定できません。

### 試験アダプターによる検証

判定用の 4 スレッドに各 64 要求枠と 256 キャッシュ枠（64 バケット×4）を割り当てます。転送ワーカーは原子操作で枠を予約し、競合時は後で再試行します。公開後はソケットスレッドだけが枠を解放し、待機にはセマフォを使います。設定変更前の要求は世代番号で除外し、処理中の枠は応答か期限切れまで残ります。`INLINE_QUEUE pending` は応答待ちも含みます。同じスレッドの遅い応答は後続の要求に影響し、担当キューが満杯になると障害時ポリシーが適用されます。

**判定キュー検証（L4 PASS）:** 下記と同じコマンド・7 構成、プラグイン SHA-256 `98ccdac2cf2d806c67cdc03c3bbab0ab3e1d1d7059bd1ac9cf3b02d22dabffd8`。Debian 13・VPP 2 ワーカーで同一フローの IPv4 UDP 32 件に対する同時要求数は変更前（`32297bb3`）4 件、変更後 1 件。全 7 構成の両経路で同じ連続送信は要求 1 件、担当が異なる 4 フローは同時要求 4 件、拒否時の配送 0 件でした。更新前の許可応答が届く前に新世代の要求を投入し、新しい拒否判定が有効なことも確認しました。DNAT を含む配送 140 ケースに合格。負荷が偏る場合の処理性能と遅延は未測定です。

**IPv4 DNAT 追加検証（L4 PASS）:** 仮セッション解放前に元の宛先・ポート、シャード、PBR テーブル、NAT 名をワーカーに保存します。判定先には変換後の宛先を渡します。プラグイン SHA-256 `32297bb3ef50aaa28eb3b41d3cad011ba6d085ae3ad068f0d3816ba4ddd3b3f9` で下記コマンドを全 7 構成で実行し、従来の 16 ケースと両経路の回収試験に加え、各構成でルーティング DNAT 4 ケースに合格しました。`198.51.100.40:41004` → `192.0.2.2:41005` で許可 UDP は公開側アドレスからの応答 1 回、許可 SYN は 1 回配送・接続・正常切断を確認。拒否した 2 件は未配送。CLI と API で残存 DNAT は許可 UDP の 1 件のみ、NAT 失敗 0 件でした。同じマッピングの並行再利用は未検証です。

L4 PASS：`0fc36aa`＋作業差分、VPP `26.10.0-58~g939f95e2d`、プラグイン SHA-256 `3fe87e63664c9e5b6c5c9f9ff2c6c48c8687c4bc48434a8ba8c0f46b908d878d`。[実通信ラボのバイナリ](vpp-binary-api.ja.md)を使い、リポジトリ直下で実行します。

```sh
sudo env VPP_TEST_WORKERS=2 VPP_TEST_IPS_LIFECYCLE=1 VPP_TEST_IPS_FAILURE=1 bash scripts/vpp-ips-live-validation.sh --isolated ./arca_fw_plugin.so ./af.test ./daemon.test
```

**障害時ポリシー（L4 PASS、Experimental）:** `0fc36aa`＋作業差分、プラグイン SHA-256 `2b8d917e27bedbbe56afad280850c78746c0144af03d18286d3cb2f96a5ddff2`。修正前の `9f31c1ca` では Debian 13・2 ワーカーで `pass` でもルーティング IPv4 UDP がタイムアウト時に破棄されました。修正後は保持したコピーにタイムアウト判定を一度だけ適用します。`IPS_BUFFER expired` は両設定の期限切れを含み、`pass` で再投入した場合は `resumed` も増加します。保持期限は `inspection-timeout` の下限 10 ms まで設定に従います。

全 7 構成でルーティング・透過ブリッジの IPv4/IPv6 UDP と初回 TCP SYN を 120 ms で検証し、IPv4 UDP では 50 ms のタイムアウトも確認しました。`pass` はタイムアウト 70 件、応答前切断 56 件を各 1 回配送、`drop` は同じ 126 件を未配送。明示拒否は両設定合計 112 件すべて未配送でした。計 364 ケースは試験アダプターと `arca-fw update` による設定変更で検証し、実 Suricata の停止と過負荷は未検証です。

**判定期限の回帰試験（L4 PASS）:** キュー待ち、接続、送信、分割応答の受信でパケット保持期限を共有し、期限切れの結果はキャッシュに登録しません。Debian 13・VPP 2 ワーカーの `98ccdac2` では保持期限 500 ms に対してキュー待ち 300 ms、応答待ち 300 ms で後続の IPv4 UDP に古い許可が使われました。`9f31c1cacd8e78a6ebeb3228ec3393cb28943f0582dc2ceca2877c5685fdbdac` と上記コマンドで全 7 構成のルーティング・透過ブリッジを検証。遅延許可と部分応答の両方で後続パケットに新規判定が発生し、拒否時の配送 0 件を確認しました（計 28 ケース）。`INLINE_FAILURE drop` を使用し、障害時の許可設定は未検証です。

生成設定に試験ルールを追記し、Unix ソケットで遅延応答する試験用アダプターを使用。Debian 12（0/1/2/4 ワーカー）と 13（0/1/2）で各 16 ケースに合格しました。ルーティング・タグなしブリッジの IPv4/IPv6 で、単発 UDP と初回 SYN は許可時に各 1 回配送、拒否時に未配送。各経路の `arca-fw show inline` は再投入 4、拒否 4、保持 0。CLI と Binary API のスナップショットも一致しました。報告の損失数は送受信数の差です。各 OS の最大試験構成（4・2 ワーカー）では両経路の IPv4 UDP で設定更新（1 件回収、旧許可を無効化）、満杯（64 件保持、1 件破棄）、期限切れ（64 件回収、残り 0 バイト）も確認しました。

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
| `failure-policy` | `drop` | `ips`／`inline` モードで検査が利用不可・タイムアウト・失敗した場合の転送方針。`drop`（フェイルクローズ）または `pass`（フェイルオープン） |
| `inspection-timeout` | `1000` | 同期判定のタイムアウト（ミリ秒、10〜60000） |
| `verdict-socket` | `/run/arca-firewall/suricata-verdict.sock` | `inline` モードでデーモンがプラグインの判定要求を受け付ける Unix ソケットの絶対パス |
| `verdict-command` | 空 | `inline` モードで必須の外部同期判定ヘルパーの絶対パス（標準入力に JSON、標準出力に `allow`/`pass` または `drop`/`deny`）。`commit check` は未設定、実行不能、または root 以外のユーザーが置き換えられる評価器を拒否 |

失敗時の方針は、`pass` を設定しない限りフェイルクローズです。`show security suricata` は
実際に適用される方針を表示します。設定は値を明示的に保存するため、`failure-policy pass`
で保存された設定は、`set suricata failure-policy drop` で変更するまで検査失敗時に通信を
通過させ続けます。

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
  実行権限のないファイルは検証エラーになります。デーモンは検査対象のフローごとにこの
  コマンドを root で実行するため、コマンドは root が所有し、グループとその他のユーザーが
  書き込めない通常ファイルへの絶対パスで、そこへ至るディレクトリもすべて root 所有かつ
  グループとその他のユーザーが書き込めない必要があります（スティッキービット付き
  ディレクトリは許可されます）。シンボリックリンクは拒否されるため、リンク先のファイルを
  設定してください。テストで `VerdictEvaluator` を注入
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
- 転送ワーカーは判定用ミューテックスを取得せず、読み取りの前後で枠の世代を照合します。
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

- v0.49.2 の Go モデルでは容量と `QueueDepth` に現世代の待機中・評価中の両方を含めます。評価中も同一フローは保留を返し、満杯時の別フローには障害方針を適用します。リロード前の応答は、同じフローの新世代の枠を解放しません。
- `0fc36aa`＋作業差分、macOS arm64、L2：`go test -race -count=100 -timeout=45s -run 'TestAsyncVerdictQueue|TestFirstPacketPipelineResumption' ./internal/suricata` に合格。評価開始を待ってから飽和・重複・世代切替を確認します。VPP の C 実装はこの試験の対象外です。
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
- `failure-policy pass` は検査利用不可でも通常転送を維持します（フェイルオープン）。
- `failure-policy drop`（既定）は VPP プラグインの検査ドロップゲート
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
