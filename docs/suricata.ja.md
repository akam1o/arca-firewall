# Suricata 連携

[English](suricata.md) | 日本語

arca-firewall は 2 通りの方法で Suricata センサーと連携します。1 つは、Suricata が
EVE JSON ログに書き出したアラートを読み取り、該当する送信元アドレスやフローを
VPP データプレーンで遮断する方法です。もう 1 つはインラインモードで、新規フローの
最初のパケットを保持し、外部コマンドが判定を返すまで転送を待ちます。

arca-firewall は Suricata を内蔵せず、通信を Suricata へミラーすることもありません。
センサーは利用者がミラーポート、TAP、専用のキャプチャインターフェースなどで
動かします。パッケージは Suricata をインストールしません。

EVE アラートによる遮断とインライン判定は、どちらも Experimental です。対応状況は
[機能対応表](feature-matrix.ja.md)を参照してください。

## モード

| モード | ファイアウォールの動作 | 判断の出どころ |
| --- | --- | --- |
| `ids`（既定） | アラートを記録して数えます。転送は変わりません。 | Suricata の EVE アラート |
| `ips` | アラートごとに、その 5 タプルを `block-timeout` 秒間遮断します。アラートの原因となったパケットは転送済みです。 | Suricata の EVE アラート |
| `inline` | `then permit inspect` を指定したポリシーに一致する新規フローの最初のパケットを保持し、判定に従って転送または破棄します。 | `verdict-command` |

EVE ログはどのモードでも読み取ります。`block-alerts true` を設定すると、どのモード
でもアラートの送信元アドレスを遮断します。

## 設定

連携の設定は最上位の `suricata` 階層で行います。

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
| `enabled` | `false` | EVE ログの読み取りと、`inline` モードでの判定サーバーを有効にします。 |
| `eve-log` | `/var/log/suricata/eve.json` | Suricata の EVE JSON ログの絶対パスです。 |
| `mode` | `ids` | `ids`、`ips`、`inline` のいずれかです。[モード](#モード)を参照してください。 |
| `block-alerts` | `false` | アラートの送信元アドレスを `block-timeout` 秒間遮断します。どのモードでも有効です。 |
| `block-timeout` | `300` | 送信元遮断とフロー遮断の有効期間（秒、1-86400）です。 |
| `failure-policy` | `drop` | `drop` または `pass`。検査が利用できない、失敗した、時間切れになった場合の通信の扱いを決めます。`ids` モードでは効果がありません。 |
| `inspection-timeout` | `1000` | インライン判定 1 件に許す時間（ミリ秒、10-60000）です。最初のパケットを保持する最長時間でもあります。`inline` モードだけで使います。 |
| `verdict-socket` | `/run/arca-firewall/suricata-verdict.sock` | デーモンがプラグインからの判定要求に応答する Unix ソケットの絶対パスです。`inline` モードだけで使います。 |
| `verdict-command` | 空 | インライン判定を返すコマンドの絶対パスです。`inline` モードでは必須で、ほかのモードでは使いません。 |

`delete suricata` は階層全体を既定値に戻します。`delete suricata <設定>` は
1 項目だけを既定値に戻します。

入力時には次の別名も使えます。設定には左列の名前で保存されます。

| キーワードまたは値 | 別名 |
| --- | --- |
| `failure-policy` | `fail-policy` |
| `mode ids` | `detect`、`alert` |
| `mode ips` | `prevent`、`reactive` |
| `mode inline` | `sync`、`synchronous`、`inline-ips` |
| `failure-policy drop` | `fail-closed`、`closed` |
| `failure-policy pass` | `fail-open`、`open` |

同じ設定を JSON（`suricata` オブジェクト）と NETCONF XML
（`<suricata enabled="..." eve-log="..." block-alerts="..." block-timeout="..." mode="..." failure-policy="..." inspection-timeout="..." verdict-socket="..." verdict-command="..."/>`）でも扱えます。

### ポリシーごとの検査

インラインモードで検査するのは、指定したポリシーだけです。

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

- `then permit inspect` は動作と検査指定を同時に設定します。`then inspect` は、
  すでに許可になっているポリシーへ検査指定を追加します。
- `inspect` を指定できるのは許可ポリシーだけです。`then deny` を設定すると検査指定は
  外れます。
- `delete security policies from-zone <a> to-zone <b> policy <p> then inspect` は、
  動作を残したまま検査指定だけを外します。
- `ids` モードと `ips` モードでは、検査指定は保存されますが効果はありません。
  プラグインへ検査対象ポリシーの一覧を渡すのは `inline` モードのときだけです。

### `verdict-command` の要件

デーモンは検査対象のフローごとに `verdict-command` を root 権限で実行します。
そのため `commit check` と `commit` は、コマンドが次の条件をすべて満たさない限り
`mode inline` を拒否します。

- 設定されていて、パスが絶対パスであり、空白や `.`、`..` の要素を含まないこと。
- 実行可能な通常ファイルであること。シンボリックリンクは拒否されます。リンク先の
  ファイルを指定してください。
- 所有者が root で、グループとその他のユーザーが書き込めないこと。
- ファイルから `/` までのすべてのディレクトリの所有者が root で、グループと
  その他のユーザーが書き込めないこと。スティッキービット付きのディレクトリは
  許容されます。

この検査は commit 時に行います。実行のたびには検査しないため、commit 後にファイルや
ディレクトリが変更されても、次の commit までは検出されません。

## EVE ログの読み取り

`enabled` が `true` のとき、デーモンは `eve-log` を 500 ms ごとに確認します。

- ファイルが初めて利用可能になった時点で、末尾から読み始めます。すでに書かれて
  いたイベントは処理しません。
- `event_type` が `alert` または `drop` のイベントだけを処理します。
- 書きかけの行は、残りが届くまで待ちます。
- ファイルが置き換えられたり切り詰められたりすると、先頭から読み直します。
- 1 回の確認で読むのは最大 8 MiB です。

アラートは `suricata alert signature=... sid=... severity=... category=...
src=... dst=... action=...` の形式でデーモンのログに記録され、メトリクスに加算され、
`show security suricata` 用にメモリへ保持されます。保持するのは直近 200 件です。

ファイルが存在しない、通常ファイルでない、開けない、読めない場合は、ログを
利用不能として扱います。[検査障害時の動作](#検査障害時の動作)を参照してください。

## IDS モード

`mode ids` はアラートを記録して数えます。フロー遮断は行わず、EVE ログが利用不能に
なっても通信を破棄しません。

`block-alerts true` を設定すると、デーモンはアラートの送信元アドレスをプラグインの
送信元遮断表へ `block-timeout` 秒間登録します。アドレスは IPv4 と IPv6 のどちらでも
構いません。プラグインは遮断対象の送信元からのパケットをセッション検索の前に
破棄するため、確立済みセッションのパケットも破棄されます。ルーティングとブリッジの
両方の通信が対象です。

## IPS モード

`mode ips` は事後に遮断します。Suricata が自身のキャプチャ経路でパケットを検査して
アラートを書き出し、デーモンが次の確認でそれを読み取ります。アラートの原因と
なったパケットは、その時点で転送済みです。

デーモンはアラートごとに、5 タプル（プロトコル、送信元と宛先のアドレス、送信元と
宛先のポート）をプラグインのフロー遮断表へ `block-timeout` 秒間登録します。ポートを
比較するのは TCP と UDP だけです。`proto` フィールドが `tcp`、`udp`、`icmp`、
`icmpv6`（またはプロトコル番号 6、17、1、58）以外のアラートでは、フロー遮断を
登録しません。

- プラグインは、ルーティングとブリッジの両経路、IPv4 と IPv6 の両方で、セッション
  検索の前に遮断表を確認します。フローのどちらの方向に一致しても破棄し、確立済み
  セッションのパケットも破棄します。破棄のたびに `flow_block_drops` が増えます。
- 同じフローまたは送信元のアラートが再び届くと、期限を更新します。デーモンは
  期限切れの遮断を 1 秒ごとに削除します。
- `block-alerts true` を設定すると、送信元アドレスも遮断します。
- 遮断表に登録できるのは、フロー遮断が 1,024 件、送信元プレフィックスが 4,096 件
  までです。送信元の表は脅威フィードの登録と共用です。上限を超える更新は失敗し、
  デーモンがエラーをログに記録し、プラグインの表は更新前の内容のままになります。
- デーモンは VPP Binary API で表全体を置き換えます。更新に失敗すると
  `show security suricata` に `Block sync pending: sources=<bool> flows=<bool>` が
  表示され、デーモンは 1 秒ごとに再試行します。`show security suricata` の件数は
  デーモンが登録しようとしている件数であり、プラグインが保持している件数では
  ありません。Binary API を使えない場合、デーモンは `vppctl` で表を消去してから
  1 件ずつ登録します。その間は既存の遮断が外れます。
- `ips` モードをやめると、フロー遮断はすべて削除されます。

EVE アラートのタイムスタンプから遮断の反映までの時間を記録し、
`show security suricata` に `Reactive blocking latency` として表示します。

## インラインモード

`mode inline` は、新規フローの最初のパケットを転送する前に可否を決めます。判断は
EVE ログではなく `verdict-command` が返します。コマンドに渡すのは 5 タプル、ゾーン、
ポリシー名です。パケットのペイロードは渡しません。Suricata の結果に基づいて
判定するには、センサーへ問い合わせるコマンドを用意してください。

### 最初のパケット

セッションがなく、`inspect` を指定したポリシーに一致するパケットに対して、
プラグインは次の手順を実行します。ルーティングとブリッジ、IPv4 と IPv6 のすべてが
対象です。確立済みセッションのパケットと、ほかのポリシーに一致するパケットには
この手順を適用しません。

1. プラグインが判定キャッシュでフローを検索します。許可がキャッシュされていれば
   パケットを転送してセッションを作成します。破棄がキャッシュされていれば
   パケットを破棄します。
2. キャッシュに判定がなければ、プラグインは判定キューに要求を登録し、パケットを
   受信した VPP ワーカーの保持バッファへコピーを保存して、元のパケットを破棄
   します。セッションは作成しません。要求はフローごとに 1 件だけ登録し、同じ
   フローの後続パケットは別々のコピーとして保持します。
3. 4 本の判定スレッドのいずれかが `verdict-socket` 経由でデーモンへ要求を送り、
   応答をキャッシュに保存します。ソケット入出力を VPP ワーカーで行うことは
   ありません。
4. コピーを保持しているワーカーの `arca-ips-resume` ノードが 1 ミリ秒ごとに確認
   します。許可であれば、パケットを受信したノードへコピーを戻します。そのノードが
   コピーを 1 回だけ転送し、セッションを作成します。破棄であればコピーを解放
   します。

IPv4 の宛先 NAT では、変換後の宛先アドレスとポートを要求に載せます。

キャッシュした判定は、`inspection-timeout` を秒単位に切り捨てた時間（最短 2 秒）
だけ再利用します。その後は、まだセッションのないフローのパケットが届くと新しい
要求を出します。

### 判定要求

プラグインはフローごとに 1 行をソケットへ送り、デーモンは `ALLOW` または `DROP` を
返します。

```
CHECK <family> <proto> <src> <sport> <dst> <dport> <from-zone> <to-zone> <rule-key>
```

デーモンは要求ごとに `verdict-command` を 1 回実行し、標準入力へ JSON オブジェクト
1 個と改行を書き込みます。

```json
{"family":"ipv4","proto":"tcp","src":"192.0.2.10","src_port":40000,"dst":"198.51.100.20","dst_port":443,"from_zone":"trust","to_zone":"untrust","rule":"trust|untrust|allow-web"}
```

コマンドが標準出力へ書いた最初の単語が判定です。大文字と小文字は区別しません。

| 出力 | 判定 |
| --- | --- |
| `allow`、`pass`、`ok` | 許可 |
| `drop`、`deny`、`block` | 破棄 |
| それ以外、出力なし、または 0 以外の終了コード | 失敗。障害時動作を適用します |

コマンドは専用のプロセスグループで実行します。`inspection-timeout` を過ぎると、
デーモンはそのグループを強制終了し、障害時動作を適用します。

要求のルールが、有効な設定で `inspect` を指定したポリシーでない場合、デーモンは
コマンドを実行せずに `ALLOW` を返します。形式が不正な要求には `DROP` を返します。
ソケットのモードは 0660 です。

### タイムアウト、障害、上限

判定が得られない場合の結果は `failure-policy` で決まります。既定値は `drop` です。

| 事象 | `drop` の場合 | `pass` の場合 | `vppctl arca-fw show inline` のカウンタ |
| --- | --- | --- | --- |
| コマンドが失敗する、または不明な単語を出力する | デーモンが `DROP` を返し、コピーを解放します | デーモンが `ALLOW` を返し、コピーを転送します | `drops` または `allows`、`IPS_BUFFER denied` または `resumed`。デーモンは `failures` を加算します |
| プラグインがソケットへ接続、書き込み、読み取りできない、または応答が判定でない | フローを破棄します | フローを許可します | `failures`、タイムアウトなら `timeouts`、続いて `drops` または `allows` |
| パケットを保持してから `inspection-timeout` 以内に判定が届かない（コマンドの実行が長すぎる場合など） | コピーを解放します | コピーを転送します | `IPS_BUFFER expired`。`pass` では `resumed` も増えます。デーモンがコマンドを停止した場合は、デーモンが `failures` と `timeouts` を加算します |
| 判定キューが満杯（256 件、判定スレッドごとに 64 件） | パケットを破棄します | 判定なしでパケットを転送します | `failures`、`queue_drops`、続いて `drops` または `allows` |
| 判定スレッドが起動していない | パケットを破棄します | 判定なしでパケットを転送します | `failures`、続いて `drops` または `allows` |
| ワーカーの保持バッファが満杯（64 パケットまたは 262,144 バイト）、パケットが 2,048 バイトを超える、またはコピーを確保できない | パケットを破棄します | パケットを破棄します | `IPS_BUFFER drops` |

最後の行は障害時動作に左右されません。保持できなかった最初のパケットは失われ、
送信側の再送が必要です。

プラグインは `inspection-timeout` を、キュー待ち、ソケット通信、保持の全体に対する
1 つの期限として適用します。期限を過ぎて届いた応答はキャッシュしません。

デーモンは障害時動作を必ずプラグイン設定へ書き出します。プラグイン単体では、
この行がない設定を `pass` として扱います。

### 設定変更

プラグイン設定を再読み込みするたびに、判定キャッシュと待機中の要求が無効になり、
保持中のコピーはすべて解放されます（`IPS_BUFFER cleared`）。再読み込み前の要求への
応答は無視されます。デーモンは `verdict-socket` または `inspection-timeout` が
変わると判定サーバーを再起動し、モードが `inline` でなくなると停止します。

## 検査障害時の動作

`ips` モードと `inline` モードでは、デーモンは EVE ログが利用不能になった状態を
検査の障害として扱います。

- `suricata inspection unavailable: <reason>` をログに記録し（復旧時は
  `suricata inspection available`）、
  `arca_firewall_suricata_inspection_failures_total` を加算します。
- `failure-policy drop` の場合、デーモンはプラグインの検査ゲートを設定します
  （`arca-fw inspection drop`）。プラグインは処理するすべてのパケットを破棄します。
  ルーティングとブリッジ、IPv4 と IPv6、確立済みセッションのパケット、`inspect` の
  ないポリシーのパケットがすべて対象です。ログが再び読めるようになるとゲートは
  解除されます。
- `failure-policy pass` の場合、転送を続けます。
- `ids` モードではゲートを設定しません。

既定値は `drop` です。値は設定に保存されるため、`failure-policy pass` で保存した
設定は、`set suricata failure-policy drop` で変更するまで通信を通し続けます。
`show security suricata` は有効な動作を表示します。

利用可能かどうかは、ファイルを読めるかどうかで判断します。センサーが停止した後も
読めるファイルが残ることがあるため、このゲートでは Suricata プロセスの停止や停滞を
検出できません。

`inline` モードでも EVE ログは読み取ります。ログを書き出すセンサーなしでインライン
判定を使う場合は、`eve-log` に読み取り可能なファイルを指定するか、
`failure-policy pass` を設定してください。そうしないと、ゲートがすべての通信を
破棄します。

## 状態とカウンタ

`show security suricata` はデーモン側の状態を表示します。

| 行 | 内容 |
| --- | --- |
| `Suricata`、`Mode`、`Failure policy` | 有効な設定 |
| `Inspection` | `available` または `unavailable (<reason>)` と障害回数 |
| `EVE log`、`Block alerts` | パスと、送信元遮断の有無および有効期間 |
| `Blocked sources`、`Blocked flows` | デーモンが登録しようとしている遮断の件数 |
| `Block sync pending` | 表の更新が再試行待ちの間だけ表示されます |
| `Reactive blocking latency` | アラートのタイムスタンプから遮断までの時間（直近、最大、平均）と標本数 |
| `Inline verdict socket`、`Inspection timeout`、`Evaluator`、`Verdict command`、`Inspected policies` | インラインモードのときだけ表示されます |
| `Inline verdicts` | デーモンが数えた `requests`、`allow`、`drop`、`failures`、`timeouts` |
| `Inline verdict latency` | 要求 1 件の評価時間（直近と最大） |

続いて、アラートの表と、遮断中の送信元およびフローとその期限が表示されます。
`show system status` には、モード、検査の状態、アラートと遮断の件数を示す
`Suricata:` 行が加わります。

プラグインには独自のカウンタがあります。

| コマンド | 内容 |
| --- | --- |
| `vppctl arca-fw show inline` | `INLINE`（ソケット、タイムアウト、障害時動作、`checks`、`allows`、`drops`、`failures`、`timeouts`）、`INLINE_QUEUE`（`pending`、`queue_drops`）、`IPS_BUFFER`（`held`、`bytes`、`resumed`、`denied`、`expired`、`cleared`、`drops`） |
| `vppctl arca-fw show datapath` | `inline_*` カウンタと `flow_block_drops` |
| `vppctl arca-fw show blocks` | 送信元遮断表 |
| `vppctl arca-fw show flow-blocks` | フロー遮断表 |
| `vppctl arca-fw show inspection` | ゲートの設定中は `INSPECTION drop`、それ以外は `INSPECTION pass` |

Prometheus メトリクス:

| メトリクス | 内容 |
| --- | --- |
| `arca_firewall_suricata_alerts_total{signature,category,severity}` | EVE ログから読み取ったアラート |
| `arca_firewall_suricata_blocked_sources`、`arca_firewall_suricata_blocked_flows` | 現在の遮断件数 |
| `arca_firewall_suricata_blocks_total`、`arca_firewall_suricata_flow_blocks_total` | 登録した遮断の累計 |
| `arca_firewall_suricata_inspection_healthy`、`arca_firewall_suricata_inspection_failures_total` | EVE ログの可用性 |
| `arca_firewall_suricata_mode{mode}` | 設定されたモード |
| `arca_firewall_suricata_block_latency_last_ms`、`arca_firewall_suricata_block_latency_max_ms`、`arca_firewall_suricata_block_latency_count_total` | アラートのタイムスタンプから遮断までの時間 |
| `arca_firewall_suricata_verdict_requests_total`、`arca_firewall_suricata_verdict_allows_total`、`arca_firewall_suricata_verdict_drops_total`、`arca_firewall_suricata_verdict_failures_total`、`arca_firewall_suricata_verdict_timeouts_total` | デーモンが応答した判定 |
| `arca_firewall_suricata_verdict_latency_last_ms`、`arca_firewall_suricata_verdict_latency_max_ms` | 要求 1 件の評価時間 |
| `arca_firewall_suricata_verdict_server_up` | 判定ソケットが待ち受けている間は 1 |
| `arca_firewall_vpp_inline_checks_total`、`arca_firewall_vpp_inline_allows_total`、`arca_firewall_vpp_inline_drops_total`、`arca_firewall_vpp_inline_queue_drops_total` | `arca-fw show datapath` から取得したプラグインのカウンタ |

プラグインの `failures`、`timeouts`、`IPS_BUFFER` の各カウンタはメトリクスとして
公開されません。`vppctl arca-fw show inline` で確認してください。

## 制限事項

- arca-firewall はパケットやペイロードを Suricata へ渡しません。`ips` モードでは、
  センサーが通信のコピーを別途受け取る必要があります。`inline` モードの判定は
  5 タプルとポリシーを単位とし、`verdict-command` が返します。Suricata 用の
  判定アダプターは同梱していません。
- `ips` モードで遮断までにかかる時間は、Suricata がアラートを書き出すまでの時間と、
  最大 500 ms の確認間隔の合計です。その間に転送したパケットは取り消せません。
- 検査の正常性は EVE ログを読めるかどうかで判断し、Suricata プロセスの稼働は
  確認しません。
- アラートをシグネチャや重大度で絞り込むことはできません。すべてのアラートが
  遮断の対象になります。
- 送信元遮断、フロー遮断、判定キャッシュ、保持中のパケットはメモリ上にだけ
  存在します。デーモンや VPP の再起動後には残らず、HA の相手ノードへも同期
  しません。
- `inline` モードでは、同じ判定スレッドに割り当てられた検査対象フローは、遅い
  コマンドの完了を待ちます。コマンドは新規フローごとに 1 回実行されるため、その
  実行時間が検査対象の新規フローの処理速度を制限します。
- Junos SRX との違い: SRX は内蔵の IDP を `security idp` で設定し、ポリシーごとに
  `then permit application-services idp` で有効にします。arca-firewall では
  センサーが外部にあり、設定は最上位の `suricata` 階層で行い、ポリシーには
  `then permit inspect` を指定します。

## 検証

最初の表の試験は `go test` で実行でき、VPP は不要です。ラボ用スクリプトの実行には
VPP 26.10 を備えたホストが必要で、モードによっては Suricata も必要です。ラボ
試験のうち、v0.50.0 より後に再実行したのは判定試験の `ips` だけです。ほかは、
各項に示すリリースより後は `NOT_RUN` です。

### 単体試験とモデル試験

L1 の試験は 1 つのパッケージを対象にします。L2 の試験は、模擬データプレーンまたは
代用の `vppctl` を相手にデーモンや VPP ドライバーを動かします。

| 対象 | 区分 | 試験 |
| --- | --- | --- |
| 設定、別名、既定値、`then inspect` | L1 | `internal/config` の `TestSuricataIPSAndThreatFeedConfig`、`TestSynchronousInlineIPSSuricataAndPolicyConfig`、`TestInspectionFailurePolicyDefaultsToDrop`、`TestInspectionFailurePolicyPassHasToBeConfigured`、`TestStoredInspectionFailurePolicyIsKept`。`internal/netconf` の `TestConfigXMLSuricataIPSAndThreatFeedRoundTrip` |
| `verdict-command` のファイル検査 | L1 | `internal/config` の `TestCheckCommandFileAcceptsRootOwnedExecutable`、`TestCheckCommandFileRejections`、`TestCheckCommandFileStickyDirectoryNeedsTrustedEntryBelow` とそのほかの `TestCheckCommandFile*`。`internal/daemon` の `TestCommitRejectsVerdictCommandThatOthersCanReplace`、`TestCommitCheckDetectsMissingEvaluatorAndCommandVerdicts` |
| EVE ログの読み取り | L1 | `internal/suricata` の `TestWatcherTailsEVELog`、`TestWatcherReplacementAfterOutage` |
| 判定ソケットとコマンド | L1 | `internal/suricata` の `TestVerdictRequestParseFormat`、`TestVerdictServerAllowDropAndMalformed`、`TestCommandEvaluatorVerdictsAndErrors`、`TestCommandEvaluatorDeadlineKillsHelperProcessGroup` |
| アラート、遮断、期限切れ、検査ゲート | L2 | `internal/daemon` の `TestSuricataAlertsBlockAndExpire`、`TestSuricataIDSvsIPSAndInspectionFailurePolicy`、`TestBlockRetry`、`TestInspectionRetry`、`TestSuricataBlockingAndVerdictTimingMetrics` |
| デーモンのインライン判定、タイムアウト、障害時動作 | L2 | `internal/daemon` の `TestSynchronousInlineIPSPerPolicyVerdictsAndMetrics`、`TestSynchronousInlineIPSTimeoutAndFailurePolicy`、`TestInlineIPSWithoutFailurePolicyDropsWhenInspectionFails` |
| デーモンが書き出すプラグイン設定と遮断表 | L2 | `internal/dataplane` の `TestRenderVPPConfigSynchronousInlineIPS`、`TestInlineIPSFailsClosedUnlessPassIsConfigured`、`TestSetBlockedSourcesCIDRFlowBlocksAndInspectionPolicy`、`TestFlowValidationBeforeClear`、`TestBlockValidationBeforeClear` |

プラグインを実行する Go の試験はありません。最初のパケットの保持、判定キューと
キャッシュ、保持バッファの上限は、ラボ用スクリプトだけが確認します。

### ラボ用スクリプト

| スクリプト | 区分 | 確認内容 |
| --- | --- | --- |
| `scripts/vpp-ips-live-validation.sh --isolated` | L4 | 専用の VPP と試験用の判定アダプターを使います。IPv4 と IPv6、ルーティングとブリッジ、単発の UDP データグラムと最初の TCP SYN、許可と拒否の 16 通りを試します。`scripts/check-ips-delivery.py` は、許可で送信 1・受信 1・破棄 0、拒否で送信 1・受信 0・破棄 1 を要求します。判定試験の `ips` 項目です。 |
| `scripts/vpp-ips-live-validation.sh --engine` | L4 | 専用の VPP の背後で、デーモンの判定サーバーと `verdict-command`（`scripts/vpp-ips-command.py`）を動かし、許可、拒否、コマンドのエラー、タイムアウトを試します。`VPP_TEST_SURICATA` を設定すると、EVE ログが消えて復旧する場合の検査ゲートも確認します。 |
| `scripts/vpp-ips-live-validation.sh --sensor` | L4 | 実際の Suricata に通信をキャプチャさせます。ルーティングとブリッジで、アラート後のフロー遮断とその期限切れを確認します。判定試験には含まれません。 |
| `scripts/suricata-live-validation.sh` | L3 | VPP とデーモンを使わずに Suricata のインストールを確認します。ルールの検査（`suricata -T`）を行い、`--pcap` を付けると再生で EVE アラートが出ることを、`--adapter` を付けると判定コマンドへの要求 1 件を確認します。Suricata がなければ `SKIP` を表示します。 |

モードのオプションを付けない `scripts/vpp-ips-live-validation.sh` は、稼働中の
VPP を確認します。`ARCA_VPP_IPS_TEST_CMD` には、16 通りそれぞれに 1 行を持つ
JSON 配列を出力するコマンドを指定します。行の例:
`{"family":"ipv4","mode":"routed","packet":"udp","verdict":"allow","sent":1,"received":1,"dropped":0}`。
`vppctl`、API ソケット、試験コマンドのいずれかがなければ `SKIP` を表示します。

### 記録済みのラボ試験

判定試験の全項目を実行したのは、v0.50.0、コミット `5978775`、リリース 1.0.0 を
公開したコミット `45cf91b` です。`ips` 項目はどの実行でも、Debian 12 と Debian 13 で、センサーを使わず試験用の判定
アダプターで合格しました
（[証拠の現状](feature-matrix.ja.md#証拠の現状)）。

以下は v0.49.2 の開発中に測定した結果です。VPP は `26.10.0-58~g939f95e2d`、環境は
Debian 12（VPP ワーカー 0、1、2、4）と Debian 13（ワーカー 0、1、2）の 7 構成です。

- 最初のパケットの保持（`--isolated` に `VPP_TEST_IPS_LIFECYCLE=1
  VPP_TEST_IPS_FAILURE=1` を指定）: 全構成で 16 通りすべてに合格しました。経路ごとの
  プラグインの値は、再投入 4、拒否 4、保持中 0 でした。保持中に再読み込みすると
  保持パケットは消去され、遅れて届いた許可は無視されました。64 パケットを保持した
  状態では次のパケットが破棄されました。期限切れで 64 パケットすべてが解放
  されました。
- 障害時動作（同じ試験）: `pass` では、タイムアウト 70 件とソケット切断 56 件の
  それぞれでパケットが 1 回だけ届きました。`drop` では、同じ 126 件で何も
  届きませんでした。明示的な拒否 112 件は、どちらの動作でも届きませんでした。
- IPv4 宛先 NAT（同じ試験）: `198.51.100.40:41004` を `192.0.2.2:41005` へ変換する
  場合、許可した UDP データグラムと SYN は届き、拒否したものは届きませんでした。
  1 つのフローの 32 データグラムを連続して送ると、要求は 1 件でした。
- デーモンの判定（`--engine`）: 1 回の試験で要求は 16 件あり、4 件が許可、12 件が
  破棄でした（拒否 4、コマンドのエラー 4、150 ms のタイムアウト 4）。プラグインの
  値は再投入 4、拒否 8、期限切れ 4 でした。検査対象外のパケットは要求なしで
  通過しました。
- EVE ログの可用性（`--engine` と Suricata 7.0.10）: `failure-policy drop` で、
  ログの削除前は 28 件中 28 件、削除後は 28 件中 0 件、復旧後は 28 件中 28 件が
  届きました。`inspect` のないポリシーのパケットも含みます。
- フロー遮断（`--sensor` と Suricata 7.0.10）: UDP パケット 28 件で 28 件の
  アラートが発生しました。遮断はアラートの後になるため、28 件はすべて
  届きました。遮断の登録後は、一致するパケットが 28 件中 0 件、別ポート宛ての
  パケットが 28 件中 28 件届きました。3 秒の期限切れ後は 28 件中 28 件が
  届きました。

どの試験でも確認していない項目: `verdict-command` の背後に実際のセンサーを置いた
構成、Suricata プロセスの停止、`ips` モードでの TCP、連続負荷、パケット保持中の
HA 切り替え。
