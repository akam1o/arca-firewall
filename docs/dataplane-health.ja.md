# データプレーンの状態確認

[English](dataplane-health.md) | 日本語

VPP 上のファイアウォールプラグインの内部状態を、2 つの運用コマンドで確認できます。`show security dataplane consistency` は、セッション、NAT ポート、IPS の各テーブルを監査します。`show system alarms` は、上限に近づいたリソースを表示します。どちらも arca-firewall 固有のコマンドで、Junos SRX に対応するものはありません。`show system alarms` が表示するのは後述の 4 つのリソースだけで、筐体やシステムのアラームは含みません。対応状況は[機能対応表](feature-matrix.ja.md)を参照してください。

## コマンド

```text
show security dataplane consistency
show system alarms
```

どちらも RBAC 有効時は `read-only` ロールで実行でき、何も変更しません。実行のたびに `vppctl arca-fw show consistency` を 1 回呼び出し、1 秒で打ち切ります。VPP が応答しない場合や、応答の形式が異なる場合は、どちらも次のエラーを返します。

```text
error: VPP consistency snapshot unavailable
```

## 整合性監査

```text
arca-fw> show security dataplane consistency
Configuration generation: 7 (in-sync)
Session index: ok errors=0
NAT port ownership: ok errors=0
IPS queue: ok errors=0
HA sync: disabled
Sessions: 16/20
NAT claims: 3 peak=3/1000
IPS peak: buffers=64/64 queue=2/64
```

| 行 | 内容 |
|---|---|
| `Configuration generation` | VPP の起動後にプラグインが設定を読み込んだ回数と、読み込み済み設定の状態。 |
| `Session index` | セッションテーブルの監査結果。 |
| `NAT port ownership` | 送信元 NAT ポートの監査結果。 |
| `IPS queue` | インライン IPS の監査結果。 |
| `HA sync` | HA の相手ノードとのセッション同期の状態。 |
| `Sessions` | 有効なセッション数と `security flow session-limit`。 |
| `NAT claims` | 使用中の送信元 NAT ポート数と、最も埋まっているポート範囲の使用数／範囲の大きさ。 |
| `IPS peak` | IPS の判定待ちで保留中のパケット数（最も多い転送ワーカーの値、上限 64）と、未処理の判定要求数（最も多い判定ワーカーの値、上限 64）。 |

値はコマンド実行時点のものです。`peak` はその時点で最も埋まっている範囲やワーカーの値で、過去の最大値ではありません。

`Configuration generation` の状態は次のとおりです。

| 状態 | 意味 |
|---|---|
| `in-sync` | 読み込み済みのプラグイン設定のフィンガープリントが、デーモンが有効な設定から生成したものと一致しています。 |
| `drift` | フィンガープリントが異なります。[設定のずれ](configuration-drift.ja.md)を参照してください。 |
| `unloaded` | 回数が 0 です。VPP の起動後、プラグインはまだ設定を読み込んでいません。 |

回数は、同じ内容の再読み込みも含めて、読み込みに成功するたびに 1 増えます。VPP を再起動すると 0 に戻ります。

3 つの監査は次の内容を確認します。

| 監査 | 確認内容 |
|---|---|
| `Session index` | 64 個のセッションシャードすべてについて、使用中ビットマップとスロットが一致すること、各セッションがすべてのキー（変換前と変換後、両方向）で検索テーブルから見つかること、シャードごとの件数と空きリストの合計が合うこと、検索テーブルと全体のセッション数に過不足がないこと。 |
| `NAT port ownership` | 送信元 NAT ポートを持つセッションすべてに予約があること、予約数とポートを持つセッション数が一致すること、アドレス・VRF・プロトコル・ポートの同じ組み合わせを複数のセッションが持っていないこと。HA の相手ノードから受け取ったセッションのうち、IPv4 の TCP または UDP の送信元変換でポートを予約できなかったものも、1 件のエラーとして数えます。 |
| `IPS queue` | 転送ワーカーごとに、保留中のパケットがそのワーカーのものであること、1 パケット 2048 バイト以下かつ合計 262144 バイト以下であること、保留中と送出待ちの合計が 64 以下であること。4 つの判定ワーカーごとに、キューの各スロットが正しい状態で、正しいワーカーのキューにあること、インライン検査を設定している場合にワーカースレッドが動作していること。 |

`NAT claims` のポート範囲は、送信元 NAT ルールまたは Twice NAT ルールのポート範囲、CGNAT のポートブロック、アドレスの全 65536 ポートのいずれかです。変換後アドレス、VRF、プロトコルごとに数えます。使用中のポートがなければ `peak=0/65536` と表示されます。

`HA sync` の状態は次のとおりです。

| 状態 | 意味 |
|---|---|
| `disabled` | HA が無効です。 |
| `no-peer` | アクティブノードで、相手ノードのアドレスが設定されていません。 |
| `full-sync-pending` | アクティブノードで、セッションテーブル全体をまだ相手ノードへ送っていません。 |
| `never` | デーモンの起動後、同期に一度も成功していません。 |
| `current` | 最後に成功した同期からの経過時間が、スタンバイタイムアウト（`ARCA_HA_STANDBY_TIMEOUT_MS`、既定値 3000 ms）未満です。アクティブノードでは相手ノードからの最後の確認応答、スタンバイノードでは最後に適用した更新が基準です。 |
| `stale` | 最後に成功した同期から、このタイムアウト以上が経過しています。 |

HA の設定は [HA](ha.ja.md) を参照してください。

## 監査結果が inconsistent の場合

`inconsistent errors=<n>` は、上記の確認のうち `<n>` 件が失敗し、プラグインのテーブル同士が矛盾していることを示します。影響として、セッションがパケットに一致しなくなる、送信元 NAT ポートが解放されない、同じポートが重複して割り当てられる、保留中の IPS パケットが再開されない、といった事象が考えられます。監査は報告するだけで、修復はしません。

1. コマンドをもう一度実行します。HA の相手ノードから受け取ったセッションによる `NAT port ownership` のエラーは、そのセッションが終了すると消えます。件数が変わらない、または増える場合は、プラグインの不具合です。
2. 証跡を残します。このコマンドの出力、`show security flow session summary`、`show security flow drop-statistics`、サポートバンドル（`arcafwctl support-bundle <file>`。[テレメトリー](telemetry.ja.md)を参照）を保存してください。
3. [HA](ha.ja.md) 構成では、先に通信を相手ノードへ切り替え、相手ノードでも同じコマンドを実行します。
4. 保守時間帯に VPP を再起動します（`systemctl restart vpp`。パッケージのユニットは `arca-firewalld` も一緒に再起動します）。プラグインのテーブルは空の状態で作り直され、デーモンが設定を適用し直します。そのノードのセッションと NAT の対応付けはすべて失われます。
5. 保存した証跡を添えて不具合を報告します。

テーブルを個別に修復するコマンドはありません。

## リソースアラーム

```text
arca-fw> show system alarms
WARNING sessions 16/20 (80%)
CRITICAL ips-buffers 64/64 (100%)
```

各行の形式は `<level> <resource> <used>/<limit> (<percent>%)` です。割合は `used × 100 / limit` の小数点以下を切り捨てた値です。

| リソース | 使用数 | 上限 |
|---|---|---|
| `sessions` | 有効なセッション数 | `security flow session-limit`（既定値 100000） |
| `nat-ports` | 最も埋まっている送信元 NAT ポート範囲の使用ポート数 | その範囲の大きさ |
| `ips-buffers` | 最も多い転送ワーカーの、保留中と送出待ちのパケット数 | 64 |
| `ips-queue` | 最も多い判定ワーカーの、未処理の判定要求数 | 64 |

| レベル | 条件 |
|---|---|
| `WARNING` | 80% 以上 95% 未満 |
| `CRITICAL` | 95% 以上 |

80% 未満のリソースは表示されません。80% に達したリソースがなければ、次のように表示されます。

```text
No active resource alarms
```

アラームはコマンドの実行時に、整合性監査と同じスナップショットから判定します。使用率が 80% を下回ると、次の出力から自動的に消えます。手動での確認応答や消去はできません。履歴も残りません。

プラグインが設定を読み込んでいない場合、このコマンドは `error: no active VPP configuration` を返します。

対処は次のとおりです。

| リソース | 上限に達したときの動作 | 対処 |
|---|---|---|
| `sessions` | 新しいフローは破棄され、`session-limit-drops` に加算されます。 | `show security flow session top-talkers` で送信元を特定します。`security flow session-limit` が 100000 未満なら引き上げるか、[ゾーン保護](dos.ja.md)で送信元を制限します。 |
| `nat-ports` | 新しい変換は失敗し、`nat-translation-failures` に加算されます。 | プールにアドレスを追加するか、ポート範囲を広げます。[NAT](nat.ja.md) を参照してください。 |
| `ips-buffers` | そのワーカーで判定を待つ次のパケットは保留されないため、判定が届いても配送されません。`vppctl arca-fw show inline` の `IPS_BUFFER` 行の `drops=` に加算されます。 | IPS の判定プログラムが時間内に応答しているかを確認します。[Suricata 連携](suricata.ja.md)を参照してください。 |
| `ips-queue` | その判定ワーカーへの新しい判定要求はキューに入りません。パケットには `suricata failure-policy` の動作（`pass` または `drop`）がすぐに適用され、`queue-drops` に加算されます。 | `ips-buffers` と同じです。 |

## 関連するメトリクス

アラームの状態そのものは出力されません。デーモンの Prometheus エンドポイント（パッケージでは `http://127.0.0.1:9101/metrics`）は、関連する次の系列を出力します。

| メトリクス | 種別 | 用途 |
|---|---|---|
| `arca_firewall_sessions_active` | gauge | `sessions` アラームの分子。 |
| `arca_firewall_sessions_limit` | gauge | `sessions` アラームの分母。 |
| `arca_firewall_session_limit_drops_total` | counter | セッションテーブルが上限に達して破棄されたフロー。 |
| `arca_firewall_nat_translation_failures_total` | counter | 失敗した変換。ポートの枯渇を含みます。 |
| `arca_firewall_vpp_inline_queue_drops_total` | counter | IPS の判定待ちキューに入れられなかったパケット。 |
| `arca_firewall_vpp_inline_checks_total`、`arca_firewall_vpp_inline_allows_total`、`arca_firewall_vpp_inline_drops_total` | counter | インライン IPS の判定件数。 |
| `arca_firewall_ha_active` | gauge | HA のアクティブノードで 1。 |
| `arca_firewall_logical_system_sessions_active`、`arca_firewall_logical_system_sessions_maximum`、`arca_firewall_logical_system_sessions_reserved` | gauge | システムごとのセッション数と `flow-session` の上限・予約。ラベルは `logical_system`（ルートシステムは `root`）。データプレーンが値を報告する場合に出力します。[論理システム](logical-systems.ja.md)を参照してください。 |
| `arca_firewall_logical_system_drops_total` | counter | システムごとに破棄したパケット。ラベルは `logical_system` と `reason`（`maximum`、`full_or_reserved`、`isolation`）。 |

セッションのアラームは、監視システムで `arca_firewall_sessions_active / arca_firewall_sessions_limit >= 0.8` として再現できます。

## 検証

リリース判定試験の `alarms` 項目は、Debian 12 と Debian 13 のそれぞれで、パッケージのプラグインを読み込んだ専用の VPP 26.10 インスタンス（ワーカー 2 個）に対して実行します（コマンドは L3、IPS の部分は L4）。セッションを取り込んで、`sessions` と `nat-ports` のアラームが `WARNING … 16/20 (80%)`、`CRITICAL … 19/20 (95%)` の順に表示され、セッションの削除後に `No active resource alarms` となることを確認します。矛盾するセッションを取り込み、`Session index: inconsistent` と `NAT port ownership: inconsistent` が表示されることも確認します。さらに、実際の UDP パケットを IPS の判定待ちで保留し、IPS のアラームが 52/64、64/64、0/64 と変化することを確認します。`routed` 項目は、設定の読み込み後に `Configuration generation: 1 (in-sync)` と表示されることを確認します。手順は[リリース検証](release-validation.ja.md)に記載しています。

## 制限事項

- バックグラウンドでの判定はありません。アラームや監査エラーに対する通知、SNMP トラップ、syslog メッセージ、メトリクスはありません。監視システムからコマンドを実行するか、上記のメトリクスを使ってください。
- NAT ポートの使用率と、IPS のバッファーおよびキューの使用率にはメトリクスがありません。
- 監査の間、VPP の全ワーカーはバリアで停止します。全セッションスロットを走査する間は転送が止まるため、短い間隔で繰り返し実行しないでください。
- アラームのしきい値（80% と 95%）と IPS の上限（転送ワーカーごとに 64 パケット、判定ワーカーごとに 64 要求）は固定です。
- プラグインのセッションテーブルは 100000 セッション分の大きさで、`commit` はこれより大きい `security flow session-limit` を拒否します。以前の版が保存した大きな値は読み込めますが、テーブルにはその数のセッションが入らず、値を直すまで `sessions` アラームは実際より低い使用率を示します。
- `nat-ports` は最も埋まっている範囲だけを表示します。ほかの範囲が上限に近くても、個別の行は表示されません。
- 監査の対象はプラグイン自身のテーブルです。VPP のインターフェース、経路、IPsec や WireGuard の状態、`to-zone local` 用の nftables テーブル、Linux の conntrack は確認しません。
- 判定試験が取り込む矛盾したセッションによるものを除き、実際の不具合による `inconsistent` を試験で再現したことはありません。
