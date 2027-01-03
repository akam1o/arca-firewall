# フロー診断

[English](diagnostics.md) | 日本語

通過通信が破棄される原因を調べるためのコマンドを説明します。破棄カウンタ、ワーカーごとのカウンタ、フローの traceoptions、ポリシーとフローの予測、パケットキャプチャを扱います。対応状況は[機能対応表](feature-matrix.ja.md)を参照してください。

| コマンド | 用途 |
|---|---|
| `show security flow drop-statistics` | VPP データプレーンの破棄カウンタ |
| `vppctl arca-fw show datapath` | プラグインから直接取得する、ワーカーごとのパケット数とロックのカウンタ |
| `set security flow traceoptions …`、`show security flow traceoptions` | セッションの開始と終了のイベントを、期間を限って記録 |
| `show security policy-match …` | フローに一致するポリシー |
| `show security match-policies …` | 同じ判定を Junos の引数名で行う |
| `show security flow trace …` | ポリシーと NAT の予測結果と、実際のセッションとの比較 |
| `show security flow session …`、`show system events` | 現在のセッションと最近のセッションイベント |
| `capture …` | Linux インターフェース上のパケットキャプチャ |

RBAC 有効時、`show` コマンドは `read-only` ロールで実行できます。traceoptions の変更には、編集に `operator`、`commit` に `admin` が必要です。`capture` には `admin` が必要です。

## 破棄カウンタ

```text
arca-fw> show security flow drop-statistics
Flow drop statistics:
  default-drops: 5
  session-limit-drops: 0
  nat-translation-failures: 0
  zone-drops: 10
    zone:trust:packet-drops: 0
    zone:trust:rate-drops: 2
    zone:trust:screen-drops: 0
    zone:trust:session-limit-drops: 0
    zone:trust:spoof-drops: 0
    zone:untrust:packet-drops: 0
    zone:untrust:rate-drops: 0
    zone:untrust:screen-drops: 1
    zone:untrust:session-limit-drops: 0
    zone:untrust:spoof-drops: 0
  suricata-inline-drops: 0
  suricata-verdict-timeouts: 0 failures: 0
  workers: 2 shards: 64 packets: 100 lock-acquisitions: 110 lock-waits: 3 inline-drops: 4 queue-drops: 1
    worker 1 packets: 60
    worker 2 packets: 40
```

| 項目 | 意味 |
|---|---|
| `default-drops` | ゾーンの組に一致するポリシーがない、または入力側か出力側のインターフェースがどのゾーンにも属していないために破棄されたパケット。 |
| `session-limit-drops` | `security flow session-limit` に達したために破棄された新規フロー。 |
| `nat-translation-failures` | NAT 変換を割り当てられずに破棄された新規フロー。ポート範囲の枯渇などが原因です。 |
| `zone-drops` | 続いて表示するゾーン別カウンタの行数。パケット数ではありません。 |
| `zone:<zone>:session-limit-drops` | ゾーンのセッション数上限で破棄されたパケット。 |
| `zone:<zone>:rate-drops` | ゾーンの新規セッションレート制限で破棄されたパケット。 |
| `zone:<zone>:packet-drops` | ゾーンのパケットレート制限で破棄されたパケット。 |
| `zone:<zone>:spoof-drops` | 送信元詐称対策で破棄されたパケット。 |
| `zone:<zone>:screen-drops` | ゾーンに適用したスクリーンで破棄されたパケット。 |
| `suricata-inline-drops` | デーモンのインライン IPS 判定が drop を返した判定要求。 |
| `suricata-verdict-timeouts`、`failures` | デーモン側でタイムアウトまたは失敗した判定要求。 |
| `workers` の行 | `vppctl arca-fw show datapath` の合計値。次の節を参照してください。プラグインが応答しない場合、この行は表示されません。 |

5 種類のゾーン別カウンタは、プラグインが認識しているすべてのゾーンについて、0 のものも含めて表示されます。ゾーンの制限とスクリーンは [DoS 対策](dos.ja.md)を参照してください。

カウンタは VPP 起動後の累計です。問題のフローに対応するカウンタを特定するには、出力を確認し、通信を再現してから、もう一度確認します。

この出力に含まれないものは次のとおりです。

- 明示的な `deny` ポリシーで拒否されたパケット。そのポリシーのヒット数として数えます。`show security policies detail` を参照してください。
- ファイアウォール自身宛てのパケット（`to-zone local`）。Linux の nftables が処理します。既定の破棄は、メトリクス `arca_firewall_management_default_drops_total` として出力されます。
- ファイアウォールプラグインの前後で VPP が破棄したパケット。経路がない場合などです。`vppctl show errors` で確認します。

## ワーカーごとのカウンタ

```text
$ sudo vppctl arca-fw show datapath
DATAPATH workers=2 shards=64 packets=100 lock_acquisitions=110 lock_waits=3 lock_wait_us=42 inline_checks=10 inline_allows=6 inline_drops=4 inline_failures=0 inline_timeouts=0 inline_queue_drops=1 flow_block_drops=0
WORKER 1 packets=60
WORKER 2 packets=40
```

| 項目 | 意味 |
|---|---|
| `workers` | VPP のワーカースレッド数。0 の場合はメインスレッドが転送します。 |
| `shards` | セッションテーブルのシャード数。常に 64 です。 |
| `packets` | ファイアウォールのノードが処理したパケット数（全スレッドの合計）。 |
| `lock_acquisitions` | シャードのロックを取得した回数。 |
| `lock_waits`、`lock_wait_us` | ロックの取得で待ちが発生した回数と、待ち時間の合計（マイクロ秒）。 |
| `inline_checks`、`inline_allows`、`inline_drops` | インライン IPS の判定要求数、許可数、破棄数。 |
| `inline_failures`、`inline_timeouts` | 失敗またはタイムアウトした判定要求数。`suricata failure-policy` の動作が適用されます。 |
| `inline_queue_drops` | 判定待ちキューが満杯だった判定要求数。 |
| `flow_block_drops` | フローがブロックリスト（`vppctl arca-fw show flow-blocks`）にあるために破棄されたパケット。 |
| `WORKER <index> packets=<n>` | VPP のスレッド番号ごとのパケット数。0 はメインスレッドです。パケットを処理していないスレッドは表示されません。 |

`show security flow drop-statistics` は、この出力の `workers`、`shards`、`packets`、`lock-acquisitions`、`lock-waits`、`inline-drops`、`queue-drops` を表示し、続けてスレッドごとに `worker <index> packets: <n>` の行を表示します。

ワーカーごとの行から、通信が各ワーカーへ分散しているかを確認できます。1 つのワーカーだけに負荷が集中している場合は、ファイアウォールのポリシーではなく、インターフェースの RSS やキューの割り当てを確認してください。`lock_acquisitions` に対して `lock_waits` の割合が高い場合は、同じセッションシャードをワーカー間で取り合っています。

## フローの traceoptions

フローの traceoptions は、セッションの開始と終了のイベントを、期間を限ってファイルへ記録します。設定の一部であり、`commit` で有効になります。

```text
set security flow traceoptions file <path> [match <regex>] [records <n>] [duration <seconds>] [max-size <bytes>]
delete security flow traceoptions
show security flow traceoptions
```

| オプション | 既定値 | 範囲 | 意味 |
|---|---|---|---|
| `file` | なし（必須） | 空白を含まない絶対パスで、`/var/log/arca-firewall` の直下 | 記録先のファイル。たとえば `/var/log/arca-firewall/flow-trace.log` です。ほかのディレクトリやサブディレクトリにあるファイル、シンボリックリンクまたはディレクトリを指すパスは、`commit` が拒否します。 |
| `match` | なし（すべてのイベント） | 1 トークン、Go の RE2 構文 | 正規表現に一致する記録だけを残します。 |
| `records` | 100 | 1～10000 | 記録の最大件数。 |
| `duration` | 60 | 1～86400 | イベントを記録する秒数。 |
| `max-size` | 65536 | 1024～10485760 | 記録の合計サイズの上限（バイト）。 |

短縮形の `set flow traceoptions …` も別名として使えます。

有効化、確認、無効化の例です。

```text
arca-fw# set security flow traceoptions file /var/log/arca-firewall/flow-trace.log match 198\.51\.100\.10 records 200 duration 120
arca-fw# commit
arca-fw# run show security flow traceoptions
Flow traceoptions:
  file: /var/log/arca-firewall/flow-trace.log
  match: 198\.51\.100\.10
  records: 200
  duration: 120s
  max-size: 65536
  captured: records=2 bytes=263 truncated=false
2026-12-30T00:00:00Z START proto=tcp source=192.0.2.10:40000 destination=198.51.100.10:443 rule=trust/untrust/allow-web reason=
2026-12-30T00:00:00Z CLOSE proto=tcp source=192.0.2.10:40000 destination=198.51.100.10:443 rule=trust/untrust/allow-web reason=timeout
arca-fw# delete security flow traceoptions
arca-fw# commit
```

traceoptions を設定していない場合、show コマンドは `Flow traceoptions: disabled` と表示します。

動作は次のとおりです。

- 記録の形式は `<UTC 時刻（RFC 3339）> <START|CLOSE> proto=<p> source=<ip>:<port> destination=<ip>:<port> rule=<from-zone>/<to-zone>/<policy> reason=<終了理由>` です。正規表現は時刻より後ろの部分に適用されます。
- 記録期間はオプションが有効になった時点から始まり、`duration` 秒間続きます。その後は、オプションを変更するまで何も記録しません。同じオプションでもう一度記録するには、削除して commit し、設定し直して commit します。デーモンを再起動した場合も、新しい記録期間が始まります。
- `records` または `max-size` に達すると記録を止め、`truncated=true` と表示します。
- 記録はデーモンのメモリーに保持し、新しい記録のたびにファイル全体をモード 0600 で書き直します。ファイルは最初の記録時に作成されます。メモリー上の記録は、デーモンの再起動またはオプションの変更で失われます。ファイルの内容は、次の記録で上書きされるまで残ります。
- イベントは 1 秒ごとにプラグインから読み出します。
- `/var/log/arca-firewall` は systemd ユニットがモード 0750 で作成します。保存済みの設定で記録先がほかのディレクトリになっていても、設定は読み込めます。デーモンは起動時に警告をログへ出力し、パスを修正するか traceoptions を削除するまで、次の commit を拒否します。

traceoptions が記録するのはセッションで、パケットではありません。セッションができる前に破棄されたパケット（既定の拒否、スクリーン、ゾーンの制限）は記録されません。

デーモンは、セッションの開始と終了をすべて自身のログ（`journalctl -u arca-firewalld`）にも出力します。`show system events` では、直近 200 件のイベントを確認できます。

## ポリシーとフローの予測

これらのコマンドは設定を評価するだけで、パケットの送信やキャプチャはしません。設定モードでは候補設定を、運用モードでは有効な設定を評価します。

```text
show security policy-match from-zone <zone> to-zone <zone> protocol <tcp|udp|icmp|icmpv6> source <ip> destination <ip> [destination-port <port>]
show security match-policies from-zone <zone> to-zone <zone> source-ip <ip> destination-ip <ip> [source-port <port>] [destination-port <port>] protocol <tcp|udp|icmp|icmp6|6|17|1|58>
show security flow trace [in-interface <name>] [from-zone <zone>] to-zone <zone> protocol <tcp|udp|icmp|icmpv6|esp|any> source <ip> [source-port <port>] destination <ip> [destination-port <port>]
```

- `tcp` と `udp` では `destination-port` が必須です。
- `show security match-policies` は、`show security policy-match` と同じ判定を行い、同じ形式で表示します。引数の順序は問いません。`source-port` は 1〜65535 の範囲だけを確認し、判定には使いません。ICMP と ICMPv6 ではポートを無視します。`source-ip` と `destination-ip` には、同じアドレスファミリーのアドレスを 1 つずつ指定します。
- `show security flow trace` には `from-zone` か `in-interface` のどちらかが必要です。`show security packet-trace` は同じ引数を取る別名です。

```text
arca-fw> show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
Flow: from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
Action: permit
Applied rule: trust/untrust/allow-web
Reason: first-match: rule #1 in trust->untrust matched first; source any; destination any; protocol tcp destination-port 443
Matching rules:
 * 1. trust/untrust/allow-web (permit): source any; destination any; protocol tcp destination-port 443
```

一致するポリシーがない場合は、`Action: deny`、`Applied rule: (none)`、`Reason: default deny: no matching rule in from-zone trust to-zone untrust` と表示されます。

```text
arca-fw> show security flow trace from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
Trace: in-interface=- from-zone=trust to-zone=untrust protocol=tcp source=192.0.2.10 destination=198.51.100.10:443
Anti-spoof: ok
Predicted action: permit
Applied rule: trust/untrust/allow-web
Reason: first-match: rule #1 in trust->untrust matched first; source any; destination any; protocol tcp destination-port 443
NAT prediction: rule=snat1 kind=snat source=198.51.100.1 destination=198.51.100.10:443
Observed session: rule=trust/untrust/allow-web translated-source=198.51.100.1:40000 translated-destination=- expires=120s packets=10 bytes=1000
Observed match: yes
```

| 行 | 値 |
|---|---|
| `Anti-spoof` | `ok`。送信元詐称対策で破棄される場合は `dropped`。 |
| `Predicted action`、`Applied rule`、`Reason` | `show security policy-match` と同じ評価結果。 |
| `NAT prediction` | NAT ルールと変換後のアドレス。該当しない場合は `none`。 |
| `Observed session` | プロトコル、送信元、宛先（指定した場合はポートも）が同じ実際のセッション。なければ `(none)`。 |
| `Observed match` | `yes`、`no active session`、`no (observed session differs from prediction)` のいずれか。 |

ポリシーの評価については[ポリシー](policies.ja.md)を参照してください。

## パケットキャプチャ

```text
capture interface <linux-interface> [protocol <any|tcp|udp|icmp|icmpv6|esp>] [source <cidr>] [destination <cidr>] [port <port>] [max-packets <n>] [max-bytes <n>] [snaplen <n>] [duration <seconds>] [file <name>]
capture zone <zone> …
```

| オプション | 既定値 | 範囲 |
|---|---|---|
| `max-packets` | 1000 | 1～100000 |
| `max-bytes` | 1048576 | 64～104857600 |
| `snaplen` | 128 | 64～65535 |
| `duration` | 10 | 1～300 秒 |
| `file` | `capture-<unix time>.pcap` | 英数字、`_`、`.`、`-`。`.pcap` がなければ付加します |

デーモンは Linux インターフェース上で `tcpdump` を実行します。キャプチャの実行中、`tcpdump` は、デーモンがモード 0700 の専用の一時ディレクトリに開いたファイルへ書き込みます。このディレクトリは終了後に削除されます。結果は `/var/lib/arca-firewall/captures/` にモード 0600 で書き込みます。`capture zone` は、ゾーンのインターフェースが 1 つだけの場合に使えます。VPP のインターフェース名は、`/etc/arca-firewall/vpp-ifaces.conf` を使って Linux のインターフェース名へ変換します。コマンドは、いずれかの上限に達した時点で結果を返します。

```text
arca-fw> capture interface eth1 protocol tcp destination 198.51.100.10/32 port 443 duration 20 file web
capture written to /var/lib/arca-firewall/captures/web.pcap (packets=12 bytes=1536)
```

`max-packets` または `max-bytes` で停止した場合は、括弧内の末尾に ` truncated=true` が付きます。キャプチャの実行はすべて監査ログに記録されます。`tcpdump` はパッケージの依存関係には含まれません（推奨のみ）。使用する前にインストールしてください。キャプチャとサポートバンドルの詳細は[テレメトリー](telemetry.ja.md)を参照してください。

## 破棄されるフローの調査手順

フローのゾーン、プロトコル、アドレス、宛先ポートを確認したうえで、次の順に調べます。

1. 結果を予測します。

   ```text
   arca-fw> show security flow trace from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443
   ```

   | 結果 | 意味 | 次の手順 |
   |---|---|---|
   | `Predicted action: deny` | ポリシーがフローを拒否しているか、一致するポリシーがありません。 | ポリシーを修正します。`Reason` に該当ルールまたは既定の拒否が表示されます。 |
   | `Anti-spoof: dropped` | 送信元詐称対策が、そのゾーンでの送信元アドレスを拒否しています。 | ゾーンのアドレスと経路を確認します。[DoS 対策](dos.ja.md)を参照してください。 |
   | `Observed match: yes` | 予測と一致するセッションがあり、ファイアウォールはフローを転送しています。 | 戻りの経路、ルーティング、通信相手を確認し、手順 5 へ進みます。 |
   | `Observed match: no (…)` | セッションはありますが、ルールまたは変換が予測と異なります。 | `Observed session` の行を予測と比べ、コマンドで指定したゾーンを確認します。 |
   | `Observed match: no active session` | フローは許可されていますが、セッションがありません。 | 手順 2 へ進みます。 |

2. 増えているカウンタを特定します。`show security flow drop-statistics` を実行し、通信を再現してから、もう一度実行します。

   | カウンタ | 次の手順 |
   |---|---|
   | `default-drops` | パケットが想定と異なるインターフェースまたはゾーンに届いています。`show interfaces terse` と入力インターフェースのゾーンを確認し、`in-interface` を指定して手順 1 をやり直します。 |
   | `session-limit-drops` | `show system alarms`、`show security flow session summary` を確認します。[データプレーンの状態確認](dataplane-health.ja.md)を参照してください。 |
   | `nat-translation-failures` | `show security nat`、`show system alarms` を確認します。[NAT](nat.ja.md) を参照してください。 |
   | `zone:<zone>:…` | ゾーンの制限は `show security zones`、スクリーンは `show security screen` で確認します。 |
   | `suricata-inline-drops`、`suricata-verdict-timeouts`、`failures`、`queue-drops` | `show security suricata` を確認します。[Suricata 連携](suricata.ja.md)を参照してください。 |
   | なし | 手順 3 へ進みます。 |

3. パケットがファイアウォールに届いているかを確認します。通信中は、`sudo vppctl arca-fw show datapath` の `packets` が増えるはずです。増えない場合、パケットはプラグインに届いていません。`show interfaces terse` でインターフェースの状態を、`sudo vppctl show errors` で VPP 自体のカウンタを確認します。

4. セッションの履歴を確認します。`show system events` には、最近のセッションの開始と終了が終了理由とともに表示されます。長時間観察する場合は、`match` にフローのアドレスを指定して traceoptions を有効にし、通信を再現してから `show security flow traceoptions` を確認します。

5. 両側でキャプチャします。入力側と出力側の Linux インターフェースでキャプチャし、比較します。

   ```text
   arca-fw> capture interface eth1 protocol tcp destination 198.51.100.10/32 port 443 duration 20 file in
   arca-fw> capture interface eth2 protocol tcp destination 198.51.100.10/32 port 443 duration 20 file out
   ```

   `in.pcap` にあって `out.pcap` にないパケットは、ファイアウォールのホストで破棄されています。両方にあるパケットは転送されており、原因は戻りの経路か通信相手にあります。

ファイアウォール自身宛ての通信（`to-zone local`）は Linux の nftables がフィルタリングするため、手順 2 から 4 は当てはまりません。`sudo nft list table inet arca_fw_local` でルールのカウンタを確認してください。[管理制御](management.ja.md)を参照してください。

## 関連するメトリクス

デーモンの Prometheus エンドポイント（パッケージでは `http://127.0.0.1:9101/metrics`）は、同じカウンタを出力します。

| メトリクス | 対応する値 |
|---|---|
| `arca_firewall_default_drops_total` | `default-drops` |
| `arca_firewall_session_limit_drops_total` | `session-limit-drops` |
| `arca_firewall_nat_translation_failures_total` | `nat-translation-failures` |
| `arca_firewall_zone_drops_total{zone,reason}` | `zone:<zone>:<reason>` |
| `arca_firewall_policy_hits_total{rule,from_zone,to_zone,action}` | ポリシーのヒット数 |
| `arca_firewall_policy_decisions_total{action}` | 動作ごとに合計したポリシーのヒット数 |
| `arca_firewall_management_default_drops_total` | nftables での `to-zone local` の既定の破棄 |
| `arca_firewall_vpp_workers`、`arca_firewall_vpp_session_shards` | `workers`、`shards` |
| `arca_firewall_vpp_packets_total` | `packets` |
| `arca_firewall_vpp_worker_packets_total{worker}` | `WORKER <index> packets` |
| `arca_firewall_vpp_lock_acquisitions_total`、`arca_firewall_vpp_lock_waits_total`、`arca_firewall_vpp_lock_wait_seconds_total` | `lock_acquisitions`、`lock_waits`、`lock_wait_us` |
| `arca_firewall_vpp_inline_checks_total`、`arca_firewall_vpp_inline_allows_total`、`arca_firewall_vpp_inline_drops_total`、`arca_firewall_vpp_inline_queue_drops_total` | `inline_checks`、`inline_allows`、`inline_drops`、`inline_queue_drops` |

## 制限事項

- Junos SRX との違いは次のとおりです。フローの traceoptions は、`flag` と `packet-filter` の代わりに `match`、`records`、`duration`、`max-size` を取り、パケットごとの処理ではなくセッションイベントを記録します。`show security match-policies` は、SRX の引数のうちゾーン、アドレス、ポート、プロトコルだけを受け付け、`show security policy-match` の形式で表示します。
- ファイアウォールのノードを通るパケットを 1 つずつ追跡する機能はありません。`show security flow trace` と `show security packet-trace` は、設定からの予測と実際のセッションの検索です。VPP 内のパケット単位の動きは、VPP 自体の `vppctl trace add` と `vppctl show trace` で確認してください。
- 破棄されたパケットは件数だけを数えます。破棄されたパケットのアドレスを表示するコマンドはありません。アドレスの確認にはキャプチャを使ってください。
- フローの traceoptions が記録するのはセッションイベントだけです。記録期間はオプションの変更ごとに 1 回で、メモリー上の記録はデーモンの再起動で失われます。ファイルへの書き込みに失敗すると、`show security flow traceoptions` に `file-error` として表示されます。ログには出力されず、アラームも発生しません。
- プラグインが保持する未読のセッションイベントの数には上限があります。1 秒の間に、バッファーに入る数を超えるセッションの開始と終了があると、デーモンが読み出す前に古いイベントから失われます。
- `capture` には Linux インターフェースが必要です。対応する Linux インターフェースがないインターフェースの通信は、このコマンドではキャプチャできません。
- カウンタは VPP を再起動すると 0 に戻ります。カウンタを消去するコマンドはありません。
- リリース判定試験では、Debian 12 と Debian 13 のそれぞれで、ワーカー 2 個の VPP インスタンスに実際の通信を通し、Binary API で取得したプラグインのワーカー数、シャード数、パケット数、破棄数、セッション数が `vppctl` で取得した値と一致することを確認します（L4、`routed` と `bridged` の項目）。`show security flow drop-statistics`、traceoptions、`capture` そのものはゲートでは実行しません。これらは、カウンタとイベントを模擬した単体試験で確認しています。
