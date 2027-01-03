# QoS

[English](qos.md) | 日本語

QoS は、ルーティングする IPv4・IPv6 パケットを転送クラスに分類します。
クラスごとに、DSCP 値の書き換え、速度を超えたパケットの破棄、パケット数の
集計ができます。これらの処理は VPP プラグインが行います。デーモンは設定を
検証し、カウンタを読み取ります。区分は[機能対応表](feature-matrix.ja.md)で
定義しています。

| 機能 | 区分 |
| --- | --- |
| QoS の分類とクラス別カウンタ | Experimental |
| キューを使うシェーピングとスケジューリング | 未対応 |
| ブリッジ経路の QoS | 未対応 |

キューはありません。クラスの速度を超えたパケットは、遅延させずに破棄します。
あるクラスを別のクラスより先に送信することもありません。実通信で試験したのは
クラス別カウンタだけです。DSCP の書き換えと速度制限は実通信で試験して
いません。詳しくは[検証結果](#検証結果)を参照してください。

## パケットの処理順序

プラグインは、ルーティング用のインターフェースで受信したすべての IPv4・IPv6
パケットを、次の順序で処理します。

1. パケットをクラシファイアと比較します。最初に一致したクラシファイアが
   転送クラスを決めます。どのクラシファイアにも一致しないパケットは、既定の
   クラスに属します。
2. クラスに `dscp` の値があれば、その値をパケットに書き込みます。
3. クラスに速度制限があり、制限を超えていれば、パケットを破棄します。
4. パケットをクラスのカウンタに加算します。

- この処理は、セッションの検索、セキュリティポリシー、NAT より前に行います。
  後でポリシーが拒否するパケットも集計され、クラスの速度を消費します。
  クラシファイアが比較するのは、NAT で変換する前のアドレスです。
- パケットは 1 つずつ、両方向で分類します。既存のセッションに属するパケットも
  同じです。接続の応答パケットは、そのパケット自身のアドレスとポートで、
  別のパケットとしてクラシファイアと比較します。
- `class-of-service` セクションが空でなければ、QoS は有効です。QoS は
  ルーティング用のすべてのインターフェースに適用します。クラスやクラシファイアを
  インターフェースやゾーンに結び付けることはできません。
- ブリッジするパケットは分類しません。

## 転送クラス

```
set class-of-service forwarding-class voice dscp 46
set class-of-service forwarding-class bulk dscp 10 police-rate 20000 police-burst 250000
```

構文:

```
set class-of-service forwarding-class <name> [dscp <0-63>] [rate <kbps>] [burst <bytes>] [police-rate <kbps>] [police-burst <bytes>] [queue <0-7>] [priority <0-7>] [queue-limit <bytes>]
set class-of-service line-rate <kbps>
```

| オプション | 意味 |
| --- | --- |
| `dscp` | クラスのすべてのパケットに書き込む DSCP 値（0～63）。指定しない場合、パケットの DSCP 値を維持します |
| `rate`、`burst` | 速度制限（kbps、0～100000000）と、そのバケットの大きさ（バイト、1～1000000000）。既定の `rate 0` は制限なしを意味します。`rate` を設定した場合、`burst` の既定値は 1500 です |
| `police-rate`、`police-burst` | 同じ種類の 2 つ目の速度制限。範囲と既定値は同じです |
| `queue`、`priority`、`queue-limit` | 受け付けて表示します。動作には反映されません。[動作に反映されないオプション](#動作に反映されないオプション)を参照してください |

- 既存の名前で文を入力すると、指定した項目を変更します。
- IPv4 では、DSCP のビットを書き換え、ECN のビットを維持し、ヘッダーの
  チェックサムを再計算します。IPv6 では、トラフィッククラスを書き換え、ECN の
  ビットを 0 にします。
- プラグインが保持できるクラスは、デーモンが追加する既定のクラスを含めて
  32 個です。また、プラグインはクラス名の先頭 31 文字だけを保持します。
  デーモンはどちらの上限も検査しません。クラスが 32 個を超える設定は、
  プラグインが拒否します。名前は 31 文字以内にしてください。

### 速度制限

`rate` と `police-rate` は同じ動作をします。どちらも、パケットを破棄する
トークンバケットです。

- バケットに入るのは最大 `burst` バイトです（`police-rate` では
  `police-burst`）。バケットは満杯の状態から始まり、設定した速度で
  補充されます。1 kbps は毎秒 125 バイトです。
- バケットの残量がパケットの長さ以上であれば、パケットは通過し、その長さを
  バケットから引きます。足りなければ、パケットを破棄して `drops` に
  加算します。長さは IP パケットの長さで、イーサネットヘッダーを含みません。
- バケットの大きさより長いパケットは、決して通過しません。`burst` と
  `police-burst` には、クラスの最大のパケット長以上の値を設定してください。
  既定値の 1500 では、1500 バイトのパケットはバケットが満杯のときだけ
  通過します。
- クラスに両方の制限がある場合、先に `police-rate` を、次に `rate` を
  検査します。1 つ目のバケットを通過して 2 つ目で破棄されたパケットも、
  1 つ目のトークンを消費します。
- バケットは、クラスの制限ごとに 1 つです。VPP のすべてのワーカー、すべての
  インターフェース、両方向で共有するため、制限はクラスの全パケットの合計に
  適用されます。
- `rate` のない `burst` と、`police-rate` のない `police-burst` は、保存される
  だけで動作には反映されません。
- プラグインの設定を読み込むたびに、バケットは満杯になり、クラスのカウンタは
  0 になります。これは、すべての commit と、WAN リンクの状態が変わったときに
  起こります。

### 動作に反映されないオプション

プラグインにはキューもスケジューラーもありません。次のオプションは、範囲を
検査して保存し、表示し、プラグインに渡しますが、どの処理も参照しません。

| オプション | 範囲 | 既定値 |
| --- | --- | --- |
| `line-rate <kbps>` | 1～100000000 | 1000000 |
| `queue <number>` | 0～7 | 0 |
| `priority <level>` | 0～7 | 0 |
| `queue-limit <bytes>` | 1～1000000000 | 65536 |

## クラシファイア

```
set class-of-service classifier backup protocol tcp destination-port 873 destination-address 198.51.100.0/24 forwarding-class bulk
set class-of-service classifier sip protocol udp destination-port 5060 forwarding-class voice
```

構文:

```
set class-of-service classifier <name> [protocol <any|tcp|udp|icmp|icmpv6>] [destination-port <port>] [source-address <prefix>] [destination-address <prefix>] [dscp <0-63>] forwarding-class <name>
```

| 項目 | 意味 |
| --- | --- |
| `protocol` | `any`（既定）、`tcp`、`udp`、`icmp`、`icmpv6` のいずれか |
| `destination-port` | ポート 1 つ（1～65535）。既定の 0 はすべてのポートに一致します。`tcp`、`udp`、`any` で指定できます |
| `source-address`、`destination-address` | それぞれ IPv4 または IPv6 のプレフィックス 1 つ。長さのないアドレスはホストのプレフィックスになります。IPv4 のプレフィックスは IPv6 パケットに一致せず、逆も同じです |
| `dscp` | パケットが受信時に持っている DSCP 値（0～63） |
| `forwarding-class` | 一致したパケットのクラス。必須です。commit の時点でクラスが存在している必要があります |

- パケットは、クラシファイアが指定するすべての項目に一致したときに、その
  クラシファイアに一致します。一致条件のないクラシファイアは、すべての
  パケットに一致します。
- クラシファイアは、入力した順ではなく、名前の順に比較します。最初に一致した
  ものを使います。この例では、`backup` を `sip` より先に比較します。
- `protocol any` では、`destination-port` を TCP・UDP パケットの宛先ポートと、
  ICMP パケットの識別子フィールドと比較します。ポートで一致させる場合は、
  プロトコルを指定してください。
- クラシファイアは、送信元ポート、ポートの範囲、インターフェース、ゾーン、
  アプリケーションでは一致を判定できません。
- 既存の名前で文を入力すると、指定した項目を変更します。
- プラグインが保持できるクラシファイアは 128 個です。デーモンはこの上限を
  検査しません。上限を超える設定は、プラグインが拒否します。

## 既定のクラス

```
set class-of-service forwarding-class other police-rate 100000 police-burst 1000000
set class-of-service default-forwarding-class other
```

構文:

```
set class-of-service default-forwarding-class <name>
```

- どのクラシファイアにも一致しないパケットは、既定のクラスに属します。
- `default-forwarding-class` がない場合、既定のクラスは `best-effort` です。
  その名前のクラスを定義していなければ、デーモンがプラグインの設定に
  追加します。このクラスは DSCP 値を維持し、速度制限はありません。
- `default-forwarding-class` で指定するクラスは、commit の時点で存在している
  必要があります。
- 既定のクラスにも、ほかのクラスと同じようにカウンタがあります。

## class-of-service 設定の削除

```
delete class-of-service classifier backup
delete class-of-service default-forwarding-class
delete class-of-service forwarding-class other
delete class-of-service line-rate
```

- `delete class-of-service forwarding-class <name>` と
  `delete class-of-service classifier <name>` は、文全体を削除します。項目を
  1 つだけ削除することはできません。項目を消すには、文を削除してから
  入力し直してください。
- `delete class-of-service line-rate` は、既定値の 1000000 kbps に戻します。
- クラシファイアや `default-forwarding-class` が参照しているクラスも
  削除できます。その場合、参照を削除または変更するまで commit は失敗します。
- クラス、クラシファイア、既定のクラスがなく、line-rate が既定値であれば、
  セクションは空です。このとき QoS は無効になり、`show class-of-service` は
  `Class of service: disabled` と表示します。

## 表示コマンド

```
arca-fw> show class-of-service
Class of service:
  line-rate: 1000000 kbps
  default-forwarding-class: best-effort
  forwarding classes: 2
    bulk queue=0 priority=0 dscp=10 police-rate=20000kbps police-burst=250000 queue-limit=65536
    voice queue=0 priority=0 dscp=46 queue-limit=65536
  classifiers: 2
    backup protocol=tcp destination-port=873 destination-address=198.51.100.0/24 forwarding-class=bulk
    sip protocol=udp destination-port=5060 forwarding-class=voice
  VPP class counters:
    best-effort packets=1204 bytes=963200 drops=0
    bulk packets=5310 bytes=7646400 drops=42
    voice packets=260 bytes=52000 drops=0
```

| 部分 | 意味 |
| --- | --- |
| `line-rate`、`default-forwarding-class` | commit 済みの値。`default-forwarding-class` がない場合は `best-effort` と表示します |
| `forwarding classes` | commit 済みのクラス。`dscp=preserve` は、クラスに `dscp` の値がないことを示します。`rate` と `police-rate` は、設定している場合だけ表示します |
| `classifiers` | commit 済みのクラシファイア。プラグインが比較する順に表示します |
| `VPP class counters` | コマンドの実行時点で VPP が保持しているカウンタ。追加された既定のクラスを含め、VPP に設定されているすべてのクラスを表示します。`packets` と `bytes` は、速度制限を通過したパケットを数えます。`drops` は、どちらかの速度制限が破棄したパケットを数えます |

- `show security qos` も同じ内容を表示します。設定モードでは
  `run show class-of-service` を使います。
- このコマンドは、候補設定ではなく commit 済みの設定を表示します。
- デーモンは、カウンタを [VPP Binary API](vpp-binary-api.ja.md) で
  読み取ります。失敗した場合は `vppctl arca-fw show qos` を実行します。
  `VPP class counters: unavailable` は、両方の読み取りに失敗したことを
  示します。`VPP class counters: no installed classes` は、VPP が空の一覧を
  返したことを示します。
- プラグインの設定を読み込むたびに、カウンタは 0 から始まります。
  [速度制限](#速度制限)を参照してください。
- QoS の Prometheus メトリクスはありません。`show security flow trace` は、
  パケットのクラスを表示しません。

## 制限事項

- キューを使うシェーピングとスケジューリングはありません。速度制限は
  パケットを破棄し、遅延させません。`line-rate`、`queue`、`priority`、
  `queue-limit` は動作に反映されません。
- QoS はブリッジする通信に適用しません。クラスのカウンタは、ブリッジする
  パケットを数えません。
- クラスとクラシファイアは、ルーティング用のすべてのインターフェースに
  適用します。インターフェース、ゾーン、方向ごとの設定はありません。
- パケットは 1 つずつ分類します。クラスをセッションに保存しません。
- DSCP を書き換えると、IPv6 パケットの ECN のビットは 0 になります。
- 速度制限は、後でセキュリティポリシーが拒否するパケットを含め、クラスに
  届いたすべてのパケットを数えます。
- カウンタとバケットは、commit のたびに、また WAN リンクの状態が変わるたびに
  初期状態に戻ります。
- HA では、各ノードが自分のバケットとカウンタを保持します。同期はしません。
- トークンバケットの補充処理は、v0.50.0 より後に変更しました。`police-rate`
  と `rate` で別々の時計を使い、補充量を毎秒 `burst` バイトに制限しません。
  速度を超える通信を送る試験がないため、変更後の補充処理は実通信で確認して
  いません。

### Junos SRX との違い

- SRX は、転送クラスを `class-of-service forwarding-classes` で定義し、
  キューに対応付けます。スケジューラー、スケジューラーマップ、書き換えルール、
  クラシファイアは別々のオブジェクトで、インターフェースに適用します。
  本製品では、1 つの `forwarding-class` 文がマーキングと速度制限を持ち、
  インターフェースには何も適用しません。
- SRX の `class-of-service classifiers` のクラシファイアは、コードポイントを
  転送クラスと廃棄優先度に対応付けます。アドレス、プロトコル、ポートで
  一致させるにはファイアウォールフィルターが必要です。本製品では、
  クラシファイアがこれらの項目で直接一致を判定します。廃棄優先度は
  ありません。
- SRX は、パケットがインターフェースから出るときに DSCP を書き換えます。
  本製品では、パケットの受信時に、セキュリティポリシーより前に書き換えます。
- SRX は、ファイアウォールフィルターのポリサーでポリシングします。
  本製品では、`rate` と `police-rate` は転送クラスの一部です。
- SRX のスケジューラーには、送信速度、優先度、バッファーの大きさがあります。
  本製品の `queue`、`priority`、`queue-limit`、`line-rate` は、構文の互換性の
  ために受け付けるだけで、動作には反映されません。
- `show class-of-service` の出力形式は独自です。クラスのカウンタは、すべての
  インターフェースで受信したパケットを数えます。`show interfaces queue` の
  インターフェース別キューカウンタとは異なります。

## 検証結果

検証区分は[機能対応表](feature-matrix.ja.md)で定義しています。下記の判定試験の
項目を最後に実行したのは、リリース 1.0.0 の判定試験（コミット `d8abdc3`）です。
パッケージは公開したものです（[証拠の現状](feature-matrix.ja.md#証拠の現状)）。

| 確認内容 | 区分 | 対象 |
| --- | --- | --- |
| `TestClassOfServiceConfigParseRenderValidate`（`internal/config`） | L1 | すべてのオプションの解析、範囲、クラスへの参照、`display set` の出力とその再入力、削除 |
| `TestConfigXMLQoSRoundTrip`（`internal/netconf`） | L1 | セクションの NETCONF XML での往復 |
| `TestRenderVPPConfigQoS`（`internal/dataplane`） | L2 | クラスとクラシファイアのプラグイン設定行 |
| `TestQoSRejectsPartialCLI`、`TestVPPRPCReaderQoSMatchesCLI`、`TestVPPBinaryMonitorQoSMatchesCLI`（`internal/dataplane`） | L2 | `arca-fw show qos` の解析、不完全な応答の拒否、Binary API のカウンタと CLI 出力の照合。VPP は代役です |
| `TestQoSOperationalCounters` と、`internal/daemon/qos_test.go` の class-of-service 状態表示の試験 | L2 | VPP を代役にした `show class-of-service` と `show security qos`。設定の行、カウンタ、`unavailable`、`no installed classes`、候補設定の変更を表示しないこと、削除後の `disabled` |
| `scripts/vpp-api-smoke.sh`（CI のパッケージジョブ） | L3 | パッケージに含まれるプラグインを読み込んだ VPP にクラスを 1 つ設定し、Binary API のカウンタ一覧が `arca-fw show qos` と一致することを確認します。パケットは流しません。`d8abdc3` の CI 実行で、Debian 12 と 13 で合格しました |
| リリース判定試験の `routed`: `scripts/vpp-api-traffic.sh` と `TestQoSConfigLive`、`TestQoSCommandLive` | L4 | マーキングも速度制限もない既定のクラスが、この試験の UDP パケット 16 個（IPv4 と IPv6）を数えます。Binary API で読み取った `packets=16 bytes=736 drops=0` を、両方の表示コマンドが表示します。v0.50.0、`ffcb7d1`、`d8abdc3` で、Debian 12 と 13 で合格しました |
| `scripts/qos-live-validation.sh` | L4 | 判定試験に含まれないラボ用の補助スクリプトです。`vppctl arca-fw show qos` が応答することを確認し、パケット 1 つの取得、ping の送信、`iperf3` の実行ができます。測定値を表示するだけで、DSCP 値や速度を設定と照合しません。実行の記録がないため `NOT_RUN` です |

- 設定した速度を超える通信を送る試験はありません。`rate` と `police-rate` に
  よる破棄と `drops` カウンタは VPP で確認していません。プラグインには
  トークンバケットの単体試験もありません。
- 転送したパケットで、書き換えた DSCP 値を確認する試験はありません。
- クラシファイアに一致する通信を送る試験はありません。判定試験が使うのは
  既定のクラスだけです。
- v0.50.0 より後に変更したトークンバケットの補充処理を含むプラグインは、
  `ffcb7d1` と `d8abdc3` のラボ試験が読み込みました。ラボ試験は速度を設定しません。
  この処理の L4 は `NOT_RUN` です。
