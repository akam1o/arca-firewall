# スクリーンとゾーン保護

[English](dos.md) | 日本語

ゾーン保護とスクリーンは、ゾーンから届く通信を制限します。ゾーン保護は、1 つの
ゾーンにセッション数の上限、レート制限、送信元アドレスの検査を設定します。
スクリーンプロファイルは、land の検査と、TCP SYN パケット、UDP パケット、新しい
フローに対するレート制限を追加するもので、複数のゾーンに割り当てられます。
どちらも VPP プラグイン `arca_fw` が適用します。

スクリーンとゾーン保護は Experimental です。リリース時の試験では、どちらにも通信を
流していません。対応状況は[機能対応表](feature-matrix.ja.md)を参照してください。

レート制限はどれもゾーン全体を対象に数え、セッションテーブルの 64 個のシャードごとに
別々に保持します。送信元や宛先を個別に追跡する制限はありません。
[レート制限の数え方](#レート制限の数え方)を参照してください。

## ゾーン保護

ゾーン保護は `security zones security-zone <zone> protection` の下で設定します。

```
set security zones security-zone trust protection max-sessions 1000
set security zones security-zone trust protection session-rate 100
set security zones security-zone trust protection session-burst 200
set security zones security-zone trust protection packet-rate 10000
set security zones security-zone trust protection packet-burst 20000
set security zones security-zone trust protection anti-spoof
set security zones security-zone trust protection allowed-source 192.0.2.0/24
```

| キーワード | 意味 |
| --- | --- |
| `max-sessions <n>` | そのゾーンから開始された同時セッション数の上限です。上限を超える新しいフローは破棄されます。既存のセッションは継続します。 |
| `session-rate <n>` | そのゾーンから開始される新しいセッションの、1 秒あたりのレート制限です。 |
| `session-burst <n>` | `session-rate` のトークンバケットの大きさです。`session-rate` が必要です。既定値はレートと同じ値です。 |
| `packet-rate <n>` | そのゾーンから届く、どのセッションにも属さないパケットの、1 秒あたりのレート制限です。既存のセッションのパケットは数えません。 |
| `packet-burst <n>` | `packet-rate` のトークンバケットの大きさです。`packet-rate` が必要です。既定値はレートと同じ値です。 |
| `anti-spoof` | そのゾーンから届いたパケットのうち、送信元アドレスが `allowed-source` のどのプレフィックスにも含まれないものをすべて破棄します。既存のセッションのパケットも対象です。`allowed-source` が 1 つ以上必要です。 |
| `allowed-source <prefix>` | `anti-spoof` が受け入れる送信元プレフィックスです。IPv4 または IPv6 のアドレスか CIDR、あるいはアドレス帳のエントリまたはアドレスセットの名前を指定します。キーワードを繰り返すと追加できます。`anti-spoof` がなければ効果はありません。 |

- 数値のキーワードには 1 から 100000000 までの値を指定します。
- `anti-spoof` は、パケットを同じアドレスファミリのプレフィックスと照合します。
  ゾーンに IPv4 のプレフィックスだけを設定すると、そのゾーンから届く IPv6 パケットは
  すべて破棄されます。逆の場合も同じです。
- プレフィックスは、インターフェースのアドレスやルートから学習されません。その
  ゾーンから送信するプレフィックスをすべて設定してください。プラグインが
  受け付けるプレフィックスは、1 つのゾーンにつき 128 個までです。
- `delete security zones security-zone <zone> protection` は、そのゾーンの保護設定を
  削除します。`delete security zones security-zone <zone> protection <keyword>` は
  キーワードを 1 つ、`delete ... protection allowed-source <prefix>` は
  プレフィックスを 1 つ削除します。

SRX との差異: Junos SRX には、セキュリティゾーンの下に `protection` ステートメントが
ありません。SRX のセッション数制限はスクリーンのオプション（`limit-session`）で、
送信元アドレスまたは宛先アドレスごとに数えます。本製品の制限はゾーン全体を対象に
数えます。

## スクリーン

スクリーンプロファイルを `security screen ids-option <name>` の下で定義し、
`security zones security-zone <zone> screen <profile>` でゾーンに割り当てます。

```
set security screen ids-option edge-screen tcp syn-flood attack-threshold 100
set security screen ids-option edge-screen tcp land
set security screen ids-option edge-screen icmp ip-sweep threshold 5000
set security screen ids-option edge-screen udp flood threshold 200
set security zones security-zone trust screen edge-screen
set security zones security-zone untrust screen edge-screen
```

- 1 つのゾーンに割り当てられるスクリーンプロファイルは 1 つです。1 つの
  プロファイルを複数のゾーンに割り当てることができ、制限はゾーンごとに別々に
  数えます。
- `delete security screen ids-option <name> <option>` はオプションを 1 つ削除
  します。最後のオプションを削除すると、プロファイルも削除されます。
- `delete security screen ids-option <name>` はプロファイルを削除します。
  プロファイルがゾーンに割り当てられている間は、
  `screen profile "<name>" is in use by zone "<zone>"` で拒否されます。
- `delete security zones security-zone <zone> screen` は割り当てを解除します。

### スクリーンが適用する内容

プラグインが適用するオプションは 4 つです。プロファイルを割り当てたゾーンから届き、
どのセッションにも属さないパケットを検査します。既存のセッションのパケットが
スクリーンで破棄されることはありません。

| オプション | データプレーンでの効果 |
| --- | --- |
| `tcp land` | 送信元と宛先のアドレスが等しく、送信元と宛先のポートも等しい TCP パケットを破棄します。 |
| `tcp syn-flood attack-threshold <n>` | SYN フラグの付いた TCP パケットを 1 秒あたり `<n>` 個に制限します。SYN-ACK も対象です。 |
| `udp flood threshold <n>` | UDP パケットを 1 秒あたり `<n>` 個に制限します。 |
| `icmp ip-sweep threshold <n>` | ICMP に限らず、すべてのプロトコルのパケットを 1 秒あたり `<n>` 個に制限します。 |

- しきい値には 1 から 100000000 までの値を指定します。
- 制限は、ゾーンのすべての送信元と宛先をまとめて数えます。送信元別や宛先別の
  追跡、SYN プロキシ、SYN クッキー、1 つの送信元が多数のアドレスを探索する動作の
  検知はありません。
- TCP SYN パケットと UDP パケットは、それぞれの制限で数えたあと、`ip-sweep` の
  制限でも数えます。そのため `ip-sweep threshold` は、ゾーンからの新しいフロー
  全体のレートの上限になります。想定される新しいフローのレートより大きい値を
  設定してください。
- `ip-sweep` の制限で破棄されるパケットも、その前に SYN または UDP の制限の
  トークンを 1 つ消費しています。
- 検査は IPv4 と IPv6 の両方に適用されます。

SRX との差異: Junos では、`syn-flood attack-threshold` は宛先に対する SYN プロキシを
開始するしきい値、`udp flood threshold` は 1 つの宛先へのパケット数、
`ip-sweep threshold` は 1 つの送信元が 10 個のアドレスへ ICMP を送る時間間隔
（マイクロ秒）です。本製品では 3 つとも、ゾーンとシャードを単位とするパケットレート
（パケット毎秒）です。Junos の `tcp land` は、送信元と宛先のアドレスが等しい SYN
パケットに一致します。本製品ではポートも等しいことが条件で、TCP フラグは
調べません。

### commit が拒否するオプション

パーサーはこのほかのオプションも受け付けます。プラグインはそれらを処理しないため、
`commit check`、`commit`、`commit confirmed` は、それらを含む設定を拒否します。

```
security screen ids-option <name> <option> is not enforced by the data plane; delete it
```

| 拒否されるもの | `show security screen` での表示 |
| --- | --- |
| `attack-threshold` のない `tcp syn-flood` | `tcp syn-flood (not enforced: no attack-threshold)` |
| `source-threshold`、`destination-threshold`、`timeout` のいずれかを指定した `tcp syn-flood` | `tcp syn-flood attack-threshold <n> (source-threshold, destination-threshold, timeout not enforced)`。設定されているキーワードだけが並びます。 |
| `threshold` のない `icmp ip-sweep` | `icmp ip-sweep (not enforced: no threshold)` |
| `threshold` のない `udp flood` | `udp flood (not enforced: no threshold)` |
| `tcp winnuke`、`tcp tcp-sync`、`icmp ping-of-death`、`icmp fragment`、`icmp large`、`ip source-route-option`、`ip tear-drop`、`ip unknown-protocol`、`ip spoofing` | オプション名のあとに `(not enforced)` |

- 該当するオプションが設定に複数ある場合、エラーにはそのすべてが `; ` で区切って
  並びます。
- こうしたオプションをすでに含む保存済みの設定は、そのまま読み込まれ、適用
  されます。そのオプションは通信に影響しません。デーモンは起動時に、1 つごとに
  `warning: stored configuration: <message>` をログへ記録します。オプションを
  削除するまで、次の commit は拒否されます。

## 検査の順序

プラグインは、ゾーンのインターフェースで受信したパケットを次の順で検査します。

1. `anti-spoof`。
2. セッションの検索。既存のセッションのパケットは、以降の検査を受けません。
3. `packet-rate`。
4. ゾーンのスクリーン。`tcp land`、SYN または UDP の制限、`ip-sweep` の制限の
   順です。
5. 宛先 NAT、ルート検索、セキュリティポリシー。どのポリシーにも許可されない
   パケットは、ここで破棄されます。
6. `max-sessions`、続いて `session-rate`。通過したパケットがセッションを作成
   します。

- `packet-rate` とスクリーンは、あとでポリシーに拒否されるパケットも数えます。
  `max-sessions` と `session-rate` が数えるのは、ポリシーが許可したフローだけです。
- ルーティングされる IPv6 パケットでは、スクリーンはルート検索のあと、ポリシーの
  直前に検査されます。ICMPv6 のエラーメッセージ（タイプ 1 から 4）はスクリーンを
  経由しません。
- ブリッジされるパケットも、同じ検査を同じ順で受けます。
- セッションは、それを開始したゾーンのものとして数えます。`max-sessions` は、
  ゾーン全体でのそうしたセッションの数と比較します。IPv4 と IPv6 は合算です。

## レート制限の数え方

- `session-rate`、`packet-rate`、スクリーンの 3 つのしきい値は、トークンバケット
  です。新しいセッション 1 つ、またはパケット 1 つがトークンを 1 つ消費します。
  バケットには 1 秒に 1 回、レートと同じ数のトークンがバーストを上限として補充
  されます。スクリーンのしきい値のバーストは、しきい値と同じ値です。
- プラグインは、セッションテーブルの 64 個のシャードごとに別々のバケットを保持
  します。パケットは、アドレス、プロトコル、ポートのハッシュでシャードに割り当て
  られるため、同じフローのパケットは 1 つのバケットを使います。多数のフローに
  分散した通信は、ゾーン全体では設定したレートの最大 64 倍に達することが
  あります。`max-sessions` は例外で、ゾーンに 1 つの数です。
- IPv4 と IPv6 は、ゾーンのバケットとカウンタを共有します。
- commit は、プラグインの設定を更新します。設定に残るゾーンは破棄カウンタを
  保ちます。バケットは、commit でレート、バースト、しきい値が変わらなければ、
  トークンを保ちます。新しいゾーンは、バケットが満たされ、カウンタが 0 の状態で
  始まります。値を変更した制限のバケットは満たされます。リリース 1.1.0 以前は、
  commit のたびにすべてのバケットを満たし、すべてのカウンタを 0 にしていました。
- デーモンの起動時と VPP の再起動後には、プラグインが設定全体を読み込みます。
  このときは、すべてのバケットがバーストの値まで満たされ、すべてのゾーンの
  破棄カウンタが 0 になります。

## 状態の確認

```
arca-fw> show security zones protection
ZONE     MAX-SESSIONS  SESSION-RATE  SESSION-BURST  PACKET-RATE  PACKET-BURST  ANTI-SPOOF  ALLOWED       SESSION-DROPS  RATE-DROPS  PACKET-DROPS  SPOOF-DROPS
trust    1000          100           200            10000        20000         on          192.0.2.0/24  0              12          0             3
untrust  0             0             0              0            0             off         -             0              0           0             0
```

- 表にはすべてのゾーンが並びます。`0` は、その制限を設定していないことを表します。
  `ALLOWED` は、`anti-spoof` が受け入れるプレフィックスをアドレス帳の名前を解決して
  表示します。`anti-spoof` が無効なら `-` です。
- 設定モードでは、設定値は候補設定のものになります。カウンタは常にプラグインから
  取得します。
- `show security zones` も同じ表を表示します。SRX では、このコマンドはゾーンと
  そのインターフェースを一覧表示します。

| 列 | 数える対象 |
| --- | --- |
| `SESSION-DROPS` | `max-sessions` で破棄した新しいフロー |
| `RATE-DROPS` | `session-rate` で破棄した新しいフロー |
| `PACKET-DROPS` | `packet-rate` で破棄したパケット |
| `SPOOF-DROPS` | `anti-spoof` で破棄したパケット |

```
arca-fw> show security screen
PROFILE      ZONES          OPTIONS
edge-screen  trust,untrust  tcp syn-flood attack-threshold 100, tcp land, icmp ip-sweep threshold 5000, udp flood threshold 200
```

- `show security screen` は引数を取らず、カウンタも表示しません。SRX には
  `show security screen ids-option <name>` と
  `show security screen statistics zone <zone>` がありますが、arca-firewall に
  あるのはこの表だけです。
- スクリーンが破棄したパケットは、ゾーンごとに数えます。
  `show security flow drop-statistics` の `zone:<zone>:screen-drops`、または
  `reason="screen"` のメトリクスで確認してください。このコマンドは上の 4 つの
  カウンタも表示します（[フロー診断](diagnostics.ja.md)を参照）。
- `show security flow trace` は、指定したフローの送信元アドレスがゾーンの
  `allowed-source` のプレフィックスに含まれない場合、`Anti-spoof: dropped` と
  表示します。
- `show configuration | display set` は、両方の階層のすべてのステートメントを
  出力します。

Prometheus メトリクス:

```
arca_firewall_zone_drops_total{zone="trust",reason="session_limit"}
arca_firewall_zone_drops_total{zone="trust",reason="rate_limit"}
arca_firewall_zone_drops_total{zone="trust",reason="packet_rate"}
arca_firewall_zone_drops_total{zone="trust",reason="spoof"}
arca_firewall_zone_drops_total{zone="trust",reason="screen"}
```

ゾーンのメトリクスは、デーモンまたは VPP が再起動したときと、ゾーンを削除して
追加し直したときに、0 から数え直します。commit では保たれます。

## 制限事項

- 送信元別や宛先別の制限はありません。1 台のホストが、ゾーン全体の上限を使い切る
  ことがあります。
- レート制限はシャード単位で適用されるため、ゾーン全体では設定したレートの最大
  64 倍まで通過することがあります。
- バケットの補充は 1 秒に 1 回です。バーストの全量が 1 秒以内に通過することが
  あります。
- デーモンまたは VPP の再起動後は、バケットが満たされ、破棄カウンタは 0 に
  戻ります。commit は、設定に残るゾーンについて両方を保ちます。ただし、commit で
  値を変更した制限のバケットは満たされます。この動作に実パケットを通す試験は
  ありません（`NOT_RUN`）。
- どの制限も、既存のセッションを絞ったり切断したりしません。既存のセッションの
  パケットを破棄するのは `anti-spoof` だけです。
- ゾーン保護とスクリーンを適用するのは VPP プラグインだけです。デーモンが
  `to-zone local` のポリシーから生成する nftables のルールには、これらの制限は
  含まれません。
- スクリーンには、SYN プロキシ、SYN クッキー、スキャンや不正な形式のパケットの
  検知はありません。それらに対応するオプションは commit で拒否されます。

## 検証

現在のツリーにあるスクリーンとゾーン保護の確認は、すべて Go の試験です。`go test` で
実行でき、VPP は不要です。現在のツリーでは VPP を相手にした試験を何も実行して
いません。制限、スクリーン、`anti-spoof` によるパケットの破棄、シャード単位での
計数、検査の順序は、L3 と L4 で `NOT_RUN` です。判定試験にスクリーンとゾーン保護の
項目はなく、ラボ試験の記録もありません。このガイドのデータプレーンに関する記述は、
プラグインのソースに基づいています（L0）。

L1 の試験は 1 つのパッケージを対象にします。L2 の試験は、模擬データプレーンを
相手にデーモンを動かし、やり取りする設定とカウンタを照合します。

| 対象 | 区分 | 試験 |
| --- | --- | --- |
| ゾーン保護の構文、検証、ラウンドトリップ | L1 | `internal/config` の `TestZoneProtectionConfig` |
| スクリーンの構文、割り当て、ラウンドトリップ | L1 | `internal/config` の `TestScreenProfilesZoneReuseHostInboundAndRoundTrip`。`internal/netconf` の `TestNATRuleSetScreenAndHostInboundXMLRoundTrip` |
| commit が拒否するオプションとその表示 | L1、L2 | `internal/config` の `TestCommitAcceptsScreenOptionsTheDataPlaneEnforces`、`TestCommitRejectsEachUnenforcedScreenOptionByName`、`TestCommitReportsEveryUnenforcedScreenOptionOfEveryProfile`、`TestScreenListingMarksUnenforcedOptions`。`internal/daemon` の `TestCommitRejectsUnenforcedScreenOptionByName`、`TestStoredConfigurationWithUnenforcedSettingsLoadsAndWarns` |
| プラグイン向けの設定行とカウンタの解析 | L1 | `internal/dataplane` の `TestRenderZoneProtectionAndParseZoneCounters`、`TestRenderVPPConfigNATRuleSetsAndScreens`、`TestScreenProfileIsActiveWheneverItCarriesAnEnforcedOption`、`TestParseVPPShowRulesWithShardsLine` |
| 状態表示とメトリクス | L2 | `internal/daemon` の `TestShowZoneProtectionAndMetrics`、`TestShowSecurityScreenAndNATRuleSets`、`TestFlowTraceOptionsAndDropStatistics` |
