# NAT64、NPTv6、CGNAT

[English](nat64.md) | 日本語

このガイドでは、[NAT ガイド](nat.ja.md)の NAT ルールとは別に設定する 3 つの
変換を説明します。IPv6 クライアントと IPv4 サーバーの間の NAT64、2 つの IPv6
プレフィックスの間の NPTv6、内側の IPv4 アドレスごとに、共有する外側アドレスの
固定のポートブロックを割り当てる CGNAT です。対応状況は
[機能対応表](feature-matrix.ja.md)で定義しています。

| 機能 | 区分 |
| --- | --- |
| NAT64 | Experimental |
| NPTv6 | Experimental |
| CGNAT | Experimental |
| IPv6 NAT（NAT66、NAPT66） | 未対応 |

NAT64 と NPTv6 は、VPP の `nat64` プラグインと `npt66` プラグインが行います。
デーモンは `vppctl` でこれらを設定するだけです。CGNAT はファイアウォール
プラグインが行います。3 つとも、実通信では試験していません。
[検証結果](#検証結果)を参照してください。

## 必要な VPP プラグイン

- `security nat64` には、VPP プラグイン `nat64_plugin.so` が必要です。
  `security nptv6` には、`npt66` プラグインが提供する VPP コマンド
  `set npt66 binding` が必要です。
- `commit check` と `commit` は、プラグインが不足している設定を拒否し、たとえば
  `missing dependencies: security nat64: nat64_plugin.so not loaded` と
  表示します。`show system capabilities` で両方の状態を確認できます。
  [システムの機能診断](capabilities.ja.md)を参照してください。
- VPP は、既定では `npt66` プラグインを読み込みません。VPP の起動設定の
  `plugins` セクションで有効にして、VPP を再起動してください。
- CGNAT に追加のプラグインは必要ありません。

## NAT64

```
set security zones security-zone inside
set security zones security-zone outside
set interfaces host-eth1 unit 0 zone inside
set interfaces host-eth2 unit 0 zone outside
set security nat64 prefix 64:ff9b::/96
set security nat64 pool 203.0.113.10-203.0.113.12
set security nat64 inside-interface host-eth1
set security nat64 outside-interface host-eth2
set security nat64 static-bib web ipv6 2001:db8:64::10 ipv6-port 80 ipv4 192.0.2.10 ipv4-port 8080 protocol tcp
set security nat64 dns64
```

構文:

```
set security nat64 prefix <ipv6-prefix>
set security nat64 pool <ipv4-address>[-<ipv4-address>]
set security nat64 inside-interface <interface>
set security nat64 outside-interface <interface>
set security nat64 static-bib <name> ipv6 <address> ipv6-port <port> ipv4 <address> ipv4-port <port> protocol <tcp|udp|icmp>
set security nat64 dns64
```

| 文 | 意味 |
| --- | --- |
| `prefix` | NAT64 の IPv6 プレフィックス。長さは 32、40、48、56、64、96 のいずれかです。最初の `nat64` の文は、プレフィックス `64:ff9b::/96` でセクションを作成します |
| `pool` | VPP が変換後の送信元として使う IPv4 アドレス 1 つ、または両端を含む範囲。範囲を追加するには、文を繰り返します。commit はプールがあることを検査しません |
| `inside-interface` | IPv6 側のインターフェース。必須です |
| `outside-interface` | IPv4 側のインターフェース。必須で、内側のインターフェースと別のものを指定します |
| `static-bib` | IPv6 のアドレスおよびポートと、IPv4 のアドレスおよびポートの静的な対応付け。IPv4 のホストから IPv6 のホストへ接続を開始できるようにします。`protocol` は必須です。ポートは 0～65535 です |
| `dns64` | 表示されるだけで動作しません。後述の説明を参照してください |

- どちらのインターフェースにも、設定でゾーンを割り当てる必要があります。名前は
  入力したまま VPP に渡すため、VPP のインターフェース名を使ってください。
  [インターフェース](network.ja.md)を参照してください。
- `static-bib` の項目は、すべて 1 つの文で入力してください。既存の名前で文を
  入力すると、エントリ全体を置き換えます。
- commit 時に、デーモンは VPP で `nat64 add prefix`、`nat64 add pool address`、
  `nat64 add static bib`、`set interface nat64 in <inside> out <outside>` を
  実行します。VPP がいずれかを拒否すると、commit は失敗します。
- `nat64` の文のいずれかを変更すると、デーモンは自身が設定した NAT64 の
  オブジェクトをすべて VPP から削除し、新しい内容を追加し直します。
- `dns64` は転送に影響せず、DNS サービスも起動しません。
  `show security nat64` は `DNS64: enabled (prefix <prefix>)` と表示します。
  DNS64 リゾルバーは別に用意し、同じプレフィックスを設定してください。
  `64:ff9b::/96` の場合、リゾルバーは `192.0.2.10` に対して
  `64:ff9b::c000:20a` を返します。
- IPv6 クライアントが NAT64 プレフィックス宛ての通信をファイアウォールに送り、
  プールのアドレス宛ての通信がファイアウォールに戻るように、経路を追加して
  ください。
- ファイアウォールプラグインは、この変換に関与しません。VPP が IPv6 と IPv4 の
  間で変換するパケットに対する、ゾーンポリシー、セッション、HA の動作は
  試験していません。

削除の形式:

```
delete security nat64 pool 203.0.113.10-203.0.113.12
delete security nat64 static-bib web
delete security nat64 dns64
delete security nat64
```

- `delete security nat64 pool` には、入力したとおりのアドレスまたは範囲を
  指定します。
- `delete security nat64` は、セクション全体を削除します。
- プレフィックスだけを削除しないでください。
  `delete security nat64 prefix` の後は、commit が
  `nat64: prefix is required` で失敗します。プレフィックスを変更するには、
  新しい値で `set security nat64 prefix` を入力してください。

## NPTv6

```
set security zones security-zone site
set interfaces host-eth3 unit 0 zone site
set security nptv6 binding site interface host-eth3 internal fd00:1::/48 external 2001:db8:1::/48
```

構文:

```
set security nptv6 binding <name> interface <interface> internal <ipv6-prefix> external <ipv6-prefix>
delete security nptv6 binding <name>
```

- バインディングは、1 つのインターフェースで、内部の IPv6 プレフィックス 1 つを
  外部の IPv6 プレフィックス 1 つに対応付けます。1 つのインターフェースに
  設定できるバインディングは 1 つです。
- どちらのプレフィックスも、長さが 1～64 の IPv6 プレフィックスで、互いに
  異なる必要があります。commit は、2 つの長さが等しいことを検査しません。
- インターフェースには、設定でゾーンを割り当てる必要があります。名前は
  入力したまま VPP に渡します。
- 既存の名前で文を入力すると、指定した項目を変更します。
- commit 時に、デーモンは VPP で
  `set npt66 binding interface <interface> internal <prefix> external <prefix>`
  を実行します。バインディングのいずれかを変更すると、自身が設定した
  バインディングをすべて削除し、新しい内容を追加し直します。
- VPP は、状態を持たずにプレフィックスを変換します。ファイアウォール
  プラグインは関与しません。ゾーンポリシーとの組み合わせは試験していません。

## CGNAT

```
set security cgnat rule cgn1 inside-prefix 10.0.0.0/30 outside-pool 203.0.113.10-203.0.113.11 block-size 64 from-zone inside to-zone outside
```

構文:

```
set security cgnat rule <name> inside-prefix <ipv4-prefix> outside-pool <ipv4-address>[-<ipv4-address>] block-size <ports> [from-zone <zone>] [to-zone <zone>]
delete security cgnat rule <name>
```

| 項目 | 意味 |
| --- | --- |
| `inside-prefix` | 内側のホストの IPv4 プレフィックス |
| `outside-pool` | 外側の IPv4 アドレス 1 つ、または両端を含む範囲 |
| `block-size` | 内側のアドレス 1 つに割り当てるポートの数（1～64512） |
| `from-zone`、`to-zone` | 任意です。`from-zone` がないルールは、すべての入力側ゾーンに一致します。`to-zone` がないルールは、すべての出力側ゾーンに一致します |

- CGNAT は、ルーティングする IPv4 通信の送信元を変換します。プラグインは、
  ポリシーが新しいフローを許可した後、[NAT ガイド](nat.ja.md)の送信元 NAT
  ルールより前に適用します。CGNAT ルールに一致したフローは、それらのルールと
  比較しません。
- ルールは、ゾーンと送信元アドレスだけで一致を判定します。宛先、プロトコル、
  ポートは比較しません。
- ルールは名前の順に評価し、最初に一致したルールを使います。内側の
  プレフィックスが重なっていても拒否しません。
- 既存の名前で文を入力すると、指定した項目を変更します。
- プラグインが保持できる CGNAT ルールは 128 個です。デーモンはこの上限を
  検査しません。上限を超える設定は、プラグインが拒否します。

### ポートブロック

外側の各アドレスのポート 1024-65535 を、`block-size` 個ずつのブロックに
分割します。1 つのアドレスのブロック数は `64512 / block-size`（端数は切り捨て）
です。内側のアドレスには、`inside-prefix` の先頭のアドレスを 0 として番号を
付けます。外側のアドレスが `N` 個のとき、番号 `i` の内側アドレスには、
番号 `i mod N` の外側アドレスと、そのアドレスの番号 `i div N` のブロックを
割り当てます。上の例では次のようになります。

| 内側のアドレス | 外側のアドレス | ポート |
| --- | --- | --- |
| `10.0.0.0` | `203.0.113.10` | 1024-1087 |
| `10.0.0.1` | `203.0.113.11` | 1024-1087 |
| `10.0.0.2` | `203.0.113.10` | 1088-1151 |
| `10.0.0.3` | `203.0.113.11` | 1088-1151 |

- 対応付けは設定だけで決まります。ブロックを必要に応じて割り当てることはなく、
  ホストが通信していない間に解放することもありません。
- TCP と UDP では、元の送信元ポートがブロック内にあり、空いていれば、その
  ポートを維持します。それ以外の場合は、ブロック内で最も小さい空きポートを
  使います。
- ICMP を含むそのほかのプロトコルでは、送信元アドレスだけを変換します。ICMP の
  識別子は変更せず、ブロックの範囲にも制限しません。
- ブロックのすべてのポートが使用中の場合、新しいフローを破棄し、NAT 変換の
  失敗として数えます。既存のセッションには影響しません。
- プレフィックスのアドレス数がブロック数より多い場合、最後のブロックより後の
  アドレスには対応付けがありません。これらのアドレスからの新しいフローは
  すべて破棄し、NAT 変換の失敗として数えます。commit はこれを検査しません。
  `show security cgnat` は、対応付けのある内側アドレスの数を `capacity` と
  して表示します。
- プラグインの設定を読み込むたびに、CGNAT ルールが変換したセッションは
  閉じられます。これは、ルールを変更しない commit を含むすべての commit と、
  WAN リンクの状態が変わったときに起こります。`show system events` には
  終了理由 `nat-removed` が表示されます。確立済みの TCP 接続がその後も
  継続するかどうかは試験していません。
- HA では、両方のノードが設定から同じブロックを計算します。ブロックの状態は
  同期しません。

## 表示コマンド

```
arca-fw> show security nat64
NAT64: enabled
Prefix: 64:ff9b::/96
Inside interface: host-eth1
Outside interface: host-eth2
DNS64: enabled (prefix 64:ff9b::/96)
POOL-START    POOL-END
203.0.113.10  203.0.113.12
STATIC-BIB  IPV6             IPV6-PORT  IPV4        IPV4-PORT  PROTOCOL
web         2001:db8:64::10  80         192.0.2.10  8080       tcp

arca-fw> show security nptv6
BINDING  INTERFACE  INTERNAL     EXTERNAL
site     host-eth3  fd00:1::/48  2001:db8:1::/48

arca-fw> show security cgnat
RULE  INSIDE-PREFIX  OUTSIDE-POOL               BLOCK-SIZE  BLOCKS/IP  TOTAL-BLOCKS       ZONES
cgn1  10.0.0.0/30    203.0.113.10-203.0.113.11  64          1008       2016 (capacity=4)  inside->outside
```

- 3 つのコマンドは、commit 済みの設定を表示します。VPP の状態は読み取りません。
  NAT64 のセッション、NPTv6 のカウンター、CGNAT のブロックの使用状況は
  表示しません。設定がない場合は、`NAT64: disabled`、`NPTv6: disabled`、
  `CGNAT: disabled` と表示します。
- `BLOCKS/IP` は、外側のアドレス 1 つのブロック数です。`TOTAL-BLOCKS` は、
  それに外側のアドレス数を掛けた値です。`capacity` は、`TOTAL-BLOCKS` と
  `inside-prefix` のアドレス数のうち小さいほうです。`ZONES` は、設定して
  いないゾーンを `any` と表示します。

| コマンド | 表示内容 |
| --- | --- |
| `show security flow session` | 有効なセッション。CGNAT のセッションには、変換後の送信元アドレスとポートを表示します |
| `show security nat` | 最後の行は、変換を割り当てられずに破棄した新しいフローの数で、CGNAT の分を含みます。CGNAT ルールは一覧に表示しません |
| `show security flow drop-statistics` | `nat-translation-failures` |
| `show system alarms` | 最も使用率の高いポート範囲が 80% と 95% に達したときの `nat-ports`。CGNAT のブロックも対象です。[データプレーンの状態確認](dataplane-health.ja.md)を参照してください |
| `show system capabilities` | `nat64` プラグインと `set npt66 binding` コマンドを利用できるかどうか |
| `show configuration \| display set` | `nat64`、`nptv6`、`cgnat` の文 |

Prometheus の系列は、`arca_firewall_nat64_enabled`（0 または 1）、
`arca_firewall_nptv6_bindings`、`arca_firewall_cgnat_rules`（設定済みの
エントリ数）です。JSON 形式の設定と NETCONF XML は、同じ内容を `nat64`、
`nptv6_bindings`、`cgnat_rules` として持ちます。

## 制限事項

- NAT64、NPTv6、CGNAT には、実通信の試験がありません。
- `dns64` は表示されるだけで動作しません。デーモンは DNS を提供しません。
- NAT64 と NPTv6 は、ファイアウォールプラグインに含まれない VPP プラグインに
  依存します。これらのセッションとカウンターは、`vppctl` でだけ確認できます。
- NAT64 に設定できるのは、プレフィックス 1 つ、内側のインターフェース 1 つ、
  外側のインターフェース 1 つです。
- NPTv6 のバインディングは、1 つのインターフェースに 1 つです。
- CGNAT は IPv4 専用で、ルーティングする通信にだけ適用します。ポートブロックは
  固定です。ブロックの動的な割り当てと、ブロックの割り当てのログはありません。
- CGNAT ルールを宛先、プロトコル、ポートで絞ることはできません。
- `show security flow trace` は、CGNAT の変換を予測しません。
- すべての commit と WAN リンクの状態の変化で、CGNAT のセッションは
  閉じられます。
- IPv6 から IPv6 へのアドレスとポートの変換（NAT66、NAPT66）には対応して
  いません。[NAT ガイド](nat.ja.md)の NAT ルールは IPv4 専用です。

### Junos SRX との違い

- SRX は、NAT64 プレフィックスに一致する静的 NAT と送信元 NAT のルールセットで
  NAT64 を設定します。arca-firewall では、独立した階層 `security nat64` で
  設定し、ゾーンの代わりに内側と外側のインターフェースを 1 つずつ指定します。
- SRX は、`nptv6-prefix` を持つ静的 NAT ルールで NPTv6 を設定します。
  arca-firewall では、インターフェースに結び付ける
  `security nptv6 binding` で設定します。
- SRX は、`port deterministic block-size` と `host address` を持つ送信元
  プールで決定的 NAT を設定します。arca-firewall では `security cgnat rule` で
  設定し、このルールはすべての送信元 NAT ルールより前に評価します。
- ブロックを動的に割り当てるポートブロック割り当て（PBA）と、ブロックの
  割り当てを記録する syslog はありません。
- `show security nat64`、`show security nptv6`、`show security cgnat` は、
  SRX にはありません。

## 検証結果

検証区分は[機能対応表](feature-matrix.ja.md)で定義しています。現在のツリーでは、
Go の試験より上の区分を実施していません。これらの機能には、VPP を使った結果の
記録もありません。

| 確認内容 | 区分 | 対象 |
| --- | --- | --- |
| `TestNAT64NPTv6CGNATConfigRoundTripAndDNS64`、`TestTransitionConfigValidationAndDelete`（`internal/config`） | L1 | 構文解析、検証、削除の形式、`set` 形式と JSON の往復、Go の関数として実装したポートブロックの計算。プラグインは、同じ計算を C で別に実装しています |
| `TestTransitionConfigXMLRoundTrip`（`internal/netconf`） | L1 | NETCONF XML の往復 |
| `TestNAT64NPTv6ReconcileAndWithdraw`（`internal/dataplane`） | L2 | NAT64 と NPTv6 のオブジェクトを追加、削除する `vppctl` コマンド。`vppctl` は代役です |
| `TestRenderVPPConfigCGNAT`（`internal/dataplane`） | L2 | プラグイン向けに書き込む CGNAT の行 |
| `TestTransitionDaemonStatusAndMetrics`、`TestSystemCapabilities`（`internal/daemon`） | L2 | 3 つの表示コマンド、メトリクス、`nat64` プラグインがない場合の機能診断の行。データプレーンは代役です |
| `scripts/management-live.py` | L3 | 実 VPP に `nat64_plugin.so` が読み込まれていない間、`security nat64` を含む commit が拒否されること。実行結果の記録はありません。現在のツリーでは `NOT_RUN` です |

- 試験で NAT64 と NPTv6 を実 VPP に設定したことはなく、試験でこれらが
  パケットを変換したこともありません（L3 と L4 は `NOT_RUN`）。
- プラグインの CGNAT のコードには試験がありません。ブロックの選択、ポートの
  選択、枯渇、commit 時のセッションの終了は、ソースの確認だけに基づきます
  （L3 と L4 は `NOT_RUN`）。
