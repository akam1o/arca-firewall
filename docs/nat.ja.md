# NAT: 送信元 NAT・宛先 NAT・静的 NAT・ルールセット・プール・Twice NAT・ヘアピン NAT

[English](nat.md) | 日本語

ファイアウォールプラグインは、ルーティングする通信の IPv4 アドレスとポートを
変換します。対象は、送信元 NAT、宛先 NAT、1 対 1 の静的 NAT、送信元と宛先を
1 つのルールで変換する Twice NAT とヘアピン NAT です。各機能の対応状況は
[機能対応表](feature-matrix.ja.md)で定義しています。

| 機能 | 区分 |
| --- | --- |
| IPv4 の送信元 NAT と宛先 NAT | Stable |
| 出力インターフェースのアドレスへの送信元 NAT（`source-nat interface`） | Experimental |
| 静的 NAT、NAT プール、Twice NAT、ヘアピン NAT | Experimental |
| IPv6 NAT（NAT66、NAPT66） | 未対応 |

NAT64、NPTv6、CGNAT は
[NAT64、NPTv6、CGNAT](nat64.ja.md)で説明します。

## パケットが変換される流れ

フローの最初のパケットは、次の手順で処理されます。後続のパケットと応答は、
最初のパケットが作成したセッションを使います。

1. ポリシーの検索より前に、宛先を変換します。プラグインは NAT ルールを順に
   調べ、最初に一致した宛先 NAT、静的 NAT、Twice NAT、ヘアピン NAT のルールを
   適用します。この時点で分かっているのは、入力側のゾーンだけです。
2. 経路とポリシーを検索します。ポリシーが見るのは、変換前の送信元アドレスと、
   変換後の宛先アドレスおよびポートです。ポリシーは変換後の宛先に対して
   記述してください。
3. ポリシーがフローを許可した後に、送信元を変換します。最初に CGNAT ルールを
   調べます。次に NAT ルールを順に調べ、最初に一致した送信元 NAT、静的 NAT、
   Twice NAT、ヘアピン NAT のルールを適用します。
4. 応答は、セッションの情報を使って逆方向に変換します。

- すべての NAT ルールは、順序を持つ 1 つのリストになります。
  `show security nat` は、このリストを評価順に表示します。ルールセットの
  ルールは、作成した順にまとまって並びます。新しいルールセットと名前付き
  ルールは、リストの末尾に入ります。NAT ルールには `insert` コマンドが
  ありません。ルールを移動するには、削除してから入力し直してください。
- 2 つのルールの順序が意味を持つのは、1 つのパケットが両方に一致し得る場合
  だけです。該当するのは、同じゾーンの組の送信元 NAT ルール同士、同じ `from`
  ゾーンの宛先 NAT ルール同士、同じ外部ゾーンの静的 NAT ルール同士、静的 NAT
  ルールとその外部ゾーンからの宛先 NAT ルール、静的 NAT ルールとその内部
  ゾーンから外部ゾーンへの送信元 NAT ルールです。Twice NAT とヘアピン NAT の
  ルールは、送信元 NAT ルールと宛先 NAT ルールの両方として扱います。それ以外の
  ルールは同じパケットに一致することがありません。設定のテキストでは
  `show security nat` と異なる順序で並ぶことがあり、`show | compare` はその
  違いを変更として表示しません。
- NAT は TCP、UDP、ICMP を扱います。ICMP ではアドレスだけを変換し、識別子は
  変更しません。
- ルールに `protocol icmpv6` と `protocol esp` は指定できません。
- NAT は、2 つのゾーンの間でルーティングする通信に適用します。ブリッジする
  通信と、ファイアウォール自身に宛てた通信には適用しません（`local` は NAT の
  ゾーンに指定できません）。
- ルールを削除する commit を行うと、そのルールを使っていたセッションは
  閉じられます。ルールの一致条件、変換内容、プールのアドレス、ポート範囲を
  変更する commit でも同じです。終了理由の `nat-removed` と `nat-changed` は
  `show system events` で確認できます。
- インターフェースから IPv4 アドレスを削除すると、`source-nat interface` の
  ルールがそのアドレスに変換していたセッションは閉じられます。終了理由は
  `nat-address-removed` です。

## 送信元 NAT

```
set security nat pool web-pool address 198.51.100.1
set security nat source rule-set internet from zone trust
set security nat source rule-set internet to zone untrust
set security nat source rule-set internet rule host match source-address 192.0.2.10/32 protocol tcp destination-port 443
set security nat source rule-set internet rule host then source-nat address 198.51.100.9
set security nat source rule-set internet rule lan match source-address 192.0.2.0/24
set security nat source rule-set internet rule lan then source-nat pool web-pool
```

構文:

```
set security nat source rule-set <name> from zone <zone>
set security nat source rule-set <name> to zone <zone>
set security nat source rule-set <name> rule <rule> match <condition> ...
set security nat source rule-set <name> rule <rule> then source-nat address <ip> [port-range <start>-<end>]
set security nat source rule-set <name> rule <rule> then source-nat pool <pool> [port-range <start>-<end>]
set security nat source rule-set <name> rule <rule> then source-nat interface [port-range <start>-<end>]
```

| `match` の条件 | 意味 |
| --- | --- |
| `source-address <cidr\|name>` | 送信元の IPv4 アドレス、プレフィックス、またはアドレス帳の名前 |
| `destination-address <cidr\|name>` | 宛先の IPv4 アドレス、プレフィックス、またはアドレス帳の名前 |
| `source-address-book <name>`、`destination-address-book <name>` | アドレス帳を明示して指定します |
| `protocol <tcp\|udp\|icmp\|any>` | プロトコル。既定値は `any` です。`tcp` と `udp` には `destination-port` が必要です |
| `destination-port <port>` | 宛先ポート（1～65535） |
| `application <name>` | アプリケーションまたはアプリケーションセット。`protocol` と `destination-port` の代わりに指定します |

- ルールは、フローが `from zone` から入り、`to zone` から出て、すべての条件を
  満たすときに一致します。条件のないルールは、2 つのゾーンの間のすべての
  フローに一致します。
- `from zone` は必須です。`to zone` がなく、設定にほかのゾーンが 1 つだけ
  ある場合は、そのゾーンを使います。
- `source-nat address` には IPv4 アドレスを 1 つ指定します。
  `source-nat pool` には [NAT プール](#nat-プール)を指定します。
  `source-nat interface` は出力インターフェースのアドレスを使います。
  [インターフェースのアドレスへの送信元 NAT](#インターフェースのアドレスへの送信元-nat)を
  参照してください。
- ルールが持つのは、この 3 つのうち 1 つです。別のものを入力すると、設定
  済みのものと置き換わります。管理 API は、複数を指定したルールを拒否します。
- TCP と UDP の送信元ポートは常に変換します。
  [送信元ポートの変換](#送信元ポートの変換)を参照してください。
- 範囲の狭いルールを先に置いてください。この例では、`lan` も `192.0.2.10` に
  一致するため、`host` を `lan` より前に置く必要があります。
- ファイアウォールは、変換後のアドレスに対する ARP に応答しません（プロキシ
  ARP はありません）。隣接するルーターでそのアドレスをファイアウォールに
  向けるか、ファイアウォールが持つアドレスを使ってください。

## インターフェースのアドレスへの送信元 NAT

```
set security nat source rule-set internet from zone trust
set security nat source rule-set internet to zone untrust
set security nat source rule-set internet rule lan match source-address 192.0.2.0/24
set security nat source rule-set internet rule lan then source-nat interface
```

`source-nat interface` は、送信元アドレスを、パケットが出ていく
インターフェースの IPv4 アドレスに変換します。このアドレスはファイアウォールが
持っているので、隣接するルーターに経路を追加する必要はありません。

使われるアドレス:

- プラグインは、フローの最初のパケットを転送する時点で VPP が出力
  インターフェースに持っているアドレスを使います。出力インターフェースは経路
  検索で決まります。`to zone` に複数のインターフェースがある場合、フローは
  それぞれ、出ていくインターフェースのアドレスに変換されます。
- インターフェースに IPv4 アドレスが複数ある場合は、数値として最も小さい
  アドレスを使います。`192.0.2.1` と `192.0.2.9` なら `192.0.2.1` です。
  プレフィックス長と、アドレスを追加した順序は関係しません。
- 対象は VPP にあるアドレスです。`set interfaces`、`vpp-ifaces.conf`、
  `vppctl` のどれで設定したものでも同じです。設定から削除したアドレスは、VPP を
  再起動するまで VPP に残ります（[インターフェース](network.ja.md#制限事項)）。
  それまで、ルールはそのアドレスを使い続けます。
- `port-range` は `source-nat address` と同じように使えます。
  [送信元ポートの変換](#送信元ポートの変換)を参照してください。

インターフェースにアドレスがない場合:

- パケットを破棄します。元の送信元アドレスのまま転送することはありません。
- 破棄したパケットは、`show security nat` の `NAT translation failures` と
  `Packets dropped without an interface address` に加算されます。
  [表示コマンド](#表示コマンド)を参照してください。
- unnumbered のインターフェースは、アドレスのないインターフェースとして
  扱います。プラグインは、借用しているアドレスを使いません。
- DHCP クライアント（[DHCP](dhcp.ja.md)）は VPP にアドレスを設定しません。
  DHCP クライアントに頼るインターフェースには、このルールで使えるアドレスが
  ありません。
- IPv6 パケットは NAT ルールでは変換されないので、影響を受けません。

アドレス、経路、インターフェースが変わった場合:

- プラグインは、VPP のアドレスの変化に追従します。commit も再起動も必要
  ありません。
- セッションは、作成されたときのアドレスを使い続けます。追加したアドレスは、
  より小さいアドレスであっても、新しいセッションだけが使います。
- インターフェースからアドレスを削除すると、`source-nat interface` のルールで
  そのアドレスに変換していたセッションは、理由 `nat-address-removed` で閉じ
  られます。そのフローの次のパケットは、新しいフローの最初のパケットとして
  扱われ、その時点のアドレスに変換されます。インターフェースにアドレスが
  なければ破棄されます。
- インターフェースを down にして up に戻しても、アドレスは変わりません。
  セッションは残り、down の間は何も転送されません。
- 経路が変わると、新しいセッションは新しい出力インターフェースのアドレスを
  使います。既存のセッションは、変換後のアドレスを保ちます。
- インターフェースを別のルーティングインスタンスに移すと、そのアドレスは
  一時的に削除されます（[VRF](network.ja.md#vrf)）。そのアドレスに変換していた
  セッションは閉じられます。

指定できる場所:

- `source` ルールセットのルールだけです。名前付きの `snat`、`twice`、
  `hairpin` のルールにはアドレスを指定します。そこに `interface` と書くと
  拒否されます。管理 API は、ほかの種類のルールでこのフィールドを拒否します。
- HA では、2 台のノードのデータインターフェースに同じアドレスが必要です。
  これは HA の構成そのものの前提でもあります。同期したセッションは、作成した
  ノードの変換後アドレスを保つためです。対向から受け取ったセッションは、
  アドレスを削除しても閉じられません。`source-nat interface` は、HA の 2 台
  構成では試験していません。

## 宛先 NAT

```
set security nat destination rule-set inbound from zone untrust
set security nat destination rule-set inbound to zone trust
set security nat destination rule-set inbound rule web match destination-address 198.51.100.10 protocol tcp destination-port 443
set security nat destination rule-set inbound rule web then destination-nat address 192.0.2.20 port 8443
set security policies from-zone untrust to-zone trust policy allow-web match protocol tcp destination-port 8443 destination-address 192.0.2.20
set security policies from-zone untrust to-zone trust policy allow-web then permit
```

構文:

```
set security nat destination rule-set <name> from zone <zone>
set security nat destination rule-set <name> to zone <zone>
set security nat destination rule-set <name> rule <rule> match <condition> ...
set security nat destination rule-set <name> rule <rule> then destination-nat address <ip> [port <port>]
set security nat destination rule-set <name> rule <rule> then destination-nat pool <pool> [port <port>]
```

- `match` の条件は[送信元 NAT](#送信元-nat)と同じです。変換前のパケットと
  比較します。
- 宛先 NAT のルールは、入力側のゾーンだけで一致を判定します。`to zone` には
  ゾーンを指定する必要がありますが、パケットが出ていくゾーンとは比較
  しません。
- `port` を指定しない場合、宛先ポートは変更しません。
- `destination-nat pool` は、プールの先頭のアドレスを使います。ほかの
  アドレスとプールのポート範囲は使いません。
- この例のように、ポリシーで変換後の宛先アドレスとポートを許可する必要が
  あります。

## 静的 NAT

```
set security nat static rule-set servers from zone untrust
set security nat static rule-set servers to zone trust
set security nat static rule-set servers rule mail match destination-address 203.0.113.10
set security nat static rule-set servers rule mail then static-nat prefix 192.0.2.40
```

構文:

```
set security nat static rule-set <name> from zone <zone>
set security nat static rule-set <name> to zone <zone>
set security nat static rule-set <name> rule <rule> match destination-address <external-ip>
set security nat static rule-set <name> rule <rule> then static-nat prefix <internal-ip>
```

- 静的 NAT のルールは、外部の IPv4 アドレス 1 つと内部の IPv4 アドレス 1 つを
  双方向に対応付けます。`from zone` が外部ゾーン、`to zone` が内部ゾーンです。
- 外部ゾーンから入り、外部アドレスに宛てたフローは、宛先が内部アドレスに
  なります。内部アドレスから出て、内部ゾーンから外部ゾーンへ向かうフローは、
  送信元が外部アドレスになります。
- ポートは変換しません。
- どちらのアドレスも単一のアドレスです。`static-nat prefix` は、末尾の `/32`
  を受け付けて取り除きます。ほかのプレフィックス長は拒否します。
- `match` の条件は `destination-address` だけです。静的 NAT のルールを
  プロトコルやポートで絞ることはできません。

## NAT プール

```
set security nat pool web-pool address 198.51.100.1
set security nat pool web-pool address 198.51.100.2
set security nat pool web-pool port-range 40000-40100
delete security nat pool web-pool address 198.51.100.2
```

構文: `set security nat pool <name> address <ip>` と
`set security nat pool <name> port-range <start>-<end>`。

- プールは、単一の IPv4 アドレスを 1～16 個と、任意のポート範囲を持ちます。
  プールのアドレスに範囲とプレフィックスは指定できません。
- アドレスは文字列の順に並びます。入力した順でも数値の順でもありません。
  `198.51.100.10` は `198.51.100.9` より前になります。
- 送信元 NAT は、この順にアドレスを試し、範囲内に空きポートがある最初の
  アドレスを使います。ICMP では常に先頭のアドレスを使います。
- 宛先 NAT は、先頭のアドレスだけを使います。
- 送信元 NAT と宛先 NAT のルールは、プールの名前を共有します。
  `set security nat source pool ...` と
  `set security nat destination pool ...` も受け付け、
  `set security nat pool ...` と同じプールを作成します。
- `delete security nat pool <name> address <ip>` はアドレスを 1 つ削除します。
  最後のアドレスを削除すると、プールも削除されます。
  `delete security nat pool <name>` はプールを削除します。存在しないプールを
  参照するルールが残っていると、commit は失敗します。

## 送信元ポートの変換

送信元 NAT は、1 つの変換後アドレスを多数のフローで共有するため、TCP と UDP の
送信元ポートを常に変換します。対象は、`source` ルールセットのルールと、
`snat`、`twice`、`hairpin` のルールです。ポートは、次のうち最初に設定されて
いる範囲から選びます。

1. ルールの `port-range`
2. プールを使うルールでは、プールの `port-range`
3. どちらもない場合は 1024-65535

- `port-range` を設定していない場合も含め、元の送信元ポートは維持しません。
  `show security nat` は、有効な範囲を表示します（例:
  `source 198.51.100.1:1024-65535`）。
- 変換後アドレスの 1 つのポートは、宛先にかかわらず、プロトコルごとに同時に
  1 つのセッションだけが使います。既定の範囲では、1 つのアドレスで扱える
  セッションは、TCP と UDP それぞれ 64512 個までです。
- 空きポートがない場合、新しいフローを破棄し、NAT 変換の失敗として数えます。
  既存のセッションには影響しません。プールを使う場合は、プールのすべての
  アドレスに空きがなくなったときに発生します。
- 静的 NAT と宛先 NAT は、送信元ポートを変更しません。

## 名前付きルール

送信元 NAT、宛先 NAT、静的 NAT は、ルールごとに 1 つの文で記述することも
できます。Twice NAT とヘアピン NAT は、この形式でだけ設定できます。

```
set security nat snat out-web from-zone trust to-zone untrust protocol tcp destination-port 443 translate source 198.51.100.1
set security nat snat out-pool from-zone trust to-zone untrust protocol udp destination-port 53 translate source-pool web-pool port-range 50000-50999
set security nat dnat in-api from-zone untrust to-zone trust protocol tcp destination-port 443 destination-address 198.51.100.11 translate destination 192.0.2.21 translate-port 8443
set security nat static dns internal-zone trust external-zone untrust internal-address 192.0.2.53 external-address 203.0.113.53
```

| 文 | 項目 |
| --- | --- |
| `set security nat snat <name>` | `from-zone`、`to-zone`、一致条件、`translate source <ip>` または `translate source-pool <pool>`、任意で `port-range <start>-<end>` |
| `set security nat dnat <name>` | `from-zone`、`to-zone`、一致条件、`translate destination <ip>`、任意で `translate-port <port>` |
| `set security nat static <name>` | `internal-zone`、`external-zone`、`internal-address`、`external-address` |
| `set security nat twice <name>`、`set security nat hairpin <name>` | `from-zone`、`to-zone`、一致条件、`translate source <ip>`、`translate destination <ip>`、任意で `translate-port <port>` と `port-range <start>-<end>` |

- 一致条件は `source-address`、`destination-address`、
  `source-address-book`、`destination-address-book`、`protocol`、
  `destination-port`、`application` です。意味は[送信元 NAT](#送信元-nat)の
  説明と同じです。
- 名前付きルールは、同じ種類のルールセットのルールと同じように動作します。
  名前付きルールとルールセットは、入力した形式のまま保存され、一方の形式を
  もう一方に変換することはありません。名前付きの `dnat` ルールでは、プールを
  使えません。
- 既存の名前で文を入力すると、そのルールの指定した項目を変更します。
- `security` を省いた `set nat ...` も、エイリアスとして受け付けます。
- `show configuration | display set` は、名前付きルールとルールセットを
  評価順に出力します。この出力から読み込んだ設定は、同じ順序で評価します。
- `show configuration` は、同じ種類の名前付きルールと同じ種類のルールセットを
  それぞれ 1 つのブロックにまとめます。そうするとパケットが一致するルールが
  変わる場合は、その旨のコメントに続けて NAT ルールを評価順に出力し、1 つの
  階層を複数のブロックに分けます。この出力を読み込むと、評価順は変わり
  ません。
- 管理 API は、ルールのリストを任意の順序で受け付けます。そのため、ある
  ルールセットのルールの間に、同じ通信に一致する別のルールセットのルールを
  置けます。読み込んだルールはそのルールセットの最後のルールの後ろに入る
  ので、CLI ではこの順序を表現できません。この場合、`show configuration` と
  `show configuration | display set` は `## Warning` のコメントを表示します。
  その出力を読み込むと、ルールはルールセットごとにまとまります。
  `configure private` からのコミットは拒否されます。
- `delete security nat <snat|dnat|static|twice|hairpin> <name>` は、名前付き
  ルールを削除します。

## Twice NAT

```
set security nat twice twice-web from-zone trust to-zone untrust protocol tcp destination-port 8080 destination-address 203.0.113.10 translate source 192.0.2.1 translate destination 10.0.0.20 translate-port 80
```

- `twice` ルールは、変換前の送信元と宛先で一致を判定します。宛先 NAT と同じく
  ポリシーの検索より前に宛先を変換し、送信元 NAT と同じくポリシーがフローを
  許可した後に送信元を変換します。
- ポリシーが見るのは、変換前の送信元と、変換後の宛先およびポートです。
- `translate-port` を指定しない場合、宛先ポートは変更しません。送信元ポートは
  ルールの `port-range` から選び、設定がなければ 1024-65535 から選びます。
- 送信元の変換に使うアドレスは 1 つです。プールは指定できません。
- 宛先の変換は、入力側のゾーンだけで一致を判定します。送信元の変換は、
  フローが `to-zone` から出ていく場合にだけ適用します。

## ヘアピン NAT

```
set security nat hairpin hairpin-web from-zone trust to-zone trust protocol tcp destination-port 443 destination-address 198.51.100.10 translate source 192.0.2.1 translate destination 10.0.0.30 translate-port 443
set security policies from-zone trust to-zone trust policy allow-hairpin match protocol tcp destination-port 443 destination-address 10.0.0.30
set security policies from-zone trust to-zone trust policy allow-hairpin then permit
```

- `hairpin` ルールは、内部のクライアントが内部のサーバーに、そのサーバーの
  公開アドレスで接続する場合に使います。この場合、両者は同じゾーンにいます。
- `hairpin` ルールの処理は `twice` ルールとまったく同じです。`from-zone` と
  `to-zone` が同じであることは、設定では検査しません。
- 送信元を変換するため、サーバーはファイアウォールに応答を返します。
  ファイアウォールはその応答を逆方向に変換して、クライアントに届けます。
- この例のように、同じゾーン間のポリシーで、変換後の宛先を許可する必要が
  あります。
- プラグインは変換を行うだけで、ルーティングは行いません。ファイアウォールに
  は、変換後の内部アドレスへの経路と近隣エントリが必要です。

## ルールセットの設定の削除

```
delete security nat source rule-set internet rule lan match source-address
delete security nat source rule-set internet rule lan then
delete security nat source rule-set internet rule lan
delete security nat source rule-set internet to zone untrust
delete security nat source rule-set internet
```

- `destination` と `static` のルールセットにも、同じ形式があります。
- 項目名を付けない `match` は、ルールのすべての条件を消去します。
- `protocol`、`destination-port`、`application` のいずれかを削除すると、3 つ
  すべてを消去し、プロトコルを `any` に戻します。
- `then` は変換内容を消去します。新しい変換内容を設定するまで、そのルールは
  検証に失敗します。
- ルールセットを削除すると、そのルールも削除されます。

## 表示コマンド

```
arca-fw> show security nat
NAT RULE  TYPE    ZONES            MATCH                                      TRANSLATION                       ATTEMPTS
host      snat    trust->untrust   tcp/443 src 192.0.2.10/32                  source 198.51.100.9:1024-65535    12
lan       snat    trust->untrust   any src 192.0.2.0/24                       source pool:web-pool:40000-40100  340
web       dnat    untrust->trust   tcp/443 dst 198.51.100.10                  destination 192.0.2.20:8443       25
mail      static  untrust<->trust  untrust:203.0.113.10 <-> trust:192.0.2.40  203.0.113.10 <-> 192.0.2.40       3
NAT translation failures: 0 (conntrack insert_failed)
```

| 列 | 意味 |
| --- | --- |
| `TYPE` | `snat`、`dnat`、`static`、`twice`、`hairpin` のいずれか。`source` ルールセットのルールは `snat`、`destination` ルールセットのルールは `dnat` と表示します |
| `ZONES` | `from->to`。静的 NAT では `external<->internal` |
| `MATCH` | プロトコルと宛先ポート、またはアプリケーション。続けてアドレスの条件 |
| `TRANSLATION` | 変換後のアドレスまたは `pool:<name>`。有効な送信元ポート範囲、または宛先ポートが付きます |
| `ATTEMPTS` | ルールに一致した新しいフローの数。ルールを変更したとき、または VPP を再起動したときに 0 から数え直します |

- 最後の行は、変換を割り当てられずに破棄した新しいフローの数です。括弧内の
  文字列は固定のラベルです。
- `ATTEMPTS` はルール名ごとに保持します。異なるルールセットにある同じ名前の
  ルールは同じ値を表示します。アプリケーションセットに一致するルールは、
  メンバー 1 つ分の数だけを表示します。ルールには、それぞれ別の名前を付けて
  ください。
- Twice NAT とヘアピン NAT のルールは、宛先の変換が一致したときに `ATTEMPTS`
  を加算します。

`source-nat interface` を使うルールがある場合は、そのルールの `to zone` にある
インターフェースごとに、新しいセッションが使うアドレスを続けて表示します。

```
arca-fw> show security nat
NAT RULE  TYPE  ZONES           MATCH                 TRANSLATION                  ATTEMPTS
lan       snat  trust->untrust  any src 192.0.2.0/24  source interface:1024-65535  18
NAT translation failures: 0 (conntrack insert_failed)

Source NAT interface addresses:
INTERFACE  ZONE     ADDRESS
host-eth2  untrust  198.51.100.3
host-eth3  untrust  none (packets are dropped)
Packets dropped without an interface address: 0
```

- `ADDRESS` は、コマンドを実行した時点でプラグインから読み取った値です。
  実際に使われるアドレスであり、設定とは異なる場合があります。
- `Packets dropped without an interface address` は、出力インターフェースに
  アドレスがないために `source-nat interface` のルールが破棄したパケットの
  数です。このパケットは、変換の失敗としても数えます。VPP を再起動すると 0 から
  数え直します。

そのほかのコマンド:

| コマンド | 表示内容 |
| --- | --- |
| `show security flow session` | 有効なセッションと、変換後の送信元および宛先 |
| `show security flow trace ...`、`show security packet-trace ...` | フローに対して予測した NAT ルールと変換後のアドレス。[フロー診断](diagnostics.ja.md)を参照してください。予測では、プールの先頭のアドレスを表示し、送信元ポートは表示しません。`source-nat interface` では、運用モードで `to zone` のインターフェースが 1 つだけあり、プラグインがそのアドレスを報告している場合はそのアドレスを、それ以外の場合は `interface` を表示します |
| `show security flow drop-statistics` | `nat-translation-failures` |
| `show system alarms` | 最も使用率の高い送信元ポート範囲が 80% と 95% に達したときの `nat-ports`。[データプレーンの状態確認](dataplane-health.ja.md)を参照してください |
| `show configuration \| display set` | プール、ルールセット、名前付きルールの `set` 文 |

デーモンは失敗カウンターを 1 秒ごとに読み取り、値が増えていれば
`NAT translation failure: <n> new failure(s)` をログに書き込みます。Prometheus
の系列は `arca_firewall_nat_translation_failures_total` です。

## 制限事項

- IPv4 専用です。IPv6 パケットは、これらのルールでは変換しません。
- プラグインが保持できる NAT エントリは 256 個です。ルールは 1 つのエントリを
  使います。アプリケーションセットに一致するルールは、メンバーごとに 1 つの
  エントリを使います。デーモンはこの上限を検査しません。上限を超える設定は、
  プラグインが拒否します。
- ブリッジ経路と、ファイアウォール自身に宛てた通信には NAT を適用しません。
- アプリケーション層ゲートウェイはありません。FTP や SIP のようにペイロードに
  含まれるアドレスは変換しません。
- ICMP の識別子は変換しません。内部の 2 つのホストが、1 つの変換後アドレスを
  通して同じ宛先に同じ識別子を使うと、区別できません。
- プールのアドレスは 16 個までです。宛先 NAT はプールの先頭のアドレスだけを
  使い、負荷分散は行いません。
- Twice NAT とヘアピン NAT のルールは、送信元アドレスを 1 つだけ使い、
  名前付きルールでだけ設定できます。
- 変換後のアドレスに対するプロキシ ARP はありません。
- `source-nat interface` を使えるのは `source` ルールセットのルールだけです。
  unnumbered のインターフェースのように、自身の IPv4 アドレスを持たない
  インターフェースから出るパケットは破棄します。
- 送信元ポートは、ファイアウォール自身が変換後のアドレスで使っているポートを
  考慮せずに割り当てます。`source-nat interface` または `source-nat address` で
  ファイアウォールのアドレスに変換する場合は、そのアドレスでファイアウォール
  自身のサービスが使うポートを含まない `port-range` を設定してください。
- NAT ルールは `insert` で並べ替えられません。
- HA では、変換後のアドレスとポートも同期するセッションに含まれます。
  [アクティブ／スタンバイ HA](ha.ja.md)を参照してください。

### Junos SRX との違い

- `source-nat interface` の構文と意味は SRX と同じで、送信元を出力
  インターフェースのアドレスに変換します。インターフェースに IPv4 アドレスが
  複数ある場合、arca-firewall は数値として最も小さいアドレスを使います。これは
  Junos のインターフェースの既定のプライマリアドレスと同じです。Junos の
  `primary` と `preferred` の文はありません。
- `source-nat off` には対応していません。
- 単一アドレスの送信元 NAT は `then source-nat address <ip>` と記述します。
  SRX では、この場合にもプールが必要です。
- プールは `security nat pool <name> address <ip>` で、1 つの文に 1 つの
  アドレスを定義します。送信元 NAT と宛先 NAT で共有します。SRX は
  `security nat source pool` と `security nat destination pool` を別々に
  定義し、範囲とプレフィックスも受け付けます。
- 送信元 NAT は常にポートを変換します。`port no-translation`、
  `address-persistent`、`overflow-pool` はありません。
- `match` には `protocol`、`destination-port`、`application` を直接指定します。
  ルールが持つ送信元と宛先の条件は 1 つずつで、リストは指定できません。
- 静的 NAT は単一のアドレスを対応付けます。プレフィックス同士の対応付けには
  対応していません。
- ルールセットが持つ `from zone` と `to zone` は 1 つずつです。
  `from interface`、`from routing-instance` と、それらの `to` の形式には
  対応していません。
- `proxy-arp` の設定はありません。
- 名前付きの `snat`、`dnat`、`static`、`twice`、`hairpin` の文は、SRX には
  ありません。

## 検証結果

検証区分は[機能対応表](feature-matrix.ja.md)で定義しています。以下の判定試験の
項目を最後に実行したのは、リリース 1.0.0 の判定試験（コミット `d8abdc3`）です。
パッケージは公開したものです（[証拠の現状](feature-matrix.ja.md#証拠の現状)）。

| 確認内容 | 区分 | 対象 |
| --- | --- | --- |
| `TestNATRuleSetsOrderingRenderAndTrace`、`TestNATRuleSetStaticInfersToZoneAndRejectsBadPools`、`TestNATPoolsTwiceAndHairpinConfig`、`TestPolicyFirstMatchAndNATTranslationEquivalence`（`internal/config`） | L1 | ルールセット、プール、Twice NAT、ヘアピン NAT の構文解析、検証、ルールの順序、設定表示、フローの予測 |
| `TestNATRuleSetAndScreenCompletion`（`internal/cli`）、`TestNATRuleSetScreenAndHostInboundXMLRoundTrip`（`internal/netconf`） | L1 | ルールセット階層の補完と、NETCONF XML の往復 |
| `TestSourceNATWithoutPortRangeTranslatesIntoTheDefaultRange`、`TestStaticAndDestinationNATCarryNoSourcePortRange`、`TestDefaultSourcePortRangeIsNotWrittenIntoTheConfiguration`、`TestNATListingShowsTheEffectiveSourcePortRange`（`internal/dataplane`） | L1 | デーモンがプラグイン向けに書き込み、`show security nat` に表示する送信元ポート範囲 |
| `TestRenderVPPConfigAddressBookAppSetAndNAT`、`TestRenderVPPConfigNATRuleSetsAndScreens`、`TestRenderNATPoolsTwiceHairpin`、`TestTraceFlowPoolTwiceHairpin`（`internal/dataplane`） | L2 | すべての種類のルールについて、プラグイン向けに書き込む NAT の行 |
| `TestShowSecurityScreenAndNATRuleSets`（`internal/daemon`） | L2 | `show security nat`。データプレーンは代役です |
| `TestVPPNATRulesLive`（`internal/dataplane`）。リリース判定試験で `scripts/vpp-api-traffic.sh` が実行します | L4 | VPP を通る TCP と UDP。`198.51.100.40:41004` から `192.0.2.2:41005` への宛先 NAT と、変換後の宛先に対するポリシーの一致、`192.0.1.2` から `192.0.1.9` への送信元 NAT を確認します。v0.50.0、`ffcb7d1`、`d8abdc3` の Debian 12 と 13 で合格しました |
| `TestSourceNATInterfaceSetRenderAndRoundTrip`、`TestSourceNATInterfaceKeepsItsPortRange`、`TestSourceNATInterfacePoolAndAddressReplaceEachOther`、`TestDeleteSourceNATInterface`、`TestSourceNATInterfaceIsRejectedWhereItHasNoMeaning`、`TestSourceNATRequiresATranslation`、`TestTraceOfSourceNATInterfaceNamesNoAddress`（`internal/config`）、`TestSourceNATOffersInterfacePoolAndAddress`（`internal/cli`）、`TestSourceNATInterfaceXMLRoundTrip`（`internal/netconf`） | L1 | `source-nat interface` のステートメント、設定表示と往復、`interface`・`pool`・`address` の相互の置き換え、送信元ルールセット以外での拒否、補完、フローの予測、NETCONF XML の往復 |
| `TestParseVPPShowNATInterfaceAndSourceNATInterfaces`、`TestParseVPPShowNATInterfaceRejectsWhatIsNotAnAnswer`、`snat_port_range_test.go` の `SNAT_IFACE` のケース（`internal/dataplane`）、`TestSourceNATInterfaceThroughTheCLI`、`TestSourceNATInterfaceCommitRejectsARuleOutsideARuleSet`、`TestTraceOfSourceNATInterface`、`TestShowSecurityNATListsTheInterfaceAddresses`（`internal/daemon`） | L2 | `source-nat interface` についてプラグイン向けに書き込む行、プラグインの応答の解析、commit、trace、`show security nat`。データプレーンは代役です |
| `scripts/junos-cli-live.py` のステップ 5～7。リリース 1.1.0 からは、リリース判定試験の `junos-cli` に含まれます | L3、L4 | VPP を通る UDP と TCP での `source-nat interface`。下記の[ラボでの実行結果](#source-nat-interface-のラボでの実行結果)を参照してください。判定試験とは別に、`d19b239` の Debian 13 で、ワーカー 0 個と 2 個の両方で合格しました。リリース 1.1.0 の判定試験では、`63c1882` の Debian 12 と 13 で、ワーカー 2 個の構成で合格しました。ログはリリースに添付した `lab-logs.tar.gz` にあります |
| リリース判定試験の `ha` と `ips` | L4 | `ha`: スタンバイに同期する UDP セッションの送信元 NAT。`ips`: 宛先 NAT。v0.50.0、`ffcb7d1`、`d8abdc3` で合格しました |

- 既定の送信元ポート範囲（`port-range` を設定していない場合の 1024-65535）は、
  v0.50.0 での実行より後に導入しました。判定試験の外で、導入済みの `03b90c1`
  の Debian 13 用パッケージを使い、ラボの確認を 1 回行いました。`port-range` の
  ないルールに UDP 1,000 フローを通したところ、サーバーは変換後のアドレスから
  送信元ポート 1024～2023 で受信し、応答 1,000 個が戻り、変換の失敗は
  ありませんでした。
- ポートの枯渇は、ポート 2 個の範囲と 4 つの UDP フローで試験しています。
  より大きな範囲、負荷をかけた状態での枯渇、ログのメッセージは、実通信で
  確認していません。
- 静的 NAT、プール、Twice NAT、ヘアピン NAT には、実通信の試験がありません
  （L3 と L4 は `NOT_RUN`）。

### `source-nat interface` のラボでの実行結果

コミット `d19b239`、2027-01-01 に実行、区分は L3 と L4 です。この実行はリリース
判定試験に含まれません。環境、実行コマンド、ステップ 1～4 は
[CLI](cli.ja.md#junos-形式のコマンドのラボでの実行結果)に記載しています。Debian 13 の
VM 1 台で、コミットからビルドしたプラグインを読み込んだ専用の VPP インスタンスを
起動し、デーモンを CLI ソケットから操作します。通信は IPv4 のルーティングで、ゾーン
`trust` の `192.0.1.2` からゾーン `untrust` の `192.0.2.2` へ送ります。UDP の確認では、
フローごとにデータグラムを 1 個だけ再送なしで送ります。「受信」は、受信側のソケットに
届いたデータグラムの数です。これとは別に、受信側の名前空間のインターフェースに届いた
フレームを、アドレスにかかわらず数えています。どの確認でも 2 つの数は一致しました。
ルールは `set security nat source rule-set out rule r1 then source-nat interface` で、
`match source-address 192.0.1.0/24` を指定しています。

ワーカー 0 個と 2 個で、結果は同じでした。

| ステップ | 変更 | 期待値 | 実測結果 |
| --- | --- | --- | --- |
| 5 | `host-edge2` に 192.0.2.1/24 がある | 送信元が 192.0.2.1 になる | UDP: 16 個を送信、192.0.2.1 から 16 個を受信、応答 16 個。TCP: 4 本中 4 本が接続し、サーバーから見た送信元は 192.0.2.1 でした。IPv6 の UDP: 4 個を送信、元の送信元のまま 4 個を受信、応答 4 個。`show security nat` は `host-edge2 untrust 192.0.2.1` と破棄 0 個を表示し、trace は `source=192.0.2.1` を表示しました。変換の失敗は 0 件でした |
| 6a | VPP に 192.0.2.9/24 を追加 | 最も小さいアドレスを使い続ける | 4 個を送信、192.0.2.1 から 4 個を受信 |
| 6b | VPP から 192.0.2.1/24 を削除 | そのアドレスのセッションが終了し、新しいセッションは 192.0.2.9 を使う | 192.0.2.1 のセッションは削除前 24 個、削除後 0 個で、24 個が `nat-address-removed` で終了しました。ステップ 5 の 16 フローを再度送信: 16 個を送信、192.0.2.9 から 16 個を受信、応答 16 個。新しい 4 フロー: 192.0.2.9 から 4 個を受信 |
| 6c | `set interfaces host-edge2 unit 0 family inet address 192.0.2.5/24` を commit | 新しいセッションは 192.0.2.5 を使い、確立済みのセッションは 192.0.2.9 のまま | 新しい 4 フロー: 192.0.2.5 から 4 個を受信。確立済みの 16 フロー: 192.0.2.9 から 16 個を受信、応答 16 個。終了したセッションはありません。trace は `source=192.0.2.5` を表示しました |
| 6d | ゾーン `untrust` に 198.51.100.1/24 を持つ VLAN ユニット `host-edge2.7` と、それを経由する 203.0.113.0/24 への静的経路を追加。その後、経路を `host-edge2` へ変更 | パケットが出ていくインターフェースのアドレスになる | 203.0.113.5 宛て: 4 個を送信、198.51.100.1 から 4 個を受信。192.0.2.2 宛て: 192.0.2.5 から 4 個を受信。ゾーンにインターフェースが 2 つあるため、trace は `source=interface` を表示しました。経路の変更後: 192.0.2.5 から 4 個を受信 |
| 6e | VPP で `host-edge2` を down にし、up に戻す | アドレスとセッションは残る | down の間: 4 個を送信、受信 0 個。up のあと: 同じ 4 フローを 192.0.2.5 から 4 個受信し、確立済みの 16 フローを 192.0.2.9 から 16 個受信しました。アドレスを理由に終了したセッションはありません |
| 7a | `delete interfaces host-edge2 unit 0 family inet address 192.0.2.5/24` を commit | アドレスは VPP に残る（[制限事項](network.ja.md#制限事項)） | プラグインは引き続き 192.0.2.5 を報告しました |
| 7b | VPP から両方のアドレスを削除 | アドレスがない | `show security nat` は `host-edge2 untrust none (packets are dropped)` を表示しました。8 個を送信、受信 0 個。このときは経路もありません |
| 7c | `host-edge2` を、192.0.2.1/24 を持つループバックの unnumbered にし、`host-edge2` 経由の 192.0.2.2 へのホスト経路を追加 | 経路はあるが、元の送信元のまま転送されずに破棄される | 8 個を送信、受信 0 個、受信側のインターフェースに届いたフレームも 0 個。アドレスがないために破棄したパケット数が 8 増え、変換の失敗が 8 増えました。IPv6: 2 個を送信、2 個を受信 |
| 7d | 対照: ルールを `then source-nat address 192.0.2.77` に変更 | 同じ経路で転送される | 8 個を送信、192.0.2.77 から 8 個を受信、応答 8 個 |
| 7e | ルールを `then source-nat interface` に戻す | 再び破棄される | 8 個を送信、受信 0 個。破棄したパケット数が 8 増えました |
| 7f | unnumbered を解除し、192.0.2.1/24 を設定し直す | 再起動なしで転送が再開する | 8 個を送信、192.0.2.1 から 8 個を受信、応答 8 個。VPP のプロセスは同じままで、データプレーンは同期していました |

`d19b239` のデーモンを、1 つ前のコミット `322690c` のプラグインと組み合わせた実行も
1 回行いました。更新後に VPP を再起動するまでの状態にあたります。このルールを含む設定の
commit は、次のエラーで失敗しました。
`apply failed: vpp arca-fw update failed: ERR line 5: unknown/invalid directive SNAT_IFACE (previous configuration restored)`

`source-nat interface` について `NOT_RUN` の項目は次のとおりです。

- リリース判定試験、導入済みのパッケージと systemd サービス、Debian 12。
- HA の 2 台構成。このルールのセッションの引き継ぎと、昇格後のアドレスは確認して
  いません。
- ICMP と、アドレス変更時に 24 個を超える同時セッションがある場合。
- 物理 NIC（L5）と、判定試験の TRex による負荷。

#### プラグイン変更前後の測定

`322690c` のプラグインと `d19b239` のプラグインを、同じ VM 上の同じ条件で測定しました。
上記と同じ VPP インスタンスと veth インターフェースを通して `scripts/tcp-baseline.go` を
実行し、TCP ストリーム 1 本を 5 秒間、続けて 8 クライアントからの新規接続を 5 秒間
測定します。実行のたびに新しい VPP を起動し、送信元が想定どおりであることをセッション
テーブルで確認しました。測定用のスクリプトはリポジトリにありません。ワーカー 2 個の各条件の最後の 10 回は、
遅い接続の数も出力するようにした `tcp-baseline.go` の写しを使いました。測定したプラグインは
コミット前の作業ツリーからビルドしたものです。`d19b239` からビルドしたものと SHA-256 が
一致するので、同じバイナリです。60 回の実行はすべて終了コード 0 で、変換の失敗は 0 件
でした。数値は 2 つのプラグインを比べるためのもので、製品のスループットではありません。
スループットは[性能](performance.ja.md)を参照してください。

| プラグイン | ルール | ワーカー数 | 実行回数 | ストリーム（Mbps）: 中央値（最小～最大） | 毎秒の接続数: 中央値（最小～最大） | 完了した接続数: 中央値 | 接続時間の p99（ms）: 中央値 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `322690c` | `source-nat address 192.0.2.77` | 0 | 5 | 2117.34（2034.47～2348.12） | 4200.64（4181.59～4225.51） | 21012 | 10.178 |
| `d19b239` | `source-nat address 192.0.2.77` | 0 | 5 | 2140.03（2025.35～2250.46） | 4216.79（4183.89～4224.93） | 21105 | 9.936 |
| `d19b239` | `source-nat interface` | 0 | 5 | 2211.27（2063.79～2363.47） | 4209.23（4188.85～4237.53） | 21059 | 9.771 |
| `322690c` | `source-nat address 192.0.2.77` | 2 | 15 | 3277.00（2247.35～4137.73） | 3717.50（3451.85～4185.97） | 20624 | 9.520 |
| `d19b239` | `source-nat address 192.0.2.77` | 2 | 15 | 3282.03（2493.75～4068.97） | 3639.59（3401.67～4155.69） | 20516 | 9.474 |
| `d19b239` | `source-nat interface` | 2 | 15 | 3248.81（2539.94～3922.64） | 3525.66（3356.08～4097.24） | 20505 | 9.365 |

- ワーカー 0 個では、新しいプラグインの中央値は古いプラグインとの差が 5% 以内で、
  下回っていません。
- ワーカー 2 個では、毎秒の接続数の中央値が、アドレス指定のルールで 2.1%、
  インターフェース指定のルールで 5.2% 低く、5 秒間に完了した接続数は 0.5% と 0.6%
  少なくなりました。同じ条件の実行どうしの差は、毎秒の接続数で中央値の約 20%、
  ストリームで 40～60% あり、3 つの条件の範囲は重なっています。この測定では、ばらつきを
  超える差は確認できず、それより小さい差がないとは言えません。
- ワーカー 2 個の各条件の最後の 10 回では、1 回の実行につき 1～12 本の接続が約 1 秒
  かかりました。SYN の再送 1 回分です。古いプラグインでも起きており（1 回あたりの
  中央値は 4.5 本、6.5 本、5 本）、完了した接続数よりも毎秒の接続数を大きく下げます。
- 確立済みのセッションのパケットは、インターフェースのアドレスを読みません。新しい
  セッションは 1 語を読むだけで、ロックは追加していません。
