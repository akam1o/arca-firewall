# インターフェース・VLAN・ボンド・VRF・透過型ブリッジ

[English](network.md) | 日本語

このガイドでは、データ用インターフェースを VPP に作成する方法と、その使い方を
説明します。対象はホストインターフェース、VLAN サブインターフェース、ボンド、
IPIP トンネル、VRF、透過型ブリッジドメインです。各機能の対応状況は
[機能対応表](feature-matrix.ja.md)で定義しています。

| 機能 | 区分 |
| --- | --- |
| `/etc/arca-firewall/vpp-ifaces.conf` で定義するホストインターフェース | Stable |
| 透過型ブリッジのフィルタリング（タグなし、IPv4・IPv6） | Stable |
| CLI で管理するインターフェース、VLAN サブインターフェース、IPIP トンネル | Experimental |
| ボンドインターフェース | Experimental |
| VRF（ルーティングインスタンス） | Experimental |

VLAN タグ付きのブリッジドメインは、リリース判定試験に含まれていません。

## インターフェースの作成元

VPP のインターフェースは、次の 2 か所から作成できます。

| 作成元 | 作成する主体 | 用途 |
| --- | --- | --- |
| `/etc/arca-firewall/vpp-ifaces.conf` | `arca-firewall-vpp-ifaces.service`（VPP の起動ごと） | 導入済みシステムのデータ用 NIC、MAC アドレス、受信キュー、HA 構成 |
| `set interfaces ...` | `arca-firewalld`（commit ごと、および VPP の再起動後） | CLI で管理する MTU、アドレス、VLAN ユニット、ボンド、トンネル |

どちらも AF_PACKET のホストインターフェースを作成します。デーモンは VPP に
すでに存在するインターフェースも設定するため、`vpp-ifaces.conf` で作成した
インターフェースに、CLI からユニット、アドレス、MTU を設定できます。同じ
アドレスを両方に設定しないでください。

新しく作成するホストインターフェースは AF_PACKET v2 を使い、NIC の Linux
キューイング規則（qdisc）を通して送信します（`qdisc-bypass-disable`）。AF_PACKET の
バージョンを VPP の既定値に任せるには、`/etc/arca-firewall/vpp.env` に `ARCA_VPP_AF_PACKET=default` を
記述して VPP を再起動します。この設定は、ヘルパーサービス、デーモン、HA の昇格
処理に適用されます。HA 構成では両ノードに同じ値を設定してください。commit では
既存のホストインターフェースを作り直しません。この既定値の根拠となる測定結果は
[性能](performance.ja.md)を参照してください。

## `vpp-ifaces.conf` で定義するホストインターフェース

ファイルの書式は
[通信用インターフェースの対応付け](install.ja.md#通信用インターフェースの対応付け)
で説明しています。1 行で、Linux の NIC 1 つを VPP のインターフェース 1 つに
対応付けます。

```
# <linux-if> <vpp-if> [mac <mac>] [virtual-mac <mac>] [rx-queues <n>] [vlan <id>] [bond <bond-if>] <address/prefix>...
ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
ens21 host-ens21 vlan 100 10.10.100.1/24
ens22 host-ens22 bond bond0
ens23 host-ens23 bond bond0
bond bond0 mode active 10.10.1.1/24
```

- `vlan <id>` はサブインターフェース `<vpp-if>.<id>` を作成し、その行のアドレスを
  サブインターフェースに設定します。
- `bond <bond-if>` は、そのインターフェースをボンドのメンバーにします。ボンドには
  専用の行 `bond <bond-if> [mode active|passive] [mac <mac>]
  [virtual-mac <mac>] <address/prefix>...` が必要です。
- このファイルで定義するボンドは、常に LACP ボンドです。`mode` に指定できるのは
  `active` と `passive` だけで、それ以外の値は拒否します。静的なボンドは CLI で
  設定します（[リンク集約](#リンク集約ae)を参照）。
- ボンド名の末尾の数字が VPP のボンド ID になります。2 つのボンドには、末尾の
  数字が異なる名前を付けてください。
- ヘルパーは、VPP を変更する前にファイル全体を検査します。不正な行があると、
  何も反映せずにユニットが失敗します。VPP がコマンドを拒否した場合は、それを
  報告して残りの行を反映し、最後に失敗します。
- `ARCA_HA_ENABLED=1` のノードでは、ヘルパーはインターフェースを down の状態で
  作成し、アドレスを設定しません。ノードがアクティブになると HA マネージャーが
  up にしてアドレスを設定し、降格すると down にします。
  [高可用性](ha.ja.md)を参照してください。

## CLI で管理するインターフェース

### ユニット・アドレス・VLAN

```
set interfaces ge-0/0/0 host-interface eth1
set interfaces ge-0/0/0 mtu 9000
set interfaces ge-0/0/0 description uplink to core
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24
set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64
set interfaces ge-0/0/0 unit 0 zone trust
set interfaces ge-0/0/0 unit 7 vlan-id 20
set interfaces ge-0/0/0 unit 7 family inet address 198.51.100.1/24
set interfaces ge-0/0/0 unit 7 zone untrust
```

| 設定 | 範囲 | 意味 |
| --- | --- | --- |
| `host-interface <linux-if>` | | この VPP インターフェースに対応する Linux インターフェース |
| `mtu <bytes>` | 68〜65535 | インターフェースとそのユニットの VPP パケット MTU |
| `description <text>` | 1 行 | 設定に保存し、設定表示にだけ出力します |
| `unit <n>` | 0〜65535 | 論理ユニット。ユニット 0 はインターフェース自身、ユニット `<n>` は VPP のサブインターフェース `<interface>.<n>` です |
| `unit <n> vlan-id <id>` | 1〜4094 | ユニットの 802.1Q タグ。ユニット 0 には指定できません |
| `unit <n> family inet address <cidr>` | | ユニットの IPv4 アドレス |
| `unit <n> family inet6 address <cidr>` | | ユニットの IPv6 アドレス |
| `unit <n> zone <zone>` | | ユニットのセキュリティゾーン |
| `unit <n> vrf <name>` | | ユニットの VRF |

- `host-interface` を省略すると、`host-<x>` という名前は Linux インターフェース
  `<x>` に対応し、`/` を含まないそれ以外の名前は同名の Linux インターフェースに
  対応します。`/` を含む名前には `host-interface` を指定するか、VPP に
  インターフェースをあらかじめ作成しておく必要があります。
- 名前の先頭がインターフェースの種類を決めます。`ae` と `bond` はボンド、`st` は
  トンネル、それ以外の名前はホストインターフェースです。
- 0 より大きいユニットには `vlan-id` を指定してください。VLAN ID がユニット番号と
  異なる場合、デーモンは `create sub-interfaces <parent> <unit> dot1q
  <vlan-id> exact-match` を実行します。`vlan-id` がなくてもユニットは受け付け
  られ、VPP はユニット番号を VLAN ID として使います。
- ゾーンは `set security zones security-zone <zone> interfaces <interface>` でも
  割り当てられます。このとき、ユニット `<n>` のインターフェースは
  `<interface>.<n>`、ユニット 0 は `<interface>` です。
- `commit check` は、ファミリと一致しないアドレス、不正な CIDR、ユニット 0 への
  `vlan-id`、未定義のゾーンや VRF の参照を拒否します。同じルーティングテーブルの
  中で 2 つのインターフェースのアドレスが重なる設定も拒否します。

`delete interfaces <interface>` は、インターフェース全体を設定から削除します。
`delete` は個々の設定にも使えます。たとえば `delete interfaces ge-0/0/0 mtu`、
`delete interfaces ge-0/0/0 unit 7`、`delete interfaces ge-0/0/0 unit 0 family
inet address 192.0.2.1/24` です。

### リンク集約（`ae`）

```
set interfaces ens19 ether-options 802.3ad ae0
set interfaces ens20 ether-options 802.3ad ae0
set interfaces ae0 aggregated-ether-options lacp active
set interfaces ae0 mtu 9216
set interfaces ae0 unit 7 vlan-id 20
set interfaces ae0 unit 7 family inet address 198.51.100.10/24
set interfaces ae0 unit 7 zone trust
```

- `ether-options 802.3ad <ae>` は、インターフェースをボンドのメンバーにします。
  メンバーはユニットを持てず、2 つのボンドに所属できません。
- `aggregated-ether-options lacp <mode>` でボンドのモードを選びます。既定値は
  `active` です。

| モード | VPP のボンド | 動作 |
| --- | --- | --- |
| `active` | `create bond mode lacp` | メンバーが LACP ネゴシエーションを開始します |
| `passive` | `create bond mode lacp`。メンバーを `passive` 付きで追加 | メンバーは LACPDU に応答しますが、自分からはネゴシエーションを開始しません |
| `on` | `create bond mode xor` | 静的なボンドです。LACPDU を送信しないため、対向側も LACP なしで設定する必要があります |

- VPP は、ボンドの作成時にモードを固定します。`on` と LACP モードの間で変更
  すると、ボンドを削除して作り直します。`active` と `passive` の間で変更すると、
  メンバーを切り離して接続し直します。どちらもボンドの通信が途切れます。
- ボンド名の末尾の数字が VPP のボンド ID になります。ボンドごとに異なる数字を
  付けてください。

### トンネル（`st`）

```
set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2
set interfaces st0 mtu 1400
set interfaces st0 unit 0 family inet address 10.20.0.1/30
set interfaces st0 unit 0 zone untrust
```

- トンネルインターフェースの名前は `st<n>` です。`source` と `destination` は
  同じファミリの IP アドレスで、互いに異なる必要があります。
- プロトコルは IPIP だけです（`protocol ipip`、既定値）。デーモンは
  `create ipip tunnel src <source> dst <destination>` を実行し、作成した
  インターフェースを設定名に改名します。
- IPIP トンネルは暗号化しません。VPN を `st` インターフェースに結び付ける方法は
  [IPsec](ipsec.ja.md) を参照してください。

### 短縮形

次の従来形式も引き続き使え、同じインターフェースを生成します。

| 短縮形 | 意味 |
| --- | --- |
| `set interfaces <parent> vlan <id> [unit <name>] [zone <zone>]` | VLAN サブインターフェース。既定の名前は `<parent>.<id>` です |
| `set interfaces <bond> lacp mode <active\|passive\|on> members <iface>... [zone <zone>] [vrf <name>]` | ボンドとそのメンバー |
| `set interfaces <iface> zone <zone>` | インターフェースのゾーン |
| `set interfaces <iface> vrf <name>` | インターフェースの VRF |

- 短縮形で定義した VLAN とボンドは、ゾーンに割り当てる必要があります。ボンドには
  メンバーが 1 つ以上必要です。同じ親に同じ VLAN ID を 2 回使うことはできません。
- `show configuration | display set` は、VLAN とボンドを入力したときの形式で
  表示します。
- VLAN サブインターフェースの名前は既定値のままにするか、`unit <parent>.<n>` と
  してください。VPP はサブインターフェースを `<parent>.<n>` と名付け、デーモンは
  改名しません。それ以外の名前を付けると、デーモンによる設定が失敗します。
- `delete interfaces <parent> vlan <id>` は、VLAN とそのゾーン・VRF の割り当てを
  削除します。`delete interfaces <bond> members <iface>` はメンバーを削除します。

### デーモンによる VPP への反映

commit のたびに、また起動時に、デーモンはポリシーをプラグインに読み込む前に
インターフェースを次の順で反映します。

1. 各 VRF と各 WAN 回線の IPv4 と IPv6 のルーティングテーブルを作成します
   （`ip table add <id>`、`ip6 table add <id>`）。
2. 不足しているホストインターフェース（`create host-interface v2 name
   <linux-if> qdisc-bypass-disable`）、ボンド（`create bond mode lacp|xor id <id>`）、トンネルを作成し、
   それぞれを設定名に改名します。
3. ボンドのメンバーを追加し、MTU を設定し、インターフェースを VRF のテーブルに
   割り当て、アドレスを追加して、各インターフェースを up にします。
4. 不足しているサブインターフェースを作成し、それぞれを VRF のテーブルに
   割り当て、MTU、アドレス、状態を設定します。
5. 各ブリッジドメインのメンバーを `set interface l2 bridge <iface> <domain-id>` で
   ドメインに参加させ、削除されたメンバーを `set interface l3 <iface>` で
   ルーティングモードに戻します。
6. VRF に属する WireGuard と IPsec のインターフェースを、作成した後でテーブルに
   割り当てます。
7. 設定で使わなくなったルーティングテーブルを削除します。
8. プラグインの設定を読み込みます。これにより、各インターフェースがゾーンと
   VRF ID に結び付きます。

VPP がコマンドを拒否すると commit は失敗し、デーモンは直前の設定を反映し直します。

デーモンは 5 秒ごとに、管理対象のインターフェース、ルーティングテーブル、
プラグインの設定が VPP に残っているかを確認します。VPP の再起動後のように
不足があれば、上記の手順をやり直し、全経路を登録し直します。

ルーティングテーブルとインターフェースの VRF を除き、デーモンは VPP に追加する
だけです。設定を削除したときに VPP に残るものは[制限事項](#制限事項)を参照して
ください。

## VRF

VRF は、テーブル ID を持つルーティングインスタンスです。デーモンは、その ID の
IPv4 と IPv6 のルーティングテーブルを VPP に作成し、VRF のインターフェースを
そのテーブルに割り当てます。VRF のインターフェースに届いたパケットは、その
テーブルの経路だけで転送されます。VRF に属するインターフェースは、その ID を
プラグインのセッションテーブルにも持ち込みます。

```
set routing-instances blue instance-type vrf
set routing-instances blue table 10
set routing-instances blue interface host-eth1.100
set routing-instances red instance-type vrf
set routing-instances red table 20
set routing-instances red interface host-eth2.100
```

短縮形の `set vrf <name> table <id>` と `set interfaces <iface> vrf <name>` でも
同じ VRF を定義できます。インスタンスの静的経路、テーブル間の経路、
`routing-instances` のそのほかの設定は
[ルーティング](routing.ja.md#ルーティングインスタンス)で説明しています。

- テーブル ID は 1〜65535 で、重複できません。`table` を省略すると、
  ルーティングインスタンスには空いている最小の ID が割り当てられます。
- VRF に属するインターフェースは、ゾーンに割り当てる必要があります。
- インターフェースが使用している VRF は、`delete vrf <name>` で削除できません。
- 2 つの VRF で、同じアドレスとプレフィックスを使えます。同じテーブルの中で
  2 つのインターフェースのアドレスが重なる設定は、`commit check` が拒否します。
- プラグインは、受信インターフェースの VRF ID をセッションキーに含め、両方向の
  VRF ID をセッションに保存します。2 つの VRF に同じ 5 タプルがあると、2 つの
  セッションができます。送信元 NAT のポートは、送信元の VRF ごとに割り当てます。
- HA のセッション同期は VRF ID を引き継ぎます。

インターフェースを VRF のテーブルに割り当てる手順:

- デーモンは、アドレスを追加する前に `set interface ip table <iface> <id>` と
  `set interface ip6 table <iface> <id>` を実行します。VPP は、アドレスを追加
  した時点でインターフェースが属しているテーブルに、そのアドレスの直接接続の
  経路を入れます。
- VPP は、アドレスを持つインターフェースのテーブル変更を拒否します。この場合、
  デーモンはそのアドレスファミリのアドレスを削除し、インターフェースを移し、
  同じアドレスを設定し直します。最初のコマンドから最後のコマンドまでの間、
  インターフェースにはこれらのアドレスがありません。
- インターフェースが VRF から外れてメインテーブルへ戻る場合、VRF のテーブル ID
  が変わる場合、`vpp-ifaces.conf` がアドレス付きで作成したインターフェースを
  VRF に入れる場合も、同じ手順で移します。
- VPP が移動を拒否した場合、デーモンは元のテーブルでアドレスを設定し直し、
  commit は失敗します。
- VRF または WAN 回線を設定から削除すると、デーモンはそのテーブルに登録した
  経路を削除し、テーブルを削除します。
- VRF に属したまま設定から削除したユニットは、その VRF のテーブルに入ったまま
  VPP に残ります。
- 設定と直前の設定のどちらにも VRF に属するインターフェースがない間、デーモンは
  これらのコマンドを送りません。

## 透過型ブリッジファイアウォール

ブリッジドメインは、メンバーインターフェースの間でフレームをレイヤー 2 で転送
します。プラグインは、メンバーからメンバーへ渡る IPv4 と IPv6 のパケットにゾーン
ポリシーを適用します。ホストのアドレス、サブネット、ゲートウェイは変わりません。

```
set security zones security-zone trust
set security zones security-zone untrust
set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443
set security policies from-zone trust to-zone untrust policy allow-web then permit

set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 zone untrust
set bridge-domain trunk domain-id 100 interface host-eth1 host-eth2
```

| 設定 | 範囲 | 意味 |
| --- | --- | --- |
| `set bridge-domain <name> domain-id <id>` | 1〜16777215 | VPP のブリッジドメイン ID。重複できません |
| `set bridge-domain <name> interface <iface>...` | | メンバーインターフェース |
| `delete bridge-domain <name> interface <iface>` | | メンバーを 1 つ削除します |
| `delete bridge-domain <name>` | | ドメインを削除します |

- メンバーはゾーンに割り当てる必要があり、所属できるブリッジドメインは 1 つだけ
  です。
- メンバーは VPP でレイヤー 2 モードになります。ルーティングしないため、メンバーに
  設定したアドレスを前提にしないでください。
- パケットを受信したメンバーのゾーンが `from-zone`、送信するメンバーのゾーンが
  `to-zone` です。プラグインは、ルーティングする通信と同じ先頭一致のポリシー、
  スクリーン、ゾーン制限、ブロックリスト、インライン検査、セッションテーブルを
  使います。
- ゾーンのないメンバーの間のパケットと、一致するポリシーがないパケットは破棄
  します。
- ARP などの IP 以外のフレームは、ポリシーを確認せずに通過します。
- ICMPv6 の近隣探索（タイプ 133〜136）と ICMPv6 のエラー（タイプ 1〜4）は、
  ポリシーを確認せずに通過します。それ以外の IPv6 の通信と、ICMP を含むすべての
  IPv4 の通信は、ポリシーに従います。
- ブリッジする通信は NAT で変換せず、QoS で分類しません。ブリッジしたパケットでは、
  QoS のクラスカウンタは 0 のままです。
- ブリッジしたセッションのバイトカウンタは、Ethernet ヘッダーを含みます。

### VLAN 分離

VLAN ごとに専用のサブインターフェースと専用のブリッジドメインを用意します。
親インターフェースはブリッジドメインに参加させません。

```
set interfaces host-eth1 unit 100 vlan-id 100 zone trust
set interfaces host-eth2 unit 100 vlan-id 100 zone untrust
set interfaces host-eth1 unit 200 vlan-id 200 zone trust
set interfaces host-eth2 unit 200 vlan-id 200 zone untrust
set bridge-domain vlan100 domain-id 100 interface host-eth1.100 host-eth2.100
set bridge-domain vlan200 domain-id 200 interface host-eth1.200 host-eth2.200
```

プラグインはフレームの 802.1Q タグを読み飛ばして IP ヘッダーを見つけます。
デーモンはタグの書き換えを設定しないため、フレームは受信したときのタグのまま
送信されます。

## 表示コマンド

| コマンド | 表示内容 |
| --- | --- |
| `show interfaces`、`show interfaces terse` | 設定済みのすべてのインターフェースとユニット |
| `show interfaces <name>` | 1 つのインターフェースまたはユニット |
| `show configuration \| display set` | `set` コマンド形式の設定 |
| `show security zones` | ゾーンとそのインターフェース |

```
arca-fw> show interfaces terse
Interface            Admin Link  MTU    Zone       Address            Description
ge-0/0/0             up    up    9000   trust      192.0.2.1/24,2001:db8:1::1/64 
ge-0/0/0.7           up    up    9000   untrust    198.51.100.1/24    vlan 20
```

- この表は設定から作成します。`Admin` と `Link` は常に `up` と表示され、VPP から
  読み取った値ではありません。VPP 上の状態は `vppctl show interface` と
  `vppctl show interface address` で確認してください。
- `Description` 列には、VLAN ID、ボンドのメンバー、トンネルの端点を表示します。
  設定した `description` は表示しません。
- VPP 上のボンドとブリッジの状態は、`vppctl show bond` と
  `vppctl show bridge-domain <id> detail` で確認できます。

## 制限事項

- デーモンは VPP に追加するだけです。インターフェース、ユニット、アドレス、VLAN、
  ボンドのメンバー、トンネル、`mtu` の設定を削除すると設定は変わりますが、
  VPP 上のオブジェクトは VPP を再起動するまで残ります。既存のトンネルの `source`
  や `destination` の変更も、それまで反映されません。その場で反映されるのは、
  ボンドのモード変更、ブリッジドメインのメンバー構成、インターフェースの VRF、
  VRF と WAN 回線のルーティングテーブルだけです。こうして VPP に残ったアドレスは、
  [`source-nat interface`](nat.ja.md#インターフェースのアドレスへの送信元-nat)
  でも、そのインターフェースのアドレスとして扱われます。
- デーモンは、管理対象のすべてのインターフェースを commit のたびに up にします。
  名前が `host-`、`ae`、`st` で始まり、ゾーンに割り当てたインターフェースも対象
  です。HA の役割は確認しません。HA 構成では、設定が同期されたときにスタンバイ
  ノードでも同じ処理が行われます。HA マネージャーがインターフェースを down に
  するのは、起動時とノードの降格時だけです。スタンバイでの転送は、引き続き
  プラグインのリースが止めます。
- ホストインターフェースは AF_PACKET インターフェースです。デーモンとヘルパーは、
  DPDK などの VPP ドライバーを設定しません。
- VLAN ユニットが持つ 802.1Q タグは 1 つです。802.1ad と多段タグは設定できません。
- 0 より大きいユニットに `vlan-id` がないと、ユニット番号が VLAN ID になります。
  `commit check` は、この暗黙の ID をほかのユニットの `vlan-id` と比較しません。
- トンネルは IPIP だけです。
- VRF で使える経路は静的経路だけです。FRR は VRF ごとには動作しません。
  [ルーティングインスタンスの制限](routing.ja.md#ルーティングインスタンスの制限)を
  参照してください。
- VRF に属するトンネル、WireGuard、IPsec のインターフェースは、実 VPP で実行して
  いません。
- `to-zone local` のポリシーは、プラグインではなく Linux の nftables が適用し、
  VRF ID を使いません。
- ブリッジする通信には NAT も QoS も適用されません。
- ボンドのリンク切り替えは VPP が行います。デーモンはモードとメンバーを設定する
  だけで、メンバーのリンクを監視しません。

### Junos SRX との違い

- `unit` の下の `zone` と `vrf` は独自の拡張です。Junos では、インターフェースを
  `security zones` の下でゾーンに、`routing-instances` の下でインスタンスに
  割り当てます。ここではどちらの形式も使えます。
- ユニット 0 は `<interface>.0` ではなく `<interface>` で指定します。
- `vlan-id` を持つユニットに、インターフェースの `vlan-tagging` 設定は不要です。
- `aggregated-ether-options lacp on` は静的なボンドを作成します。Junos に `on`
  モードはなく、`lacp` がないときに静的なボンドになります。
- `tunnel source ... destination ...` を設定した `st` インターフェースは IPIP
  トンネルです。Junos の `st0` は常にセキュアトンネルです。
- `bridge-domain` は最上位の設定で、`domain-id` と `interface` を持ちます。Junos の
  透過モードは、`vlan-id` を持つ `bridge-domains` と、インターフェースの `family
  bridge` を使います。
- `show interfaces terse` は設定上の MTU、ゾーン、アドレスを表示し、リンク状態は
  報告しません。

## 検証結果

検証区分は[機能対応表](feature-matrix.ja.md)で定義しています。以下の判定試験の
項目を最後に実行したのは、リリース 1.0.0 の判定試験（コミット `d8abdc3`）です。
パッケージは公開したものです（[証拠の現状](feature-matrix.ja.md#証拠の現状)）。VLAN のラボ試験は再実行して
いません。

| 確認内容 | 区分 | 対象 |
| --- | --- | --- |
| `TestIntegratedInterfaceConfigAndRoundTrip`、`TestIntegratedInterfaceValidationAndDelete`、`TestVLANLACPBondAndVRFConfig`、`TestBridgeDomainConfigRenderRoundTripAndJSON`、`TestBridgeDomainDeleteMemberAndValidation`（`internal/config`） | L1 | インターフェース、VLAN、ボンド、VRF、ブリッジドメインの構文解析、検証、`delete`、設定表示 |
| `TestInterfaceAddressesOverlapOnlyAcrossRoutingTables`（`internal/config`） | L1 | アドレスの重複を、同じルーティングテーブルでは拒否し、異なるテーブルでは受け付けること |
| `TestShowInterfacesTerse`（`internal/daemon`） | L1 | `show interfaces` の出力 |
| `TestHostInterfacePacketVersion`、`TestReconcileInterfacesCommands`、`TestReconcileLegacyVLANSubinterface`、`TestRecoverInterfacesRestoresAfterVPPRestart`、`TestBondMode...` の各試験、`TestRenderVPPConfigVLANBondVRF`、`TestTransparentBridgeVPPProvisioningAndRender`、`TestTransparentBridgeVLANIsolationAndDetach`、`TestTransparentBridgeConfigWrittenByRecover`（`internal/dataplane`） | L2 | デーモンが生成する VPP コマンド。VPP ではなく、コマンドを記録する実行系で確認します |
| `TestVRFInterfacesAreBoundBeforeTheirAddresses`、`TestVRFNotConfiguredAsksVPPNothing`、`TestVRFInterfaceMovesBetweenTables`、`TestVRFBindsInterfaceVPPStartedWithAnAddress`、`TestVRFDeletedUnitStaysInItsTable`、`TestVRFBindFailureRestoresAddresses`、`TestVRFLateInterfacesAreBound`、`TestVRFTablesAreRestoredAfterVPPRestart`、`TestInterfaceAddressesAreKeptOnTheNextCommit`、`TestAddressAlreadySet`、`TestParseInterfaceAddresses`（`internal/dataplane`） | L2 | VRF のテーブルの作成と削除、テーブルへの割り当てとアドレス追加の順序、テーブル間の移動、移動が拒否された場合の復元、後から作成されるインターフェース、VPP の再起動、VPP に既にあるアドレス。コマンドを記録する実行系で確認します |
| `TestParseIfacesConfVLANAndBond`、`TestPromoteCreatesBondsAsTheBootScriptDoes`（`internal/ha`） | L2 | `vpp-ifaces.conf` の構文解析と、HA 昇格時のコマンド |
| `scripts/test-vpp-ifaces.sh` | L2 | 代役の `vppctl` を使ったヘルパーサービス |
| リリース判定試験 `bridged` | L4 | タグなしのブリッジドメインを通る UDP の疎通確認と TCP。IPv4・IPv6、Debian 12・13。最後の実施は `d8abdc3` です |
| リリース判定試験 `freeze` | L4 | 導入済みのヘルパーサービス。VPP 再起動後の復旧を含みます。最後の実施は `d8abdc3` です |
| `VPP_TEST_VLAN=1` を指定した `scripts/vpp-api-traffic.sh`（`TestVPPVLANLive`） | L4 | 2 つのブリッジドメインに分けた 2 つの VLAN。リリース判定試験には含まれません。記録が残る最後の実施は v0.49.2 です |
| [ルーティングインスタンスのラボでの実行結果](routing.ja.md#ルーティングインスタンスとポリシーベースルーティングのラボでの実行結果) | L3、L4 | CLI から作成したルーティング用の VLAN ユニットで、同じプレフィックスを使う 2 つの VRF。分離、テーブル ID の変更、VRF の削除とロールバック、VPP の再起動を、IPv4 と IPv6 の UDP と TCP で確認しました。リリース判定試験には含まれません。実施は `6044592`、Debian 13、ワーカースレッドのない VPP です |

v0.49.2 の VLAN ラボ試験では、Debian 12 と 13 で、VLAN 100 と 200 に別々の
ゾーンペアと重複しないサブネットを使いました。IPv4 と IPv6 の UDP と TCP に
ついて、許可した最初のパケットが届くこと、拒否したパケットが届かないこと、
双方向のデータ、FIN と RST を確認しました。重複するアドレス、802.1ad、多段タグは
試験していません。

L2 より上の区分で検証していないものは、CLI から作成するホストインターフェース、
トンネル、ボンドの実 VPP での動作、LACP のネゴシエーションとメンバーの切り替え、
`vpp-ifaces.conf` がアドレス付きで作成したインターフェースの VRF です。CLI から
作成するルーティング用の VLAN ユニットと VRF を実 VPP で実行したのは、
ルーティングインスタンスのラボ実行だけです。そこに挙げた `NOT_RUN` の項目が
残っています。
