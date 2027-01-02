# ルーティング: 静的経路・FRR（BGP・OSPF・BFD）・ルーティングインスタンス・マルチ WAN・ポリシーベースルーティング

[English](routing.md) | 日本語

このガイドでは、経路が VPP の FIB に入るまでの仕組みを説明します。対象は、設定で
定義する静的経路、FRR（Free Range Routing）が BGP と OSPF で学習した経路、
マルチ WAN 回線のデフォルト経路、ファイアウォールプラグインのポリシーベース
ルーティングです。各機能の対応状況は[機能対応表](feature-matrix.ja.md)で
定義しています。

| 機能 | 区分 |
| --- | --- |
| 静的経路と ECMP | Experimental |
| FRR による BGP、OSPF、BFD | Experimental |
| ルーティングインスタンス（VRF） | Experimental（未完成）。インスタンスは経路を分離しません |
| マルチ WAN とポリシーベースルーティング | Experimental（未完成）。回線ごとのルーティングテーブルは作成されません |

これらの機能は、いずれもリリース判定試験に含まれていません。

## 静的経路

```
set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2
set routing-options static route 203.0.113.0/24 next-hop 192.0.2.3
set routing-options static route 2001:db8:100::/64 next-hop 2001:db8:1::2
```

構文: `set routing-options static route <prefix> next-hop <ip>
[distance <1-255>] [bfd]`

- 別の `next-hop` を指定して同じ文を繰り返すと、等コストのパスを追加できます。
- ネクストホップには、プレフィックスと同じアドレスファミリを指定します。
- `delete routing-options static route <prefix>` で経路を削除します。
  `next-hop <ip>` を付けると、そのパスだけを削除します。
- 静的経路は、FRR の有効・無効にかかわらず、デーモンが VPP に直接登録します。
  パスごとに `ip route add <prefix> via <next-hop> <interface>` を実行します。
- デーモンは、`set interfaces <name> unit <n> family inet|inet6 address` で
  設定したアドレスの中から、ネクストホップのインターフェースを探します。
  `/etc/arca-firewall/vpp-ifaces.conf` だけに書いたアドレスは対象になりません。
- ネクストホップがこれらのサブネットに含まれない場合、そのパスは
  インターフェースを指定せずに `ip route add <prefix> via <next-hop>` として
  VPP へ送られ、VPP が自身の FIB でネクストホップを解決します。`show route`
  では、インターフェースとゾーンが `-` と表示されます。VPP は到達できない
  ネクストホップも受け付け、その経路のパケットを破棄します。
- `distance` は FRR の設定に書き込まれ、`METRIC` 列に表示されます。VPP の経路は
  変わりません。同じプレフィックスの経路を FRR が学習すると、`distance` の値に
  かかわらず、学習した経路が静的経路に置き換わります。
- `bfd` は FRR の設定に書き込まれるだけです。BFD セッションが切れても、デーモンは
  VPP の静的経路を残します。

## FRR による動的ルーティング

FRR は別パッケージで、arca-firewall と一緒にはインストールされません。デーモンは
FRR の設定を書き込み、commit 時に FRR をリロードし、FRR が選択した経路を読み取って
VPP に登録します。FRR のデーモンの起動や監視は行いません。

```
set routing frr enabled true

set routing-options autonomous-system 65001
set routing-options router-id 192.0.2.1

set protocols bgp group EBGP type external
set protocols bgp group EBGP import IMPORT
set protocols bgp group EBGP export EXPORT
set protocols bgp group EBGP neighbor 192.0.2.2 peer-as 65002 description uplink local-address 192.0.2.1 bfd
set protocols bgp network 203.0.113.0/24 route-map EXPORT

set protocols ospf area 0.0.0.0 interface eth1 passive metric 10 priority 5 bfd
set protocols bfd profile arca receive-interval 200 transmit-interval 250 detect-multiplier 4

set policy-options prefix-list PL 203.0.113.0/24
set policy-options prefix-list PL 198.51.100.0/24
set policy-options policy-statement IMPORT term 10 from prefix-list PL
set policy-options policy-statement IMPORT term 10 then accept
set policy-options policy-statement IMPORT term 20 from protocol bgp
set policy-options policy-statement IMPORT term 20 then local-preference 200
set policy-options policy-statement EXPORT term 10 from prefix-list PL
set policy-options policy-statement EXPORT term 10 then accept
```

| 文 | 意味 |
| --- | --- |
| `set routing frr enabled <true\|false>` | FRR の設定を書き込み、FRR をリロードし、FRR から経路を読み取ります。既定値は `false` です |
| `set routing-options autonomous-system <asn>` | ローカル AS 番号（1～4294967295） |
| `set routing-options router-id <ipv4>` | BGP と OSPF のルーター ID。`set protocols bgp router-id` と `set protocols ospf router-id` は、一方のプロトコルだけに設定します |
| `set protocols bgp group <name> type <internal\|external>` | 保存と表示だけです。FRR はセッションの種別を AS 番号から判断します |
| `set protocols bgp group <name> import <policy>` | グループのネイバーから受信する経路に適用するポリシーステートメント |
| `set protocols bgp group <name> export <policy>` | グループのネイバーへ送信する経路に適用するポリシーステートメント |
| `set protocols bgp group <name> neighbor <ip> peer-as <asn> [description <text>] [local-address <ip>] [bfd]` | BGP ネイバー。`local-address` は FRR の `update-source` になります |
| `set protocols bgp network <prefix> [route-map <name>]` | BGP で広告するプレフィックス。`set protocols bgp group <name> network` も同じ文で、ネットワークはグループに属しません |
| `set protocols ospf area <area> interface <iface> [passive] [metric <0-65535>] [priority <0-255>] [bfd]` | OSPFv2 のインターフェース。ゾーンに割り当てたインターフェースが必要です。`cost` は `metric` の別名です |
| `set protocols bfd profile <name> [receive-interval <ms>] [transmit-interval <ms>] [detect-multiplier <n>]` | BFD のタイマー（10～60000 ms）と検出乗数（2～255）。既定値は 300、300、3 です |
| `set policy-options prefix-list <name> <prefix>...` | プレフィックスリスト。IPv4 と IPv6 のプレフィックスを混在できます |
| `set policy-options policy-statement <name> term <term> from <condition> <value>` | 一致条件: `prefix-list`、`protocol`、`neighbor`、`validation-state <valid\|invalid\|unknown>`、`as-path` |
| `set policy-options policy-statement <name> term <term> then <action>` | 動作: `accept`、`reject`、`local-preference <n>`、`community <value>` |

- グループのポリシーは、グループ内の全ネイバーの受信側または送信側のルートマップを
  置き換えます。グループが参照するポリシーステートメントは、定義済みでなければ
  なりません。
- BFD のタイマーは 1 組だけです。プロファイル名は受け付けますが保存されず、FRR
  には常にプロファイル `arca` が渡されます。プロファイルを設定していない状態で
  ネイバーまたは OSPF インターフェースに `bfd` を指定すると、既定のタイマーで
  BFD が有効になります。
- `set protocols ospf3` は `set protocols ospf` の別の書き方として受け付けます。
  どちらも OSPFv2 を設定します。デーモンは OSPFv3 と IS-IS の設定を生成しません。
- `from as-path <name>` は `match as-path <name>` として書き込まれます。その名前が
  指す AS パスアクセスリストを、デーモンは生成しません。
- BGP ネイバーの MD5 パスワードは[短縮形](#短縮形)でだけ設定できます。
  `show configuration` には表示されません。
- 同じ文を、最上位からも `edit` の後からも入力できます。補完、`?`、
  `show | display set` は同じ階層を使います。

### FRR の設定ファイル

commit、ロールバック、復元のたびに、デーモンは有効な設定から FRR の設定全体を
生成します。

```
frr defaults traditional
hostname fw1
log syslog informational
service integrated-vtysh-config
!
bfd
 profile arca
  transmit-interval 300
  receive-interval 300
  detect-multiplier 3
 !
!
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor 203.0.113.2 remote-as 65002
 neighbor 203.0.113.2 update-source eth2
 neighbor 203.0.113.2 bfd profile arca
!
router ospf
 ospf router-id 192.0.2.1
!
interface eth2
 ip ospf area 0.0.0.0
 ip ospf cost 10
 ip ospf bfd
!
```

- 生成したファイルは `config-file` の内容をすべて置き換えます。FRR に手作業で
  追加した設定は、次のリロードで失われます。
- 内容がディスク上のファイルと異なる場合、デーモンは同じディレクトリの一時
  ファイルを経由してファイルを書き込み（モード 0600）、
  `<reload-command> --reload <config-file>` を実行します。内容が同じ場合は、
  ファイルを書き込まず、FRR もリロードしません。
- 書き込みまたはリロードに失敗すると commit は失敗し、デーモンは直前の設定を
  復元します。直前の FRR ファイルも復元されます。
- 静的経路は `ip route` と `ipv6 route` の行として、プレフィックスリストは
  `ip prefix-list` と `ipv6 prefix-list` として、ポリシーステートメントは
  ルートマップとして書き込まれます。項が `deny` になるのは `then reject` の場合
  だけです。`validation-state unknown` は `match rpki notfound` になります。
- BGP のネイバーとネットワークは、`address-family` ブロックを使わず、
  `router bgp` の直下に書き込まれます。再配布の設定は生成されません。
- ルーティングインスタンスは、`vrf <name>` と `exit-vrf` としてだけ書き込まれ
  ます。
- インターフェース名はそのまま書き込まれます。FRR 側でも、ファイアウォールの設定で
  使う名前でインターフェースが見えている必要があります。
- `set routing frr enabled false` を commit すると、先頭の 4 行だけのファイルを
  書き込み、FRR を 1 回リロードします。FRR から学習した経路は VPP から削除
  されます。静的経路は残ります。

デーモンは、ファイルの書き込みとリロードコマンドの実行を root で行います。
そのため、FRR を有効にする commit では、次の両方のパスを検査します。

- `config-file` は、空白、`.`、`..`、連続するスラッシュを含まない絶対パスで、
  `/etc/frr` の直下のファイルを指す必要があります。そのパスに既存のエントリが
  ある場合は、通常ファイルでなければなりません。シンボリックリンクとディレクトリは
  拒否されます。
- `reload-command` は、実在する通常の実行ファイルへの絶対パスで、root が所有し、
  グループとその他のユーザーが書き込めないファイルである必要があります。そこへ至る
  すべてのディレクトリも、root が所有し、グループとその他のユーザーが書き込めない
  必要があります（スティッキービット付きのディレクトリを除きます）。シンボリック
  リンクは拒否されます。リンク先のファイルを設定してください。
- `vtysh -c 'show daemons'` が応答し、`zebra` が含まれている必要があります。
  静的経路を設定している場合は `staticd`、BGP を設定している場合は `bgpd`、OSPF を
  設定している場合は `ospfd`、BFD を使う場合は `bfdd` も必要です。

結果は `show system capabilities` の `FRR` 行に表示されます。この行が利用不可の
間、FRR を有効にする commit は拒否されます。別の `config-file` を指す保存済みの
設定は、引き続き読み込めます。デーモンは起動時にその問題をログへ記録し、パスを
修正するまで次の commit を拒否します。

デーモンがファイルと稼働中の FRR の設定を有効な設定と比較する方法は、
[設定のずれ](configuration-drift.ja.md)で説明しています。

## ルーティングインスタンス

```
set routing-instances BLUE instance-type vrf
set routing-instances BLUE route-distinguisher 65001:100
set routing-instances BLUE vrf-target target:65001:100
set routing-instances BLUE vrf-import IMPORT
set routing-instances BLUE vrf-export EXPORT
set routing-instances BLUE interface eth2
```

| 文 | 意味 |
| --- | --- |
| `instance-type vrf` | 指定できるインスタンス種別は `vrf` だけです |
| `table <id>` | テーブル ID（1～65535）。省略すると、空いている最小の ID を使います |
| `interface <iface>` | インターフェースをインスタンスに所属させます |
| `route-distinguisher <rd>` | 保存と表示だけです |
| `vrf-target [import\|export] <target>` | 保存と表示だけです |
| `vrf-import <policy>`、`vrf-export <policy>` | 保存と表示だけです。ポリシーステートメントは定義済みでなければなりません |

テーブル ID がファイアウォールプラグインで果たす役割と、短縮形の `set vrf`、
`set interfaces <iface> vrf` は、[インターフェース](network.ja.md#vrf)で
説明しています。

### ルーティングインスタンスの制限

ルーティングインスタンスは受け付けられ、保存、表示されますが、データプレーンに
独自のルーティングテーブルを持ちません。

- デーモンは VPP の FIB テーブルを作成せず（`ip table add <id>`、
  `ip6 table add <id>`）、インスタンスのインターフェースをそのテーブルに
  割り当てません（`set interface ip table <iface> <id>`）。すべての
  インターフェースは既定の FIB に残ります。VRF のインターフェースに届いた通信は
  メインテーブルで転送され、重複するプレフィックスは分離されません。
- VRF のインターフェースに解決された経路は、`ip route add <prefix> table <id>
  via ...` として VPP へ送られます。テーブルが存在しない間、VPP はこの経路を
  拒否します（`ip route: Nonexistent table id <id>`）。
  [ルート同期エラー](#ルート同期エラー)を参照してください。
- `route-distinguisher`、`vrf-target`、`vrf-import`、`vrf-export` は FRR の設定に
  書き込まれません。学習した経路は、FRR の既定の VRF からだけ読み取ります。
- テーブル ID はファイアウォールプラグインに渡されます。プラグインは、セッションと
  送信元 NAT のポート割り当てを VRF ごとに分けて管理します。

## マルチ WAN とポリシーベースルーティング

WAN 回線は、ゲートウェイと任意のヘルスプローブを持つ上位回線です。デーモンは、
正常な回線のうち最も優先度の高いものを経由するデフォルト経路を維持します。
ポリシーベースルートは、一致した新しいフローを特定の回線のルーティングテーブルへ
送ります。

```
set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.1 probe 192.0.2.254 interval 2 timeout 1 failure-threshold 3 success-threshold 2 priority 10 table 1001
set routing-options wan-link wan2 interface host-eth3 gateway 203.0.113.1 probe 198.51.100.254 interval 2 timeout 1 failure-threshold 3 success-threshold 2 priority 20 table 1002
set routing-options policy-based-route web from-zone trust source-address 192.0.2.0/24 destination-address 203.0.113.0/24 protocol tcp destination-port 443 then wan-link wan1
```

`set routing-options wan-link <name>` のオプション:

| オプション | 既定値 | 意味 |
| --- | --- | --- |
| `interface <iface>` | 必須 | 上位回線のインターフェース。ゾーンに割り当て済みで、VRF に所属していないことが必要です |
| `gateway <ip>` | 必須 | デフォルト経路のネクストホップ。`next-hop` は別名です |
| `probe <ip>` | なし | ping の宛先。ゲートウェイと同じアドレスファミリで指定します。`probe` のない回線は常に正常とみなします |
| `interval <1-3600>` | 5 | プローブの間隔（秒） |
| `timeout <1-60>` | 2 | 応答を待つ時間（秒） |
| `failure-threshold <1-100>` | 3 | 回線を停止とみなす連続失敗回数 |
| `success-threshold <1-100>` | 2 | 回線を復旧とみなす連続成功回数 |
| `priority <1-65535>` | 100 | 小さいほど優先されます。同じ優先度の回線は名前順です |
| `table <1-65535>` | 1000 以上で空いている最小の ID | 回線のルーティングテーブル。WAN 回線と VRF 全体で一意です |
| `disabled` | 有効 | 設定に残したまま、プローブも利用もしません |

`set routing-options policy-based-route <name>` のオプション:

| オプション | 意味 |
| --- | --- |
| `from-zone <zone>` | 送信元ゾーン。省略すると、すべてのゾーンに一致します |
| `source-address <address>`、`destination-address <address>` | IP アドレス、CIDR、名前付きアドレス、アドレスセット、アドレスブック。アドレスファミリは WAN 回線と同じでなければなりません |
| `protocol <tcp\|udp\|icmp\|icmpv6\|esp\|any>` | プロトコル。既定値は `any` です |
| `destination-port <1-65535>` | 宛先ポート。`tcp` と `udp` では必須で、ほかのプロトコルでは指定できません |
| `then wan-link <name>` | 必須。優先する WAN 回線 |
| `disabled` | 設定に残したまま、利用しません |

`delete routing-options wan-link <name>` と `delete routing-options
policy-based-route <name>` で、それぞれの項目を削除します。

ヘルスチェック:

- デーモンは `interval` ごとに 1 回、
  `ping -n -c 1 -W <timeout> -I <linux-interface> <probe>` を実行します。IPv6 では
  `-6` を付けます。`iputils-ping` をインストールしてください。VPP の
  インターフェース `host-eth2` に対応する Linux のインターフェースは `eth2` です。
- 最初のプローブが終わるまで、回線は正常とみなされます。最初のプローブが失敗
  すると、回線はただちに停止とみなされます。それ以降は、しきい値に従います。

経路:

- デーモンは、アドレスファミリごとに、正常な回線のうち `priority` の値が最も小さい
  ものを経由するデフォルト経路をメインテーブルに登録します。その回線が停止すると、
  経路は次に正常な回線へ移ります。
- 静的なデフォルト経路または学習したデフォルト経路がある場合は、そちらが
  メインテーブルのこの経路の代わりに使われます。
- デーモンは、有効な各回線のテーブルに対しても、回線の状態にかかわらず
  デフォルト経路を送ります。

ポリシーベースルート:

- プラグインは、経路検索の前に、設定した順にルールを評価し、最初に一致したものを
  使います。保持できるルールは最大 256 個です。
- 優先する回線が停止している場合、ルールは同じアドレスファミリの正常な回線のうち
  `priority` の値が最も小さいものを使います。正常な回線がない場合、ルールは
  省かれ、メインテーブルで転送先が決まります。
- プラグインは、テーブルをセッションに保存します。セッションの順方向の後続
  パケットは、フェイルオーバーの後も、セッションが終わるまで同じテーブルを
  使い続けます。停止中の回線に固定されたセッションのパケットは失われます。
  新しいフローは正常な回線を使います。
- 応答パケットは、逆方向でセッションに一致し、NAT を戻した後にメインテーブルで
  転送されます。
- 送信元 NAT はゾーンポリシーに従い、フェイルオーバーでは変わりません。同じ
  ゾーンにある WAN 回線は 1 つのルールで扱えます。ゾーンが異なる回線には、
  ゾーンごとにルールが必要です。
- HA のセッション同期がテーブルを引き継ぐのは、両方のノードが 0.34 以降の場合
  だけです。
- ブリッジ経路の通信には、ポリシーベースルーティングを適用しません。

**回線ごとのテーブルは作成されません。** デーモンは、WAN 回線の VPP の FIB
テーブルを作成しません（`ip table add <id>`、`ip6 table add <id>`）。デーモンの
外でテーブルを作成していないかぎり、次のようになります。

- VPP はそのテーブルのデフォルト経路を拒否します。拒否は
  [ルート同期エラー](#ルート同期エラー)のとおりに報告されます。
- ポリシーベースルートまたは固定されたセッションがそのテーブルへ送るパケットを、
  プラグインはすべて破棄します。

メインテーブルのデフォルト経路は、これらのテーブルに依存しません。そのため、
ポリシーベースルートに一致しない通信のフェイルオーバーは、テーブルがなくても
動作します。

## 短縮形

次の文は別名です。上記の階層と同じ設定になります。

| 短縮形 | 意味 |
| --- | --- |
| `set routing frr config-file <path>` | FRR の設定ファイル。既定値は `/etc/frr/frr.conf` です |
| `set routing frr reload-command <path>` | リロード用のプログラム。既定値は `/usr/lib/frr/frr-reload.py` です |
| `set routing frr sync-routes <true\|false>` | `false` にすると、デーモンは VPP の経路を変更しません。既定値は `true` です |
| `set routing bgp local-as <asn>` | `set routing-options autonomous-system` |
| `set routing bgp router-id <ipv4>` | `set protocols bgp router-id` |
| `set routing bgp neighbor <ip> remote-as <asn> [description <text>] [password <password>] [update-source <iface>] [bfd] [route-map-in <name>] [route-map-out <name>]` | グループに属さない BGP ネイバー |
| `set routing bgp network <prefix> [route-map <name>]` | `set protocols bgp network` |
| `set routing ospf router-id <ipv4>` | `set protocols ospf router-id` |
| `set routing ospf interface <iface> area <area> [passive] [bfd] [cost <n>]` | `set protocols ospf area <area> interface <iface>` |
| `set routing bfd enabled <true\|false>` | BFD を有効または無効にします |
| `set routing bfd timers <min-rx> <min-tx> <multiplier>` | `set protocols bfd profile`。`min-rx`、`min-tx`、`multiplier` を個別に設定することもできます |
| `delete routing [frr [enabled]\|bgp [neighbor <ip>\|network <cidr>]\|ospf [interface <iface>]\|bfd]` | ルーティング設定の全体または一部を削除します |

- `sync-routes false` は、学習した経路だけでなく、静的経路と WAN のデフォルト
  経路の登録も止めます。
- `set routing bgp neighbor` と `set routing ospf interface` の `bfd` には、
  `set routing bfd enabled true` が必要です。
- `route-map-in`、`route-map-out`、`route-map` には、ポリシーステートメントの
  名前を指定します。名前が定義済みかどうかは検査されません。

## 経路を VPP に反映する流れ

デーモンは、1 秒ごとに次の処理を行います。

1. 有効な設定から静的経路を読み取ります。
2. FRR が有効な場合は、`vtysh -c "show ip route json"` と `vtysh -c
   "show ipv6 route json"` を実行します。各プレフィックスで選択された経路の
   うち、プロトコルが `bgp`、`ospf`、`ospf6`、`isis` のものを、アクティブな
   ネクストホップすべてとともに採用します。FRR 側の connected、kernel、static の
   経路は無視します。
3. 経路をまとめます。同じプレフィックスでは、学習した経路が静的経路に
   置き換わります。WAN のデフォルト経路を追加します。
4. 各パスのインターフェースから、ゾーンと VRF のテーブルを調べます。
5. 保持している経路と比較し、変化を `routing learned`、`routing changed`、
   `routing withdrawn` としてログに記録し、回数を数えます。
6. 変化があった場合は、パスごとに `vppctl ip route del` と `vppctl ip route
   add <prefix> [table <id>] via <next-hop> <interface> [weight <n>]
   [preference <n>]` を実行します。削除するのは、デーモン自身が登録したパス
   だけです。IPsec トンネルの経路には触れません。

- デーモンは、FRR が報告したインターフェース名をそのまま VPP に渡し、ゾーンの
  検索にも使います。学習した経路が登録されるのは、FRR が VPP と同じ名前で
  インターフェースを報告する場合だけです。Linux と VPP のインターフェース名の
  対応付けは行いません。
- `vtysh` が失敗するとエラーが報告され、そのポーリングでは静的経路と WAN の経路を
  含めて何も同期されません。
- 経路が別のインターフェースへ移った後は、新しいインターフェースのゾーンで適用する
  ポリシーが決まります。プレフィックスが `untrust` のインターフェースから `backup`
  のインターフェースへ移ると、`trust` から `backup` へのポリシーが適用されます。
- 経路の一覧と変更回数はメモリ上にだけ保持します。デーモンの再起動後は、経路を
  読み直します。HA ノード間では同期しません。各ノードがそれぞれ FRR を実行します。
- ネクストホップは、そのインターフェース経由で到達できる必要があります（VPP の
  ARP または近隣探索）。
- パスごとに `vppctl` のプロセスを 1 つ起動します。大きなテーブルの同期時間は、
  パス数に比例して増えます。

### ルート同期エラー

`vppctl` は VPP がコマンドを拒否しても正常終了します。そのため、デーモンは追加する
パスごとに VPP の応答を読み取ります。拒否されたパスは登録済みとして記録されず、
残りのパスはそのまま同期され、拒否はまとめて報告されます。

```
Routing error: sync route 10.20.0.0/16 table 10 via 192.0.2.2 host-eth2: ip route: Nonexistent table id 10
```

- パスが拒否されている間は、コマンドを送ったポーリングのときだけでなく、
  `show security routing` と `show system status` にエラーが表示され続け、
  `arca_firewall_routing_healthy` は 0 になります。デーモンのログには、エラーが
  発生または変化したときに 1 回だけ記録されます。
- 表示される拒否は最大 5 件で、その後に `and <n> more` と表示されます。
- VPP がテーブルが存在しないと応答した場合、同じ同期の中では、そのテーブルへの
  ほかのパスを送りません。
- 拒否されたパスは、次の同期で再度送られます。次の同期は、経路または設定が
  変化した後に行われます。VPP が受け付けると、エラーは消えます。デーモンは、
  ポーリングごとの再試行を行いません。

主な原因は、VPP に存在しない VRF または WAN 回線のテーブルへの経路です。
[ルーティングインスタンスの制限](#ルーティングインスタンスの制限)を参照して
ください。

## 表示コマンド

| コマンド | 出力 |
| --- | --- |
| `show security routing` | FRR の状態、ファイルとリロードコマンド、BGP・OSPF・BFD の設定、経路数と変更回数、ルーティングエラー、経路ごとの 1 行、続いて `show security wan` の出力 |
| `show route [terse\|<prefix>]` | パスごとに 1 行: プレフィックス、プロトコル、ネクストホップ、インターフェース、ゾーン、テーブル、メトリック。`<prefix>` は完全一致です |
| `show bgp summary` | ローカル AS、ルーター ID、設定済みのネイバーとそのリモート AS、グループ |
| `show security wan` | 回線ごとのインターフェース、ゲートウェイ、テーブル、優先度、状態（`up`、`down`、`disabled`）、プローブ回数と失敗回数、最後のエラー。有効なポリシーベースルート。WAN のエラー |
| `show system status` | `Routing: enabled\|disabled (routes=N changes=M)` とルーティングエラー |
| `show system capabilities` | `FRR` 行。FRR を利用できない場合は、その理由 |
| `show configuration \| display set` | `set` 文で表したルーティング設定 |

- `show bgp summary` の `STATE` 列には、すべてのネイバーで `configured` と
  表示されます。セッションの状態は読み取りません。セッションの状態は
  `vtysh -c "show bgp summary"` で確認してください。
- `Routing: enabled` と `Routing: disabled` は、FRR が有効かどうかを示します。
  経路が登録されているかどうかは示しません。
- NETCONF では、ルーティング設定の取得と設定の両方ができます。

Prometheus メトリクス:

| メトリクス | 意味 |
| --- | --- |
| `arca_firewall_routing_enabled` | FRR が有効な場合に 1 |
| `arca_firewall_routing_healthy` | FRR が有効で、ルーティングエラーがない場合に 1 |
| `arca_firewall_routes{protocol}` | デーモンが保持する経路数（プロトコル別）: `bgp`、`ospf`、`ospf6`、`isis`、`static`、`wan` |
| `arca_firewall_route_changes_total` | 学習、変更、撤回された経路の数 |
| `arca_firewall_wan_link_healthy{link}` | 回線が正常な場合に 1 |
| `arca_firewall_wan_probes_total{link,result}` | 回線ごとのプローブ回数。`result` は `success` または `failure` |
| `arca_firewall_policy_routes` | 有効なポリシーベースルートの数 |

`arca_firewall_routing_healthy` は、FRR が無効な間は常に 0 です。静的経路が
エラーなく登録されている場合も同じです。静的経路だけを使う場合は、
`show security routing` でルーティングエラーを確認してください。

## 制限事項

- ルーティングインスタンスのテーブルと、WAN 回線ごとのテーブルは、VPP に
  存在しません。インスタンスは経路を分離しません。存在しないテーブルへの
  ポリシーベースルートは、一致した通信を破棄します。
- ネクストホップが `set interfaces` で設定したサブネットに含まれない静的経路は、
  `show route` でインターフェースとゾーンが表示されません。
- 学習した経路には、FRR と VPP で同じインターフェース名が必要です。
- OSPFv3、IS-IS、BGP のアドレスファミリ、再配布、ルートリフレクション、EVPN、
  AS パスのプリペンド、`set` 以外のコミュニティ操作は生成されません。生成した
  ファイルにない FRR の設定は上書きされます。
- 静的経路の `distance` と `bfd`、BGP グループの `type`、BFD のプロファイル名は、
  VPP の動作に影響しません。
- BGP セッションの状態は、ファイアウォールの CLI では表示されません。
- WAN のヘルスチェックには、ホストの `ping` による ICMP エコーを使います。TCP や
  HTTP のプローブはありません。
- ポリシーベースルートが一致条件にできるのは、送信元ゾーン、アドレス、
  プロトコル、宛先ポートです。受信インターフェース、DSCP、利用者の識別情報には
  一致しません。
- 確立済みのセッションは元の WAN 回線に残り、フェイルオーバーでは移りません。
- 経路の状態は、HA ノード間で同期しません。

### Junos SRX との違い

- Junos の `vrf` ルーティングインスタンスは、独自の転送テーブルを持ちます。
  本製品では、ファイアウォールのセッションと送信元 NAT のポートを区別するだけで、
  経路は分離しません。
- Junos はルーティングプロトコルを自身で実行します。本製品では FRR が実行し、
  ファイアウォールは FRR の設定を生成します。
- `set routing-options wan-link` と `set routing-options policy-based-route` は
  Junos にありません。Junos ではフィルターベースフォワーディングと APBR を
  使います。
- ポリシーステートメントは FRR のルートマップになります。受け付けるのは、上記の
  `from` と `then` のキーワードだけです。
- `show bgp summary` は、ピアの状態ではなく設定を表示します。
- `set routing frr ...` に対応する Junos のコマンドはありません。

## 検証結果

検証区分は[機能対応表](feature-matrix.ja.md)で定義しています。現在のツリーでは、
Go の試験より上の区分を実施していません。このガイドの機能には、ラボ試験の記録も
ありません。BGP と OSPF の隣接関係、VPP への経路の登録、WAN のフェイルオーバー、
実通信でのポリシーベースルーティングは `NOT_RUN` です。

| 確認内容 | 区分 | 対象 |
| --- | --- | --- |
| `TestSharedRoutingSyntaxParseRenderAndRoundTrip`、`TestSharedRoutingValidationFailures`、`TestRoutingConfigFRRBGPOSPFBFD`（`internal/config`） | L1 | ルーティング階層と短縮形の構文解析、検証、`delete`、設定表示 |
| `TestWANLinkAndPolicyBasedRouteConfigRoundTrip`、`TestWANLinkNormalizeAutoTableAndDelete`、`TestWANLinkAndPolicyBasedRouteValidation`（`internal/config`） | L1 | WAN 回線とポリシーベースルートの既定値、テーブルの割り当て、検証 |
| `TestCheckCommandFile...` と `TestCheckOutputFile...` の各試験（`internal/config`） | L1 | `reload-command` と `config-file` の所有者、モード、配置場所の条件 |
| `TestRoutingSyntaxXMLRoundTrip`、`TestWANConfigXMLRoundTrip`（`internal/netconf`） | L1 | NETCONF XML の往復 |
| `TestRenderFRRConfigBGPOSPFBFD`、`TestRenderFRRConfigSharedRoutingSyntax`、`TestParseFRRRoutesAndRouteTable`（`internal/routing`） | L1 | 生成される FRR の設定、FRR の経路 JSON の解析、経路の学習・変更・撤回 |
| `TestWANMonitorHealthFallbackRecoveryAndRoutes`、`TestWANMonitorDisabledAndNoProbeLinks`（`internal/routing`） | L2 | しきい値、代替回線の選択、復旧、デフォルト経路。プローブは代役です |
| `TestRoutingApplyFRRConfigAndSyncRoutes`、`TestFRRCapabilities`、`TestFRRReloadCommandMustNotBeReplaceableByOthers`、`TestFRRConfigIsWrittenThroughAPrivateTemporaryFile`（`internal/dataplane`） | L2 | FRR ファイルの書き込み、内容が同じ場合のリロードの省略、利用可否の行。FRR は、コマンドを記録する実行系です |
| `TestSyncRoutesNextHopECMPAndVRFTable`、`TestSyncRoutesReportsRouteRefusedForMissingTable`、`TestSyncRoutesLimitsReportedRefusals`、`TestSyncRoutesReinstallsPathWithdrawnEarlier`、`TestVPPRejection`（`internal/dataplane`） | L2 | `ip route` コマンドと拒否の扱い。VPP の応答は記録済みのものです |
| `TestRenderVPPConfigWANPolicyRoutes`、`TestSyncPolicyRoutesReloadsAppliedConfig`（`internal/dataplane`） | L2 | プラグイン向けに書き込む `PBR` 行と、回線の変化後の再読み込み |
| `TestRoutingRouteLearningWithdrawalAndZonePolicy`、`TestSharedRoutingStaticSyncShowRouteAndBGPSummary`、`TestRouteSyncRefusalStaysVisibleUntilRoutesInstall`、`TestWANFailoverPolicyRoutesDefaultRoutesAndMetrics`（`internal/daemon`） | L2 | ポーリング処理、ゾーンの検索、`show` の出力、エラーの報告、メトリクス。データプレーンは代役です |
| `VPP_TEST_MANAGEMENT=1 VPP_TEST_FRR=1` を指定した `scripts/vpp-api-traffic.sh` | L3 | `zebra` と `staticd` を起動し、静的経路を 1 つ commit します。デーモンが FRR ファイルを書き込み、FRR をリロードし、設定のずれを検出して修復することを確認します。BGP と OSPF のセッションは確立しません。リリース判定試験には含まれません。実施の記録がないため `NOT_RUN` です |

プラグインのポリシーベースルーティングは、プラグインと一緒にコンパイルされる
だけで、専用の試験がありません。FIB テーブルへの振り向け、テーブルがない場合の
破棄、セッションの固定は、VPP 上で実行していません（L3 と L4 は `NOT_RUN`）。
