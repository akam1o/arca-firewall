# インターフェース管理・VLAN・LACP ボンド・VRF・透過型ブリッジファイアウォール（v0.15, v0.27, v0.33）

[English](network.md) | 日本語

**v0.49.3 配布候補**：起動時・設定反映時・HA 昇格時に新規作成する AF_PACKET ポートは、未設定または `ARCA_VPP_AF_PACKET=v2` で V2 を使用します。VPP 既定（26.10 では V3）に戻すには `/etc/arca-firewall/vpp.env` に `ARCA_VPP_AF_PACKET=default` を指定します。HA 両系の設定を揃えてください。既存ポートは commit で再作成されません。切り替えは通信断を伴うため、保守時間帯に VPP と関連サービスを再起動してください。[性能試験の条件と制約](vpp-binary-api.ja.md)

v0.15 では VLAN ごとのゾーン適用、LACP／集約インターフェース、アドレスが重複する
VRF 間のセッション分離を追加しました。v0.27 では arca-router と共通の
`interfaces … unit … family …` 構文、IPv4/IPv6 アドレス、MTU、VLAN ID、リンク集約
（`ae`）、トンネル（`st`）、VPP 再起動後の自動復旧を含む統合インターフェース管理を
追加しました。v0.33 では端末の IP アドレスやゲートウェイを変更せずにブリッジドメイン
メンバー間の通信へゾーンポリシーを適用する透過 L2 ブリッジファイアウォールを追加
しました。

## 統合インターフェース管理（v0.27）

標準の `interfaces` 階層で、arca-router と同じ `unit`／`family` 構造を使って
物理／ホスト、集約、トンネルインターフェースを設定します:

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

- `unit <n>` は論理ユニット番号です。unit `0` はベースインターフェース、`1` 以上は
  VPP サブインターフェース `<interface>.<unit>` になります。
- `vlan-id <id>`（1〜4094）は dot1q サブインターフェースを作成します。ユニット番号と
  VLAN ID が異なる場合は `create sub-interfaces <parent> <unit> dot1q <vlan-id>
  exact-match` を使い、論理ユニット番号と VLAN タグを独立に保ちます（arca-router と
  同じ考え方）。
- `family inet address <cidr>` と `family inet6 address <cidr>` でユニットに IPv4／
  IPv6 アドレスを追加します。ファミリとアドレスの不一致、不正な CIDR、同一親での
  VLAN ID 重複、未定義のゾーン／VRF 参照は `commit check` で拒否されます。
- `mtu <68..65535>` は VPP のパケット MTU を設定します（サブインターフェースにも
  継承）。`description <text>` は設定に保持され表示されます。
- `zone <zone>`／`vrf <name>` は `unit <n>` 配下に置くか、従来の
  `security zones security-zone <zone> interfaces <iface>` と
  `set interfaces <iface> vrf <name>` で割り当てます。
- `host-interface <linux-if>` は論理 VPP インターフェース名と Linux インターフェースの
  対応を指定します。省略時は `host-<name>` を Linux `<name>` に対応付け、`/` を含まない
  名前はそのまま Linux インターフェース名として扱います。`vpp-ifaces.conf` や外部ツールで
  既に作成済みのインターフェースも MTU／アドレス／状態の設定対象になります。

従来の `set interfaces <parent> vlan <id> [unit <name>] [zone <zone>]` 構文も互換
エイリアスとして利用でき、同じ VLAN サブインターフェースモデルへ変換されます。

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

- `ether-options 802.3ad <ae>` で物理メンバーを集約へ追加します。メンバーは unit を
  持たない物理インターフェースである必要があり、複数の集約へ所属できません。
- `aggregated-ether-options lacp active|passive|on` で LACP モードを設定します。
  `active` と `passive` は LACP ボンド（`create bond mode lacp`）を作成します。
  `passive` では各メンバーを `bond add <bond> <member> passive` で接続するため、
  メンバーは LACPDU に応答しますが、自分からはネゴシエーションを開始しません。
  `on` は LACP を使わない静的な集約（`create bond mode xor`）を作成します。VPP の
  ボンドモードは作成時に固定されるため、`on` と LACP モードの間で変更するとボンドを
  削除して作り直し、`active` と `passive` の間で変更するとメンバーを切り離して
  再接続します。いずれも集約上の通信が一時的に途切れます。
- 従来の `set interfaces bond0 lacp mode active members ens19 ens20` 構文も互換
  エイリアスとして利用でき、従来形式で表示されます。

### トンネル（`st`）

```
set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2
set interfaces st0 mtu 1400
set interfaces st0 unit 0 family inet address 10.20.0.1/30
set interfaces st0 unit 0 zone untrust
```

- トンネルインターフェースは `st0`、`st1` … とし、IPIP（`protocol ipip`、既定）を
  使用します。`source`／`destination` は同じアドレスファミリの IP アドレスで、互いに
  異なる必要があります。
- デーモンは `create ipip tunnel src <source> dst <destination>` で IPIP トンネルを
  作成し、設定された `st` インターフェース名へリネームします。トンネルにも他の
  インターフェースと同様にゾーン／VRF と unit アドレスを設定できます。

### VPP への反映と再起動後の復旧

デーモンは適用時および起動時に、プラグインのポリシー設定を読み込む前に
インターフェースを次の順で反映します:

1. ホストインターフェース（`create host-interface v2 name <linux-if>`）、ボンド
   （`create bond mode lacp|xor id <id>`）、トンネル（`create ipip tunnel ...`）を作成し、
   必要なら設定名へリネーム
2. ボンドメンバー接続、パケット MTU 設定、IPv4／IPv6 アドレス割り当て、インターフェース
   の up 化
3. VLAN サブインターフェースの作成と MTU／アドレス／状態設定
4. `set interface l2 bridge <iface> <domain-id>` でブリッジドメインメンバーを接続し、
   削除されたメンバーは `set interface l3 <iface>` で切り離し
5. プラグイン設定（`IFACE <name> <zone> [<vrf-table>]`、`BRIDGE`、ルール、NAT、IPsec）
   の読み込み

VPP 再起動後は、デーモンが管理対象インターフェースとプラグイン設定の不足を定期確認し、
再起動を検知するとインターフェースを作り直してプラグイン設定を再読み込みするため、
ゾーン／VRF 割り当てが自動復旧します。`show interfaces [terse|<name>]` で設定済みの
インターフェース名、MTU、ゾーン、アドレス、VLAN／集約／トンネル情報を表示します。
`show configuration` と `show configuration | display set` は統合インターフェース設定を
含み、`edit interfaces …` 配下で階層表示できます。

## VLAN

標準の `interfaces` 階層で VLAN サブインターフェースを定義し、ゾーンへ割り当てます。
`unit <name>` を省略した場合のサブインターフェース名は `<parent>.<vlan>` です。

```
set interfaces host-eth1 vlan 100 zone trust
set interfaces host-eth2 vlan 100 zone untrust
```

VPP インターフェース名 `<parent>.<vlan>` は通常のゾーンインターフェース割り当てを
通り、プラグインへ `IFACE` ディレクティブとして描画されます。VLAN サブインター
フェースに到着したパケットはそのサブインターフェースのゾーンで評価され、親インター
フェースのゾーン割り当てとは独立しています。

`delete interfaces <parent> vlan <id>` は VLAN サブインターフェースとゾーン／VRF
割り当てを削除します。

## LACP ボンド

```
set interfaces bond0 lacp mode active members ens19 ens20 zone trust
set interfaces bond0 vrf blue
```

- モードは `active`、`passive`、`on`（省略時 `active`）です。`active` と `passive` は
  LACP でネゴシエーションします（`passive` は対向の LACPDU に応答するだけです）。
  `on` は LACPDU を送信しない静的な集約のため、対向も LACP なしで設定する必要が
  あります。
- メンバーは重複不可で、複数のボンドへ所属できません。
- ボンドインターフェースはゾーンへ割り当てます（`zone` キーワードまたは
  `set security zones security-zone <zone> interfaces bond0`）。
- `delete interfaces bond0 members ens20` でメンバーを削除し、
  `delete interfaces bond0` でボンド定義を削除します。

ボンドと VLAN インターフェースは VPP のインターフェース設定
（`/etc/arca-firewall/vpp-ifaces.conf`）または外部の VPP 管理ツールでも作成する
必要があります。セットアップスクリプトと HA インターフェース制御は次に対応します:

```
# <linux-if> <vpp-if> [mac <mac>] [rx-queues <n>] [vlan <id>] [bond <bond-if>] <addr/prefix>...
ens19 host-ens19 bond bond0
ens20 host-ens20 bond bond0
bond bond0 mode active 10.10.1.1/24
ens21 host-ens21 vlan 100 10.10.100.1/24
```

- `vlan <id>` は VPP サブインターフェース `<vpp-if>.<id>` を作成し、その行の
  アドレスを割り当てます。
- `bond <bond-if>` はホストインターフェースをボンドへ追加します。`bond` 行が
  ボンドを作成し（`create bond mode <mode>`）、アドレスを割り当てます。
- HA モードではインターフェース／ボンドをダウン状態で作成し、HA マネージャが
  昇格・降格します。LACP はメンバーリンク障害時も残りのメンバーで通信を維持します。

## VRF

```
set vrf blue table 10
set vrf red table 20
set interfaces host-eth1.100 vrf blue
set interfaces host-eth2.100 vrf red
```

- VRF テーブル ID は 1〜65535 で一意である必要があります。インターフェースの VRF
  割り当てには、そのインターフェースがゾーンへ割り当て済みであることが必要です。
- VRF に所属するインターフェースはプラグインへ
  `IFACE <iface> <zone> <table>` として描画されます（VRF 外は従来の 3 フィールド）。
- プラグインはセッションハッシュキーに VRF テーブルを含め、セッションごとに順方向・
  逆方向の VRF ID を保持します。そのため異なる VRF の同一 5 タプルは独立した
  セッションになり、アドレスが重複しても応答が正しい VRF に対応します。SNAT の
  ポート割り当ても送信元 VRF ごとに分離されます。
- HA のセッション同期は VRF ID を含みます。VRF ID を持たない旧形式のスナップショットは
  VRF 0 として受け付けます。

**制限: VRF はルーティングを分離しません。** VRF ID が分離するのはファイアウォールの
セッションと SNAT の状態だけです。デーモンは VPP の FIB テーブルを作成せず
（`ip table add <id>`、`ip6 table add <id>`）、インターフェースをそのテーブルへ
割り当てません（`set interface ip table <iface> <id>`）。そのため、すべての
インターフェースは既定の FIB に残り、VRF インターフェースから届いたパケットは
メインのルーティングテーブルで転送されます。異なる VRF で重複するプレフィックスを
別々にルーティングすることはできません。

ネクストホップが VRF インターフェース上にある経路は、`ip route add <prefix> table
<id> via ...` として VPP へ送られます。テーブルがデーモンの外で作成されていない限り、
VPP はこの経路を拒否します（`ip route: Nonexistent table id <id>`）。拒否された経路は
インストール済みとして扱われません。`show security routing` に `Routing error: sync
route <prefix> table <id> via <next-hop> <iface>: ...` が表示され、メトリクス
`arca_firewall_routing_healthy` が 0 になり、次に経路が変化したときに再度試行
されます。それ以外の経路は通常どおりインストールされます。

## 透過型ブリッジファイアウォール（v0.33）

透過型ファイアウォールは VPP ブリッジドメイン内のインターフェースをブリッジしつつ、
ブリッジメンバー間を通過する IPv4／IPv6 通信へゾーンポリシーを適用します。端末は
既存の IP アドレス、サブネット、デフォルトゲートウェイを維持し、ファイアウォールを
L2 ホップとして挿入します。

```
set security zones security-zone trust
set security zones security-zone untrust
set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443
set security policies from-zone trust to-zone untrust policy allow-web then permit

set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 zone untrust
set bridge-domain trunk domain-id 100 interface host-eth1 host-eth2
```

- `bridge-domain <name> domain-id <id> interface <iface>...` は一意な VPP ドメイン ID
  （`1..16777215`）を持つブリッジドメインを定義します。メンバーは事前にゾーンへ
  割り当てられている必要があり、1 つのインターフェースは 1 つのブリッジドメインに
  のみ所属できます。
- デーモンは各ドメインを `set interface l2 bridge <iface> <domain-id>` で作成します。
  メンバー削除やドメイン削除時は次回適用で `set interface l3 <iface>` により旧メンバー
  を切り離します。VPP 再起動後はインターフェース、ブリッジ所属、プラグイン設定を
  復旧します。
- プラグインはブリッジメンバーへ `l2-output-ip4`／`l2-output-ip6` フィーチャアークを
  登録し、通常の転送通信と同じ先頭一致ゾーンポリシー、DoS／Screen 保護、ステートフル
  セッションテーブルを評価します。入力側ブリッジメンバーのゾーンが `from-zone`、
  出力側が `to-zone` で、未割り当てゾーンは既定で破棄されます。
- ホスト同士やゲートウェイの解決を維持するため ARP とその他の非 IP L2 フレームは
  通過します。IPv6 近隣探索と PMTUD のため ICMPv6 ND（Router Solicitation／
  Advertisement、Neighbor Solicitation／Advertisement）と ICMPv6 エラー（タイプ 1〜4）
  を許可し、その他の IPv6 通信はポリシーに従います。
- 透過ブリッジ通信には NAT を適用しません。NAT ルールはルーティングされる L3 転送通信
  に適用されます。ブリッジメンバーは VPP で L2 モードになるため、そのインターフェース
  の L3 ルーティング転送には依存しない構成にしてください。

**v0.49.2（Experimental）:** Debian 12/13 の[タグなしブリッジ試験](vpp-binary-api.ja.md)で IPv4・IPv6 のユニキャスト UDP・TCP のポリシー適用を確認した。セッションのバイト数は Ethernet ヘッダーを含む。ルーティング用の QoS クラス統計はブリッジ通信では 0 のままなので、セッション統計で確認する。

### VLAN 分離

各 VLAN を個別の dot1q サブインターフェースとブリッジドメインへ配置します。VPP
サブインターフェースが VLAN ID でブリッジドメインを選択し、親インターフェース
はブリッジへ参加させません:

```
set interfaces host-eth1 unit 100 vlan-id 100 zone trust
set interfaces host-eth2 unit 100 vlan-id 100 zone untrust
set interfaces host-eth1 unit 200 vlan-id 200 zone trust
set interfaces host-eth2 unit 200 vlan-id 200 zone untrust
set bridge-domain vlan100 domain-id 100 interface host-eth1.100 host-eth2.100
set bridge-domain vlan200 domain-id 200 interface host-eth1.200 host-eth2.200
```

[v0.49.2 の試験](vpp-binary-api.ja.md)では VLAN 100 と 200 に異なるゾーンペアと重複しないサブネットを割り当て、IPv4・IPv6 の UDP と TCP を確認しました。TCP は初回 SYN の配送と拒否、双方向通信、FIN と RST による切断を検証しました。VPP の VLAN タグ書き換え表示は `none` でした。アドレス重複、プロバイダブリッジ（`dot1ad`）、タグスタック（QinQ）は未検証です。

## CLI 例

```
arca-fw# set vrf blue table 10
arca-fw# set vrf red table 20
arca-fw# set interfaces host-eth1 vlan 100 unit host-eth1.100 zone trust
arca-fw# set interfaces host-eth2 vlan 100 unit host-eth2.100 zone untrust
arca-fw# set interfaces host-eth1.100 vrf blue
arca-fw# set interfaces host-eth2.100 vrf red
arca-fw# set interfaces bond0 lacp mode active members ens19 ens20 zone trust
arca-fw# show configuration | display set
```

## 制約

- 統合インターフェース管理は VPP のホストインターフェース、ボンド、VLAN
  サブインターフェース、IPIP トンネル、MTU、アドレスを設定から作成します。
  `/etc/arca-firewall/vpp-ifaces.conf` とセットアップスクリプト、HA インターフェース
  制御は MAC アドレス、RX キュー、仮想 MAC、HA の昇格／降格用として引き続き利用
  できますが、同じインターフェースに競合するアドレスを二重設定しないでください。
- VLAN は単一の 802.1q タグ（`dot1q`、exact-match）です。プロバイダブリッジ
  （`dot1ad`）やタグスタック（QinQ）は未対応です。
- トンネルインターフェースは IPIP（`protocol ipip`）のみ対応します。GRE、VXLAN、
  WireGuard は v0.27 の対象外です。
- 単体構成ではデータプレーンがインターフェースを up にします。HA の昇格／降格は
  引き続きインターフェース制御／`vpp-ifaces.conf` の状態管理を使用します。
- VRF 分離は VPP プラグインの転送セッションに適用されます。Linux 管理プレーン
  （`to-zone local`）のルールはホストの nftables テーブルに残ります。
- 透過ブリッジのフィルタリングは NAT を適用せず、ブリッジされる IPv4／IPv6 通信へ
  ゾーンポリシーとセッションを適用します。ARP などの非 IP フレームと IPv6 ND／
  ICMPv6 エラーは近隣探索と PMTUD を維持するため通過します。VLAN 分離には別々の
  ブリッジドメインの dot1q サブインターフェースが必要です。
- LACP のリンクフェイルオーバー動作は VPP のボンド実装に依存します。本リリースでは
  ボンドのメンバー／モード設定と、生成コマンドおよびゾーン／VRF 対応を確認しています。
