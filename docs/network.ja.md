# インターフェース管理・VLAN・LACP ボンド・VRF（v0.15, v0.27）

[English](network.md) | 日本語

v0.15 では VLAN ごとのゾーン適用、LACP／集約インターフェース、アドレスが重複する
VRF 間のセッション分離を追加しました。v0.27 では arca-router と共通の
`interfaces … unit … family …` 構文、IPv4/IPv6 アドレス、MTU、VLAN ID、リンク集約
（`ae`）、トンネル（`st`）、VPP 再起動後の自動復旧を含む統合インターフェース管理を
追加しました。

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
  デーモンは VPP ボンドを LACP モードで作成し、`bond add` でメンバーを接続します。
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

1. ホストインターフェース（`create host-interface name <linux-if>`）、ボンド
   （`create bond mode lacp id <id>`）、トンネル（`create ipip tunnel ...`）を作成し、
   必要なら設定名へリネーム
2. ボンドメンバー接続、パケット MTU 設定、IPv4／IPv6 アドレス割り当て、インターフェース
   の up 化
3. VLAN サブインターフェースの作成と MTU／アドレス／状態設定
4. プラグイン設定（`IFACE <name> <zone> [<vrf-table>]`、ルール、NAT、IPsec）の読み込み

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

- モードは `active`、`passive`、`on`（省略時 `active`）です。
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
- LACP のリンクフェイルオーバー動作は VPP のボンド実装に依存します。本リリースでは
  ボンドのメンバー／モード設定と、生成コマンドおよびゾーン／VRF 対応を確認しています。
