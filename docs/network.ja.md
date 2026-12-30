# VLAN・LACP ボンド・VRF（v0.15）

[English](network.md) | 日本語

v0.15 では VLAN ごとのゾーン適用、LACP／集約インターフェース、アドレスが重複する
VRF 間のセッション分離を追加しました。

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

- VLAN サブインターフェースとボンドの作成は `vpp-ifaces.conf`（または外部の VPP 設定）で
  行います。ファイアウォールデーモンはゾーン／VRF のポリシー対応を管理し、VPP の
  リンク作成自体は行いません。
- セットアップスクリプトの VLAN は既定で単一タグ（`dot1q`）です。プロバイダブリッジ
  （`dot1ad`）やタグスタックは `vpp-ifaces.conf` では指定できません。
- VRF 分離は VPP プラグインの転送セッションに適用されます。Linux 管理プレーン
  （`to-zone local`）のルールはホストの nftables テーブルに残ります。
- LACP のリンクフェイルオーバー動作は VPP のボンド実装に依存します。本リリースでは
  ボンドのメンバー／モード設定と、生成コマンドおよびゾーン／VRF 対応を確認しています。
