# CLI 対照表: arca-firewall・Junos SRX・arca-router（v0.49.1）

[English](cli-comparison.md) | 日本語

`arcafwctl` は Junos SRX 風の設定階層を採用し、インターフェース、ルーティング、候補設定の操作を `arca-router` と揃えている。本書では `arca-firewall`、Junos SRX、`arca-router` の操作を比較し、旧 v0.x 短縮構文と標準構文の対応を整理する。

全コマンドの構文は [cli.ja.md](cli.ja.md)、`arca-router` との自動整合性試験は [cli-consistency.ja.md](cli-consistency.ja.md) を参照。

## モード切替・階層移動・候補設定ワークフロー

| 操作 | arca-firewall（`arcafwctl`） | Junos SRX | arca-router | 備考 |
| --- | --- | --- | --- | --- |
| 設定モード開始／終了 | `configure` / `exit` | `configure` / `exit` | `configure` / `exit` | 運用は `arca-fw>`、設定は `arca-fw#`。プロンプト直前行に `[edit ...]` を表示 |
| 階層移動 | `edit <path>`、`up`、`top` | `edit <path>`、`up`、`top` | `edit <path>`、`up`、`top` | `up` は名前付き階層単位で戻る（例: `security-zone trust` → `security zones`） |
| 補完とヘルプ | `Tab`、`?`、一意な省略入力 | `Tab`、`?`、一意な省略入力 | `Tab`、`?`、一意な省略入力 | 曖昧な省略は拒否する |
| 確定済み／候補表示 | `show configuration`、`show`、`show \| display set` | `show configuration`、`show`、`show \| display set` | `show configuration`、`show`、`show \| display set` | 設定モードの `show` は現在の `[edit ...]` 配下に限定される |
| 差分確認 | `show \| compare`、`show \| compare rollback N` | `show \| compare`、`show \| compare rollback N` | `show \| compare`、`show \| compare rollback N` | コミット前に変更差分を確認できる |
| 設定の読込／保存 | `load set\|merge\|override <file\|terminal>`、`save <file>` | `load set\|merge\|override`、`save <file>` | `load set\|merge\|override`、`save <file>` | `load set`／`merge` は入力エラー時に候補を変更しない。`load override` は候補全体を置換する |
| 設定モードからの運用表示 | `run show ...` | `run show ...` | `run show ...` | `match`／`except`／`count` パイプ、`display json\|xml`、`no-more` に対応 |
| ルール順序・有効状態の変更 | `insert ... before\|after ...`、`activate`、`deactivate`、`rename ... to ...` | 同等 | 順序付きリストで同等 | `show \| display set` → `load override` 往復でも順序と無効状態を保持する |
| コミット前検証 | `commit check`、`commit check detail` | `commit check` | `commit check` | `commit check detail` はポリシー影響分析、管理到達性警告、回帰テストも実行する |
| 確定／期限付き確定／終了 | `commit`、`commit comment <text>`、`commit confirmed [分]`、`commit and-quit` | 同等 | 同等 | `commit confirmed` の既定時間は 10 分。切断・再起動をまたいで自動復旧する |
| 候補へのロールバック | `rollback 0`、`rollback N`、`rollback load N` | `rollback 0`、`rollback N` | `rollback 0`、`rollback load N` | **製品差:** `arca-firewall`（および Junos）では `rollback N` は候補への復元のみ。`arca-router` では `rollback N`（`N > 0`）が即時適用されるため、共通操作には `rollback load N` を使う |
| 復旧用設定（rescue） | `request system configuration rescue save`、`rollback rescue` | `request system configuration rescue save`、`rollback rescue` | なし | admin 限定・監査対象。共有設定ロックに従う |
| バックアップ／復元 | `arcafwctl backup <file>`、`arcafwctl restore <file>` | `request system configuration ...` | 製品固有 | チェックサム付き JSON バンドル。admin 限定 |

## インターフェース・ゾーン・セキュリティポリシー・NAT

| 操作 | arca-firewall（`arcafwctl`） | Junos SRX | arca-router |
| --- | --- | --- | --- |
| インターフェース IP | `set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24` | `set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24` | `set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24` |
| VLAN サブインターフェース | `set interfaces host-eth1 unit 100 vlan-id 100 family inet address ...` | `set interfaces ge-0/0/0 unit 100 vlan-id 100 family inet address ...` | 同等 |
| LACP ボンド（`ae`） | `set interfaces host-eth1 ether-options 802.3ad ae0`、`set interfaces ae0 aggregated-ether-options lacp active` | 同等 | 同等 |
| ゾーン割り当て | `set security zones security-zone trust interfaces host-eth1` | `set security zones security-zone trust interfaces ge-0/0/0.0` | 対象外（ルーター） |
| 装置宛て管理通信許可 | `set security zones security-zone mgmt host-inbound-traffic system-services ssh` | `set security zones security-zone mgmt host-inbound-traffic system-services ssh` | 対象外 |
| 透過型ブリッジ | `set bridge-domain br100 domain-id 100 interface host-eth1 host-eth2` | `set vlans ...`／透過モード | ブリッジ／EVPN（製品固有） |
| グローバルアドレス帳 | `set security address-book global address web 192.0.2.10/32` | `set security address-book global address web 192.0.2.10/32` | 対象外 |
| セキュリティポリシー | `set security policies from-zone trust to-zone untrust policy allow-https match application arca-https`、`... then permit` | `set security policies from-zone trust to-zone untrust policy allow-https match application junos-https`、`... then permit` | 対象外 |
| 送信元 NAT ルールセット | `set security nat source rule-set rs1 from zone trust`、`... to zone untrust`、`... rule r1 match ... then source-nat address <ip>` | `set security nat source rule-set rs1 from zone trust ... then source-nat interface\|pool` | 対象外 |
| セキュリティスクリーン | `set security screen ids-option edge tcp syn-flood attack-threshold 100`、`set security zones security-zone untrust screen edge` | 同等 | 対象外 |
| IKE／IPsec VPN | `set security ike proposal\|policy\|gateway ...`、`set security ipsec proposal\|policy\|vpn <name> bind-interface st0.0 ...` | 同じ階層モデル | 対象外 |

## ルーティングと運用確認

| 操作 | arca-firewall（`arcafwctl`） | Junos SRX | arca-router |
| --- | --- | --- | --- |
| 静的／ECMP ルート | `set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2` | 同等 | 同等 |
| BGP ネイバー | `set protocols bgp group EBGP type external`、`set protocols bgp group EBGP neighbor 198.51.100.2 peer-as 65002` | 同等 | 同等 |
| VRF／routing-instances | `set routing-instances BLUE instance-type vrf`、`set routing-instances BLUE interface host-eth2` | 同等 | 同等 |
| インターフェース表示 | `show interfaces terse`、`show interfaces <name>` | `show interfaces terse`、`show interfaces <name>` | `show interfaces terse` |
| 経路／BGP 表示 | `show route`、`show bgp summary` | `show route`、`show bgp summary` | `show route`、`show bgp summary` |
| ポリシー表示・照合 | `show security policies [detail]`、`show security policy-match ...`、`show security policies diagnostics` | `show security policies [detail]`、`show security match-policies ...` | 対象外 |
| セッション・破棄統計 | `show security flow session [summary\|top-talkers]`、`show security flow drop-statistics` | `show security flow session [summary]` | 対象外 |
| コミット履歴・監査・状態 | `show system commit`、`show system audit [limit N]`、`show system status` | `show system commit`、`show system status` | `show system commit`、`show system status` |

## 標準構文と旧 v0.x 短縮構文の対応

v0.49 系では互換エイリアスとして旧短縮構文も引き続き受け付けるが、新規構築や文書では標準の SRX 風構文を使う。

| 領域 | 標準構文（推奨） | 旧短縮構文（互換エイリアス） |
| --- | --- | --- |
| ゾーンのインターフェース指定 | `set security zones security-zone <zone> interfaces <iface>` | `set security zones security-zone <zone> interface <iface>` または `set interfaces <iface> zone <zone>` |
| インターフェースアドレス設定 | `set interfaces <iface> unit 0 family inet address <cidr>` | `vpp-ifaces.conf` のみでの指定（VPP ホストインターフェース作成用として引き続き利用可能） |
| NAT ルール | `set security nat source\|destination\|static rule-set <rs> ...` | `set security nat snat\|dnat\|static <name> ...` |
| IPsec VPN | `set security ike ...`＋`set security ipsec vpn ... bind-interface st0.0 ...` | `set ipsec profile <name> ...` |
| 候補へのロールバック | `rollback load <N>`（`arca-router` と共通） | `rollback <N>`（`arca-firewall` ではこちらも候補復元のみ） |
| 組み込みアプリケーション | `arca-https`、`arca-http`、`arca-dns`、`arca-ssh` | `applications application <name>` の個別定義 |
