# Junos SRX との CLI 対応表

[English](cli-comparison.md) | 日本語

このページでは、よく使う操作について、`arcafwctl` のコマンドと、同じ操作に
Junos SRX で使うコマンドを対応させています。コマンドそのものの説明は
[CLI リファレンス](cli.ja.md)を参照してください。

arca-firewall の列は、デーモンの設定エンジンで実行して確認しています。Junos SRX
の列は、Junos の実機や特定の Junos リリースでは確認していません。正確な
リファレンスではなく、目安として使ってください。実装と照らし合わせて確認した
違いは、[Junos SRX との違い](cli.ja.md#junos-srx-との違い)にまとめています。

## モード、階層移動、候補設定

| 操作 | arca-firewall（`arcafwctl`） | Junos SRX | 備考 |
| --- | --- | --- | --- |
| 設定モードの開始と終了 | `configure`、`exit` | `configure`、`exit` | arca-firewall の `configure` は、そのセッションで設定をロックします |
| ロックして編集し、終了時に未コミットの変更を破棄 | `configure exclusive` | `configure exclusive` | arca-firewall は確認の質問をせずに破棄します。その間、ほかのセッションは共有の候補設定を編集できません |
| セッション専用の候補設定を編集 | `configure private`、`update` | `configure private`、`update` | コミット時にその後のコミットとマージし、競合は拒否します。競合した後、arca-firewall は `update` を実行するまで専用の候補設定を変えません |
| 階層の移動 | `edit <path>`、`up`、`top` | `edit <path>`、`up`、`top` | |
| 補完とヘルプ | Tab、`?`、一意に決まる省略形 | Tab または Space、`?`、一意に決まる省略形 | |
| 候補設定の表示 | `show`、`show \| display set` | `show`、`show \| display set` | 現在の `[edit ...]` 以下が対象です |
| コミット済み設定の表示 | `show configuration [path]`、`show configuration [path] \| display set` | `show configuration [path]`、`show configuration [path] \| display set` | arca-firewall では、パスを指定したときの表示形式は `\| display set` だけです |
| 候補設定の一部の表示 | 設定モードの `show configuration <path>`、`edit <path>` 内の `show` | 設定モードの `show <path>`、`edit <path>` 内の `show` | arca-firewall の設定モードでは、`show <path>` は運用コマンドとして動作します |
| 差分の表示 | `show \| compare`、`show \| compare rollback <n>` | `show \| compare`、`show \| compare rollback <n>` | |
| 読み込み | `load set\|merge\|override <file\|terminal>` | `load set\|merge\|override <file\|terminal>` | `merge` と `override` は、波括弧形式と set コマンドのどちらも読み込みます。edit の階層の中では、入力は常にその階層からの相対指定です。`replace`、`update`、`patch` はありません |
| 保存 | `save <file>` | `save <file>` | arca-firewall は、秘密情報をマスクした set コマンドを書き出します。このファイルを読み込むと、変更のないステートメントの秘密情報だけが引き継がれます |
| 設定モードからの運用コマンド | `run show ...` | `run <command>` | |
| 並べ替え、名前の変更、無効化 | `insert ... before\|after ...`、`rename ... to ...`、`activate`、`deactivate` | `insert`、`rename`、`activate`、`deactivate` | arca-firewall ではセキュリティポリシーだけが対象です |
| 検証 | `commit check`、`commit check detail` | `commit check` | `detail` を付けると、ポリシーへの影響の報告と回帰テストが加わります |
| コミット | `commit`、`commit comment <text>`、`commit confirmed [minutes]`、`commit and-quit` | `commit`、`commit comment <text>`、`commit confirmed [minutes]`、`commit and-quit` | arca-firewall の確認待ち時間の既定値は 10 分です。Junos と同じく、確認待ちの間も候補設定を編集できます。`commit check` では確定しません |
| 過去のリビジョンの読み込み | `rollback <n>`、`rollback load <n>` | `rollback <n>` | 候補設定に読み込むだけです。反映には `commit` が必要です |
| レスキュー設定 | `request system configuration rescue save`、`rollback rescue` | `request system configuration rescue save`、`rollback rescue` | [運用](operations.ja.md#レスキュー設定)を参照してください |
| バックアップと復元 | `arcafwctl backup <file>`、`arcafwctl restore <file>` | — | [運用](operations.ja.md#バックアップと復元)を参照してください |

## インターフェース、ゾーン、ポリシー、NAT

| 操作 | arca-firewall（`arcafwctl`） | Junos SRX |
| --- | --- | --- |
| インターフェースのアドレス | `set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24` | `set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24` |
| VLAN サブインターフェース | `set interfaces host-eth1 unit 100 vlan-id 100 family inet address 192.0.3.1/24` | `set interfaces ge-0/0/0 vlan-tagging`、`set interfaces ge-0/0/0 unit 100 vlan-id 100 family inet address 192.0.3.1/24` |
| LACP ボンド | `set interfaces host-eth2 ether-options 802.3ad ae0`、`set interfaces ae0 aggregated-ether-options lacp active` | `set interfaces ge-0/0/1 gigether-options 802.3ad ae0`（機種によっては `ether-options`）、`set interfaces ae0 aggregated-ether-options lacp active` |
| ゾーンへの割り当て | `set security zones security-zone trust interfaces host-eth1` | `set security zones security-zone trust interfaces ge-0/0/0.0` |
| ファイアウォール自身へのサービス | `set security zones security-zone mgmt host-inbound-traffic system-services ssh` | `set security zones security-zone mgmt host-inbound-traffic system-services ssh` |
| 透過ブリッジ | `set bridge-domain br100 domain-id 100 interface host-eth3 host-eth4` | レイヤー 2 透過モード。ステートメントは異なります |
| グローバルアドレス | `set security address-book global address web 192.0.2.10/32` | `set security address-book global address web 192.0.2.10/32` |
| セキュリティポリシーの条件 | `set security policies from-zone trust to-zone untrust policy allow-https match application arca-https` | `set security policies from-zone trust to-zone untrust policy allow-https match source-address any destination-address any application junos-https` |
| セキュリティポリシーのアクション | `set security policies from-zone trust to-zone untrust policy allow-https then permit` | `set security policies from-zone trust to-zone untrust policy allow-https then permit` |
| 送信元 NAT | `set security nat source rule-set rs1 from zone trust`、`... to zone untrust`、`... rule r1 match source-address 192.0.2.0/24`、`... rule r1 then source-nat address 198.51.100.1` または `... rule r1 then source-nat interface` | ルールセットの構造は同じで、`then source-nat interface` または `then source-nat pool <pool>` を使います |
| スクリーン | `set security screen ids-option edge tcp syn-flood attack-threshold 100`、`set security zones security-zone untrust screen edge` | `set security screen ids-option edge tcp syn-flood attack-threshold 100`、`set security zones security-zone untrust screen edge` |
| IKE と IPsec VPN | `set security ike proposal\|policy\|gateway ...`、`set security ipsec proposal\|policy\|vpn <name> bind-interface st0.0 ...` | 階層は同じですが、キーワードの一部が異なります。たとえばゲートウェイの指定は、arca-firewall では `local-interface` と `remote-address`、Junos では `external-interface` と `address` です |

arca-firewall のポリシーの `match` では、`source-address`、
`destination-address`、`application` をそろえる必要はありません。指定しなかった
項目は、すべてに一致します。Junos と同じく `source-address any`、
`destination-address any`、`application any` と書くこともできます。CLI が受け付けるスクリーンのオプションが、すべて
実際に適用されるわけではありません。詳しくは
[スクリーンとゾーン保護](dos.ja.md)を参照してください。

## 論理システム

論理システムは、リリース 1.2.0 で追加した Experimental の機能です。
[論理システム](logical-systems.ja.md)を参照してください。

| 操作 | arca-firewall（`arcafwctl`） | Junos SRX | 補足 |
| --- | --- | --- | --- |
| 論理インターフェースを論理システムに割り当てる | `set interfaces eth1 unit 11 vlan-id 11`、`set interfaces eth1 unit 11 family inet address 10.11.1.1/24`、`set logical-systems LS1 interfaces eth1 unit 11` | `set logical-systems LS1 interfaces ge-0/0/1 unit 11 vlan-id 11 family inet address 10.11.1.1/24` | arca-firewall では、ユニットとアドレスをルートシステムで設定します |
| 論理システムのゾーン、ポリシー、NAT、アプリケーション、静的経路 | `set logical-systems LS1 security ...`、`set logical-systems LS1 applications ...`、`set logical-systems LS1 routing-options static route ...` | `logical-systems LS1` の下の同じ階層 | arca-firewall の論理システムには、`routing-instances` とルーティングプロトコルがありません |
| ユーザーを論理システムに結び付ける | `set system login class ls1-admin logical-system LS1`、`set system login user alice class ls1-admin` | 同じステートメント。ユーザーの下に `authentication` があります | ユーザーは OS のアカウントです。権限は `system rbac` で与えます |
| 論理システムの資源を制限する | `set system security-profile small flow-session maximum 1000 reserved 200`、`set system security-profile small logical-system LS1` | 同じステートメント | arca-firewall が制限するのは、`zone`、`policy`、`flow-session`、3 種類の NAT ルールです |
| 各システムの使用量を表示する | `show system security-profile all-resource logical-system all` | `show system security-profile all-resource logical-system all` | 列が異なります |
| 論理システムのポリシーやセッションを表示する | `show security policies logical-system LS1`、`show security flow session logical-system all` | `show security policies logical-system LS1`、`show security flow session logical-system all` | |

## アプリケーション識別

アプリケーション識別は、リリース 1.2.0 より後に追加した Experimental の機能で、
リリースには含まれていません。
[アプリケーション識別](application-identification.ja.md)を参照してください。

| 操作 | arca-firewall（`arcafwctl`） | Junos SRX | 補足 |
| --- | --- | --- | --- |
| アプリケーションを既定のポートで許可する | `set security policies from-zone trust to-zone untrust policy web match dynamic-application [ junos:HTTP junos:SSL ]`、`set security policies from-zone trust to-zone untrust policy web then permit` | 同じステートメント。`match source-address any destination-address any application junos-defaults` を併せて指定します | arca-firewall は、Junos が commit で補うのと同じく `application junos-defaults` を補います。識別するアプリケーションは 7 つです |
| アプリケーションをすべてのポートで拒否する | `set security policies from-zone trust to-zone untrust policy nossh match application any dynamic-application junos:SSH`、`set security policies from-zone trust to-zone untrust policy nossh then deny` | 同じステートメント | arca-firewall は、リセットを送らずにセッションを閉じます |
| セッションのアプリケーションを表示する | `show security flow session`、`show security flow session dynamic-application junos:HTTP` | `show security flow session extensive`、`show security flow session dynamic-application junos:HTTP` | arca-firewall は、セッションの表に `APPLICATION` 列を加えます |
| フローを決めるポリシーを調べる | `show security match-policies from-zone trust to-zone untrust source-ip 192.0.1.2 destination-ip 192.0.2.2 source-port 40000 destination-port 443 protocol tcp dynamic-application junos:SSL` | 同じコマンド | 表示形式が異なります。`dynamic-application` を省くと、arca-firewall は識別前の判定を表示します |
| アプリケーションごとのセッション数を表示する | `show services application-identification statistics applications` | `show services application-identification statistics applications` | arca-firewall が数えるのは、VPP の起動からのセッション数だけです |
| 識別のカウンタを表示する | `show services application-identification counter` | `show services application-identification counter` | カウンタの内容が異なります |

## ルーティングと運用コマンド

| 操作 | arca-firewall（`arcafwctl`） | Junos SRX |
| --- | --- | --- |
| スタティックルート | `set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2` | `set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2` |
| BGP ネイバー | `set protocols bgp group EBGP type external`、`set protocols bgp group EBGP neighbor 198.51.100.2 peer-as 65002` | `set protocols bgp group EBGP type external`、`set protocols bgp group EBGP neighbor 198.51.100.2 peer-as 65002` |
| VRF | `set routing-instances BLUE instance-type vrf`、`set routing-instances BLUE interface host-eth2` | `set routing-instances BLUE instance-type virtual-router` または `vrf`、`set routing-instances BLUE interface ge-0/0/2.0` |
| インターフェース | `show interfaces terse`、`show interfaces <name>` | `show interfaces terse`、`show interfaces <name>` |
| 経路と BGP | `show route`、`show bgp summary` | `show route`、`show bgp summary` |
| ポリシー | `show security policies [detail]` | `show security policies [detail]` |
| フローに一致するポリシーの確認 | `show security match-policies ...`、`show security policy-match ...` | `show security match-policies ...` |
| 隠れているポリシーと未使用のポリシー | `show security policies diagnostics` | `show security shadow-policies ...` |
| セッション | `show security flow session [summary]`、`show security flow session top-talkers` | `show security flow session [summary]` |
| 破棄の理由 | `show security flow drop-statistics` | — |
| コミット履歴 | `show system commit` | `show system commit` |
| 監査ログ | `show system audit [limit <n>]` | — |
| デーモンとデータプレーンの状態 | `show system status` | — |
| バージョン | `show version`、`arcafwctl --version` | `show version` |

## 正規の構文と従来の短縮構文

短縮形も受け付け、同じ設定になります。新しい設定には正規の構文を使って
ください。`show configuration | display set` は正規の構文で出力します。

| 対象 | 正規の構文 | 短縮形 |
| --- | --- | --- |
| ゾーン | `set security zones security-zone <zone>` | `set zone <zone>` |
| ゾーンのインターフェース | `set security zones security-zone <zone> interfaces <iface>` | `set security zones security-zone <zone> interface <iface>`、`set interfaces <iface> zone <zone>`、`set interface <iface> zone <zone>` |
| アドレス帳 | `set security address-book <name> address <ip-or-cidr>` | `set address-book <name> address <ip-or-cidr>` |
| アプリケーション | `set applications application <name> protocol <proto> [destination-port <port>]` | `set application <name> protocol <proto> [destination-port <port>]` |
| アプリケーションセット | `set applications application-set <name> application <application>` | `set application-set <name> application <application>` |
| セキュリティポリシー | `set security policies from-zone <src> to-zone <dst> policy <name> match ...` と `... then <permit\|deny>` | `set policy <src> <dst> <name> match ... then <permit\|deny>` |
| 名前付き NAT ルール | `set security nat snat\|dnat\|static <name> ...` | `set nat snat\|dnat\|static <name> ...` |
| IPsec プロファイル | `set security ipsec profile <name> ...` | `set ipsec profile <name> ...` |
| フローの設定 | `set security flow session-limit <n>`、`set security flow timeout <name> <seconds>` | `set flow session-limit <n>`、`set flow timeout <name> <seconds>` |
| ホスト名 | `set system host-name <name>` | `set system hostname <name>` |

名前付き NAT ルールと IPsec プロファイルは、`security nat ... rule-set` や
`security ike`、`security ipsec vpn` の階層とは別に残っている以前からの
ステートメントです。これらの階層には変換されません。詳しくは [NAT](nat.ja.md)
と [IPsec](ipsec.ja.md) を参照してください。
