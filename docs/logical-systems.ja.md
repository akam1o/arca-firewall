# 論理システム

[English](logical-systems.md) | 日本語

論理システムは、1 台の arca-firewall の中に作る仮想ファイアウォールです。
セキュリティゾーン、ポリシー、アドレス帳、アプリケーション、NAT ルール、
スクリーン、静的経路を論理システムごとに持ち、ルーティングテーブルも別に
なります。論理システムのユーザーは自分のシステムだけを表示・変更でき、
セキュリティプロファイルでシステムが使える資源を制限します。構文は Junos SRX の
`logical-systems` に合わせています。

論理システムは Experimental です。リリース 1.2.0 で追加しました。リリース 1.2.0 の
判定試験では、ラボ項目 `logical-systems` が Debian 12 と 13 で合格しましたが、
検証が残る項目があります。実行した試験と残る項目は[検証](#検証)に、対応状況は
[機能対応表](feature-matrix.ja.md)に記載しています。

## 論理システムに属するもの

どの論理システムにも属さない設定が、ルートシステムです。インターフェース、
システムの設定、下表にないものはすべてルートシステムが持ちます。

| 対象 | 論理システム | ルートシステム |
| --- | --- | --- |
| インターフェース | ルートシステムから割り当てられた論理インターフェースを使います | すべてのインターフェース、VLAN、アドレスを定義し、ユニットを論理システムに割り当てます |
| ルーティングテーブル | テーブルを 1 つ持ち、静的経路を設定できます | テーブル ID を決めます。ルーティングプロトコル、VRF、マルチ WAN はルートシステムのものです |
| セキュリティゾーン、ポリシー、アドレス帳、アプリケーション、NAT、スクリーン | システムごとに持ちます。名前はほかのシステムと無関係です | ルートシステムのものを持ちます |
| セッション上限、タイムアウト、IPsec、WireGuard、QoS、DHCP、Suricata、脅威フィード、HA、管理機能 | 使えません | すべてルートシステムが持ちます |
| ユーザーとセキュリティプロファイル | 設定できません | ユーザーを論理システムに結び付け、資源を制限します |

2 つの論理システムで、ゾーン、ポリシー、アドレス、ルールに同じ名前を付け、
同じ IP アドレスを使えます。パケットは、到着したゾーンのシステムに属し、
同じシステムのゾーンにだけ転送されます。

## 論理システムの作成

ルートシステムがインターフェースを定義し、ユニットを論理システムに割り当てます。
論理システムのそれ以外の設定は、`logical-systems <name>` の下に、ルートシステムと
同じステートメントで書きます。

```
set interfaces eth1 unit 11 vlan-id 11
set interfaces eth1 unit 11 family inet address 10.11.1.1/24
set interfaces eth2 unit 11 vlan-id 11
set interfaces eth2 unit 11 family inet address 10.11.2.1/24

set logical-systems LS1 interfaces eth1 unit 11
set logical-systems LS1 interfaces eth2 unit 11
set logical-systems LS1 security zones security-zone trust interfaces eth1.11
set logical-systems LS1 security zones security-zone untrust interfaces eth2.11
set logical-systems LS1 security policies from-zone trust to-zone untrust policy allow match source-address any
set logical-systems LS1 security policies from-zone trust to-zone untrust policy allow match destination-address any
set logical-systems LS1 security policies from-zone trust to-zone untrust policy allow match application any
set logical-systems LS1 security policies from-zone trust to-zone untrust policy allow then permit
set logical-systems LS1 routing-options static route 0.0.0.0/0 next-hop 10.11.2.254
```

`edit logical-systems LS1` で論理システムの階層に入ると、接頭辞を省いた同じ
コマンドで同じ候補設定になります。`show`、`show | display set`、
`show configuration logical-systems LS1`、`load`、`delete`、ポリシーの
`deactivate`・`insert`・`rename` も同じ階層で使えます。

- 名前は英字で始まり、英字、数字、`-`、`_` を続けて 16 文字までです。`all`、
  `root`、`root-logical-system`、`default`、`local`、`any` は予約されています。
  論理システムは 32 個まで作れます。
- `set logical-systems <name> interfaces <interface> unit <unit>` は、ユニットを
  1 つ論理システムに割り当てます。ユニット 0 はインターフェースそのものです。
  インターフェースはルートシステムのルーティングテーブルを離れ、論理システムの
  テーブルに入ります。ルートシステムのゾーンか VRF、またはほかの論理システムに
  属するインターフェースは拒否します。ブリッジドメインとボンドのメンバーも
  拒否します。
- 新しい論理システムには、VRF と WAN リンクが使っていない最小のルーティング
  テーブル ID を割り当てます。設定には `set logical-systems <name> table <id>`
  と表示されます。1～65535 の別の ID に変更できますが、削除はできません。
- 論理システムのゾーンに入れられるのは、そのシステムのインターフェースだけです。
  ポリシー、NAT ルール、ゾーンは、同じシステムのアドレス、アプリケーション、
  スクリーンを参照します。ルートシステムとほかのシステムのオブジェクトは
  見えません。
- `delete logical-systems <name>` は、システムとその中の設定をすべて削除します。
  そのシステムのセッションは閉じます。インターフェースはゾーンのない状態で
  ルートシステムのルーティングテーブルに戻るので、ルートシステムがゾーンに
  入れるまで通信は破棄されます。

論理システムで使えるステートメントは次のとおりです。これ以外は、理由を示して
拒否します。

| ステートメント | 補足 |
| --- | --- |
| `interfaces <interface> unit <unit>` | ルートシステムだけが設定できます |
| `table <id>` | ルートシステムだけが設定できます |
| `security zones security-zone <name>` | `interfaces` と `screen`。`host-inbound-traffic` はありません。ファイアウォール自身への通信はルートシステムが制御します |
| `security policies from-zone <zone> to-zone <zone> policy <name>` | `match` と `then` はルートシステムと同じです。ゾーン `local`、`inspect`、`scheduler-name` は使えません |
| `security address-book global` | アドレスとアドレスセット。`dns-name` は使えません |
| `applications` | アプリケーションとアプリケーションセット。定義済みの `arca-*` アプリケーションを使えます。その名前で新しく定義することはできません |
| `security nat` | 送信元・宛先・静的の各ルールとルールセット、プール。ゾーン `local` を含むルールは使えません |
| `security screen ids-option <name>` | ルートシステムと同じです |
| `routing-options static route <prefix>` | `next-hop`。`next-table` と `bfd` は使えません。ルートシステムと同じく、デーモンは commit から約 1 秒以内に経路を VPP へ設定します（[ルーティング](routing.ja.md#経路を-vpp-に反映する流れ)） |

## 論理システムのユーザー

ログインクラスで、ユーザーを論理システムに結び付けます。

```
set system login class ls1-admin logical-system LS1
set system login user alice class ls1-admin
set system rbac user alice role admin
```

ユーザーは、`arcafwctl` を実行した OS のアカウントです。デーモンは、CLI ソケットの
接続元の資格情報からアカウント名を取得します（[認証](history-rbac.ja.md)）。
RBAC が有効な場合、参照、編集、commit ができるかどうかは、これまでどおり
`system rbac` のロールで決まります。`system login` にはパスワード、鍵、権限の設定はありません。それらは
OS のアカウントとロールが持ちます。root またはデーモンのアカウントで動く
プロセスは任意のユーザー名を名乗れるので、この結び付けでは制限されません。

論理システムに結び付けたユーザーは、CLI で、その論理システムがファイアウォール
全体であるかのように操作します。

```
alice> show configuration | display set
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone trust interfaces eth1.11
set security zones security-zone untrust interfaces eth2.11
set security policies from-zone trust to-zone untrust policy allow match application any
set security policies from-zone trust to-zone untrust policy allow then permit
alice> configure
alice# set applications application blocked protocol udp destination-port 41002
alice# set security policies from-zone trust to-zone untrust policy block match application blocked
alice# set security policies from-zone trust to-zone untrust policy block then deny
alice# insert security policies from-zone trust to-zone untrust policy block before policy allow
alice# commit
```

- コマンドに `logical-systems <name>` の接頭辞は付けません。名前はシステム名なしで
  表示され、エラーメッセージも同じ名前を使います。
- `configure` は常に専用の候補設定を開きます
  （[専用の設定モード](cli.ja.md#専用と排他の設定モード)）。
  `commit` は論理システムの変更だけを反映します。論理システムの外を変える
  commit は拒否します。`update` はその後に commit された変更を取り込み、
  `rollback`（または `rollback 0`）はセッションの変更を破棄します。
  `commit check`、`commit and-quit`、`commit comment` も使えます。
- 設定できるのは、システムの `security`、`applications`、`routing-options` です。
  インターフェースとテーブルは
  `permission denied: the root system gives logical system "LS1" its interfaces`
  で拒否します。
- 実行できる表示コマンドは、`show version`、`show configuration [| display set]`、
  `show security policies`、`policy-match`、`match-policies`、
  `policy-diagnostics`、`zones`、`screen`、`nat`、`address-book`、
  `applications`、`flow session`、`show system security-profile` です。
  どれも論理システムのものだけを表示します。ポリシーとそのヒット数、
  セッション、NAT ルール、セキュリティプロファイルの自分の行です。
- それ以外は `permission denied` で拒否します。`show interfaces`、`show route`、
  `show system status`、ほかの論理システムを指定する引数、`commit confirmed`、
  `rollback <n>`、`load override`、`configure exclusive`、
  `show configuration | display json` などです。
- REST、gNMI、NETCONF、Web UI は、論理システムに結び付けたユーザーを
  `permission denied: user "alice" is bound to logical system "LS1", which is managed from the CLI`
  で拒否します。gRPC の `Execute` は上記の表示コマンドを実行できますが、
  セッションを持たないので編集はできません。API トークンはログインユーザーでは
  ないので、常にルートシステムを操作します。
- 監査ログは、このユーザーのコマンドに `[logical-system <name>]` を付けます。

論理システムの commit は、次の場合にルートシステムを待ち、その旨を表示します。

| 状態 | メッセージ |
| --- | --- |
| ルートシステムのユーザーが設定ロックを持っている | `configuration is locked by ...` |
| 共有の候補設定に未コミットの変更がある | `the shared candidate has uncommitted changes; ...` |
| ルートシステムの `commit confirmed` が確認待ち | `a confirmed commit of the root system is pending; ...` |
| 別の commit が論理システムの同じステートメントを変更した | `the changes conflict with the configuration committed since: ...`。`update` を使います |

ルートシステムがユーザーのクラスを変更するか、ユーザーを削除すると、そのユーザーが
開いている専用の候補設定は、次のコマンドで破棄されます。
`system login user` を削除したユーザーは論理システムに結び付かなくなり、
`system rbac` のロールを持つルートシステムのユーザーになります。アクセスを
止める場合は、ロールかアカウントも削除してください。

## セキュリティプロファイル

セキュリティプロファイルは、結び付けたシステムの資源を制限します。制限は
システムごとに適用されます。同じプロファイルを結び付けた 2 つのシステムが、
上限を分け合うことはありません。1 つのシステムに結び付けられるプロファイルは
1 つです。

```
set system security-profile small flow-session maximum 1000 reserved 200
set system security-profile small policy maximum 100
set system security-profile small zone maximum 8
set system security-profile small nat-source-rule maximum 20
set system security-profile small logical-system LS1
set system security-profile small logical-system LS2
set system security-profile core flow-session reserved 20000
set system security-profile core root-logical-system
```

| 資源 | 数える対象 | 検査する時点 |
| --- | --- | --- |
| `zone` | システムのセキュリティゾーン | commit 時 |
| `policy` | システムのセキュリティポリシー | commit 時 |
| `nat-source-rule`、`nat-destination-rule`、`nat-static-rule` | 種類ごとの NAT ルール | commit 時 |
| `flow-session` | システムのセッション | データプレーンが新しいセッションごとに検査します |

- `maximum` は、システムが持てる上限です。設定の資源が上限を超える commit は
  拒否します。たとえば
  `logical system "LS1" has 2 nat-source-rule entries, more than the maximum 1 of security-profile "small"`
  です。論理システムのユーザーの commit でも同じです。
- `reserved` は、ほかのシステムが使えない予約分です。`maximum` 以下で
  なければなりません。各システムの使用量と予約の合計がファイアウォールの容量を
  超える commit は拒否します。容量は、ゾーン 64 個、ポリシー 4,096 個、NAT ルール
  256 個、セッションは `security flow session-limit` の値です。
- プロファイルのないシステムと、資源の上限を指定していないシステムは、
  ファイアウォールの容量だけで制限されます。
- Junos のセキュリティプロファイルにあるほかの資源は受け付けません。

### セッションの上限

セッションは、それを許可したポリシーのシステムに属します。データプレーンは
システムごとにセッションを数え、新しいセッションごとに次の順で判定します。

1. 確立済みのセッションのパケットは転送します。上限によってセッションを
   閉じることはありません。
2. ほかのシステムのゾーンから出ていくパケットは破棄します（`BETWEEN SYSTEMS`）。
3. どのポリシーも許可しないパケットは、これまでどおり破棄します。上限には
   数えません。
4. システムが `maximum` に達している場合は破棄します（`MAXIMUM`）。
5. セッションテーブルが満杯か、空きがすべてほかのシステムの予約分である場合は
   破棄します（`FULL OR RESERVED`）。

システムが予約して使っていないセッションは、そのシステムのために空けてあります。
`maximum` を現在の使用量より下げても、セッションは閉じません。使用量が上限を
下回るまで、新しいセッションを拒否します。

すべてのワーカーが同じカウンタを更新します。上限の検査とセッションの作成は、
1 つの不可分な操作ではありません。複数のワーカーが同じシステムのセッションを
同時に作ると、システムは上限をワーカー数程度まで超えることがあります。ラボの
試験はフローを 1 つずつ送るので、そこでは数が正確に一致します。

## HA

HA はルートシステムが設定します（[HA](ha.ja.md)）。論理システムのセッションも、
ほかのセッションと同じように待機側へ同期します。

- 待機側は、同期されたセッションを、それを許可したポリシーが待機側の設定で
  属するシステムに数えます。待機側にそのポリシーがなければ、ルートシステムに
  数えます。
- 同期されたセッションは、待機側のシステムが `maximum` に達していても
  取り込みます。アクティブ側で確立済みのセッションを、切り替えで閉じない
  ためです。切り替え後は、使用量が上限を下回るまで新しいセッションを拒否します。
- 同じセッションを繰り返し同期しても、1 個として数えます。同期で削除された
  セッションは、システムの数から引きます。
- 上限で破棄した数、テーブルが満杯か予約済みで破棄した数、システム間で破棄した
  数は、ノードごとの値で、同期しません。切り替え後の
  `show system security-profile` は、新しいアクティブ側が破棄した数を表示します。

## 表示コマンド

ルートシステムのユーザーには、既定でルートシステムを表示します。次のコマンドは、
最後の引数に `logical-system <name>` か `logical-system all` を指定できます。
`show security policies`、`policy-match`、`match-policies`、
`policy-diagnostics`、`zones`、`screen`、`nat`、`address-book`、`applications`、
`flow session` です。`all` では、`Logical system: <name>` の行に続けて各システムの
出力を表示します。`all` は `| display <format>` と併用できません。ほかの表示
コマンドはファイアウォール全体を表示するもので、この引数を拒否します。

```
show security flow session summary logical-system LS1
show security policies logical-system all
show system security-profile logical-system all
show system security-profile flow-session logical-system LS1
show configuration logical-systems LS1
```

`show system security-profile [<resource>|all-resource] [logical-system <name>|all]`
は、各システムの使用量を表示します。

```
LOGICAL SYSTEM       SECURITY PROFILE  RESOURCE      USAGE  RESERVED  MAXIMUM
root-logical-system  -                 flow-session  2      0         -
LS1                  small             flow-session  4      0         4
LS2                  -                 flow-session  6      0         -

Packets dropped at the limits of flow-session:
LOGICAL SYSTEM       MAXIMUM  FULL OR RESERVED  BETWEEN SYSTEMS
root-logical-system  0        0                 5
LS1                  2        0                 2
LS2                  0        0                 2
```

システム間の破棄は、パケットが来たシステムの数として数えます。
`show security dataplane consistency` が照合するフィンガープリントには、
各ゾーンのシステムとセッションの上限が含まれます。

メトリクスのエンドポイントは同じ値を出力します
（[データプレーンの状態確認](dataplane-health.ja.md)）。

```
arca_firewall_logical_system_sessions_active{logical_system="LS1"} 4
arca_firewall_logical_system_sessions_maximum{logical_system="LS1"} 4
arca_firewall_logical_system_sessions_reserved{logical_system="LS1"} 0
arca_firewall_logical_system_drops_total{logical_system="LS1",reason="maximum"} 2
arca_firewall_logical_system_drops_total{logical_system="LS1",reason="full_or_reserved"} 0
arca_firewall_logical_system_drops_total{logical_system="LS1",reason="isolation"} 2
```

ルートシステムのラベルは `root` です。

## 制限事項

- 論理システム同士は接続されません。論理トンネルインターフェースはありません。
  2 つのシステムの間、論理システムとルートシステムの間の通信は、ファイアウォールを
  出て外部のルーターを経由して戻る必要があります。
- ファイアウォール自身への通信（ゾーン `local`、`host-inbound-traffic`、
  管理アクセス）は、ルートシステムだけが制御します。
- `inspect`（Suricata）、スケジューラー、アドレス帳の DNS 名、`next-table`、BFD、
  ルーティングプロトコル、IPsec、WireGuard、QoS、DHCP、NAT64、NPTv6、CGNAT は、
  論理システムでは使えません。論理システムのインターフェースは、ブリッジ
  ドメインとボンドのメンバーにできません。
- 論理システムの名前は、システム名を前に付けて保存します。システム名を含めて、
  ゾーン名は 47 文字、1 つのポリシーのゾーン名とポリシー名は合わせて 127 文字、
  NAT ルール名は 63 文字までです。全システムの合計で、ゾーン 64 個、ポリシー
  4,096 個、NAT ルール 256 個までです。
- セッションテーブル、セッションのタイムアウト、`security flow`、既定のポリシーで
  破棄したパケットの数は、ファイアウォール全体のものです。システムごとに
  持つのは、セッション数と上記の 3 つの破棄カウンタだけです。
- 論理システムのユーザーが使えるのは CLI だけです。
- ルートシステムが削除したインターフェースのアドレスは、VPP で削除するまで
  残ります（[制限事項](network.ja.md#制限事項)）。論理システムのインターフェースでも
  同じです。
- リリース 1.1.0 以前は論理システムを扱えません。論理システムを含む設定
  ファイルをエラーなしで読み込み、すべてのオブジェクトをルートシステムのものと
  して扱います。分離、上限、ユーザーの結び付けは失われます。ダウングレードの
  前に、論理システム、ログインクラス、セキュリティプロファイルを削除して
  ください。
- HA の 2 台構成で試験したのは、プラグインと HA マネージャーです
  （[HA の 2 台構成の実行結果](#ha-の-2-台構成の実行結果)）。デーモンが
  論理システムを含む設定を相手に同期する経路は、実行していません。

### Junos SRX との違い

- インターフェース、VLAN、アドレスは、ルートシステムが `interfaces` の下で
  設定します。`logical-systems <name> interfaces <interface> unit <unit>` は
  ユニットを割り当てるだけです。Junos では、ユニットとアドレスを論理システムの
  中で設定します。
- 論理システムが持つルーティングテーブルは 1 つで、ID は
  `logical-systems <name> table` に表示されます。`routing-instances` と
  ルーティングプロトコルはありません。
- 相互接続用の論理システムと `lt-` インターフェースはありません。
- `system login class` にあるのは `logical-system` だけです。権限は `system rbac`
  で与え、ユーザーに `authentication` はありません。
- `system security-profile` が制限するのは、`zone`、`policy`、`flow-session`、
  `nat-source-rule`、`nat-destination-rule`、`nat-static-rule` です。Junos の
  ほかの資源は拒否します。
- 論理システムのユーザーは常に専用の候補設定を編集します。
  `commit confirmed`、`rollback <n>`、`load override`、`configure exclusive` は
  使えません。
- `show ... logical-system root-logical-system` は受け付けません。ルート
  システムを表示するには、引数を省略します。
- `set system se` は、`services` と `security-profile` のどちらにも解釈できるので
  エラーになります。これまでのリリースは `services` に補完していました。
- テナントシステム（`tenants`）はありません。

## 検証

| 確認内容 | 区分 | 対象 |
| --- | --- | --- |
| `TestLogicalSystemSetFormatReadsBack`、`TestLogicalSystemHierarchyReadsBack`、`TestLogicalSystemNamesStayApart`、`TestRootCommandsLeaveLogicalSystemsAlone`、`TestLogicalSystemCommandsLeaveTheRestAlone`、`TestLogicalSystemRejections`、`TestLogicalSystemValidation`、`TestLogicalSystemLoginAndProfile`、`TestLogicalSystemNameFieldsAreSorted`、`TestLogicalSystemViewShowsOneSystem`、`TestReplaceLogicalSystemChangesOneSystem`、`TestReplaceLogicalSystemKeepsTheInterfacesOfOthers`、`TestLogicalSystemViewsMerge`、`TestLogicalSystemLocalText`（`internal/config`） | L1 | 2 つの表示形式のステートメントとその読み戻し、複数のシステムでの同じ名前、拒否する指定、commit 時のプロファイルの上限、1 つのシステムの表示と全体の設定への統合 |
| `TestLogicalSystemCompletion`（`internal/cli`）、`TestLogicalSystemXMLRoundTrip`（`internal/netconf`）、スキーマの試験（`internal/schema`） | L1 | 論理システムの内外での補完、ルートシステムの NETCONF XML、共通スキーマ |
| `TestRenderVPPConfigLogicalSystems`、`TestParseVPPShowRulesLogicalSystems`、`TestScopeKeepsOneSystem`（`internal/dataplane`） | L2 | プラグイン向けに書き込む行、プラグインのカウンタ、1 つのシステムのセッションとルール |
| `TestLogicalSystemUserSeesOneSystem`、`TestRootUserNamesTheSystemToShow`、`TestLogicalSystemUserEditsOneSystem`、`TestLogicalSystemCommitLeavesTheOtherSystems`、`TestLogicalSystemUserIsRefusedOutsideTheCLI`、`TestLogicalSystemBindingChange`（`internal/daemon`） | L2 | 結び付けたユーザーのコマンド、1 つのシステムの commit、競合、ロック、CLI 以外での拒否、結び付けの変更。データプレーンは代役です |
| `scripts/logical-systems-live.py`。`scripts/vpp-api-traffic.sh` が `VPP_TEST_LSYS=1` で実行します。リリース 1.2.0 から、リリース判定試験の `logical-systems` に含まれます | L3、L4 | プラグイン、デーモン、実パケット。下記の[ラボでの実行結果](#ラボでの実行結果)を参照してください |
| `scripts/logical-systems-pair.py` と `TestVPPLogicalSystemDeltaLive`（`internal/dataplane`）。`scripts/vpp-api-traffic.sh` が `VPP_TEST_PAIR=1 VPP_TEST_LSYS_PAIR=1` で実行します。リリース 1.2.0 から、リリース判定試験の `logical-systems` に含まれます | L3、L4 | 2 つの VPP のプラグイン、HA マネージャー、実パケット。下記の[HA の 2 台構成の実行結果](#ha-の-2-台構成の実行結果)を参照してください |

- プラグインに関わる単体試験は、代役のデータプレーンを使います。分離、上限、
  カウンタを実際に測定しているのは、ラボでの実行だけです。
- 論理システムのスクリーンとアプリケーション、論理システムを通る TCP には、
  実パケットの試験がありません。ラボでの実行が送るのは UDP です。論理システムの
  ICMP、静的 NAT、宛先 NAT も送っていません（`NOT_RUN`）。

### ラボでの実行結果

コミット `546896a`、2027-01-02 に実行、区分は L3 と L4 です。プラグインと
デーモンはパッケージのものではなくラボでビルドしたものなので、この実行は
リリース判定試験の実行ではありません。

| 項目 | 値 |
| --- | --- |
| ファイアウォール | VM 1 台、Debian 13.8（trixie）、カーネル 6.12.122+deb13-amd64、6 vCPU |
| VPP | v26.10.0-58~g939f95e2d。`scripts/vpp-api-traffic.sh` が、専用の名前空間で独自のインスタンスを起動します。メインスレッドだけの構成と、ワーカー 1・2・4 個の構成で実行しました |
| ビルド | プラグインはファイアウォール上で、VPP 26.10 のヘッダーを使い `scripts/build-plugin.sh` でビルドしました。`arca-firewalld` は同じツリーから Go 1.26.0 でクロスコンパイルしました。`show version` は `arca-firewalld version: dev` を表示しました |
| インターフェース | AF_PACKET のホストインターフェース `host-edge1` と `host-edge2`。それぞれ veth でネットワーク名前空間につながります。ルートシステムはタグなしのインターフェース（192.0.1.0/24 から 192.0.2.0/24）を使います。`LS1` は VLAN 11、`LS2` は VLAN 12 のユニットを持ちます。どちらのユニットにも 10.11.1.1/24、2001:db8:11:1::1/64 と 10.11.2.1/24、2001:db8:11:2::1/64 を設定し、その先に同じアドレスのホストを置きます |
| ドライバー | `scripts/logical-systems-live.py`。パート A は、プラグインに指令を直接読み込ませます。デーモンは 2 つのシステムにまたがるルールを書き込まないためです。パート B は、デーモンの CLI ソケットへ、ルートシステムのユーザー、`alice`（`LS1`）、`bob`（`LS2`）としてコマンドを送ります |
| パケット | 各確認は、フローごとに UDP データグラムを 1 個だけ、再送なしで、1 フローずつ送ります。受信側のソケットに届いたデータグラム、受信側のインターフェースに届いたフレーム、応答を数えます。両方のリンクで、ファイアウォールが送ったすべてのフレームの VLAN タグを読み取ります。各データグラムは、受信側の VLAN で 1 回だけ出ていかなければなりません |

```bash
sudo env VPP_TEST_LSYS=1 VPP_TEST_WORKERS=2 \
  bash scripts/vpp-api-traffic.sh build/arca_fw_plugin.so build/arca-firewalld
```

ワーカー 0・1・2・4 個で、結果は同じでした。実パケットの確認 68 件で 168 個の
データグラムを送り、111 個が配送されて応答が戻り、57 個が破棄されました。
どの確認でも、3 つの数と VLAN は期待値と一致しました。システムごとの 6 つの数は、
セッション数、上限、予約、および上限で破棄した数、テーブルが満杯か予約済みで
破棄した数、システム間で破棄した数です。

| ステップ | 変更 | 期待値 | 実測結果 |
| --- | --- | --- | --- |
| A1 | プラグインに、`LS1` のゾーンから `LS2` のゾーンへの許可ルールと、その逆方向を読み込ませる | 破棄して数える。セッションは作らない | IPv4: 8 個を送信、受信 0 個。IPv6: 4 個を送信、受信 0 個。逆方向: 4 個を送信、受信 0 個。システム間の破棄: `LS1` 12、`LS2` 4。セッション 0 個 |
| A2 | `LS1` の上限を 4 にする | セッションは 4 個。ほかのフローは破棄して数える | IPv4 の 6 フロー: 最初の 4 個を受信。IPv6 の 2 フロー: 受信 0 個。上限での破棄: 4。同じ 6 フローを再度送信: 4 個を受信、カウンタ 6 |
| A3 | commit と同じ方法で更新: `LS2` を除き、`LS0` を加え、`LS1` の上限を 6 にする | `LS1` はセッションとカウンタを保ち、2 個多く受け入れる | 更新後の `LS1` はセッション 4 個、カウンタ 6 で、6 フローのうち 4 個を受信。上限 6: 6 個中 6 個を受信。IPv6 の 2 フロー: 受信 0 個。`LS1`: セッション 6 個、カウンタ 10 |
| A4 | セッションテーブルを 10 個にし、6 個を `LS0` に予約する。`LS1` は 6 個を使用中 | `LS1` は予約分を使えない | 新しい 4 フロー: 受信 0 個、満杯か予約済みとして 4 を計上。予約を 2 個にする: 4 個中 2 個を受信、カウンタ 6、`LS1` はセッション 8 個。確立済みの 6 フロー: 6 個を受信 |
| A5 | 上限を超える予約、33 個目のシステム | 拒否し、稼働中の設定を保つ | `ERR line 10: logical system reserves more than its maximum` と `ERR line 40: too many logical systems`。セッションとカウンタは変わりません |
| B1 | ルートシステムのユーザーが、`LS1` と `LS2`、ユーザー、`LS1` に `flow-session maximum 4` を与えるプロファイルを commit | データプレーンが上限を持ち、設定を読み戻せる | プラグインは `LS1` の上限 4 を報告しました。`show configuration` と `show configuration \| display set` を `load override` で読み込むと、どちらも `show \| compare` は `No changes.` でした。データプレーンは同期していました |
| B2 | 3 つのシステムで通信する。`LS1` と `LS2` は同じ 5 タプルを送る | 各システムは自分の VLAN で転送し、制限されるのは `LS1` だけ | ルートシステム: 2 個中 2 個。`LS1`: IPv4 2 個中 2 個、IPv6 2 個中 2 個、追加の 2 フローは 2 個中 0 個（上限）。`LS2`: IPv4 2 個中 2 個、IPv6 2 個中 2 個、追加の 2 フローは 2 個中 2 個。セッションは 2 個、4 個、6 個。同じフローを再度送信: 12 個中 12 個。`LS2` の `untrust` から `trust`（ポリシーなし）: 2 個中 0 個、既定の破棄 2 |
| B2b | デーモンを介さず、あるシステムから別のシステムへ向かう経路を VPP に追加 | 破棄し、パケットが来たシステムの数として数える | ルートシステムから `LS1`: IPv4 3 個中 0 個、IPv6 2 個中 0 個。`LS2` からルートシステム: 2 個中 0 個。`LS1` から `LS2`: 2 個中 0 個。システム間の破棄: ルート 5、`LS1` 2、`LS2` 2。`show system security-profile`、`show security flow session summary logical-system <name>`、メトリクスは、プラグインと同じ数を表示しました |
| B3a | `alice` がファイアウォールを表示し、自分のシステムの外を操作しようとする | `LS1` がシステム名なしで見え、ほかは拒否される | `show configuration` に `logical-systems`、`LS2`、`host-name`、VLAN 12 はありません。表示されたセッションは 4 個。17 個のコマンドを拒否しました。`show interfaces`、`show route`、`logical-system LS2`、`set interfaces`、`set system`、`commit confirmed 1`、`rollback 1`、`load override`、`LS2` のインターフェースを入れたゾーンなどです。`alice` の `show configuration \| display set` を読み戻すと `No changes.` でした |
| B3b | `alice` が、アプリケーション、UDP ポート 41002 を拒否するポリシー、`insert ... before policy allow` を commit | ポートが閉じるのは `LS1` だけ。セッションは残る | commit の前後で、3 つのシステムのセッションとカウンタは変わりません。`LS1` からそのポート: 3 個中 0 個、ポリシーのヒット数 3。`LS2` から同じポート: 2 個中 2 個。確立済みの 12 フロー: 12 個中 12 個。`bob` にこのポリシーは見えません |
| B3c | `alice` と `bob` が同時に commit する。`alice` の 2 つのセッションが同じステートメントを変更する。ルートシステムのユーザーがロックを持ち、その後、未コミットの変更を残す | 両方の commit が設定に入る。競合とルートシステムの操作の間、`alice` は待つ | 両方のアドレスが commit されました。2 つ目のセッション: `the changes conflict with the configuration committed since:`、その後 `update` と `commit`。`configure exclusive` と `configure` の間: `configuration is locked by cli-6`。ルートシステムのユーザーが抜けたあと: `the shared candidate has uncommitted changes; ...`。ルートシステムの `rollback` のあと: commit 成功。監査ログに `[logical-system LS1]` と `[logical-system LS2]` がありました |
| B4 | ルートシステムのユーザーが `LS1` の上限を 8 にする。次に `LS2` の拒否を `commit confirmed 1` で反映して確認しない。次に上限 9 を `rollback 1` で戻す | `LS1` は 2 フロー多く通す。`LS2` はロールバックまで閉じる。ほかのセッションには影響しない | `LS1`: 追加の 2 個中 2 個、セッション 6 個。確認待ちの間: `LS2` は 2 個中 0 個でセッション 0 個、`bob` の commit は `a confirmed commit of the root system is pending; ...`、ルートシステムと `LS1` は 8 個中 8 個。60 秒後にロールバック: `LS2` は 2 個中 2 個、ルートシステムと `LS1` は 8 個中 8 個、`bob` は commit できました。`rollback 1` は上限だけを 8 に戻しました |
| B5 | `session-limit` を、使用中の 10 個より 4 個多くする。2 個を使っている `LS2` に 6 個を予約する | 空きの 4 個を使えるのは `LS2` だけ | `LS1`: 2 個中 0 個。ルートシステム: 1 個中 0 個。`LS2`: 4 個中 4 個、その後 1 個中 0 個（満杯）。満杯か予約済みでの破棄: ルート 1、`LS1` 2、`LS2` 1。予約と上限を削除: `LS1` は 1 個中 1 個 |
| B6 | `alice` と `bob` が、同じアドレス 10.11.2.77 へ変換する同じ送信元 NAT ルールを commit する。`alice` は 10.77.0.0/24 への静的経路を追加する。どちらのテナントも、この宛先を 10.11.2.2 の先に持つ | 各ルールは自分のシステムだけを変換する。経路は `LS1` だけのもの | `LS1`、`alice` のルール: 10.11.2.77 から 2 個中 2 個。このとき `LS2` が送った同じ 5 タプルは変換されず、10.11.1.2 から 2 個中 2 個。`bob` のルールのあと: `LS2` は 2 個中 2 個、`LS1` は 2 個中 2 個で、どちらも 10.11.2.77 から。ルールより前に確立したフロー: 10.11.1.2 から 4 個中 4 個。経路は `LS1` のテーブルにあり、`LS2` のテーブルにはありません。`LS1` は 1 個中 1 個、`LS2` は 1 個中 0 個。2 つ目のルール: `logical system "LS1" has 2 nat-source-rule entries, more than the maximum 1 of security-profile "small"` |
| B7 | ルートシステムのユーザーが `LS2` と `bob` を削除 | `LS2` のセッションが閉じ、ほかのシステムのセッションは残る | `LS2` のセッションは 10 個でした。削除後、プラグインはルートシステムの 2 個と `LS1` の 12 個を表示しました。`LS2` のフロー: 2 個中 0 個、既定の破棄 2。ルートシステムと `LS1`: 確立済み 8 個中 8 個、新規 1 個中 1 個。`show security flow session logical-system LS2`: `logical system "LS2" is not defined`。データプレーンは同期していました |

ワーカー 2 個の実行のログは、判定試験の項目の検査（`scripts/validation_profiles.py`）に
合格しました。検査するのは、15 ステップ、68 フロー（送信 168 個、配送 111 個、
配送 0 個の確認 19 件、10.11.2.77 からの 8 個、10.11.1.2 からの 6 個）、7 か所での
プラグインのカウンタです。

判定試験のほかのラボ項目も、同じ VM で、この実行のプラグインを使って 1 回
実行しました。`scripts/release-lab.sh` と同じ方法ですが、バイナリはラボで
ビルドしたものです。`routed`、`bridged`、`writes`、`ips`、`dhcp`、`ipsec`、
`alarms`、`junos-cli` はワーカー 2 個、`ha` はワーカーなしです。どのログも
判定試験の項目の検査（`scripts/validation_profiles.py`）に合格し、`SKIP`、
`FAIL`、`NOT RUN` を含むログはありませんでした。`routed` と `writes` は、
生成したバインディングで API ソケットからプラグインの Binary API を要求し、
応答を照合します（L3）。これらは判定試験の結果ではありません。
`plugin-deb-install-api`、`freeze`、`trex-128000` は、パッケージまたは負荷生成用の
VM が必要なため実行していません（`NOT_RUN`）。

`NOT_RUN`:

- リリース判定試験。この実行の時点では、`logical-systems` は、CI がビルドした
  パッケージでも、Debian 12 でも実行していません。その後の実行は
  [リリース 1.2.0 の判定試験での実行結果](#リリース-120-の判定試験での実行結果)に
  あります。
- デーモンを使った論理システムの HA。`arca-firewalld` が論理システムを含む
  設定を相手に同期する経路、2 台の VM、複数のワーカー、複数のシステムの
  セッションが混在する同期、IPv6 と TCP のセッションです。HA の 2 台構成の
  実行は、1 台の VM の 2 つの VPP に指令を直接読み込ませ、`LS1` の IPv4 の UDP
  だけを送ります。
- 導入済みのパッケージとそのサービス、ブリッジ経路、物理 NIC（L5）、長時間の
  実行（L6）。
- 論理システムの TCP、ICMP、スクリーン、UDP ポート以外のアプリケーション、
  宛先 NAT、静的 NAT。
- 複数のワーカーが 1 つのシステムのセッションを同時に作る場合。この実行は
  フローを 1 つずつ送るので、システムが上限をどれだけ超えうるかは測定して
  いません。
- 論理システムを含む設定でのリリース 1.1.0 へのダウングレード。
- 論理システムのユーザーとしての REST、gNMI、NETCONF、Web UI。単体試験だけです
  （L2）。
- ユーザーの OS アカウントから `arcafwctl` でログインする経路。ドライバーは root で
  動き、要求の中で `alice` と `bob` を名乗ります。

#### 変更前後の測定

プラグインの変更は、論理システムの有無にかかわらず、すべての新しいセッションが
通る経路にあります。コミット `272bc2f` のプラグインとこの実行のプラグインを、
同じ VM、上記と同じインスタンス構成で、`scripts/tcp-baseline.go` を使って
測定しました。TCP ストリーム 1 本を 5 秒間送り、続けて 8 つのループが 5 秒間
接続の確立と切断を繰り返します。各ケースを順に 5 巡したので、値は 5 回の中央値で、
括弧内は最小と最大です。

- **before**: `272bc2f` のプラグイン、論理システムなし。
- **plain**: このプラグイン、論理システムなし。
- **root**: このプラグイン、論理システムを 2 つ定義し、1 つに予約を設定。
  通信はルートシステムのものです。
- **lsys**: このプラグイン。通信は、上限 50,000 セッションの論理システムの
  ものです。別のシステムが予約を持ちます。

| ワーカー | ケース | ストリーム、Mbps | 毎秒の接続数 | 接続時間の p99、ミリ秒 |
| --- | --- | --- | --- | --- |
| 0 | before | 2,097（1,978～2,233） | 4,808（4,738～4,828） | 6.84（6.37～7.23） |
| 0 | plain | 2,138（2,114～2,338） | 4,803（4,795～4,852） | 6.95（6.62～7.00） |
| 0 | root | 2,120（2,075～2,182） | 4,782（4,754～4,810） | 6.88（6.62～7.18） |
| 0 | lsys | 2,239（2,005～2,451） | 4,809（4,797～4,831） | 6.78（6.65～6.89） |
| 1 | before | 2,142（1,951～2,369） | 4,837（4,833～4,853） | 6.92（6.62～7.20） |
| 1 | plain | 2,105（2,088～2,144） | 4,834（4,788～4,846） | 6.96（6.18～7.01） |
| 1 | root | 2,182（1,944～2,188） | 4,879（4,856～4,883） | 6.43（6.00～6.77） |
| 1 | lsys | 2,089（1,982～2,288） | 4,862（4,834～4,888） | 6.58（6.44～7.02） |
| 2 | before | 3,175（2,962～3,798） | 4,676（4,668～4,749） | 7.44（7.26～7.47） |
| 2 | plain | 3,383（2,889～3,892） | 4,663（4,626～4,702） | 7.36（7.34～7.63） |
| 2 | root | 3,938（2,977～4,031） | 4,654（4,637～4,781） | 7.46（7.02～7.51） |
| 2 | lsys | 2,978（2,906～3,913） | 4,724（4,595～4,778） | 7.33（7.26～7.56） |
| 4 | before | 3,156（3,002～3,592） | 4,671（4,615～4,733） | 7.45（7.30～7.67） |
| 4 | plain | 3,064（2,823～3,675） | 4,668（4,258～4,752） | 7.38（7.20～7.50） |
| 4 | root | 3,294（2,928～3,900） | 4,671（4,623～4,798） | 7.38（7.22～7.56） |
| 4 | lsys | 3,886（2,951～4,004） | 4,680（4,633～4,720） | 7.41（7.35～7.54） |

どの実行でも、上限やシステム間で破棄したパケットはなく、80 回すべてが完了
しました。同じワーカー数の `272bc2f` のプラグインと比べると、新しいプラグインの
毎秒の接続数の中央値は 0.5% 低い値から 1.0% 高い値の範囲、接続時間の p99 の
中央値は 7.0% 低い値から 1.6% 高い値の範囲でした。ストリームの速度は、ケース間の
差より実行ごとのばらつきのほうが大きく、ワーカー 2 個と 4 個では 2,823～4,031
Mbps、変更前のプラグインでも 2,962～3,798 Mbps でした。この測定では変更による
低下は見られませんが、このばらつきより小さい低下は検出できません。値はケース
どうしを比べるためのものです。VM とインスタンスの構成が判定試験と異なるため、
判定試験のしきい値とは比較できません。ワーカー別の処理件数、ロック待ち時間、
負荷時の損失、および設定反映、セッション一覧の取得、HA 同期、IPS 判定への影響は
測定していません（`NOT_RUN`）。

### HA の 2 台構成の実行結果

2027-01-02 に実行、区分は L3 と L4 です。プラグインは、コミット `1f1e76c` から
CI がビルドした Debian 13 のパッケージのものです。ドライバーと判定試験の検査は、
この試験を追加したコミットのものです。この実行はリリース判定試験の実行では
ありません。

| 項目 | 値 |
| --- | --- |
| ファイアウォール | 上記と同じ VM。Debian 13.8（trixie）、カーネル 6.12.122+deb13-amd64、4 vCPU、VPP v26.10.0-58~g939f95e2d |
| 構成 | `scripts/vpp-api-traffic.sh` が、専用の名前空間で VPP を 2 つ起動します（ノード a と b、ワーカーなし）。2 つは同じ AF_PACKET インターフェース `host-edge1` と `host-edge2` につながり、同じアドレスを持ちます。リースを持たないノードは、パケットを転送しません |
| 設定 | 両方のプラグインに、同じ指令を直接読み込ませます。ルートシステム、`LS1`（`flow-session maximum 4`）、`LS2` があり、`LS1` のゾーン `trust` から `untrust` への UDP ポート 41000 を許可します。デーモンは使いません |
| ドライバー | `scripts/logical-systems-pair.py`。H1～H7 は、セッションの書き出し、取り込み、リースの付与をプラグインの CLI で行います。H3 は、同じ差分を `TestVPPLogicalSystemDeltaLive` でも送ります。生成したバインディングで API ソケットから Binary API を要求し、CLI への切り替えは失敗として扱います。H8 は、ウィットネスと 2 つの HA マネージャー（`TestPairManagerLive`）を起動します |
| パケット | フローごとに UDP データグラムを 1 個、再送なしで送ります。届いた数と応答の数に加えて、どちらのノードのセッションのパケット数が増えたかを照合します |

```bash
sudo env VPP_TEST_PAIR=1 VPP_TEST_LSYS_PAIR=1 VPP_TEST_WORKERS=0 \
  VPP_TEST_HA=./ha.test VPP_TEST_WITNESS=./witness \
  bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

下表の「セッション」は、プラグインが報告する `LS1` のセッション数です。
ルートシステムと `LS2` は、すべてのステップで、どちらのノードでもセッション
0 個、破棄 0 個でした。一覧のセッションは、すべて `LS1` のルールのものでした。

| ステップ | 操作 | 期待値 | 実測結果 |
| --- | --- | --- | --- |
| H1 | a がリースを持つ。新しい 3 フローを送る | a が転送する。セッションは a に 3 個、b に 0 個 | 3 個中 3 個、a が転送。a 3 個、b 0 個 |
| H2 | a のセッションを書き出し、b がすべてを取り込む。これを 2 回行う | b のセッションは 3 個。2 回目のあとも 3 個 | b は 3 個、2 回目のあとも 3 個 |
| H3 | a に 1 フローを追加する。b に差分を送る。追加、同じ追加をもう一度、削除の順で、テキストと Binary API の両方で行う | b は 4 個、4 個、3 個 | テキスト: 4 個、4 個、3 個。Binary API: 3 個から 4 個、4 個から 4 個、4 個から 3 個、3 個から 4 個 |
| H4 | 両方のリースを止め、b にリースを与える | どちらもリースを持たない間は配送しない。確立済みの 4 フローは b が転送する。新しい 2 フローは上限 4 で破棄する | リースなし: 1 個中 0 個。確立済み: 4 個中 4 個、b が転送。新規: 2 個中 0 個。上限での破棄は b が 2、a が 0 |
| H5 | b のセッションを 1 個削除し、新しい 2 フローを送る | 1 個を受け入れ、次を破棄する | 2 個中 1 個。b はセッション 4 個、上限での破棄 3 |
| H6 | b のセッションを a が取り込み、a にリースを戻す | 確立済みの 4 フローは a が転送する。新しい 1 フローは破棄する。破棄の数はノードごと | リースなし: 1 個中 0 個。確立済み: 4 個中 4 個、a が転送。新規: 1 個中 0 個。上限での破棄は a が 1、b が 3 |
| H7 | b の上限を 2 にする。a の 4 個を b が取り込み、b にリースを与える | b は 4 個すべてを取り込んで転送し、新しいフローを破棄する | b はセッション 4 個、上限 2。確立済み: 4 個中 4 個、b が転送。新規: 1 個中 0 個。b の上限での破棄 4 |
| H8 | ウィットネスと 2 つの HA マネージャーを起動する。a を通る 4 フローを送り、a のマネージャーを止める | マネージャーが 4 個を b に同期する。a はリースを失い、b が昇格する。確立済みの 4 フローは b が転送し、新しい 2 フローは破棄する。切り替えは判定試験のしきい値 7,000 ミリ秒以内 | 同期後の b は 4 個。停止の 3.3 秒後: 1 個中 0 個。確立済み: 4 個中 4 個、b が転送。停止から配送まで 4,730 ミリ秒。新規: 2 個中 0 個。b の上限での破棄 2 |

単体の実行と、`scripts/release-lab.sh` から `logical-systems` として実行した
ログで、結果は同じでした。後者のログは、判定試験の項目の検査
（`scripts/validation_profiles.py`）に合格しました。検査するのは、8 ステップ、
19 か所での両ノードのカウンタ、17 件の送信、Binary API の 4 回の応答、
切り替えの時間です。同じ実行で、判定試験のほかのラボ項目 `routed`、`bridged`、
`writes`、`ips`、`dhcp`、`ipsec`、`alarms`、`junos-cli`、`ha` も、それぞれの検査に
合格しました。これらは判定試験の結果ではありません。

この試験が欠陥を検出することを確かめるため、同じ VM で、プラグインのソースを
1 か所ずつ変えてビルドし、同じ試験を実行しました。変更なしでビルドした
プラグインは 8 ステップすべてに合格し、変更した 7 個はすべて失敗しました。

| 変更 | 失敗したステップ | 試験が報告した値 |
| --- | --- | --- |
| 同期されたセッションを、常にルートシステムに数える | H2 | b: ルートシステム 3 個、`LS1` 0 個 |
| すべてを取り込む前に、システムごとの数を 0 に戻さない | H2（2 回目） | b: `LS1` 6 個 |
| テキストの差分で、既存のセッションも新しいセッションとして数える | H3（同じ追加） | b: `LS1` 5 個 |
| テキストの差分で、既存のセッションのシステムを保たない | H3（削除） | b: `LS1` 4 個 |
| Binary API の差分で、既存のセッションのシステムを保たない | H3（Binary API の削除） | b: `LS1` 4 個 |
| システムの `maximum` を検査しない | H4 | 上限を超える 2 フローが配送された |
| 上限での破棄を、満杯か予約済みとして数える | H4 | b: 上限での破棄 0、満杯か予約済み 2 |

`NOT_RUN`:

- リリース判定試験、Debian 12。この実行の時点のものです。その後の実行は
  [リリース 1.2.0 の判定試験での実行結果](#リリース-120-の判定試験での実行結果)に
  あります。
- 2 台の VM。2 つの VPP は、1 台の VM の中で同じリンクを共有します。
- 複数のワーカー。ペアの試験はワーカーなしで動きます。
- `arca-firewalld` が設定とセッションを同期する経路。プラグインには指令を
  直接読み込ませ、HA マネージャーは試験用バイナリのものです。
- 複数のシステムのセッションが混在する同期、IPv6、TCP、NAT のセッション、
  予約（`reserved`）を設定した切り替え。

### リリース 1.2.0 の判定試験での実行結果

コミット `a51e14c`、2027-01-02 に実行、区分は L3 と L4 です。リリース判定試験の
項目 `logical-systems` として、`scripts/release-lab.sh` が上記の 2 つの試験を
続けて実行しました。デーモンとプラグインは、CI がこのコミットからビルドし、
リリース 1.2.0 で公開したパッケージのものです。

| 項目 | Debian 12 | Debian 13 |
| --- | --- | --- |
| ファイアウォール | VM 1 台、カーネル 6.1.0-59-amd64、4 vCPU | VM 1 台、カーネル 6.12.122+deb13-amd64、4 vCPU |
| VPP | v26.10.0-58~g939f95e2d | v26.10.0-58~g939f95e2d |
| `scripts/logical-systems-live.py`、ワーカー 2 個 | A1～A5 と B1～B7 の 15 ステップに合格 | A1～A5 と B1～B7 の 15 ステップに合格 |
| `scripts/logical-systems-pair.py`、ワーカーなし | H1～H8 の 8 ステップに合格 | H1～H8 の 8 ステップに合格 |
| H8 の停止から配送まで | 4,730 ミリ秒 | 4,478 ミリ秒 |

どちらのログも、判定試験の項目の検査（`scripts/validation_profiles.py`）に
合格しました。検査する内容は、上記の 2 つの実行結果に記載したものと同じです。
ログは、リリース 1.2.0 に添付した `lab-logs.tar.gz` にあります。

`NOT_RUN`。この実行で加わったのは、Debian 12 と、インストールしたパッケージでの
実行です。上記の 2 つの実行結果に挙げたほかの項目は残っています。主なものは
次のとおりです。

- 論理システムの TCP、ICMP、スクリーン、UDP ポート以外のアプリケーション、
  宛先 NAT、静的 NAT。負荷をかけた状態の論理システム。
- `arca-firewalld` が論理システムを含む設定とセッションを相手に同期する経路、
  2 台の VM、HA の 2 台構成での複数のワーカー。
- ユーザーの OS アカウントから `arcafwctl` でログインする経路。
- 論理システムを含む設定での更新と切り戻し。判定試験の `freeze` の設定に
  論理システムはありません。
- ブリッジの経路、物理 NIC（L5）、長時間の実行（L6）。
