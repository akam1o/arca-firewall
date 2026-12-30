# FRR 連携・BGP・OSPF・BFD・共通経路設定（v0.25、v0.28 更新）

[English](routing.md) | 日本語

v0.25 では FRR（Free Range Routing）を動的ルーティングの制御プレーンとして連携します。
arca-firewall は BGP／OSPF／BFD の FRR 設定を生成し、コミット時に FRR をリロードし、
`vtysh` から学習ルートを読み取って VPP FIB へ同期するため、選択されたルートの
インターフェース／ゾーンに応じたゾーンポリシーが適用されます。

v0.28 では arca-router と共通の経路設定階層を追加します。`routing-options` の静的経路、
`protocols` の BGP グループ／ネイバー／ネットワーク、OSPF インターフェース、BFD
プロファイル、`policy-options` のプレフィックスリスト／ポリシーステートメント、
`routing-instances` の VRF を設定できます。静的ルートと動的ルートは next-hop IP と
出力インターフェース（ECMP の複数パス、VRF テーブル ID を含む）を VPP FIB へ反映します。
v0.25 の `set routing ...` 構文は互換エイリアスとして引き続き利用できます。

## 共通経路設定階層（v0.28）

```
set routing frr enabled true

set routing-options autonomous-system 65001
set routing-options router-id 192.0.2.1
set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2 distance 10
set routing-options static route 203.0.113.0/24 next-hop 192.0.2.3
set routing-options static route 2001:db8:100::/64 next-hop 2001:db8:1::2

set protocols bgp group EBGP type external
set protocols bgp group EBGP import IMPORT
set protocols bgp group EBGP export EXPORT
set protocols bgp group EBGP neighbor 192.0.2.2 peer-as 65002 description uplink local-address 192.0.2.1 bfd
set protocols bgp network 203.0.113.0/24 route-map EXPORT

set protocols ospf router-id 192.0.2.1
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

set routing-instances BLUE instance-type vrf
set routing-instances BLUE route-distinguisher 65001:100
set routing-instances BLUE vrf-target target:65001:100
set routing-instances BLUE vrf-import IMPORT
set routing-instances BLUE vrf-export EXPORT
set routing-instances BLUE interface eth2
```

- `routing-options static route <prefix> next-hop <ip> [distance <n>] [bfd]` は
  複数の `next-hop` 指定で ECMP を構成できます。先頭の next-hop は従来の表示にも
  反映されます。VPP へ反映する際に next-hop IP から設定済みインターフェースと
  その VRF テーブル ID を解決します。
- `protocols bgp group <name>` は `type internal|external`、`import`／`export`
  ポリシー、グループ配下の `neighbor`／`network` に対応し、グループポリシーは
  所属ネイバーへ適用されます。
- `protocols ospf` は `router-id`、`area <area> interface <iface>` 配下の
  `passive`、`metric`／`cost`、`priority`、`bfd` に対応します。
- `protocols bfd profile <name>` は `receive-interval`、`transmit-interval`、
  `detect-multiplier`（別名 `min-rx`、`min-tx`、`multiplier`）に対応します。
- `policy-options prefix-list <name> <prefix>...` と
  `policy-statement <name> term <term> from ... then ...` で FRR の prefix-list と
  route-map を定義します。`from` は `prefix-list`、`protocol`、`neighbor`、
  `validation-state`、`as-path`、`then` は `accept`、`reject`、`local-preference`、
  `community` に対応します。
- `routing-instances <name>` は `instance-type vrf`、`route-distinguisher`、
  `vrf-target [import|export]`、`vrf-import`、`vrf-export`、`interface`、`table`
  を設定します。VRF に割り当てたインターフェースは VPP ルート反映時にそのテーブル ID
  を使用し、`table` を省略した場合は空きテーブル ID を自動割り当てします。
- 同じ階層は最上位からも `edit` 後からも利用でき、`show`／`show | display set` の
  階層表示、補完、`?`、一意な省略入力は共通スキーマから生成されます。

## 従来の経路設定（v0.25）

```
arca-fw# set routing frr enabled true
arca-fw# set routing frr config-file /etc/frr/frr.conf
arca-fw# set routing frr reload-command /usr/lib/frr/frr-reload.py
arca-fw# set routing frr sync-routes true

arca-fw# set routing bfd enabled true
arca-fw# set routing bfd timers 300 300 3

arca-fw# set routing bgp local-as 65001
arca-fw# set routing bgp router-id 192.0.2.1
arca-fw# set routing bgp neighbor 203.0.113.2 remote-as 65002 \
    description uplink password <password> update-source eth2 bfd \
    route-map-in RM-IN route-map-out RM-OUT
arca-fw# set routing bgp network 10.10.1.0/24 route-map RM-NET

arca-fw# set routing ospf router-id 192.0.2.1
arca-fw# set routing ospf interface eth2 area 0.0.0.0 bfd cost 10
arca-fw# commit check
arca-fw# commit
```

コマンド:

| コマンド | 意味 |
| --- | --- |
| `set routing frr enabled <true\|false>` | デーモン管理の FRR 設定とルート同期を有効化／無効化 |
| `set routing frr config-file <path>` | デーモンが書き込む FRR 設定ファイル（既定 `/etc/frr/frr.conf`） |
| `set routing frr reload-command <path>` | `<path> --reload <config-file>` として実行するリロードスクリプト（既定 `/usr/lib/frr/frr-reload.py`） |
| `set routing frr sync-routes <true\|false>` | 学習した BGP／OSPF／ISIS ルートを VPP FIB へ同期（既定 true） |
| `set routing bgp local-as <asn>` | ローカル BGP AS 番号 |
| `set routing bgp router-id <ipv4>` | BGP ルーター ID |
| `set routing bgp neighbor <ip> remote-as <asn> [description <text>] [password <pw>] [update-source <iface>] [bfd] [route-map-in <name>] [route-map-out <name>]` | BGP ネイバー |
| `set routing bgp network <cidr> [route-map <name>]` | BGP が広告するネットワーク |
| `set routing ospf router-id <ipv4>` | OSPF ルーター ID |
| `set routing ospf interface <iface> area <area> [passive] [bfd] [cost <n>]` | OSPF インターフェース（ゾーン割り当て必須） |
| `set routing bfd enabled <true\|false>` | BFD プロファイルを有効化 |
| `set routing bfd timers <min-rx> <min-tx> <multiplier>` | BFD タイマー（ms）と検出乗数（`min-rx`、`min-tx`、`multiplier` 個別指定も可） |
| `delete routing [frr [enabled]\|bgp [neighbor <ip>\|network <cidr>]\|ospf [interface <iface>]\|bfd]` | ルーティング設定を削除 |
| `set routing-options ...` | 共通 routing-options（`autonomous-system`、`router-id`、`static route`） |
| `set protocols bgp\|ospf\|bfd ...` | 共通プロトコル階層（BGP グループ／ネイバー／ネットワーク、OSPF エリア／インターフェース、BFD プロファイル） |
| `set policy-options prefix-list\|policy-statement ...` | 共通経路ポリシー階層 |
| `set routing-instances <name> ...` | VRF インスタンスとインターフェース割り当て |
| `delete routing-options\|protocols\|policy-options\|routing-instances ...` | 共通経路設定を削除 |

検証では FRR／リロードパスの絶対パス、AS 番号、IPv4 ルーター ID、ネイバー
アドレス／重複、BGP プレフィックス、ゾーン割り当て済み OSPF インターフェース、
OSPF エリア／コスト、BFD タイマー／乗数、BFD 利用ネイバー／OSPF インターフェースに
`routing bfd enabled true` があることを確認します。BGP パスワードは
`show configuration` で伏せ字（監査ログ／Web 表示でも伏せ字）になります。

## FRR 設定の描画とリロード

コミット（ロールバック／復元を含む）時にデーモンは生成した FRR 設定を原子的に
書き込み（0600）、内容が変わった場合のみリロードコマンドを実行します:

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

FRR 設定の書き込みまたはリロードに失敗した場合、コミットは失敗し、既存の
フェイルセーフ適用経路で直前の設定（FRR 設定を含む）へ復元されます。FRR を無効化
すると最小限の FRR 設定を書き込んでリロードし、管理していたルーティング設定を
撤回します。ルート同期も停止し、管理していたルートを VPP FIB から削除します。

FRR 本体は同梱しません（Debian パッケージでは `Suggests: frr`）。FRR を導入し、
設定したリロードスクリプトが存在してデーモンから実行可能であることを確認してください。
生成設定のインターフェース名はファイアウォールの `interfaces` マップと一致する FRR の
インターフェース名を使用します（VPP 連携では FRR の VPP プラグインや Linux/VPP
対応付けで見えるインターフェース名を使用します）。

## ルート学習・撤回・ゾーンポリシー

デーモンの監視ループは毎秒 `Engine.PollRouting` を実行します（FRR 有効時。FRR 無効時も
設定済み静的ルートは同期します）:

1. `vtysh -c "show ip route json"` と `vtysh -c "show ipv6 route json"` を実行
2. 選択された動的ルート（`bgp`、`ospf`、`ospf6`、`isis`）をアクティブな ECMP
   next-hop を含めて解析。FRR 側の connected／kernel／static ルートは無視し、静的ルートは
   `routing-options` の設定を使用
3. 設定済み静的ルート（各 next-hop を含む）をマージし、`interfaces` と
   `routing-instances` から next-hop の出力インターフェースと VRF テーブル ID を解決して
   ファイアウォールのゾーンへ対応付け
4. メモリ上のルートテーブルと比較し、学習・変更・撤回されたルートをログ出力／
   カウント（`routing learned|changed|withdrawn ...`）
5. 管理対象ルート全体を `vppctl ip route del/add <prefix> [table <id>] via <next-hop>
   <interface> [weight <n>] [preference <n>]` で VPP FIB へ同期。撤回時は
   arca-firewall が以前管理していたパスだけを削除し、IPsec ルートには触れません

VPP ルートが選択されたルートのインターフェースを指すため、ルート変更後は VPP の
インターフェースゾーンと通常のゾーンペアポリシーが転送を決定します。例えばプレフィックスが
`untrust` インターフェースから `backup` インターフェースへ移ると、`trust -> untrust`
ではなく `trust -> backup` ポリシーが適用されます。障害時の収束は、FRR 出力でのルート
撤回や next-hop／インターフェース変更が VPP ルートとゾーン対応付けを更新することで
確認できます。

## 状態とメトリクス

- `arcafwctl show security routing` で FRR／BGP／OSPF／BFD 設定、ルート同期状態、
  直近のルーティングエラー、学習ルート数／変更回数、プレフィックス・プロトコル・
  next-hop・インターフェース・ゾーン・メトリックの一覧を表示します。
- `arcafwctl show route [terse|<prefix>]` で動的・静的ルートをプレフィックス、
  プロトコル、next-hop、インターフェース、ゾーン、VRF テーブル、メトリック付きで
  表示します（ECMP はパスごとに 1 行）。`arcafwctl show bgp summary` で設定済み BGP
  ネイバーの remote AS、グループ、状態を表示します。
- `arcafwctl show system status` は設定時に `Routing: enabled|disabled
  (routes=N changes=M)` とルーティングエラーを表示します。
- Prometheus メトリクス:
  - `arca_firewall_routing_enabled`
  - `arca_firewall_routing_healthy`
  - `arca_firewall_routes{protocol="bgp|ospf|ospf6|isis"}`
  - `arca_firewall_route_changes_total`
- `show configuration | display set` と NETCONF XML はルーティング設定を往復します。

## 検証結果（v0.28 追加分）

- 設定テストで共通 `routing-options`、`protocols`、`policy-options`、
  `routing-instances` の解析、静的 ECMP、BGP グループ／ネイバー、OSPF priority／BFD、
  BFD プロファイル、prefix-list／policy-statement 描画、検証エラー、階層表示／
  display set、削除操作、RenderSet 往復を確認しました。
- FRR 描画テストで IPv4／IPv6 静的ルート、VRF 宣言、BGP グループと route-map、
  prefix-list、ポリシー route-map、OSPF priority／BFD を確認しました。
- データプレーンテストで next-hop IP・インターフェース・VRF テーブル・weight 付き
  ECMP の追加、パス単位の更新／撤回を確認しました。
- デーモンテストで静的ルート解決／同期、`show route`、`show bgp summary`、ゾーン
  対応付けを確認し、CLI テストで補完とコンテキスト検証、NETCONF テストで XML 往復を
  確認しました。

## 検証結果（v0.25）

- 設定テストで FRR／BGP／OSPF／BFD の解析、既定値、検証エラー、パスワードの伏せ字、
  RenderSet 往復、削除コマンドを確認しました。
- NETCONF XML 往復テストでルーティング設定を確認しました。
- ルーティングテストで FRR 設定描画、`show ip route json`／IPv6 解析（選択ルート、
  アクティブ next-hop、connected ルート除外）、ルートテーブルの学習／変更／撤回と
  プロトコル集計を確認しました。
- データプレーンテストで FRR 設定の書き込みと同一内容時のリロード省略、vtysh からの
  ルート読み取り、VPP ルートの追加／変更／削除同期を確認しました。
- エンジンテストでルート学習、バックアップゾーンへのルート変更・収束、ルート変更後の
  正しいゾーンポリシー選択、撤回、エラー報告／メトリクス、ルーティングログを確認しました。

## 制約

- FRR は外部プロセスです。arca-firewall は設定を生成し設定済みの `frr-reload.py`
  互換コマンドでリロードしますが、FRR 本体の同梱やデーモン／ユニット管理は行いません。
- ルート同期は next-hop IP と出力インターフェース
  （`ip route ... via <next-hop> <interface> [table <id>]`）を設定し、ECMP パスと
  VRF テーブル ID にも対応します。next-hop の VPP 隣接（ARP/ND/neighbor）はその
  インターフェース経由で到達可能である必要があります。
- 同期対象は BGP、OSPF/OSPFv3、IS-IS の動的ルートと設定済み静的ルートです。
  connected、kernel、blackhole、FRR 管理の静的ルートは同期しません。
- prefix-list と policy-statement は arca-firewall 設定で定義し、FRR の route-map／
  prefix-list へ描画します。BGP ネイバーは解決された import／export route-map を
  使用しますが、BGP グループの import／export 以外の再配布設定は生成しません。
- FRR 設定描画はグループ import／export を所属ネイバーへ適用し、BGP ネットワークを
  グローバルに描画します。高度な FRR 機能（EVPN、VRRP、ルートリフレクション、
  set 以外のコミュニティ操作、AS-path prepend など）はモデル化していません。
- BFD グローバルプロファイルのタイマーは BGP ネイバーに `bfd profile arca` で適用し、
  OSPF インターフェースの BFD は FRR バージョンに応じた既定／プロファイル対応を
  使用します。
- ルートテーブルと変更カウンタはメモリ上のみで、デーモン再起動後は FRR から再学習し、
  HA 同期は行いません（各ノードが FRR を実行します）。
- FRR 設定とルート同期はデーモンプロセスが行うため、`/etc/frr` と `frr-reload.py` の
  権限がデーモンユーザーに必要です。
