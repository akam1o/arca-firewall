# FRR 連携・BGP・OSPF・BFD（v0.25）

[English](routing.md) | 日本語

v0.25 では FRR（Free Range Routing）を動的ルーティングの制御プレーンとして連携します。
arca-firewall は BGP／OSPF／BFD の FRR 設定を生成し、コミット時に FRR をリロードし、
`vtysh` から学習ルートを読み取って VPP FIB へ同期するため、選択されたルートの
インターフェース／ゾーンに応じたゾーンポリシーが適用されます。

## 設定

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

デーモンの監視ループは FRR 有効時に毎秒 `Engine.PollRouting` を実行します:

1. `vtysh -c "show ip route json"` と `vtysh -c "show ipv6 route json"` を実行
2. 選択された動的ルート（`bgp`、`ospf`、`ospf6`、`isis`）を解析。connected／
   kernel／static ルートは対象外。アクティブな next-hop／インターフェースとメトリックを
   記録
3. `interfaces` を使ってルートの出力インターフェースをファイアウォールのゾーンへ対応付け
4. メモリ上のルートテーブルと比較し、学習・変更・撤回されたルートをログ出力／
   カウント（`routing learned|changed|withdrawn ...`）
5. 管理対象ルート全体を `vppctl ip route del/add <prefix> via <interface>` で VPP FIB へ
   同期。撤回時は arca-firewall が以前管理していたプレフィックスだけを削除し、
   IPsec／static ルートには触れません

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
- `arcafwctl show system status` は設定時に `Routing: enabled|disabled
  (routes=N changes=M)` とルーティングエラーを表示します。
- Prometheus メトリクス:
  - `arca_firewall_routing_enabled`
  - `arca_firewall_routing_healthy`
  - `arca_firewall_routes{protocol="bgp|ospf|ospf6|isis"}`
  - `arca_firewall_route_changes_total`
- `show configuration | display set` と NETCONF XML はルーティング設定を往復します。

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
- ルート同期は出力インターフェースだけを使い VPP へ `ip route ... via <interface>` を
  設定します。next-hop IP は保持・表示しますが VPP には渡しません。next-hop 用の
  VPP インターフェース／隣接（ARP/ND/neighbor）は別途設定してください。
- 同期対象は BGP、OSPF/OSPFv3、IS-IS の動的ルートのみです。connected、static、
  kernel、blackhole ルートは対象外です。
- route-map／prefix-list は生成 FRR 設定で名前参照するだけで、arca-firewall 設定では
  定義しません（FRR 側で管理するか別途拡張が必要です）。
- BFD グローバルプロファイルのタイマーは BGP ネイバーに `bfd profile arca` で適用し、
  OSPF インターフェースの BFD は FRR バージョンに応じた既定／プロファイル対応を
  使用します。
- ルートテーブルと変更カウンタはメモリ上のみで、デーモン再起動後は FRR から再学習し、
  HA 同期は行いません（各ノードが FRR を実行します）。
- FRR 設定とルート同期はデーモンプロセスが行うため、`/etc/frr` と `frr-reload.py` の
  権限がデーモンユーザーに必要です。
