# Junos SRX 風 CLI（v0.13）

[English](cli.md) | 日本語

v0.13 では Junos SRX を参考にした階層型の設定操作を追加しました。v0.13.1 では
階層移動、現在階層に限定した表示、設定の読み込み、省略入力、`commit and-quit`、
出力フィルタを改善しました。v0.14 ではグローバル名前付きアドレス、DNS 名、アドレス
セット、スケジュール、組み込みアプリケーション、ポリシーの説明・ログ指定、ポリシー
診断を追加しました（[policies.ja.md](policies.ja.md) 参照）。v0.26.1 では共通の
階層スキーマが全設定階層の階層移動、補完、`?`、省略入力、階層別表示を統一します。
v0.27 では arca-router の `interfaces … unit … family …` 構文を使った統合インター
フェース管理を追加しました（[network.ja.md](network.ja.md) 参照）。v0.27.1 では
NAT ルールセット、Security Screen、host-inbound-traffic の階層を追加しました
（[nat.ja.md](nat.ja.md)、[dos.ja.md](dos.ja.md)、[management.ja.md](management.ja.md)
参照）。v0.28 では arca-router と共通の経路設定階層（`routing-options`、`protocols`、
`policy-options`、`routing-instances`。[routing.ja.md](routing.ja.md) 参照）と
`show route`、`show bgp summary` を追加しました。v0.28.1 では `security ike` と
`security ipsec` の proposal／policy／gateway／vpn 階層、`show security ike` を
追加しました（[ipsec.ja.md](ipsec.ja.md) 参照）。v0.36 では `security nat64`、`security nptv6`、`security cgnat` 階層と
`show security nat64|nptv6|cgnat` を追加しました（[nat64.ja.md](nat64.ja.md) 参照）。
v0.37 では `suricata mode inline`、同期判定設定、ポリシーの `then inspect` を
追加しました（[suricata.ja.md](suricata.ja.md) 参照）。v0.38 ではポリシー変更の
影響分析を行う `commit check detail` を追加しました。
従来の短縮構文も互換エイリアスとして
利用できます。

## 対話モード

`arcafwctl` は運用モード（`arca-fw>`）で起動します。`configure` で設定モード
（`arca-fw#`）へ入ります。設定階層は次のように移動できます:

```
arca-fw# edit security zones
[edit security zones]
arca-fw# edit security-zone trust
[edit security zones security-zone trust]
arca-fw# set interfaces eth1
[edit security zones security-zone trust]
arca-fw# up
[edit security zones]
arca-fw# top
[edit]
arca-fw# exit
```

- 現在の `[edit ...]` コンテキストは入力プロンプトの前の行に表示されます。
- `edit <path>` で任意の階層パスへ移動します（相対パスは現在のコンテキストに連結、
  絶対パスも指定可能）。同じスキーマが `system`、`management`、`telemetry`、`routing`、
  `interfaces`、`vrf`、`applications`、`suricata`、`security` の zones、policies、
  address-book、schedules、NAT、IPsec、flow、threat-feed の検証と省略入力の解決に
  使われます。
- `up` は名前を含む論理階層を 1 段削除します。`security zones security-zone trust`
  からは `security zones` へ、`security policies from-zone trust to-zone untrust policy allow-web`
  からはゾーンの組へ、`routing bgp neighbor 192.0.2.2` からは `routing bgp` へ戻ります。
  `top` は設定モードの最上位へ戻ります。
- コンテキスト内の `set`/`delete`/`activate`/`deactivate`/`insert`/`rename` は
  その階層からの相対入力として扱われます。例えば
  `edit security policies from-zone trust to-zone untrust policy allow-web` 内の
  `set match protocol tcp` は最上位からの完全なコマンドと同じ設定になります。
  `edit interfaces host-eth1` 内の `set zone trust` は
  `set interfaces host-eth1 zone trust` と同じで、
  `edit security nat snat snat1` 内の `set destination-port 8443` はそのフィールドだけを
  更新します。
- Tab 補完はコマンド、キーワード、設定済みの値（ゾーン、インターフェース、アドレス帳、
  名前付きアドレス、アドレスセット、アプリケーション、アプリケーションセット、
  スケジュール、ポリシー、VRF、NAT プール、IPsec プロファイル、脅威情報フィード、BGP
  ネイバー、RBAC ユーザー）を候補表示します。`?` は現在位置の候補と説明を一覧表示
  します。
- 上下キーで履歴を呼び出し、左右キー、Home/End、Backspace/Delete、Ctrl-A/E/K/U/W で
  現在行を編集できます。

## 設定階層

```
set security zones security-zone <name> [interfaces <iface>]
delete security zones security-zone <name> [interfaces <iface>]

set security address-book <name> address <ip-or-cidr>
delete security address-book <name> [address <ip-or-cidr>]
set security address-book global address <name> <ip-or-cidr>
set security address-book global address <name> dns-name <fqdn>
set security address-book global address-set <name> address <member>
delete security address-book global address <name> [address <cidr> | dns-name <fqdn>]
delete security address-book global address-set <name> [address <member>]

set security schedules <name> daily start-time <HH:MM> end-time <HH:MM> [days <day>...]
delete security schedules <name>

set applications application <name> [term <term>] protocol <proto> [destination-port <port>]
delete applications application <name>
set applications application-set <name> application <application-name>
delete applications application-set <name> [application <application-name>]

set security policies from-zone <src> to-zone <dst> policy <name> match <criteria>
set security policies from-zone <src> to-zone <dst> policy <name> description <text>
set security policies from-zone <src> to-zone <dst> policy <name> scheduler-name <schedule>
set security policies from-zone <src> to-zone <dst> policy <name> then <permit|deny> [inspect]
set security policies from-zone <src> to-zone <dst> policy <name> then inspect
set security policies from-zone <src> to-zone <dst> policy <name> then log <session-init|session-close>
delete security policies from-zone <src> to-zone <dst> policy <name> [match [field...] | then [inspect | log ...] | description | scheduler-name]
activate|deactivate security policies from-zone <src> to-zone <dst> policy <name>
insert security policies from-zone <src> to-zone <dst> policy <name> before|after [policy] <other>
rename security policies from-zone <src> to-zone <dst> policy <old> to [policy] <new>

set security nat <snat|dnat|static> <name> ...
set security nat source|destination|static rule-set <name> [from zone <zone>] [to zone <zone>] rule <rule> match ... then ...
set security nat64 prefix <ipv6-prefix> | pool <ip4-start>[-<ip4-end>] | inside-interface <iface> | outside-interface <iface> | static-bib <name> ipv6 <addr> ipv6-port <port> ipv4 <addr> ipv4-port <port> protocol <tcp|udp|icmp> | dns64
delete security nat64 [prefix|pool <range>|inside-interface|outside-interface|static-bib <name>|dns64]
set security nptv6 binding <name> interface <iface> internal <ipv6-prefix> external <ipv6-prefix>
delete security nptv6 binding <name>
set security cgnat rule <name> inside-prefix <ipv4-cidr> outside-pool <ip4-start>[-<ip4-end>] block-size <n> [from-zone <zone>] [to-zone <zone>]
delete security cgnat rule <name>
show security nat64 | nptv6 | cgnat
set security screen ids-option <name> <tcp|icmp|udp|ip> <option> ...
set security zones security-zone <zone> screen <profile>
set security zones security-zone <zone> host-inbound-traffic system-services <service>... | protocols <protocol>...
set security ike proposal <name> encryption-algorithm <alg> hash-algorithm <alg> dh-group <group> [lifetime-seconds <n>]
set security ike policy <name> proposals <proposal>... (pre-shared-key <key> | auth-method rsa-sig certificate <file>)
set security ike gateway <name> ike-policy <policy> local-interface <iface> remote-address <ip> [local-address <ip>] [local-id <id>] [remote-id <id>] [nat-traversal false] [udp-encapsulation] [initiator]
set security ipsec proposal <name> protocol esp encryption-algorithm <alg> authentication-algorithm <alg> [lifetime-seconds <n>]
set security ipsec policy <name> proposals <proposal>... [perfect-forward-secrecy keys <group>]
set security ipsec vpn <name> bind-interface st0.0 ike gateway <gateway> ike ipsec-policy <policy> traffic-selector local <cidr> remote <cidr> [zone <zone>] [protocol <p>] [port-range <a-b>] [initiate]
set security ike remote-access <name> gateway <gateway> ipsec-policy <policy> remote-address <ip> [client-id <id>] client-address <cidr> local-subnet <cidr> zone <zone> [pre-shared-key <secret>] [revoked] [disabled]
set security wireguard interface <name> listen-port <port> private-key <key> source-address <ip> address <cidr> zone <zone> [mtu <n>] [disabled]
set security wireguard peer <iface> <peer> public-key <key> endpoint <ip> port <port> allowed-ip <cidr>... [preshared-key <key>] [keepalive <n>] [revoked] [disabled]
delete security wireguard interface|peer <name> [...]
delete security ike remote-access <name>
set security ipsec profile <name> ...
set security flow session-limit <n>
set security flow timeout <tcp-established|tcp-unreplied|udp|icmp> <seconds>
set security threat-feed <name> url <url> [interval <seconds>]

set system hostname <name>
set system rbac enabled <true|false> | default-role <role> | user <name> role <role>
set system auth radius|tacacs server <host> [port <n>] [secret <secret>] [timeout <n>]
set system auth radius|tacacs user-role|group-role <name> role <role>
set system auth oidc provider <name> issuer <url> [client-id <id>] [client-secret <secret>] [jwks-url <url>] [username-claim <claim>] [groups-claim <claim>]
set system auth oidc provider <name> user-role|group-role <name> role <role>
set system auth mtls ca <file> [crl <file>] | user-role|group-role <name> role <role>
set system auth api-token <name> token <secret> role <role> [scope <scope>]... [expires-at <RFC3339>] [revoked]
set system snmp enabled <true|false> | listen <host:port> | engine-id <hex>
set system snmp v3 user <name> auth-protocol <SHA|SHA-256|NONE> auth-password <secret> priv-protocol <AES|NONE> priv-password <secret> [security-level <level>]
set bridge-domain <name> domain-id <id> interface <iface>...
delete bridge-domain <name> [interface <iface>]
set management allowed-source <ip-or-cidr>
set telemetry ipfix collector <host> port <port> [protocol <udp|tcp>] [source-id <id>] [interval <seconds>]
set telemetry syslog host <host> port <port> [protocol <udp|tcp>] [facility <name>]
set interfaces <iface> zone <zone> | vrf <name> | mtu <68..65535> | description <text>
set interfaces <iface> unit <n> [vlan-id <id>] [family inet|inet6 address <cidr>] [zone <zone>] [vrf <name>]
set interfaces <iface> ether-options 802.3ad <ae>
set interfaces <ae> aggregated-ether-options lacp <active|passive|on>
set interfaces <st> tunnel source <ip> destination <ip> [protocol ipip]
set interfaces <iface> vlan <id> [unit <name>] [zone <zone>] | lacp mode <active|passive|on> members <iface>...
set vrf <name> table <id>
set routing frr <enabled|config-file|reload-command|sync-routes> <value>
set routing bgp local-as <asn> | router-id <ipv4> | neighbor <ip> remote-as <asn> ... | network <cidr> [route-map <name>]
set routing ospf router-id <ipv4> | interface <iface> area <area> [passive] [bfd] [cost <n>]
set routing bfd enabled <true|false> | min-rx <ms> | min-tx <ms> | multiplier <n> | timers <min-rx> <min-tx> <multiplier>
set routing-options autonomous-system <asn> | router-id <ipv4> | static route <prefix> next-hop <ip> [distance <n>] [bfd]
set routing-options wan-link <name> interface <iface> gateway <ip> [probe <ip>] [interval <s>] [timeout <s>] [failure-threshold <n>] [success-threshold <n>] [priority <n>] [table <id>] [disabled]
set routing-options policy-based-route <name> [from-zone <zone>] [source-address <cidr|book>] [destination-address <cidr|book>] [protocol <proto>] [destination-port <port>] then wan-link <name> [disabled]
delete routing-options wan-link|policy-based-route <name>
set protocols bgp router-id <ipv4> | network <cidr> [route-map <name>] | group <name> type <internal|external> | import <policy> | export <policy> | neighbor <ip> peer-as <asn> ... | network <cidr>
set protocols ospf|ospf3 router-id <ipv4> | area <area> interface <iface> [passive] [metric <n>] [priority <n>] [bfd]
set protocols bfd profile <name> receive-interval <ms> transmit-interval <ms> detect-multiplier <n>
set policy-options prefix-list <name> <prefix>...
set policy-options policy-statement <name> term <term> from prefix-list|protocol|neighbor|validation-state|as-path ... then accept|reject|local-preference|community ...
set routing-instances <name> instance-type vrf | route-distinguisher <rd> | vrf-target [import|export] <target> | vrf-import|vrf-export <policy> | interface <iface> | table <id>
set suricata enabled <true|false> | eve-log <path> | block-alerts <true|false> | block-timeout <seconds> | mode <ids|ips|inline> | failure-policy <pass|drop> | inspection-timeout <ms> | verdict-socket <path> | verdict-command <path>
```

すべての階層で同じ `edit` / `up` / `top`、相対 `set` / `delete`、階層別 `show` と
`show | display set`、補完、一意な省略入力が使えます。設定表示と階層別表示はコマンド
解析と同じ階層定義を使います。例:

```
arca-fw# edit protocols bgp group EBGP neighbor 192.0.2.2
[edit protocols bgp group EBGP neighbor 192.0.2.2]
arca-fw# set description upstream
arca-fw# delete
arca-fw# up
[edit protocols bgp group EBGP]
arca-fw# edit security nat pool p1
[edit security nat pool p1]
arca-fw# set address 198.51.100.11
arca-fw# show | display set
set address 198.51.100.11
arca-fw# top
```

インターフェースのゾーン割り当ては `show configuration | display set` では
`security zones security-zone <zone> interfaces <iface>` として表示されますが、
`edit interfaces <iface>` の階層別表示では同じ階層で再適用できる相対コマンド
`set zone <zone>` を出力します。

`match` は `protocol`、`destination-port`、`application`、`application-set`、
`source-address`、`source-address-book`、`destination-address`、
`destination-address-book` を受け付けます。`source-address` / `destination-address`
には IP/CIDR、グローバル名前付きアドレス、アドレスセット、従来のアドレス帳、`any`、
`[ office-a office-b ]` のようなリストを指定できます。`arca-https` などの組み込み
アプリケーションは定義なしで利用できます。`match` と `then` は個別に編集でき、一方を
設定しても他方は置き換わりません。`match` の特定フィールドだけを削除するとその
フィールドだけが消え、`match` 全体を削除すると一致条件がクリアされ、`then` を削除すると
アクションとログ指定がクリアされます。`description`、`scheduler-name`、
`then log session-init` / `then log session-close` も個別に編集できます。

`interfaces` をゾーンの標準キーワードとし、従来の `interface` エイリアスも同じ設定を
生成します。キーワードとコマンドは一意に決まる省略入力のみ受け付け、`int`
（`interface` と `interfaces` の両方に一致）のような曖昧な省略は拒否します。

ポリシーは from-zone/to-zone の組ごとに設定順で評価されます。`insert` は同じ組の別
ポリシーを基準に順序を移動します。`deactivate` したポリシーは設定に残り、
`show security policies` で `inactive` と表示され、ポリシー判定とデータプレーン適用から
除外されます。

## 表示・差分・読み込み

```
arca-fw# show configuration | display set
arca-fw# show | compare
arca-fw# run show security policies
```

- `show configuration | display set` は設定モードでは候補設定、運用モードでは稼働設定を
  `set`/`deactivate` 行として表示します。
- 設定モードでは `show` と `show | display set` は現在の `[edit ...]` 階層に限定され
  ます。`show | display set` は相対コマンドを出力し、同じ階層で再適用しても差分は生じ
  ません。
- `show | compare` は候補設定と確定済み設定の差分を表示します。
- 設定モードの `show security policies` は候補設定の表（`STATUS` 列を含む）を表示し、
  `run show security policies` は稼働中の運用表を表示します。
- `show security policies diagnostics`（または `show security policy-diagnostics`）は
  `inactive`、`shadowed`、`unused`、`used`、`active` の分類と、シャドウ元ポリシー・
  理由を表示します。

`show` と `run show` の出力はパイプで絞り込めます:

```
show security policies | match allow | except allow-http\s | count
```

`match <正規表現>` は一致行を残し、`except <正規表現>` は一致行を除き、`count` は
`Count: <件数>` に置き換えます。

`load` はローカルファイルまたは端末から set 形式の行を読み込み、デーモンへ送ります:

- `load set <file>` と `load set terminal` は既存の候補設定へコマンドを適用します
  （無関係な設定と既存ポリシー順序は保持され、新規ポリシーは末尾に追加されます）。
- `load merge <file>` も既存の候補設定へコマンドを適用します。
- `load override <file>` はファイル内容で候補設定全体を置き換えます。

`load ... terminal` は `EOF` または `.` のみの行（または入力終端）まで読み込みます。
入力は原子的に適用され、いずれかの行にエラーがある場合は候補設定を変更しません。
編集コンテキスト内では、相対的な読み込み行に現在のコンテキストを付与してから適用します。
`show configuration | display set` の出力は読み戻せ、ポリシー順序・有効状態・判定結果が
保持されます。

## PKI と証明書管理（v0.48）

```
set security pki ca <name> certificate <file> [crl <file>] [warn-days <n>]
set security pki local <name> certificate <file> private-key <file> [ca <name>] [crl <file>] [warn-days <n>] [service <web|rest|vpn|management|auth>]
delete security pki ca|local <name>
show security pki
```

チェーン／CRL 検証、期限通知、管理サービスと VPN の更新処理は [pki.ja.md](pki.ja.md) を
参照してください。

## QoS とトラフィック制御（v0.47）

```
set class-of-service line-rate <kbps>
set class-of-service default-forwarding-class <name>
set class-of-service forwarding-class <name> [queue <0-7>] [priority <0-7>] [dscp <0-63>] [rate <kbps>] [burst <bytes>] [police-rate <kbps>] [police-burst <bytes>] [queue-limit <bytes>]
set class-of-service classifier <name> [protocol <any|tcp|udp|icmp|icmpv6>] [destination-port <port>] [source-address <cidr>] [destination-address <cidr>] [dscp <0-63>] forwarding-class <name>
delete class-of-service ...
show class-of-service
show security qos
```

マーキング、ポリシング、シェーピング、スケジューリング動作は [qos.ja.md](qos.ja.md) を
参照してください。

## Junos 風 CLI の整合性（v0.48.4）

- `edit <path>`、`up`、`top`、独立した `[edit ...]` プロンプト行、`?`／Tab 補完、
  一意な短縮は共通階層と SRX 階層で動作します。
- `rollback load <N>` はリビジョン N を候補のみに読み込みます（`rollback N` の
  エイリアス。arca-firewall の `rollback N` は候補のみ）。
- `commit confirmed [分]` は分省略時に既定 10 分です。
- `show configuration | display set` の出力を `load override` で読み戻せ、ポリシー
  順序・有効状態、QoS、DHCP 設定を保持します。動作と arca-router との差異は
  [cli-consistency.ja.md](cli-consistency.ja.md) を参照してください。

## DHCP と IPv6 サービス（v0.46）

```
set system services dhcp server <name> interface <iface> pool <start>-<end> gateway <ip> [dns <ip>] [netmask <ip>] [lease-time <s>] [server-id <ip>]
set system services dhcp relay <name> interface <iface> server <ip> [address <ip>] [option82 <on|off>]
set system services dhcp client <name> interface <iface> [hostname <name>] [renew-time <s>]
set system services dhcpv6-pd client <name> interface <iface> [prefix-length <n>] [renew-time <s>]
set system services router-advertisement <iface> [pd-client <name>] [prefix-length <n>] [lifetime <s>] [valid-lifetime <s>] [preferred-lifetime <s>] [managed] [other-config]
delete system services ...
show system dhcp
show system router-advertisement
```

役割、更新動作、RA プレフィックス導出は [dhcp.ja.md](dhcp.ja.md) を参照してください。

## commit・rollback・ロック

候補設定、CLI／NETCONF 共有ロック、`commit check`、`commit`、
`commit confirmed <分>`、`rollback`、切断・デーモン再起動時の自動ロールバックは従来と
同じ動作です。

`commit check detail` は候補設定を検証し、適用前に読み取り専用の影響分析を表示します:

- 追加／削除／変更／順序変更されたポリシー
- 確定済み／候補ポリシーから導出した代表的なテストフローの確定済み・候補判定と
  適用ルール（判定が変わるフローを強調）
- 候補判定で拒否される、または別ルールに一致するようになるアクティブセッション
- 確定済みの `to-zone local` 許可ポリシーから導出した管理アクセス試験フローと候補の
  `management allowed-source` 変更。管理アクセス喪失の可能性がある場合は
  `Management access: WARNING potential loss of management access` と表示

ポリシー回帰テスト（v0.45）は、期待する判定を付けた名前付きフローとして設定し、
`commit check detail` で候補設定に対して実行します:

```
arca-fw# set security regression-test https-ok from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 expect permit description allow web
arca-fw# set security regression-test http-denied from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 80 expect deny
arca-fw# commit check detail
```

レポートには各テスト名、期待判定・実際の判定・一致したルールを表示します。不一致時は
試験フローと説明も表示し、`commit check detail` は失敗しますが、候補設定・確定済み
設定・稼働状態は変更しません。通常の `commit` と `commit check` は回帰テストを
実行しません。

`commit check detail` はコミット・候補変更・通常コミットの抑止を行いません。通常の
`commit check` の出力と動作は変更しません。

`commit and-quit` はコミットが成功した場合だけ設定モードを終了し、失敗時は
候補設定とロックを保持したまま設定モードに残ります。`load` と編集コマンドは、別セッションが
ロックを保持している場合に共有設定ロックを必要とします。設定モードの `exit` はロックを
解放します。

`request system configuration rescue save`（admin）はチェックサム付き・モード 0600 の
復旧用バンドルを `--rescue`（既定 `/var/lib/arca-firewall/rescue.json`）へ保存します。
`rollback rescue`（operator、共有ロック）は検証後に適用せず候補へ読み込み、
`show | compare` で確認して `commit`（admin）で管理アクセスを復旧します。CLI の
`show configuration`、`| display set/json/xml`、compare 出力では秘密情報を伏せます。

## 従来の短縮構文

以前のリリースで文書化した短縮コマンド（`set zone`、`set interface ... zone ...`、
`set address-book`、`set application`、`set application-set`、
`set policy ... match ... then ...`、`set nat`、`set ipsec`、`set suricata`、
`set management`、`set flow` と各 `delete` 形式）は引き続き利用でき、SRX 階層と
同じ設定モデルを生成します。

## Junos SRX との差異

- 従来のアドレス帳はフラットなアドレス／CIDR ですが、`security address-book global`
  配下で名前付きアドレス、DNS 名、アドレスセットを利用できます。
- ポリシー順序は単一の順序付きリストとして保持し、ゾーンの組ごとに先頭一致で評価します。
- `load set` と `load merge` は現在の候補設定へ set 行を適用し、`load override` は
  候補設定を置き換えます。ファイルと `load ... terminal` の入力は CLI ホスト側で
  読み込みます。
- `edit`、`up`、`top`、Tab 補完、`?`、行編集は `arcafwctl` クライアント側で実装し、
  デーモンは完全な設定コマンドと現在のコンテキスト（限定表示用）を受け取ります。
- `deactivate` したポリシーも commit 時の構文・検証対象ですが、フロー判定と
  VPP／nftables ルール生成では除外されます。
