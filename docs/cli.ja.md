# CLI

[English](cli.md) | 日本語

`arcafwctl` は arca-firewall のコマンドラインインターフェースです。操作の流れは
Junos SRX にならっています。階層構造の中で `set` と `delete` を使って候補設定を
編集し、`commit` で反映し、`show` コマンドで稼働状態を確認します。Junos SRX と
挙動が異なる点は [Junos SRX との違い](#junos-srx-との違い)に、よく使う操作と
Junos SRX のコマンドとの対応は [CLI 対応表](cli-comparison.ja.md)にまとめています。

## CLI の起動

`arcafwctl` は Unix ソケット `/run/arca-firewall/arcafw.sock` を通じてデーモンと
通信します。パッケージでインストールした環境では、このソケットを開けるのは root
だけです。

```sh
sudo arcafwctl
sudo arcafwctl show security policies
sudo arcafwctl 'show security policies | match allow'
sudo arcafwctl -c 'configure; set system host-name fw1; commit'
sudo arcafwctl save /root/config.set
```

- 引数を付けずに実行すると対話セッションが始まります。`arcafwctl configure` と
  すると、設定モードで始まります。`arcafwctl configure private` と
  `arcafwctl configure exclusive` も同じです。
- 引数を付けると、引数全体を 1 つのコマンドとして実行して終了します。コマンドに
  `|` が含まれる場合は、シェルにパイプとして解釈されないよう全体を引用符で
  囲みます。
- `-c` は、セミコロンで区切った複数のコマンドを 1 つのセッションで実行します。
  途中のコマンドが失敗しても残りのコマンドは実行され、1 つでも失敗すると終了
  ステータスは 1 になります。スクリプトでは `commit` の前に `commit check` を
  実行するか、手順ごとに結果を確認してください。例外は `configure` が拒否
  された場合です。後続のコマンドは想定したモードで動かないため、実行しません。
- `save <file>` は、稼働中の設定を set コマンド形式でファイルに書き出します。
  秘密情報はマスクされ、ファイルのモードは `0600` です。`save -` とすると標準
  出力に書き出します。設定モードでは候補設定が対象になります。`backup` と
  `restore` は[運用](operations.ja.md#バックアップと復元)で説明しています。
- `--user <name>` は、RBAC と監査ログで使う利用者名を指定します。既定値は
  `$USER` です。`--socket <path>` は接続先のソケットを、`--version` は
  クライアントのバージョン表示を指定します。

## 対話モード

`arcafwctl` は運用モード（`arca-fw>`）で始まります。`configure` で設定モード
（`arca-fw#`）に入り、階層を移動します。`configure private` はセッション専用
の候補設定で、`configure exclusive` は終了時に未コミットの変更を破棄する形で
設定モードに入ります。[専用と排他の設定モード](#専用と排他の設定モード)を参照
してください。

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

- 現在の `[edit ...]` の位置は、プロンプトの上の行に表示されます。
- `edit <path>` で階層に入ります。相対パスは現在の位置に追加されます。最上位
  からのパスも指定できます。
- `up` は、名前を含む論理的な階層を 1 つ戻ります。
  `security zones security-zone trust` からは `security zones` に、
  `security policies from-zone trust to-zone untrust policy allow-web` からは
  ゾーンの組に戻ります。`top` は最上位に戻ります。
- 階層の中では、`set`、`delete`、`activate`、`deactivate`、`insert`、`rename`
  はその位置からの相対指定になります。
  `edit security policies from-zone trust to-zone untrust policy allow-web` の
  中での `set match protocol tcp` は、最上位から完全なコマンドを入力した場合と
  同じ結果になります。
- Tab キーは、コマンド、キーワード、設定済みの名前（ゾーン、インターフェース、
  アドレス、アプリケーション、ポリシーなど）を補完します。`?` は、その位置で
  入力できる候補を短い説明とともに表示します。
- キーワードは、一意に決まる範囲で省略できます。複数の候補に一致する省略形は
  エラーになります。
- 上下の矢印キーで履歴を呼び出せます。行の編集には、左右の矢印キー、Home、
  End、Backspace、Delete のほか、Ctrl-A、Ctrl-E、Ctrl-K、Ctrl-U、Ctrl-W が
  使えます。
- `run <show コマンド>` は、設定モードから運用コマンドを実行します。
- `help` は、コマンドの一覧を表示します。
- `exit` は、設定モードを終了して設定ロックを解放します。運用モードでは、
  `exit` または `quit` でセッションを終了します。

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
set security screen ids-option <name> <tcp|icmp|udp|ip> <option> ...
set security zones security-zone <zone> screen <profile>
set security zones security-zone <zone> host-inbound-traffic system-services <service>... | protocols <protocol>...
set security ike proposal <name> encryption-algorithm <alg> hash-algorithm <alg> dh-group <group> [lifetime-seconds 28800]
set security ike policy <name> proposals <proposal> (pre-shared-key <key> | auth-method rsa-sig certificate <file>)
set security ike gateway <name> ike-policy <policy> local-interface <iface> remote-address <ip> [local-address <ip>] [local-id <id>] [remote-id <id>] [nat-traversal false] [udp-encapsulation] [initiator]
set security ipsec proposal <name> protocol esp encryption-algorithm <alg> authentication-algorithm <alg> [lifetime-seconds <n>]
set security ipsec policy <name> proposals <proposal>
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

set system host-name <name>
set system rbac enabled <true|false> | default-role <role> | user <name> role <role>
set system auth radius|tacacs server <host> [port <n>] secret <secret> [timeout <n>]
set system auth radius|tacacs user-role|group-role <name> role <role>
set system auth oidc provider <name> issuer <url> client-id <id> [client-secret <secret>] [jwks-url <url>] [username-claim <claim>] [groups-claim <claim>]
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
set routing-options autonomous-system <asn> | router-id <ipv4> | static route <prefix> next-hop <ip> | next-table <table> [distance <n>] [bfd]
set routing-options wan-link <name> interface <iface> gateway <ip> [probe <ip>] [interval <s>] [timeout <s>] [failure-threshold <n>] [success-threshold <n>] [priority <n>] [table <id>] [disabled]
set routing-options policy-based-route <name> [from-zone <zone>] [source-address <cidr|book>] [destination-address <cidr|book>] [protocol <proto>] [destination-port <port>] then wan-link <name> [disabled]
delete routing-options wan-link|policy-based-route <name>
set protocols bgp router-id <ipv4> | network <cidr> [route-map <name>] | group <name> type <internal|external> | import <policy> | export <policy> | neighbor <ip> peer-as <asn> ... | network <cidr>
set protocols ospf|ospf3 router-id <ipv4> | area <area> interface <iface> [passive] [metric <n>] [priority <n>] [bfd]
set protocols bfd profile <name> receive-interval <ms> transmit-interval <ms> detect-multiplier <n>
set policy-options prefix-list <name> <prefix>...
set policy-options policy-statement <name> term <term> from prefix-list|protocol|neighbor|validation-state|as-path ... then accept|reject|local-preference|community ...
set routing-instances <name> instance-type vrf | route-distinguisher <rd> | vrf-target [import|export] <target> | vrf-import|vrf-export <policy> | interface <iface> | table <id>
set routing-instances <name> routing-options static route <prefix> next-hop <ip> | next-table <table> [distance <n>] [bfd]
set suricata enabled <true|false> | eve-log <path> | block-alerts <true|false> | block-timeout <seconds> | mode <ids|ips|inline> | failure-policy <pass|drop> | inspection-timeout <ms> | verdict-socket <path> | verdict-command <path>
```

どの階層でも、`edit`、`up`、`top`、相対指定の `set` と `delete`、範囲を絞った
`show` と `show | display set`、補完、省略形が使えます。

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

ポリシーについての補足です。

- `match` には、`protocol`、`destination-port`、`application`、
  `application-set`、`source-address`、`source-address-book`、
  `destination-address`、`destination-address-book` を指定できます。
  `source-address` と `destination-address` には、IP アドレスまたは
  プレフィックス、グローバルの名前付きアドレス、アドレスセット、アドレス帳、
  `any`、`[ office-a office-b ]` のような角括弧のリストを指定できます。
- `match application any` は、すべてのプロトコルとポートに一致します。
  `application`、`protocol`、`destination-port` をどれも指定しないポリシーと
  同じ意味で、データプレーンに渡す規則も同じです。`any` はアプリケーションの
  定義ではないので、`show security applications` には現れません。1 つの
  コマンドで `protocol` や `destination-port` と一緒に指定するとエラーに
  なります。別のコマンドで `protocol` を指定すると、ほかのアプリケーションと
  同じく、`application any` はその指定に置き換わります。
- `application`、`application-set`、`protocol`、`destination-port` に指定できる
  値は 1 つです。複数のアプリケーションに一致させるには、アプリケーション
  セットを定義します。
- 1 つの `set` に `match` と `then` を続けて書けます。たとえば
  `... policy allow-web match protocol tcp destination-port 443 then permit`
  です。別々のコマンドで入力した場合と同じ候補設定になります。エラーのある
  `set` は何も変更しません。アクションのないポリシーはコミットできません。
- `match` と `then` は個別に編集できます。`match` の項目を 1 つ削除すると、その
  項目だけが消えます。`match` を削除するとすべての条件が、`then` を削除すると
  アクションとログの指定が消えます。
- `protocol tcp` または `protocol udp` に一致させるポリシーには、
  `destination-port` も必要です。
- 参照先の確認は、コマンドの入力時ではなく `commit check` と `commit` で行われ
  ます。ゾーン、アドレス、アプリケーションを定義する前でもポリシーは入力
  できますが、定義がそろうまでコミットは拒否されます。
- ポリシーは、ゾーンの組ごとに設定の順序で評価されます。`insert` は、同じ組の
  別のポリシーを基準にして順序を入れ替えます。無効化したポリシーは設定に残り、
  評価の対象から外れます。
- 組み込みのアプリケーションは、`arca-https`、`arca-http`、`arca-ssh`、
  `arca-dns`、`arca-icmp` です。

`set interfaces <iface> zone <zone>` で設定したゾーンの割り当ては、
`show configuration | display set` では
`set security zones security-zone <zone> interfaces <iface>` と表示されます。
`edit interfaces <iface>` の中では、その階層でそのまま再入力できるように、
相対指定の `set zone <zone>` が表示されます。

SRX と同じく、`security-zone <name>` の下のステートメント（`interfaces`、
`screen`、`protection`、`host-inbound-traffic`）を設定すると、ゾーンが作成
されます。短縮形の `set interfaces <iface> zone <zone>` ではゾーンは作成されず、
`commit` の時点でゾーンが存在している必要があります。

構文としては受け付けても、データプレーンに反映できないために `commit` が
拒否するステートメントがあります。IPsec ポリシーの
`perfect-forward-secrecy keys <group>`、IKE ポリシーまたは IPsec ポリシーの
2 つ目のプロポーザル、28800 以外の IKE プロポーザルの `lifetime-seconds`、
および `tcp land`、`tcp syn-flood attack-threshold <n>`、
`udp flood threshold <n>`、`icmp ip-sweep threshold <n>` 以外のスクリーン
オプションです。保存済みの設定にこれらが含まれていても読み込めますが、次の
commit までに削除してください。詳細は [IPsec](ipsec.ja.md) と
[スクリーンとゾーン保護](dos.ja.md)を参照してください。

各ステートメントの働きは、機能別ガイドで説明しています。
[ポリシー](policies.ja.md)、[NAT](nat.ja.md)、
[NAT64、NPTv6、CGNAT](nat64.ja.md)、
[インターフェース、VLAN、ボンド、ブリッジ](network.ja.md)、
[ルーティング](routing.ja.md)、[スクリーンとゾーン保護](dos.ja.md)、
[IPsec](ipsec.ja.md)、[WireGuard](wireguard.ja.md)、
[Suricata](suricata.ja.md)、[脅威情報フィード](threat-feeds.ja.md)、
[管理アクセス](management.ja.md)、[RBAC と認証](history-rbac.ja.md)、
[テレメトリ](telemetry.ja.md)を参照してください。

### PKI

```
set security pki ca <name> certificate <file> [crl <file>] [warn-days <n>]
set security pki local <name> certificate <file> private-key <file> [ca <name>] [crl <file>] [warn-days <n>] [service <web|rest|vpn|management|auth>]
delete security pki ca|local <name>
show security pki
```

詳しくは [PKI](pki.ja.md) を参照してください。

### QoS

```
set class-of-service line-rate <kbps>
set class-of-service default-forwarding-class <name>
set class-of-service forwarding-class <name> [queue <0-7>] [priority <0-7>] [dscp <0-63>] [rate <kbps>] [burst <bytes>] [police-rate <kbps>] [police-burst <bytes>] [queue-limit <bytes>]
set class-of-service classifier <name> [protocol <any|tcp|udp|icmp|icmpv6>] [destination-port <port>] [source-address <cidr>] [destination-address <cidr>] [dscp <0-63>] forwarding-class <name>
delete class-of-service ...
show class-of-service
show security qos
```

詳しくは [QoS](qos.ja.md) を参照してください。

### DHCP と IPv6 サービス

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

これらのステートメントは保存と検証の対象になりますが、デーモンは DHCP の
応答もルーター広告の送信も行いません。詳しくは [DHCP](dhcp.ja.md) を参照して
ください。

## 表示、比較、読み込み

```
arca-fw# show configuration | display set
arca-fw# show | compare
arca-fw# run show security policies
arca-fw> show configuration security zones
arca-fw> show configuration security policies | display set | match permit
```

- `show configuration` は、運用モードではコミット済みの設定を、設定モードでは
  候補設定を表示します。`| display set` を付けると `set` と `deactivate` の
  行として、`| display json` と `| display xml` を付けると構造化データとして
  表示します。どの形式でも秘密情報はマスクされます。
- `show configuration <path>` は、その一部だけを表示します。パスは `edit` の
  パスと同じ書き方で、短縮形、補完、`?` も同じように使えます。パスが階層を
  指すときは、その階層の中身を表示します。パスがステートメントの途中や、
  `security zones security-zone` のように名前付きの項目のキーワードで終わる
  ときは、それで始まるステートメントを表示します。`| display set` を付けると、
  運用モードではその部分の完全なコマンドを出力します。設定モードではパスを
  現在の `[edit ...]` より下として扱い、その階層からの相対指定のコマンドを
  出力します。続けて `| match`、`| except`、`| count` を指定できます。設定の
  構文にないパスはエラーになり、構文として正しく設定がないパスは何も表示
  しません。

  ```
  arca-fw> show configuration security zones
  security-zone trust {
      interfaces eth1;
  }
  security-zone untrust {
      interfaces eth2;
  }
  arca-fw> show configuration security zones security-zone trust | display set
  set security zones security-zone trust
  set security zones security-zone trust interfaces eth1
  arca-fw> show configuration security bogus
  error: invalid configuration path "security bogus": unknown keyword "bogus"
  ```

  表示する階層そのものが無効化されているときは、Junos と同じく、そのことを
  示すコメントを先頭に出力します。

  ```
  arca-fw> show configuration security policies from-zone trust to-zone untrust policy old-rule
  ##
  ## inactive: security policies from-zone trust to-zone untrust policy old-rule
  ##
  match {
      protocol any;
  }
  then {
      deny;
  }
  ```
- 設定モードの `show` と `show | display set` は、現在の `[edit ...]` 以下だけ
  を表示します。`show | display set` は相対指定のコマンドを出力するので、同じ
  階層で再入力しても設定は変わりません。
- `show | compare` は、候補設定と稼働中の設定の差分を表示します。
  `show | compare rollback <n>` は、過去のリビジョンと比較します。
- 設定モードの `show security policies` は、候補設定のポリシーを `STATUS` 付き
  で表示します。稼働中のポリシーは `run show security policies` で確認します。
- `show security policies diagnostics` は、各ポリシーを `inactive`、
  `shadowed`、`unused`、`used` のいずれかに分類し、そのポリシーを隠している
  ポリシーを示します。詳しくは[ポリシー](policies.ja.md#ポリシー診断)を参照して
  ください。
- `show security policy-match from-zone <src> to-zone <dst> protocol <p>
  source <ip> destination <ip> destination-port <port>` は、指定したフローが
  どのポリシーに一致するかと、その理由を表示します。
- `show security match-policies from-zone <src> to-zone <dst> source-ip <ip>
  destination-ip <ip> source-port <port> destination-port <port>
  protocol <p>` は、同じ判定を Junos の引数名で行います。プロトコルは `tcp`、
  `udp`、`icmp`、`icmp6` か、その番号（`6`、`17`、`1`、`58`）で指定します。
  表示は `show security policy-match` と同じです。どちらのコマンドも
  `dynamic-application <application>` を受け付け、フローが識別された後の判定を
  表示します。詳しくは
  [アプリケーション識別](application-identification.ja.md#表示コマンド)を参照して
  ください。
- `show version` は、ホスト名、製品名、`arca-firewalld` のバージョン、
  `arcafwctl` のバージョン、デーモンをビルドしたコミットと Go のバージョン、
  動作中の VPP のバージョン、ファイアウォールプラグインのバージョンを表示
  します。VPP が応答しないときも、VPP の 2 行を `unavailable` として残りを
  表示します。

```text
arca-fw> show version
Hostname: fw1
Product: arca-firewall
arca-firewalld version: 1.3.0
arcafwctl version: 1.3.0
Git commit: 0123456789ab
Build: go1.26.0 linux/amd64
VPP version: 26.10-release
VPP plugin version: 26.10-release
```

`arcafwctl version` は、コマンドを実行した `arcafwctl` 自身のバージョンです。
デーモンと異なるコミットからビルドした `arcafwctl` では、その後ろに
`(commit <id>)` が付きます。`VPP plugin version` は、プラグインのビルドに
使った VPP のバージョンです。`Git commit` は、git の作業ツリーの外でビルド
すると `unknown` になります。`arcafwctl --version` は、デーモンに接続せずに
`arcafwctl` のバージョンだけを表示します。

`show configuration` と設定モードの `show` は、`set` の階層をそのまま入れ子に
した波括弧形式で表示します。

```
arca-fw# edit security policies
[edit security policies]
arca-fw# show
from-zone trust to-zone untrust {
    policy allow-web {
        match {
            protocol tcp destination-port 443;
        }
        then {
            permit;
        }
    }
    inactive: policy old-rule {
        match {
            protocol udp destination-port 53;
        }
        then {
            deny;
        }
    }
}
```

- 各ステートメントは `| display set` の 1 行に対応します。ステートメントを
  囲む階層の名前を前に付けると、その `set` 行になります。1 つの `set` で指定
  する複数の項目は、1 つのステートメントにまとめて表示します。
- `[edit ...]` の中の `show` は、その階層より下だけを表示し、階層自身の名前は
  繰り返しません。
- 無効化したステートメントには `inactive:` が付きます。
- `;`、`{`、`}`、`#`、`"`、`\` を含む値は二重引用符で囲み、その中の `"` と
  `\` には `\` を付けます。2 語以上の description は、全体を 1 つの値として
  引用符で囲みます。
- 同じ階層のステートメントは設定スキーマの順に並びます。ポリシーのように順序に
  意味のあるものは、設定の順序を保ちます。

`show` と `run show` の出力は、パイプで絞り込めます。

```
show security policies | match allow | except allow-http\s | count
```

`match <regex>` は一致する行だけを残し、`except <regex>` は一致する行を除き、
`count` は出力を `Count: <n>` に置き換えます。パターンに空白は含められません。
`| display json` と `| display xml` は、行のどこに書いても出力形式を選び、
フィルターはその出力の各行に適用されます。項目のない一覧は、JSON では `[]` に
なります。`| no-more` は受け付けますが、CLI はもともと出力をページ単位で
止めません。

`load` は、`arcafwctl` を実行しているホスト上のファイルまたは端末から設定を
読み込みます。

- `load merge <file>` は、ファイルの内容を候補設定に追加で適用します。ほかの
  設定とポリシーの順序は保たれ、新しいポリシーは末尾に追加されます。
- `load override <file>` は、候補設定全体をファイルの内容で置き換えます。
  edit の階層の中で実行しても、候補設定全体を置き換えます。
- `load set <file>` は、`load merge` と同じく、set コマンドを候補設定に追加で
  適用します。
- ファイル名の代わりに `terminal` を指定すると、`EOF` または `.` だけの行か、
  入力の終わりまでを読み込みます。

`load merge` と `load override` は、`show configuration` が出力する波括弧形式
と set コマンドのどちらも読み込めます。どちらの形式かは入力の内容から判定
します。`load set` が読み込むのは set コマンドだけで、波括弧形式を渡すと
エラーになります。1 回の入力に書けるのは、どちらか一方の形式です。

```text
arca-fw# load merge terminal
Enter the configuration. End with a line that holds EOF or a period, or with Ctrl-D.
security {
    zones {
        security-zone dmz {
            interfaces eth3;
        }
    }
    policies {
        from-zone dmz to-zone untrust {
            inactive: policy dmz-out {
                match {
                    source-address any;
                    destination-address any;
                    application any;
                }
                then {
                    permit;
                }
            }
        }
    }
}
EOF
load complete
```

波括弧形式では、ステートメントを `;` で終え、階層を `{` で開いて `}` で閉じ
ます。二重引用符で囲んだ値には `;`、`{`、`}`、`#` を書けます。その中では
引用符を `\"`、バックスラッシュを `\\` と書きます。空白を含む値を引用符で
囲めるのは、自由な文字列を取る description だけです。ほかのステートメントと
階層の名前では、`set` コマンドが値を 1 語として扱うため、エラーになります。
リストは、`set` コマンドがリストを取る位置に `[ a b ]` と書きます。`#` から
行末までと `/* ... */` はコメントで、空行は読み飛ばします。ポリシーの前に
`inactive:` を書くと、そのポリシーを無効化します。ほかのステートメントは
無効化できず、`inactive:` を付けるとエラーになります。ステートメントは入力の
順に適用するので、ポリシーの順序は保たれます。階層の深さは 32 まで、入力の
長さは 8 MiB までです。

読み込みは全体が 1 つの操作として扱われます。すべてのステートメントに `set`
コマンドと同じ検査を行い、1 つでもエラーがあると候補設定は変更されません。
エラーには、入力の行番号とステートメントを表示します。

```text
arca-fw# load merge /tmp/dmz.conf
error: line 4: set security zones security-zone dmz interfaces: set: interfaces requires a value
```

edit の階層の中で実行すると、どちらの形式でも、入力はその階層からの相対指定
として扱われます。ファイル名の後の `relative` は受け付けますが、動作は変わり
ません。その階層自体のパスで始まる set コマンドは、完全なコマンドとして
扱われます。

`show configuration` と `show configuration | display set` の出力は
`load override` で読み込み直せます。値、ポリシーの順序、NAT ルールの評価順、
無効化の状態が保たれ、読み込んだ後の `show | compare` は差分を表示しません。
テキストでは、ゾーンは名前順に、ポリシーはゾーンの組ごとに、NAT のルール
セットは種類ごとに並びます。そのため、読み込むと入力したときと異なる順序で
保存されることがありますが、これは変更ではありません。どちらの出力でも、秘密
情報は `********` と表示されます。読み込むステートメントにこのマスクが含まれ
ている場合、値は候補設定の同じステートメントから引き継ぎます。候補設定にない
ときは、コミット済みの設定の同じステートメントから引き継ぎます。秘密情報
以外がすべて一致するステートメントが対象です。該当するステートメントがない
ときは、読み込みは失敗して何も適用しません。マスクの文字列が鍵やパスワード
として保存されることはありません。したがって、保存した出力をその機器で読み
込み直す場合は秘密情報が保たれますが、設定を別の機器へ移す場合は
`arcafwctl backup` と `restore` を使ってください。`set` コマンドと Web UI での
編集も、マスクを同じように扱います。読み込みのエラーに秘密情報の値は表示
されません。

## コミット、ロールバック、ロック

すべての CLI セッションとほかの管理インターフェースは、1 つの候補設定を共有
します。`configure private` で設定モードに入ったセッションは、そのセッション
専用の候補設定を編集します。

- `configure` は、そのセッションで設定ロックを取得します。ロックが保持されて
  いる間、別のセッションが `configure` を実行したり候補設定を編集したり
  すると、`configuration is locked by <owner>` というエラーになります。ロック
  は、`exit`、`commit and-quit`、接続の切断で解放されます。候補設定に残した
  変更は、次のセッションに引き継がれます。
- `commit check` は、候補設定を反映せずに検証します。
- `commit` は、候補設定を検証して反映し、新しいリビジョンを記録します。
  `commit comment <text>` は、リビジョンにコメントを付けます。
  `commit and-quit` は、コミットが成功した場合に限り設定モードを終了します。
- `commit confirmed [minutes]` は、候補設定を反映したうえで、制限時間内に
  `commit` が実行されなければ、最後に確定した設定に戻します。既定値は 10 分
  です。制限時間は、接続の切断やデーモンの再起動をまたいで有効です。確認待ち
  の間に番号なしの `rollback` を実行すると、その場で元の設定に戻ります。
  [確認待ちの間の編集](#確認待ちの間の編集)を参照してください。
- `rollback 0` は、未コミットの変更を破棄します。候補設定は稼働中の設定と
  同じ内容に戻ります。確認待ちでないときは、番号なしの `rollback` も同じ動作
  です。`rollback <n>` はリビジョン `n` を、`rollback rescue` はレスキュー設定
  を候補設定に読み込みます。`rollback load <n>` は `rollback <n>` と同じです。
  いずれも、`commit` するまで稼働中の設定は変わりません。
- `show system commit` は、リビジョンの一覧を表示します。リビジョン 0 が稼働中
  の設定です。
- コミットの反映に失敗すると、デーモンは直前の設定に戻します。それにも失敗
  した場合、データプレーンは転送を停止します。詳しくは
  [運用](operations.ja.md#日常の確認)を参照してください。

`commit check detail` は、候補設定を検証したうえで、変更による影響を表示
します。設定は反映されません。

- 追加、削除、変更、並べ替えのあったポリシー
- コミット済み設定と候補設定のポリシーから作成した試験フローと、変更前後の
  アクションおよび一致するルール
- 候補設定では拒否される、または別のルールに一致することになる既存セッション
- 管理アクセスを失うおそれの有無。`to-zone local` の許可ポリシーと
  `management allowed-source` から判定し、おそれがある場合は
  `Management access: WARNING potential loss of management access` と表示
  します。

ポリシー回帰テストは、名前を付けたフローと期待する判定の組です。
`commit check detail` は、候補設定に対してこれを評価します。

```
arca-fw# set security regression-test https-ok from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 expect permit description allow web
arca-fw# set security regression-test http-denied from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 80 expect deny
arca-fw# commit check detail
```

結果には、テストごとに期待した判定、実際の判定、一致したルールが表示され
ます。判定が一致しないテストがあると、`commit check detail` は失敗します。
`commit` と、`detail` を付けない `commit check` は回帰テストを実行しないため、
テストが失敗する設定でもコミットはできます。

レスキュー設定（`request system configuration rescue save`、
`rollback rescue`）は、[運用](operations.ja.md#レスキュー設定)で説明して
います。

### 専用と排他の設定モード

| コマンド | 候補設定 | 設定ロック | 終了時の未コミットの変更 |
|---|---|---|---|
| `configure` | 共有 | 取得する | 共有の候補設定に残る |
| `configure exclusive` | 共有 | 取得する | 破棄される |
| `configure private` | セッション専用 | 取得しない | 破棄される |

`configure exclusive` は、`configure` と同じく設定をロックします。`exit` や
接続の切断でセッションが終わると、共有の候補設定は稼働中の設定と同じ内容に
戻ります。開始時に `warning: uncommitted changes will be discarded on exit`
を表示し、変更を破棄して終了するときに
`warning: discarding uncommitted changes` を表示します。`show system status`
は、このロックを `Configuration lock: <owner> (exclusive)` と表示します。

`configure private` は、稼働中の設定を出発点とする候補設定をそのセッションに
用意します。

- `set`、`delete`、`insert`、`rename`、`activate`、`deactivate`、`load`、
  `show`、`show | compare`、`commit check` は、専用の候補設定を対象にします。
  ほかのセッションや管理 API からは見えず、ほかの未コミットの変更も専用の
  候補設定には現れません。
- 共有の候補設定に未コミットの変更がある間、`configure private` は
  `the shared candidate has uncommitted changes` というエラーで拒否されます。
  専用セッションからのコミットも同じです。先に共有の候補設定をコミットするか
  ロールバックしてください。
- `commit` は、セッションの変更を稼働中の設定にマージし、マージ後の設定を検証
  して反映します。稼働中の設定は、セッションが読み込んだ後にほかのコミットで
  変わっていることがあります。ほかのコミットの変更は保持されます。両者の
  変更が競合する場合は、競合した箇所を示してコミットを拒否します。何も反映
  されず、専用の候補設定はそのまま残ります。
- `update` は、専用の候補設定にその後のコミットを取り込みます。競合する箇所
  ではセッションの変更を残し、その箇所を一覧で表示します。`show | compare` で
  結果を確認してからコミットしてください。
- `show | compare` は、セッションの変更を表示します。その後にほかのコミットが
  あった場合は、先頭の行でそのことを示します。
- `rollback` と `rollback 0` は、セッションの変更を破棄します。`rollback <n>`
  と `rollback rescue` は、設定を専用の候補設定に読み込みます。専用セッション
  の `rollback` は、確認待ちの `commit confirmed` を取り消しません。最後に
  確定した設定に戻すには、`rollback 1` の後に `commit` を実行します。
- `commit confirmed` は、ほかのモードと同じように使えます。専用セッションから
  の `commit` は、確認待ちの設定を確定します。期限切れで最後に確定した設定に
  戻った場合、それはその後のコミットとして扱われます。セッションには自分の
  コミットより後の編集が残り、コミットした内容は入力し直す必要があります。
- `exit`、`commit and-quit`、接続の切断で専用セッションは終わり、コミットして
  いない変更は破棄されます。専用の候補設定はメモリーにだけ保持するため、
  デーモンを再起動しても終わります。
- 専用の候補設定の編集に、設定ロックは要りません。ほかのセッションが
  `configure`、`configure exclusive`、管理インターフェースのいずれかでロック
  を保持している間、専用セッションからのコミットは
  `configuration is locked by <owner>` というエラーで拒否されます。専用の候補
  設定は残るので、ロックが解放されてからもう一度コミットできます。
- `show system status` は `Private configuration sessions: <n>` を表示します。
  同時に使えるのは 32 セッションまでです。
- 専用の候補設定は、CLI の接続に属します。`arcafwctl configure private` は
  このモードでシェルを開始し、
  `arcafwctl -c 'configure private; set ...; commit'` は 1 つの接続でコマンド
  を実行します。gRPC の `Execute` 要求には候補設定を保持する接続がないため、
  `configure private` は `configure private requires a CLI session` という
  エラーで拒否されます。

マージでは、セッションの開始時または最後の `update` の時点の設定、専用の候補
設定、稼働中の設定の 3 つを文単位で比較します。

| セッションの変更とほかのコミットの変更 | 結果 |
|---|---|
| 別々の文、または 2 つのゾーンのように別々の項目 | 両方を保持 |
| 両者が同じ変更 | 1 つにまとめて保持 |
| 同じ文に異なる値 | 競合 |
| ゾーンやポリシーなどの項目を一方が削除し、もう一方が変更 | その項目で競合 |
| 項目を一方が削除し、もう一方は変更なし | 削除 |
| ゾーンの組のポリシーなど順序のある一覧で、一方が並べ替えまたは挿入を行い、もう一方は位置を変えずに項目を変更 | 両方を保持 |
| 同じ一覧を両者が並べ替え | 競合 |
| 順序のある一覧の同じ位置（末尾など）に両者が項目を追加 | 競合。`update` は、セッションの項目をコミット済みの項目の後ろに置きます |
| 一方が一覧を並べ替え、もう一方が項目を追加し、両方を満たす位置がない | 競合 |
| マージ後の設定が検証に通らない（ほかのコミットが削除したゾーンをポリシーが使う場合など） | 検証のエラーでコミットが失敗 |

```
arca-fw> configure private
warning: uncommitted changes will be discarded on exit
Entering configuration mode
arca-fw# set system host-name fw-a
arca-fw# set security zones security-zone dmz
arca-fw# commit
error: the private changes conflict with the configuration committed since:
  system host-name: changed here and by another commit
nothing was committed; use update to bring the private candidate up to date, review it and commit again
arca-fw# update
update complete; the private change was kept where another commit changed the same:
  system host-name: changed here and by another commit
arca-fw# commit
commit complete
```

同じパケットに一致することがない NAT ルール同士には、固有の順序がありません。
そのため、保存されている順序にかかわらず、両者のルールセットをマージします。
詳しくは [NAT](nat.ja.md#パケットが変換される流れ) を参照してください。両者が
同じ通信に対するルールセットを追加した場合は、どちらを先に評価するかを
決められないので、競合です。同じ通信に一致する 2 つのルールセットのルールが
交互に並ぶ設定は、管理 API からしか書き込めません。文にはその順序が残らない
ため、この設定は文単位ではマージできません。専用セッションからのコミットは
`cannot be merged statement by statement` というエラーで拒否されます。この
ような変更は `configure` または `configure exclusive` からコミットして
ください。

### 確認待ちの間の編集

`commit confirmed` の後も、候補設定はそれまでと同じように編集できます。編集は
候補設定にだけ入り、次にコミットするまで稼働中の設定には反映されません。

- `commit` は、`commit confirmed` の後の編集を含む候補設定を検証して反映し、
  確定します。編集がなければ、稼働中の設定をそのまま確定します。
- `commit confirmed [minutes]` をもう一度実行すると、候補設定を反映して制限
  時間を計り直します。期限切れで戻る先は最後に確定した設定のままで、最初の
  `commit confirmed` が反映した設定にはなりません。
- コミットが検証または反映で失敗した場合、稼働中の設定と期限は変わらず、候補
  設定の編集も残ります。
- 期限が切れたとき、または番号なしの `rollback` で取り消したときは、最後に
  確定した設定に戻り、候補設定もその設定になります。未コミットの編集は破棄
  され、反映されません。
- `show | compare` は、`commit confirmed` の後の編集だけを表示します。見出しは
  `--- running, confirmation pending` です。`show | compare rollback 1` は、
  候補設定を最後に確定した設定と比較します。
- リビジョン 0 は `commit confirmed` が反映した設定で、確定済みのリビジョンの
  番号は 1 から始まります。`show system commit` は、リビジョン 0 を
  `commit confirmed, rollback to revision 1 in <time>` と表示します。
  `rollback 0` は候補設定を稼働中の設定に戻し、`rollback 1` は最後に確定した
  設定を読み込みます。
- `restore` と、REST および gNMI からの書き込みは、候補設定を通さずにコミット
  済みの設定を置き換えます。これらは
  `confirmed commit pending; confirm or roll back first` というエラーで拒否
  されます。

```
arca-fw# commit confirmed 5
commit confirmed applied; will roll back in 5 minute(s) unless confirmed
arca-fw# set security zones security-zone dmz
arca-fw# show | compare
--- running, confirmation pending
+++ candidate
...
+        security-zone dmz;
...
arca-fw# commit
commit complete
```

`commit confirmed` に関わる状態と、デーモンがそれを保持する場所は次のとおり
です。

| 状態 | 意味 | `state.json` での場所 | 確認方法 |
| --- | --- | --- | --- |
| 最後に確定した設定 | 最後の `commit` の結果。期限切れで戻る先です | `committed`。確認待ちの間は `pending.previous` にもあります | 確認待ちの間の `rollback 1` と `show \| compare rollback 1` |
| 稼働中の設定 | 動作している設定。確認待ちの間は `commit confirmed` が反映した設定です | 確認待ちの間は `pending.applied`、それ以外は `committed` | 運用モードの `show configuration` |
| 候補設定 | 編集中の設定。動作には反映されていません | `candidate` | 設定モードの `show` |
| 期限 | 最後に確定した設定に戻す時刻 | `pending.deadline` | `show system status` の `Rollback deadline:` |
| 設定のリビジョン | 確定したコミットのたびに 1 ずつ増える番号。REST は `revision` として返します。`rollback <n>` に指定する相対番号とは別のものです。`commit confirmed` では、確定するまで変わりません | `revisions` の最後の項目の `index` | `show system status` の `Configuration revision:` |

| 事象 | 稼働中の設定 | 最後に確定した設定 | 候補設定 | 期限 | リビジョン |
| --- | --- | --- | --- | --- | --- |
| `commit confirmed` | 候補設定になる | 変わらない | 変わらない | 設定される | 変わらない |
| 編集、`load`、`rollback <n>` | 変わらない | 変わらない | 変わる | 変わらない | 変わらない |
| `commit` | 候補設定になる | 候補設定になる | 変わらない | 解除される | 次の番号になる |
| 再度の `commit confirmed` | 候補設定になる | 変わらない | 変わらない | 設定し直される | 変わらない |
| コミットの失敗 | 変わらない | 変わらない | 変わらない | 変わらない | 変わらない |
| 期限切れ、または番号なしの `rollback` | 最後に確定した設定になる | 変わらない | 最後に確定した設定になる | 解除される | 変わらない |
| 期限前のデーモンの再起動 | 同じ設定を反映し直す | 変わらない | 保存されていた内容になる | 変わらない | 変わらない |
| 期限後のデーモンの再起動 | 最後に確定した設定になる | 変わらない | 最後に確定した設定になる | 解除される | 変わらない |

デーモンが `state.json` を書き込むのは、コミット、`commit confirmed`、
ロールバックのときで、編集のたびには書き込みません。その後の編集は、確認待ち
かどうかにかかわらず、デーモンの再起動で失われることがあります。候補設定が
稼働中の設定と異なるとき、`show system status` は
`Candidate: uncommitted changes` と表示します。

## 従来の短縮構文

次の短縮形も受け付け、上記の階層と同じ設定になります。`set zone <zone>`、
`set interface <iface> zone <zone>`、`set address-book`、`set application`、
`set application-set`、`set nat`、`set ipsec`、`set flow`、
`set policy <from-zone> <to-zone> <name> match ... then <permit|deny>` と、
それぞれの `delete` です。階層形式と違い、短縮形の `set policy` は `match` と
`then` を 1 つのコマンドで指定します。どちらの形式で入力しても、
`show configuration | display set` は階層形式で出力します。短縮形と階層形式の
対応は、[CLI 対応表](cli-comparison.ja.md#正規の構文と従来の短縮構文)に
まとめています。

ホスト名は `set system host-name <name>` で設定します。以前の表記の
`set system hostname <name>` も受け付け、同じ項目を設定します。表示と
`| display set` の出力は `host-name` です。保存した設定ファイルと管理 API の
フィールド名は `hostname` のままです。

## Junos SRX との違い

ここには、実装と照らし合わせて確認した違いだけを挙げています。Junos との
網羅的な比較ではありません。

設定

- ポリシーのアクションは `permit` と `deny` です。`reject` と `count` は
  ありません。
- `match` には `protocol` と `destination-port` を直接指定でき、
  アプリケーションの指定は必須ではありません。
- `match application` に指定できる名前は 1 つです。`[ junos-http junos-https ]`
  のようなリストは指定できないので、アプリケーションセットを定義します。
- 組み込みアプリケーションの名前は `junos-*` ではなく `arca-*` です。
- グローバルポリシーと `default-policy` ステートメントはありません。どの
  ポリシーにも一致しない通信は、常に拒否されます。
- ゾーン内のアドレス帳はありません。名前付きアドレスとアドレスセットは
  `security address-book global` に定義します。
- `source-nat interface` は、出力インターフェースの IPv4 アドレスのうち数値が
  最も小さいものへ変換します。Junos の既定のプライマリアドレスと同じです。
  アドレスの `primary` と `preferred` のステートメントはなく、`source-nat off`
  は使えません。[NAT](nat.ja.md#インターフェースのアドレスへの送信元-nat)を
  参照してください。
- `activate` と `deactivate` を使えるのは、セキュリティポリシーだけです。
- `groups`、`apply-groups`、`annotate`、`copy`、`wildcard` はありません。

コミットと候補設定

- `configure` は、そのセッションで設定をロックします。ロックが解放される
  まで、ほかのセッションは共有の候補設定の編集もコミットもできません。Junos
  の `configure` はロックを取得しません。終了時に未コミットの変更が共有の候補
  設定に残る点は、Junos と同じです。
- `configure exclusive` は、Junos のような確認の質問をせずに、終了時に
  未コミットの変更を破棄します。保持している間、ほかのセッションは共有の候補
  設定を編集できません。Junos では編集はでき、コミットができません。
- `configure private` からのコミットで競合が見つかった場合、専用の候補設定は
  そのまま残り、`update` で最新のコミットを取り込みます。Junos は、コミットを
  拒否するときに専用の候補設定を更新します。
- `update` は、その後のコミットと競合する箇所ではセッションの変更を残し、
  その箇所を一覧で表示します。
- 2 つの専用セッションが、順序のある一覧の同じ位置（1 つのゾーンの組の
  ポリシーの末尾など）に項目を追加すると、競合になります。
- `configure private` からのコミットは、どの編集階層でも実行できます。Junos
  では最上位でだけ実行できます。
- 専用セッションで番号なしの `rollback` を実行すると、セッションの変更を破棄
  します。確認待ちの `commit confirmed` は取り消しません。
- `configure private` には対話型の CLI 接続が必要で、それ以外では拒否
  されます。
- 確認待ちの `commit confirmed` を確定できるのは `commit` だけです。Junos では
  `commit check` でも確定しますが、arca-firewall の `commit check` は候補設定を
  検証するだけで、確認待ちの状態と期限は変わりません。
- `commit confirmed` の期限が切れると、候補設定にある未コミットの編集も破棄
  されます。
- `commit at` はありません。
- edit の階層の中では、`load merge` と `load set` は常に入力をその階層からの
  相対指定として読み込みます。Junos は `relative` を指定しないかぎり最上位から
  読み込みます。arca-firewall では `relative` を受け付け、指定しなくても同じ
  動作になります。最上位から始まる設定を読み込むときは、先に `top` を実行して
  ください。
- `load replace`、`load update`、`load patch` はありません。波括弧形式の
  `replace:` タグはエラーになります。`inactive:` を書けるのは、セキュリティ
  ポリシーの前だけです。
- `load` が読み込むのは、`arcafwctl` を実行しているホスト上のファイルです。
  Junos のような URL の指定や機器上のファイルの指定はできません。
- 秘密情報をマスクした設定を読み込むと、変更のないステートメントは値を
  引き継ぎ、それ以外は失敗します。Junos は秘密情報を暗号化した形式で表示し、
  別の機器でも読み込めます。arca-firewall では `arcafwctl backup` と
  `restore` を使います。

運用コマンド

- 設定モードの `show <path>` は、そのパスの候補設定を表示するコマンドでは
  ありません。`show security policies` などは、設定モードでも運用コマンドと
  して動作します。候補設定の一部を見るには、`show configuration <path>` を
  使うか、`edit <path>` に入って `show` を実行します。
- `show configuration <path>` に指定できる表示形式は `| display set` だけ
  です。`| display json` と `| display xml` は設定全体を表示する形式で、
  パスと一緒に指定するとエラーになります。`| display inheritance`、
  `| display detail`、`| display omit` はありません。
- `show security match-policies` は、`from-zone`、`to-zone`、`source-ip`、
  `destination-ip`、`source-port`、`destination-port`、`protocol`、
  `dynamic-application` だけを受け付けます。`global`、`result-count`、`source-identity` などを指定すると
  エラーになります。`source-port` は省略でき、指定しても結果は変わりません。
  ポリシーは送信元ポートで照合しないためです。プロトコルは TCP、UDP、ICMP、
  ICMPv6 だけを評価し、ほかの名前と番号はエラーになります。表示は
  `show security policy-match` の形式で、一致するポリシーをすべて示します。
  SRX のポリシー詳細の形式ではありません。
- `show version` の表示項目は arca-firewall のもので、SRX の `Model` と
  `Junos` の行はありません。`show version detail` と `brief` はありません。
- `clear`、`ping`、`show log`、`show chassis`、`request system reboot` は
  ありません。ホストの Linux のツールを使ってください。

論理システム

- `logical-systems`、`system login class ... logical-system`、
  `system security-profile` は、リリース 1.2.0 で追加した Experimental の
  機能です。Junos との違いは
  [論理システム](logical-systems.ja.md#junos-srx-との違い)に記載しています。
- `set system se` は、`services` と `security-profile` のどちらにも解釈できるので
  エラーになります。リリース 1.1.0 以前は `services` に補完していました。

アプリケーション識別

- `match dynamic-application`、`show security flow session`、
  `show security match-policies`、`show security policy-match` の
  `dynamic-application` 引数、
  `show services application-identification statistics applications` と
  `counter` は、リリース 1.3.0 で追加した Experimental の機能です。
  Junos との違いは
  [アプリケーション識別](application-identification.ja.md#junos-srx-との違い)に
  記載しています。
- `junos-defaults` は予約済みの名前です。この名前のアプリケーションや
  アプリケーションセットを持つ設定は拒否します。

## 検証結果

検証区分は[機能対応表](feature-matrix.ja.md)で定義しています。この表のコマンドは
リリース 1.1.0 で追加したものです。このリリースからは、判定試験の `junos-cli` が、
パッケージのデーモンとプラグインを使い、Debian 12 と 13 でワーカー 2 個の構成で
`scripts/junos-cli-live.py` を実行します。リリース 1.1.0 の判定試験では、公開した
コミット `63c1882` で、どちらの Debian でもすべてのステップに合格しました。リリース
1.2.0 の判定試験でも公開したコミット `a51e14c` で、リリース 1.3.0 の判定試験でも
公開したコミット `6441ef7` で、同じ結果でした。ログは、
それぞれのリリースに添付した `lab-logs.tar.gz` にあります。下記の実行結果は、この試験項目を
追加する前のものです。

| 確認内容 | 区分 | 対象 |
| --- | --- | --- |
| `hierarchy_test.go`、`render_path_test.go`、`secret_restore_test.go`、`natorder_test.go`、`hostname_test.go`、`application_any_test.go`、`merge_test.go`（`internal/config`）、`container_test.go`、`hostname_test.go`（`internal/schema`） | L1 | 波括弧形式とその往復、パスを指定した設定の一部の表示、マスクされた秘密情報、NAT ルールの順序、`host-name`、`application any`、専用の候補設定の 3 者間マージ |
| `load_hierarchy_test.go`、`show_configuration_path_test.go`、`show_version_test.go`、`match_policies_test.go`、`private_test.go`、`confirmed_edit_test.go`（`internal/daemon`）、`complete_test.go`（`internal/cli`）、`main_test.go`（`cmd/arcafwctl`） | L1、L2 | 同じコマンドをデーモン経由で実行します。データプレーンは代役です。セッション、ロック、commit、rollback、確認待ちのタイマー、補完を確認します |
| `scripts/junos-cli-live.py` のステップ 1～4 | L3 | デーモンと実際の VPP。下記のラボでの実行結果と、判定試験の `junos-cli` で実行します |

### Junos 形式のコマンドのラボでの実行結果

コミット `d19b239`、2027-01-01 に実行、区分は L3 です。この実行はリリース判定試験に
含まれません。同じ実行のステップ 5～7 は
[NAT](nat.ja.md#source-nat-interface-のラボでの実行結果)に記載しています。

| 項目 | 内容 |
| --- | --- |
| ファイアウォール | VM 1 台、Debian 13.8（trixie）、カーネル 6.12.122+deb13-amd64、4 vCPU |
| VPP | v26.10.0-58~g939f95e2d。`scripts/vpp-api-traffic.sh` が、専用の名前空間で独自のインスタンスを起動します。メインスレッドだけの構成と、ワーカー 2 個の構成で 1 回ずつ実行しました |
| ビルド | ファイアウォール上で `git archive d19b239` からビルドしました。プラグインは `scripts/build-plugin.sh`、`arca-firewalld` は Go 1.27.5 です。`show version` は `Git commit: d19b239e6b92` と、VPP と読み込んだプラグインのバージョンを表示しました |
| インターフェース | AF_PACKET のホストインターフェース `host-edge1`（ゾーン `trust`）と `host-edge2`（ゾーン `untrust`）。それぞれ veth でネットワーク名前空間につながっています |
| 実行スクリプト | `scripts/junos-cli-live.py` が、デーモンの CLI ソケットにコマンドを送ります。同時に最大 3 セッションを使います。`load` のテキストは要求に含めて送ります。UDP の確認では、フローごとにデータグラムを 1 個だけ再送なしで送り、反対側の名前空間に届いた数と応答の数を数えます |

```bash
sudo env VPP_TEST_JUNOS_CLI=1 VPP_TEST_WORKERS=2 \
  bash scripts/vpp-api-traffic.sh build/arca_fw_plugin.so build/arca-firewalld
```

ワーカー 0 個と 2 個で、結果は同じでした。

| ステップ | コマンド | 期待値 | 実測結果 |
| --- | --- | --- | --- |
| 1 | `show version` | デーモン、VPP、プラグインのバージョン | ホスト名、`arca-firewalld version: 1.0.0`、コミット、VPP とプラグインの `26.10.0-58~g939f95e2d` を表示しました |
| 1 | `show configuration`、`show configuration \| display set`、`show configuration security nat source rule-set out rule r1 then`、`show security match-policies` | トークンはマスクされる。パスを指定するとその部分だけを表示する。フローがポリシーに一致する | トークンは `********` と表示されました。パスの指定では `source-nat { interface; }` の 3 行を表示しました。フローは `trust/untrust/allow` に `permit` で一致しました |
| 1 | `show configuration` の出力を `load override` で読み込む。次にホスト名を変えて読み込み、`commit` する | 最初は変更なし、次は変更 1 件。マスクされたトークンは保持される | `show \| compare` は `No changes.` を表示し、次に変更行 2 行（どちらも `host-name`）を表示しました。commit 後も、保存された設定ファイルにトークンが残っていました |
| 1 | `system { host-name ...; }` を `load merge` で読み込み、`rollback 0` を実行する | 候補設定のホスト名が変わり、rollback でその変更が破棄される | `show \| compare` は `+    host-name junos-merged;` を表示し、`rollback 0` のあとは `No changes.` でした。データプレーンは同期していました |
| 2 | 2 つのセッションが `configure private` に入り、それぞれゾーンを追加して commit する | commit するまで相手の変更は見えず、両方のゾーンが反映される | `show system status` は `Private configuration sessions: 2` を表示しました。2 つ目のセッションには 1 つ目のゾーンが表示されませんでした。稼働中の設定に両方のゾーンがありました。データプレーンは同期していました |
| 3 | 両方のセッションが `system host-name` を設定し、どちらも commit する | 2 つ目の commit は拒否され、何も変わらない。`update` と `commit` で反映される | `conflict`、`system host-name: changed here and by another commit`、`nothing was committed` を表示しました。稼働中のホスト名は 1 つ目のセッションのものでした。`update` は `update complete; the private change was kept` を表示し、続く commit で 2 つ目の名前が反映されました |
| 3b | 別のセッションが `configure` に入っている間に、専用の候補設定を `commit` する。次に `configure exclusive` で 1 件編集して `exit` する | ロック中の commit は拒否される。排他セッションは編集を破棄する | `configuration is locked by ...` を表示しました。別のセッションが抜けたあとの commit は成功しました。`show system status` は `(exclusive)` を表示しました。`exit` は `discarding uncommitted changes` を表示し、共有の候補設定は `No changes.` でした |
| 4 | `set ... policy allow then deny`、`commit confirmed 1` のあと、commit せずに `set system host-name` とゾーンの追加を行う | deny が有効で、2 件の編集は反映されない。期限になると permit に戻り、編集は破棄される | 変更前: データグラム 4 個を送信、4 個を受信、応答 4 個。確認待ちの間: 4 個を送信、受信 0 個。`show \| compare` は `--- running, confirmation pending` の下に 2 件の編集を表示し、稼働中の設定にはどちらもありませんでした。ロールバックは commit の 61 秒後でした。ロールバック後: 4 個を送信、4 個を受信、応答 4 個。ポリシーは `permit`、候補設定は `No changes.`、データプレーンは同期していました |

これらのコマンドについて `NOT_RUN` の項目は次のとおりです。

- `arcafwctl` のバイナリと対話端末。スクリプトは CLI ソケットのプロトコルを
  直接使います。`arcafwctl` は単体試験（L1）で確認しています。
- VPP が停止している間の `show version` と、確認待ちの間のデーモンの再起動。
  単体試験だけです。
- NETCONF、REST、gRPC、Web UI からの同じステートメントの操作。
- 導入済みのパッケージと systemd サービス、Debian 12、リリース判定試験。
