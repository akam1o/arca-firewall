# IPsec VPN・IKEv2 リモートアクセス

[English](ipsec.md) | 日本語

arca-firewall は VPP の IKEv2 プラグインと IPsec プラグインを使って IKEv2 の IPsec
トンネルを構成します。サイト間 VPN は 2 台のファイアウォールを接続します。
リモートアクセスの設定は、アドレスが決まっているクライアント 1 台を接続します。
端点とトラフィックセレクタには IPv4 と IPv6 のどちらも使えます。相手の認証には
事前共有鍵または RSA 署名を使います。

トンネルごとに専用のインターフェースがあり、そのインターフェースはゾーンに
属します。トンネルを出入りする通信は通常のゾーンポリシーとセッションで検査される
ため、保護対象のサブネットを許可するポリシーが必要です。

IPsec は Experimental です。リリース時の試験では IPsec トンネルを確立して
いません。確かめているのは、トンネルの中身が ESP なしでファイアウォールを通過
しないことだけです。対応状況は[機能対応表](feature-matrix.ja.md)を参照してください。
アドレスが変わるクライアントには [WireGuard](wireguard.ja.md) を使ってください。

## 設定

### サイト間 VPN

IKE と ESP のプロポーザルおよびポリシーを一度定義し、相手ごとに IKE ゲートウェイを
設定し、VPN ごとにトンネルインターフェースとトラフィックセレクタを指定します。

```
set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2
set interfaces st0 unit 0 zone untrust

set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15 lifetime-seconds 28800
set security ike policy ike_pol proposals ike_prop pre-shared-key <pre-shared-key>
set security ike gateway site_b_gw ike-policy ike_pol local-interface host-ens20 local-address 192.0.2.1 remote-address 198.51.100.2 initiator

set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-gcm-256 authentication-algorithm none lifetime-seconds 3600
set security ipsec policy ipsec_pol proposals esp_prop
set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 198.51.100.0/24 initiate
```

アドレスは文書用の例です。実際の環境のアドレスに置き換えてください。

| ステートメント | キーワード |
| --- | --- |
| `security ike proposal <name>` | `encryption-algorithm`（`aes-256-cbc`、`aes-192-cbc`、`aes-128-cbc`、`aes-256-gcm`、`aes-128-gcm`。既定値 `aes-256-cbc`）、`hash-algorithm`（`sha-256`、`sha-384`、`sha-512`、`sha-1`、`none`。既定値 `sha-256`）、`dh-group`（`group14`、`group15`、`group16`、`group19`、`group20`、`group21`、`group2`、`group5`。既定値 `group14`）、`lifetime-seconds`（commit で受け付けるのは 28800 だけです） |
| `security ike policy <name>` | `proposals <proposal>` と、`pre-shared-key <key>` または `auth-method rsa-sig certificate <peer-certificate-file>` のいずれか |
| `security ike gateway <name>` | `ike-policy <policy>`、`local-interface <interface>`、`local-address <ip>`、`remote-address <ip>`、`local-id <id>`、`remote-id <id>`、`nat-traversal <true\|false>`、`udp-encapsulation`、`initiator` |
| `security ipsec proposal <name>` | `protocol esp`、`encryption-algorithm`（値は IKE と同じ）、`authentication-algorithm`（`sha-256`、`sha-384`、`sha-512`、`sha-1`、`none`。既定値 `sha-256`）、`lifetime-seconds`（60-86400、既定値 3600） |
| `security ipsec policy <name>` | `proposals <proposal>` |
| `security ipsec vpn <name>` | `bind-interface <st<N>\|st<N>.0>`、`ike gateway <gateway>`、`ike ipsec-policy <policy>`、1 組以上の `traffic-selector local <cidr> remote <cidr>`、`zone <zone>`、`protocol <any\|tcp\|udp\|icmp>`、`port-range <start>-<end>`、`initiate` |

- 名前に使えるのは英字、数字、アンダースコアで、最大 48 文字です。VPP の IKEv2
  CLI はハイフンを受け付けません。
- 事前共有鍵は 8〜128 文字で、空白を含められません。
- ゲートウェイに `local-address` または `remote-address` がない場合は、バインドした
  インターフェースの `tunnel source` と `tunnel destination` を使います。両方を
  設定した場合は一致している必要があります。
- VPN に `zone` がない場合は、トンネルインターフェースのユニットのゾーンを
  使います。
- 1 つのトンネルインターフェースにバインドできる VPN は 1 つです。ローカルと
  リモートの端点アドレスの組は、すべてのプロファイルの中で一意でなければ
  なりません。
- ゲートウェイの `initiator` または VPN の `initiate` を指定した側が IKEv2 の交換を
  開始します。片側だけに指定してください。
- プロポーザルとポリシーは共用できます。複数のゲートウェイが 1 つの IKE ポリシーを、
  複数の VPN が 1 つの IPsec ポリシーを参照できます。VPN の名前は従来形式の
  プロファイル名と重複できません。
- `port-range` には `protocol tcp` または `protocol udp` が必要です。
- `delete security ike <proposal|policy|gateway> <name> [keyword]` と
  `delete security ipsec <proposal|policy|vpn> <name> [keyword]` で、項目の削除や
  キーワード 1 つの初期化ができます。

RSA 署名で認証する場合は、`set security ipsec local-key <file>` でローカルの秘密鍵を
一度設定し、IKE ポリシーに相手の証明書を指定します。[証明書認証](#証明書認証)を
参照してください。

### commit が拒否する設定

VPP の IKEv2 プロファイルが持てるのは、IKE の変換セット 1 つと ESP の変換セット
1 つです。子 SA 用の DH グループと IKE SA のライフタイムはありません。そのため
`commit check` と `commit` は次の設定を拒否し、削除すべきステートメントを示します。

| 設定 | メッセージ |
| --- | --- |
| `lifetime-seconds` が 28800 以外の IKE プロポーザル | `security ike proposal <name> lifetime-seconds <n> cannot be applied: VPP ikev2 has no IKE SA lifetime; delete lifetime-seconds` |
| プロポーザルが 2 つ以上ある IKE ポリシー | `security ike policy <name> has <n> proposals: VPP ikev2 offers one IKE transform set per profile; keep one proposal` |
| プロポーザルが 2 つ以上ある IPsec ポリシー | `security ipsec policy <name> has <n> proposals: VPP ikev2 offers one ESP transform set per profile; keep one proposal` |
| `perfect-forward-secrecy keys <group>` を持つ IPsec ポリシー | `security ipsec policy <name> perfect-forward-secrecy keys <group> cannot be applied: VPP ikev2 has no DH group for child SAs; delete perfect-forward-secrecy` |

`lifetime-seconds` のないプロポーザルは受け付けます。その場合は 28800 と表示
されますが、効果はありません。

これらのステートメントは構文としては解釈されます。これらを含む保存済みの設定は
読み込まれ、デーモンは起動時に `warning: stored configuration: <message>` を
ログへ記録します。設定の編集もできます。ただし、該当するステートメントを削除する
まで commit はできません。

Junos SRX との違い: Junos は複数のプロポーザル、PFS グループ、IKE SA の
ライフタイムをネゴシエーションします。arca-firewall では、ポリシーごとの変換
セットは 1 つだけで、子 SA のリキーでは新しい DH 交換を行わず、IKE SA に
ライフタイムはありません。

### リモートアクセス

リモートアクセスの設定 1 件がクライアント 1 台に対応します。

```
set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-256 dh-group group14
set security ike policy ike_pol proposals ike_prop pre-shared-key <shared-secret>
set security ike gateway ra_gw ike-policy ike_pol local-interface host-eth2 local-address 198.51.100.1
set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-256-gcm authentication-algorithm none
set security ipsec policy esp_pol proposals esp_prop
set security ike remote-access client1 gateway ra_gw ipsec-policy esp_pol \
    remote-address 192.0.2.50 client-id client1.example.com \
    client-address 10.9.0.2/32 local-subnet 10.10.0.0/24 zone vpn
```

| キーワード | 意味 |
| --- | --- |
| `gateway <gateway>` | ローカルインターフェース、ローカルアドレス、IKE ポリシー、NAT-T の設定を与える IKE ゲートウェイです。`local-address` が必要です。 |
| `ipsec-policy <policy>` | ESP の変換とライフタイムを与える IPsec ポリシーです。 |
| `remote-address <ip>` | クライアントのグローバル側アドレスです。ここかゲートウェイのどちらかに必要です。 |
| `client-id <id>` | リモートの IKE ID です。省略するとクライアントの内側アドレスになります。 |
| `client-address <cidr>` | クライアントの内側アドレスです。必須です。 |
| `local-subnet <cidr>` | クライアントがトンネル経由で到達するネットワークです。必須です。 |
| `zone <zone>` | トンネルインターフェースのゾーンです。 |
| `pre-shared-key <key>` | IKE ポリシーの鍵の代わりに使う、このクライアント専用の鍵です。`rsa-sig` のポリシーとは併用できません。 |
| `revoked`、`disabled` | 設定を残したまま、クライアントをデータプレーンから外します。 |

- 名前は最大 45 文字です。有効なクライアントはそれぞれ `ra_<name>` という
  プロファイルになり、トンネルインターフェースは `ipsec-ra_<name>`、トラフィック
  セレクタは `local-subnet` と `client-address` です。
- トンネルインターフェースは指定したゾーンに属するため、クライアントごとの
  到達範囲をゾーンポリシーで制御できます。
- スプリットトンネル: `local-subnet` に内部のプレフィックス（例: `10.10.0.0/24`）を
  指定し、`vpn` から `trust` へクライアントを許可します。フルトンネル:
  `local-subnet 0.0.0.0/0`（または `::/0`）を指定し、`vpn` から `untrust` を
  許可して、必要に応じてインターネット接続用の送信元 NAT を追加します。
- 失効: `revoked` や `disabled` を設定する commit、または
  `delete security ike remote-access <name>` で設定を削除する commit が、VPP から
  IKEv2 プロファイル、ルート、トンネルインターフェースを削除します。
- ファイアウォールはクライアント宛ての固定トンネルを作るため、クライアントの
  アドレスが事前に分かっている必要があります。

### 従来形式のプロファイル

1 つのステートメントでトンネル全体を定義することもできます。
`set ipsec profile <name> ...` と `set security ipsec profile <name> ...` は互いの
別名で、引き続き使えます。従来形式のプロファイルにはプロポーザルがありません。
IKE には AES-CBC-256、HMAC-SHA2-256-128、DH グループ 14（modp-2048）を、ESP には
AES-CBC-256 と HMAC-SHA2-256-128 を使い、ESP のライフタイムは設定されません。
トンネルインターフェースは `ipsec-<name>` という名前で専用に作成されます。

IPv4 と事前共有鍵:

```
arca-fw# set ipsec profile site_b zone untrust interface host-ens20 \
    local-address 10.10.2.1 remote-address 10.10.2.2 \
    local-subnet 10.10.1.0/24 remote-subnet 10.20.1.0/24 \
    pre-shared-key <pre-shared-key> initiator
arca-fw# set ipsec profile site_a zone untrust interface host-ens20 \
    local-address 10.10.2.2 remote-address 10.10.2.1 \
    local-subnet 10.20.1.0/24 remote-subnet 10.10.1.0/24 \
    pre-shared-key <pre-shared-key>
arca-fw# commit check
arca-fw# commit
```

IPv6、複数のトラフィックセレクタ、NAT-T、ESP over UDP:

```
arca-fw# set security ipsec profile site6 zone untrust interface host-ens20 \
    local-address 2001:db8:1::1 remote-address 2001:db8:2::1 \
    local-subnet 2001:db8:10::/64 remote-subnet 2001:db8:20::/64 \
    local-subnet 2001:db8:11::/64 remote-subnet 2001:db8:21::/64 \
    pre-shared-key <pre-shared-key> initiator \
    nat-traversal true udp-encap
```

| フィールド | 意味 |
| --- | --- |
| `name` | プロファイル名（英数字とアンダースコア、最大 48 文字） |
| `zone` | トンネルインターフェース `ipsec-<name>` を割り当てるゾーン |
| `interface` | ローカル IKE 端点のアドレスを持つ VPP インターフェース |
| `local-address` / `remote-address` | IPv4 または IPv6 の WAN 端点（同じアドレスファミリ） |
| `local-id` / `remote-id` | 任意の IKE ID（既定は端点アドレス。IPv4、IPv6 または FQDN） |
| `local-subnet` / `remote-subnet` | IPv4 または IPv6 のトラフィックセレクタ（CIDR）。両キーワードを繰り返して複数ペアを設定 |
| `pre-shared-key` | IKEv2 事前共有鍵（8〜128 文字、空白なし）。既定は `auth-method psk` |
| `auth-method` | `psk` または `rsa-sig` |
| `certificate` | `rsa-sig` 認証で使う相手側 PEM 証明書 |
| `local-key` | `set ipsec local-key <file>` の別名（グローバルなローカル秘密鍵） |
| `nat-traversal` | `true`（既定、VPP の NAT-T 有効）または `false`（`disable natt` を設定） |
| `udp-encap` | ESP を UDP 4500 にカプセル化（NAT 配下で必要な場合） |
| `initiator` | 片側に指定して IKEv2 SA を開始 |
| `protocol` / `port-range` | 任意のトラフィックセレクタ絞り込み（`any`、`tcp`、`udp`、`icmp`） |

キーワードは順不同で指定できます。`delete ipsec profile <name>` はプロファイルと
そのトンネル、ルートを削除します。`delete ipsec local-key` はローカル鍵のパスを
削除します。

### 証明書認証

```
arca-fw# set ipsec local-key /etc/arca-firewall/ipsec/local.key
arca-fw# set security ipsec profile site_cert zone untrust interface host-ens20 \
    local-address 198.51.100.1 remote-address 203.0.113.2 \
    local-subnet 10.10.1.0/24 remote-subnet 10.20.1.0/24 \
    auth-method rsa-sig certificate /etc/arca-firewall/ipsec/peer.pem
```

`local-key` は、VPP が IKEv2 の AUTH ペイロードに署名するための PEM 形式の秘密鍵
です。ローカル鍵は全プロファイルで共通の 1 つです。`certificate` は相手の PEM 形式の
X.509 証明書で、VPP はその公開鍵で相手の署名を検証します。どちらのファイルも VPP が
読める必要があります。`rsa-sig` には両方が必要です。

### キーワードの別名

入力時には次の短縮形も使えます。`show | display set` は左列の名前で表示します。

| キーワード | 別名 |
| --- | --- |
| IKE プロポーザルの `encryption-algorithm` | `encryption` |
| IKE プロポーザルの `hash-algorithm` | `integrity-algorithm` |
| IKE プロポーザルの `lifetime-seconds` | `lifetime` |
| IKE ポリシーの `proposals` | `proposal` |
| IKE ポリシーの `pre-shared-key` | `psk`。鍵の前に `ascii-text` または `text` を置けます |
| IKE ポリシーの `auth-method` | `authentication`、`auth` |
| IKE ポリシーの `certificate` | `cert-file`、`peer-cert` |
| IKE ゲートウェイの `ike-policy` | `policy` |
| IKE ゲートウェイの `remote-address` | `address` |
| IKE ゲートウェイの `local-interface` | `interface` |
| IKE ゲートウェイの `local-id`、`remote-id` | `local-identity`、`remote-identity` |
| IKE ゲートウェイの `nat-traversal` | `nat-t`。`disable-natt` と `no-nat-t` は無効化を表します |
| IKE ゲートウェイの `udp-encapsulation` | `udp-encap` |
| IPsec プロポーザルの `authentication-algorithm` | `integrity-algorithm` |
| IPsec ポリシーの `perfect-forward-secrecy` | `pfs` |
| IPsec VPN の `bind-interface` | `interface` |
| IPsec VPN の `ike gateway`、`ike ipsec-policy` | `gateway`、`ipsec-policy`、`policy` |
| IPsec VPN の `traffic-selector local <cidr> remote <cidr>` | `local-subnet <cidr>` と `remote-subnet <cidr>` の組 |
| IPsec VPN の `initiate` | `initiator` |
| リモートアクセスの `gateway`、`ipsec-policy`、`pre-shared-key` | `ike-gateway`、`policy`、`psk` |
| アルゴリズム `aes-256-gcm` | `aes-gcm-256`（ほかの AES の値も同じ規則です） |

## トラフィックセレクタとアドレスファミリ

- 端点は両方とも IPv4 か、両方とも IPv6 です。`local-subnet` と `remote-subnet` の
  各組は同じアドレスファミリを使い、1 つのプロファイル内のすべての組も同じ
  ファミリを使います。端点とセレクタのファミリは異なっていても構いません。IPIP
  トンネルが IPv4 over IPv6 と IPv6 over IPv4 を運びます。
- 1 つのプロファイルに複数のトラフィックセレクタを設定するには、組を繰り返し
  指定します。リモート側の各セレクタは、トンネルインターフェース経由のルートとして
  登録されます。
- VPP の IKEv2 プロファイルが持てるのは、ローカルとリモートのトラフィックセレクタの
  範囲を 1 つずつです。組が複数ある場合、arca-firewall は各側を包含する最小の
  CIDR でネゴシエーションし、設定したリモート側セレクタだけをトンネルへ
  ルーティングします。通信の可否は引き続きゾーンポリシーが決めます。相手が
  組ごとに厳密なセレクタを要求する場合は、プロファイルを分けてください。

## NAT トラバーサル

- VPP の IKEv2 では NAT-T が既定で有効です。`nat-traversal false` または
  `disable-natt` で無効にできます。
- NAT-T が有効なとき、IKE と ESP は UDP 4500 を使います。`udp-encapsulation`
  （従来形式では `udp-encap`）を指定すると、NAT が検出されない場合でも ESP を UDP で
  送ります。

## プロファイルの反映

デーモンは、有効なプロファイル（従来形式のプロファイル、VPN、有効なリモート
アクセスクライアント）ごとに、次の順で `vppctl` コマンドを実行します。

1. ローカル鍵が設定されていれば、それを設定します
   （`set ikev2 local key <file>`）。
2. 従来形式とリモートアクセスのプロファイルでは、IPIP トンネルを作成し
   （`create ipip tunnel src <local> dst <remote>`）、名前を `ipsec-<profile>` に
   変更します。VPN はバインドしたインターフェースを使います。たとえば
   `bind-interface st0.0` なら `st0` です。
3. VPP が入力を受け付けるように、トンネルインターフェースへアドレスを割り当て
   ます。アドレスはプロファイルから決まり、IPv4 セレクタでは `169.254.0.0/16`、
   IPv6 セレクタでは `fd00::/8` の範囲です。
4. IKEv2 プロファイルを設定します。内容は、認証、ID、トラフィックセレクタ、
   レスポンダのインターフェースとアドレス、トンネルインターフェース、IKE と ESP の
   変換、ESP のライフタイム、および設定されている場合の `disable natt` と
   `udp-encap` です。`initiator` があれば、続けて交換を開始します
   （`ikev2 initiate sa-init <profile>`）。
5. リモート側のセレクタごとに、トンネルインターフェース経由のルートを追加
   します。

プラグイン設定では、トンネルインターフェースをゾーンに対応付け、各プロファイルの
端点の組を列挙します。

commit のとき、デーモンは有効なプロファイルを直前の設定のものと比較します。
どのプロファイルも変わっていなければ、VPP 内のプロファイルには手を加えず、SA は
維持されます。プロファイルが 1 つでも追加、変更、削除されると、デーモンはすべての
プロファイルを削除して作り直すため、すべてのトンネルが再ネゴシエーションします。
VPN を削除しても、その `st<N>` インターフェースは残ります。

リモート側セレクタへのルートは、トンネルインターフェースだけを指します。WAN
インターフェース経由のルートは作りません。

プラグインは次のパケットにゾーンポリシーを適用しません。

- IKEv2 の要求など、VPP 自身が生成したパケット。
- 受信したインターフェースからそのまま出ていく、ポート 500 または 4500 の UDP
  パケット。IKEv2 の応答が該当します。
- 設定済みプロファイルの端点の組の間を流れる ESP（IP プロトコル 50）と UDP 4500。
  方向は問わず、IPv4 と IPv6 の両方が対象です。内側のパケットはすでにゾーン
  ポリシーで検査されています。プラグインが扱える端点の組は 64 までです。

プラグインは、設定済みプロファイルの端点の組の間を流れる IP-in-IP（IP
プロトコル 4 と 41）を、方向を問わず、ゾーンポリシーを評価する前に破棄します。
VPP の内部では、トンネルは IKEv2 が ESP で保護する IP-in-IP インターフェース
です。そのため、こうしたパケットは ESP のないトンネルの中身です。トンネルに SA
がなく VPP が平文で送ろうとしているか、対向のアドレスを名乗るホストが保護
されていないパケットを送っているかのどちらかです。ゾーンポリシーでこれらの
パケットを許可することはできません。破棄は `show security policies` の
`Default transit drops` に計上されます。このため、IPsec の端点の組になっている
2 つのアドレスの間では、素の IP-in-IP トンネルを使えません。

ほかのホスト間でファイアウォールを通過する ESP は、通常の通過通信です。
`protocol esp` に一致するゾーンポリシーで制御してください。
[管理プレーン](management.ja.md)を参照してください。

パッケージは `vpp-crypto-engines` に依存します。これは VPP の IPsec に必要な暗号
ハンドラを提供します。このパッケージをインストールまたは更新した後は、VPP を
再起動してください。

## SA のライフタイムとリキー

VPN とリモートアクセスクライアントでは、IPsec プロポーザルの `lifetime-seconds` を
`ikev2 profile set <profile> sa-lifetime <seconds> 10 30 0` として VPP へ渡します。

- ESP の子 SA のライフタイムは、`<seconds>` に最大 10 秒のジッタを加えた値です。
- 応答のないリキーは 30 秒ごとに繰り返します。
- バイト数による上限はありません。

VPP がリキーを開始するのは、SA の接続を開始した側（`initiator` または `initiate`）
だけです。レスポンダは、相手がリキーまたは削除するまで SA を保持します。そのため、
ライフタイムは接続を開始する側に設定してください。

従来形式のプロファイルにはプロポーザルもライフタイムのキーワードもなく、VPP の
既定値が適用されます。VPP の IKEv2 では IKE SA にライフタイムがなく、タイマーに
よる再確立は行いません。

## 鍵の取り扱い

- 事前共有鍵は、`show configuration`、`show | display set`、`show | compare`、
  監査ログ、Web UI、REST の応答、サポートバンドルで `********` と表示されます。
  NETCONF と gNMI は空の値を返します。VPP コマンドの失敗時にデーモンが報告する
  エラーにも鍵は含まれません。
- デーモンは `vppctl` で VPP を設定し、鍵はそのコマンドの引数になります
  （`ikev2 profile set <profile> auth shared-key-mic string <key>`）。この
  コマンドの実行中は、プロセス一覧を見られるローカルユーザーが
  `/proc/<pid>/cmdline` から鍵を読み取れます。ファイアウォールホストへのシェル
  アクセスを制限してください。
- `startup.conf` に `unix { log <file> }` を設定していると、VPP はこのコマンドを
  含むすべての CLI コマンドを CLI ログへ書き込みます。そのファイルを root だけが
  読めるようにするか、このオプションを設定しないでください。
- `vppctl show ikev2 profile` は鍵を平文で表示します。
- VPP は CLI 入力のマクロを展開するため、`$` または `\` を含む鍵は保存前に
  変化します。どちらの文字も含まない鍵を使ってください。

## 状態の確認

| コマンド | 出力 |
| --- | --- |
| `show security ike` | IKE のプロポーザル、ポリシー、ゲートウェイ、リモートアクセスクライアント。`proposals`、`policies`、`gateways`、`remote-access` を付けると 1 つの表だけを表示します。 |
| `show security ipsec` | 有効なプロファイルのゾーン、インターフェース、端点、セレクタ、認証、NAT-T、役割、トンネルインターフェース。続いて `IKEv2 SAs:` と `vppctl show ikev2 sa` の出力を表示します。 |
| `show security ipsec sa` | `show security ipsec` と同じ出力です。 |

- リモートアクセスの表は、各クライアントを `active`、`revoked`、`disabled` の
  いずれかで示します。
- SA がなければ、SA の部分は `No active IPsec SAs.` になります。VPP に問い合わせ
  られない場合は `IPsec status unavailable: <error>` になります。
- デーモンは VPP 26.10 の SA 詳細表示を使いません。確立途中の SA があると VPP が
  異常終了することがあるためです。
- メトリクス: `arca_firewall_ipsec_profiles` は有効なプロファイルの数、
  `arca_firewall_ike_remote_access_clients` は有効なクライアントの数です。
- `show configuration | display set` と NETCONF XML は、IPsec のすべての
  ステートメントを扱います。

## 制限事項

- リモートアクセスクライアントには、設定済みのグローバル側アドレスが必要です。
  アドレスが変わるクライアントには [WireGuard](wireguard.ja.md) を使って
  ください。EAP とアドレスプールはありません。
- 変換セットはポリシーごとに 1 つで、子 SA の PFS と IKE SA のライフタイムは
  ありません。リキーを開始するのは接続を開始した側だけです。
- IPsec プロファイルを 1 つでも変更すると、すべてのトンネルが再ネゴシエーション
  します。
- 証明書認証では、全プロファイル共通のローカル秘密鍵 1 つと、プロファイルごとに
  設定した相手の証明書 1 つを使います。CA チェーン、CRL、OCSP には対応せず、
  証明書チェーンも送信しません。相手を失効させるには、その設定を削除または
  無効化してください。
- NAT-T は UDP 4500 を使います。ポートは変更できません。
- 複数のトラフィックセレクタは、各側を包含する 1 つの CIDR としてネゴシエーション
  します。
- SA は HA ノード間で同期しません。プロファイルは同期対象の設定に含まれ、
  切り替え後は新しいアクティブノードが再ネゴシエーションします。
- `show security ipsec sa` は SA ごとの詳細を表示しません。

## 検証

判定試験にある IPsec の項目は `ipsec`（L4）の 1 つです。
`scripts/vpp-ipsec-plaintext.py` を、パッケージのプラグインを読み込んだ専用の
VPP に対して実行します。VPP には SA のない IP-in-IP トンネルを 2 つ作ります。
端点が IPv4 のものと IPv6 のものです。トンネルごとに、トンネルへ経路で向けた
UDP パケットを 1 つと、対向のアドレスからの平文の IP-in-IP を 1 つ送ります。
プラグインの設定に端点の組がないときは両方が転送されるため、この試験が流出を
検出できることが分かります。端点の組があるときはどちらも転送されず、破棄の
カウンタが 2 増えます。この項目は IKEv2 の SA をネゴシエーションしません。
リリース 1.0.0 の判定試験（コミット `d8abdc3`）で、Debian 12 と 13 で合格しました。
パッケージは公開したものです（[証拠の現状](feature-matrix.ja.md#証拠の現状)）。

IKEv2 のネゴシエーション、確立したトンネルを通る通信、リキーは、判定試験の
対象ではありません。`03b90c1` の Debian 13 用パッケージをファイアウォールの VM
2 台に導入し、ラボの確認を 1 回行いました。試験対象のファイアウォールが
イニシエーターで、事前共有鍵を使い、端点は IPv4 です（L4、1 回の実行）。

| 確認 | 期待値 | 実測 |
| --- | --- | --- |
| ファイアウォールの背後のホストから、対向の背後のホストへの TCP 接続 200 本 | 200 本が接続し、ファイアウォール間は ESP だけ | 200 本が接続。回線上のファイアウォールからの ESP は 800 個で、そのトンネルインターフェースの送信カウンタ、対向の受信カウンタと一致。逆方向は 600 個。ファイアウォール間の回線と、WAN セグメントにある別のホストに、2 つのサブネットの平文パケットはありません |
| SA がない状態での TCP 接続 20 本。対向のプロファイルを削除し、ファイアウォールの VPP を再起動。トンネルインターフェースは down | 接続なし、平文なし | 接続 0 本。回線上はファイアウォールからの IKE のパケット 3 個だけ |

対向の VPP を再起動したあと、トンネルは 60～70 秒後に再び確立しました。リキー、
試験対象のファイアウォールがレスポンダーになる構成、IPv6 の端点、証明書、
NAT-T、リモートアクセス、HA 構成の切り替えは実行していません（`NOT_RUN`）。

そのほかの IPsec の確認は、すべて Go の試験です。`go test` で実行でき、VPP は
不要です。

L1 の試験は 1 つのパッケージを対象にします。L2 の試験は、模擬データプレーンまたは
代用の `vppctl` を相手にデーモンや VPP ドライバーを動かし、送信されるはずの
コマンドを照合します。

| 対象 | 区分 | 試験 |
| --- | --- | --- |
| 階層の構文、検証、有効なプロファイル | L1 | `internal/config` の `TestIKEIPsecHierarchyReuseBindingAndRoundTrip`、`TestIKEIPsecHierarchyValidationFailures`、`TestProposalFieldsFallBackToDefaultsWhenOmittedOrDeleted`、`TestIPsecProfileConfig`、`TestIPsecIPv6CertificateNATAndMultipleSelectors`。`internal/netconf` の `TestIKEIPsecHierarchyXMLRoundTrip`、`TestConfigXMLIPsecRoundTrip`。`internal/cli` の `TestIKEIPsecCompletionAndContexts` |
| commit が拒否する設定 | L1、L2 | `internal/config` と `internal/daemon` の `TestCommitRejectsIPsecSettingsVPPCannotExpress`。`internal/daemon` の `TestStoredConfigurationWithUnenforcedSettingsLoadsAndWarns` |
| ESP のライフタイム | L1、L2 | `internal/config` の `TestEffectiveIPsecProfilesCarryTheProposalLifetime`。`internal/dataplane` の `TestIPsecProposalLifetimeIsAppliedAsChildSALifetime`、`TestIPsecLifetimeChangeReconfiguresTheProfile`、`TestLegacyIPsecProfileWithoutLifetimeKeepsVPPDefault` |
| VPP へ送るコマンド | L2 | `internal/dataplane` の `TestIPsecReconcileCommands`、`TestIPsecIPv6CertNATMultipleSelectorsReconcile`、`TestRenderVPPConfigIPsecTunnelInterface`、`TestRenderVPPConfigIPsecVPNBoundToSt0`、`TestIPsecReconcileVPNBoundToSt0AndWithdraw` |
| リモートアクセスと失効 | L1、L2 | `internal/config` の `TestWireGuardAndIKERevocationExcludesEffectiveConfig`、`TestWireGuardAndRemoteAccessValidation`。`internal/dataplane` の `TestIKERemoteAccessReconcileAndRevoke`。`internal/daemon` の `TestVPNDaemonStatusAndRevocation` |
| 状態表示とメトリクス | L2 | `internal/daemon` の `TestIKEIPsecHierarchyShowAndMetrics` |
| 鍵のマスク | L1、L2 | `internal/config` の `TestRedactedCloneClearsSecretsAndPreservesStructure`。`internal/daemon` の `TestRedactSecretsCoversEverySecretStatement`、`TestSecretStatementsAreMaskedInAuditAndDisplaySet`。`internal/dataplane` の `TestFailedIKEv2AuthCommandDoesNotReportPreSharedKey`、`TestSecretArgumentsReachVppctlUnchanged`、`TestVPPRefusalEchoingSecretIsScrubbed` |

ローカル端点の IKE と ESP をゾーンポリシーの対象外にするプラグインのコードには、
判定試験の項目がありません。

過去のリリースでのラボ試験が 1 件、[管理プレーン](management.ja.md)に記録されて
います。v0.11.0 のパッケージで、2 台のファイアウォール間のトンネルが HTTPS を
運びました。IKE SA を削除した後は、リモートサブネットへのルートが通信を破棄し、
平文のパケットはファイアウォールから出ませんでした。この試験はその後再実行して
いません。
