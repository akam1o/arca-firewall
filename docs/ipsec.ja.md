# IPsec VPN・IKEv2 リモートアクセス（v0.8、v0.35 更新）

[English](ipsec.md) | 日本語

v0.8 では、VPP の IKEv2／IPsec プラグインを使用する IPv4 IKEv2 サイト間 IPsec
VPN プロファイルを追加しました。v0.21 では IPv6 端点・トラフィックセレクタ、
証明書（RSA 署名）認証、NAT トラバーサル（NAT-T）、ESP over UDP、1 プロファイル
での複数トラフィックセレクタ対応を追加しました。v0.28.1 では `security ike`
（`proposal`、`policy`、`gateway`）と `security ipsec`（`proposal`、`policy`、
`vpn`）の階層を分離し、プロポーザル／ポリシーを複数拠点で再利用でき、VPN を
`st0.0` のような interfaces 管理トンネルへバインドできます。従来の
`security ipsec profile`／`set ipsec profile` 構文も引き続き利用できます。

## IKE と IPsec の設定階層分離（v0.28.1）

IKE／ESP のプロポーザルとポリシーを一度定義し、拠点ごとの IKE ゲートウェイと
トンネルインターフェースにバインドする VPN を設定します:

```
set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2
set interfaces st0 unit 0 zone untrust

set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15 lifetime-seconds 28800
set security ike policy ike_pol proposals ike_prop pre-shared-key <事前共有鍵>
set security ike gateway site_b_gw ike-policy ike_pol local-interface host-ens20 local-address 192.0.2.1 remote-address 198.51.100.2 initiator

set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-gcm-256 authentication-algorithm none lifetime-seconds 3600
set security ipsec policy ipsec_pol proposals esp_prop
set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 198.51.100.0/24 initiate
```

（上記は文書用アドレスの例です。実際の拠点アドレスに置き換えてください。）

- `security ike proposal <name>` は `encryption-algorithm`（`aes-256-cbc`、
  `aes-192-cbc`、`aes-128-cbc`、`aes-256-gcm`、`aes-128-gcm`）、
  `hash-algorithm`（`sha-256`、`sha-384`、`sha-512`、`sha-1`、`none`）、
  `dh-group`（`group14`、`group15`、`group16`、`group19`、`group20`、`group21`、
  `group2`、`group5`）、`lifetime-seconds` に対応します。VPP の IKEv2 には IKE SA の
  ライフタイムがないため、コミットで受け付けるのは既定値の 28800 秒だけです。それ以外の
  値は削除してください。
- `security ike policy <name>` は 1 つのプロポーザル（`proposals <name>`）を参照し、
  `pre-shared-key <key>`（`pre-shared-key ascii-text <key>` も可）または
  `auth-method rsa-sig certificate <peer-cert-file>`（グローバル
  `set security ipsec local-key` を使用）を設定します。
- `security ike gateway <name>` は `ike-policy`、`local-interface`、
  `local-address`／`remote-address`（別名 `address`）、任意の ID、
  `nat-traversal false`、`udp-encapsulation`、`initiator` を設定します。
  ゲートウェイで local／remote アドレスを省略した場合は、バインド先トンネル
  インターフェースの `tunnel source`／`tunnel destination` から解決されます。
  両方を指定した場合は一致している必要があります。
- `security ipsec proposal <name>` は `protocol esp`、暗号化／認証アルゴリズム、
  `lifetime-seconds`（60〜86400、既定 3600）を設定します。ライフタイムは ESP の
  子 SA のライフタイムとして適用されます（[SA のライフタイムとリキー](#sa-のライフタイムとリキー)
  を参照）。`security ipsec policy <name>` は 1 つのプロポーザルを参照します。
- VPP の IKEv2 プロファイルが提示できる変換方式は IKE と ESP それぞれ 1 組で、子 SA 用の
  DH グループはありません。そのため、複数のプロポーザルを持つ IKE／IPsec ポリシーと、
  `perfect-forward-secrecy keys <group>` を持つ IPsec ポリシーはコミット時に拒否され、
  削除すべき設定が示されます。構文の解析は引き続き行うため、これらを含む保存済みの設定は
  読み込めます。デーモンは起動時にログへ記録し、設定は編集できますが、削除するまで
  再度コミットすることはできません。SRX との差異: Junos は複数のプロポーザルと PFS
  グループをネゴシエートしますが、本製品では各ポリシーが変換方式を 1 組だけ持ち、子 SA は
  新しい DH 交換なしでリキーされます。
- `security ipsec vpn <name>` は `bind-interface st0.0`（`st<N>` または
  `st<N>.0`）、`ike gateway <gateway>`、`ike ipsec-policy <policy>`、1 つ以上の
  `traffic-selector local <cidr> remote <cidr>`、任意の `zone`、`protocol`／
  `port-range`、`initiate` を設定します。`zone` を省略した場合はトンネル
  インターフェースのユニットゾーンを使用します。同じトンネルインターフェースを
  複数 VPN へバインドする設定は拒否されます。
- プロポーザル／ポリシーは再利用可能で、複数ゲートウェイが同じ IKE
  ポリシー／プロポーザルを参照し、複数 VPN が同じ IPsec ポリシー／プロポーザルを
  参照できます。VPN 名は従来プロファイル名と重複できません。
- 有効な VPN は従来プロファイルと同じ VPP IKEv2／IPsec プロファイルモデルへ変換され、
  バインド先トンネルインターフェース（`st0.0` は `interfaces st0 tunnel ...` で
  作成する論理インターフェース `st0`）を使用します。VPN を削除するとプロファイルと
  リモートサブネットルートを撤回しますが、interfaces 管理の `st0` インターフェースは
  削除しません。
- `arcafwctl show security ike [proposals|policies|gateways]` で IKE 階層を表示し、
  `show security ipsec` で従来プロファイルと VPN の有効プロファイルをトンネル
  インターフェース付きで表示します。`show configuration | display set` と NETCONF XML
  は新しい階層を往復します。

## IKEv2 リモートアクセス（v0.35）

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

- `security ike remote-access <name>` は 1 つのリモートアクセスクライアントを
  定義します。`ike gateway`（ローカルインターフェース、ローカルアドレス、変換、
  NAT-T／UDP 設定、IKE ポリシー）、`ipsec-policy`（ESP 変換）、クライアントの
  公開 `remote-address`（省略時はゲートウェイの remote-address）、任意の
  `client-id`（省略時はクライアント内側 IP）、必須の `client-address`（内側 CIDR）
  と `local-subnet`（保護ネットワーク）、トンネルの `zone` を参照します。
  `pre-shared-key <key>` でクライアントごとに IKE ポリシーの PSK を上書きできます。
- 有効な各クライアントは `ra_<name>` という有効 IPsec プロファイル（トンネル
  インターフェース `ipsec-ra_<name>`、リモート IKE ID `client-id`、トラフィック
  セレクタ `local-subnet <-> client-address`）になります。トンネルインターフェース
  は指定ゾーンへ割り当てられ、ゾーンポリシーでクライアント別アクセス制御を適用
  できます。導出プロファイルは従来／VPN プロファイルと同じ規則（エンドポイント
  ペア一意性、鍵／認証、セレクタファミリ）で検証されます。
- **スプリットトンネル:** `local-subnet` を保護内部プレフィックス（例:
  `10.10.0.0/24`）にし、クライアント用に `vpn -> trust` ポリシーを許可します。
  **フルトンネル:** `local-subnet 0.0.0.0/0`（または `::/0`）にし、必要に応じて
  `vpn -> untrust` ポリシーとインターネット出口用の SNAT／DNAT を設定します。
- **失効:** `revoked`／`disabled` はエントリを監査・状態表示用に残しつつ
  `EffectiveIPsecProfiles` から除外します。次回コミットで VPP の IKEv2 プロファイル、
  リモートサブネットルート、トンネルインターフェースを削除し、トンネル削除により
  VPP が関連 SA を切断します。`delete security ike remote-access <name>` でも同様
  です。
- `show security ike remote-access` がクライアントと状態を表示し、
  `show security ipsec` は `ra_<name>` 有効プロファイルを含みます。
  `show configuration | display set` と NETCONF XML は階層を往復します。人間向け
  表示・API・監査ログは PSK を伏せます。
- VPP 26.10 の IKEv2 レスポンダプロファイルはクライアントの公開エンドポイントを
  使ってクライアントごとの固定 IPIP トンネルとゾーン割り当てを作成します。動的
  エンドポイントのロードウォリアーは [WireGuard](wireguard.ja.md) を使用してください。
  CA チェーン／CRL／OCSP による証明書失効は引き続き対象外です。

## 従来のプロファイル設定

両方のファイアウォールに IPsec プロファイルを設定し、トンネルインターフェースを
ゾーンへ割り当てます。トンネルを通過する通信も通常のゾーンポリシー（ステートフル
セッションを含む）で評価されるため、保護対象サブネットを許可するルールが必要です。

IPv4・事前共有鍵の例:

```
arca-fw# set ipsec profile site_b zone untrust interface host-ens20 \
    local-address 10.10.2.1 remote-address 10.10.2.2 \
    local-subnet 10.10.1.0/24 remote-subnet 10.20.1.0/24 \
    pre-shared-key <事前共有鍵> initiator
arca-fw# set ipsec profile site_a zone untrust interface host-ens20 \
    local-address 10.10.2.2 remote-address 10.10.2.1 \
    local-subnet 10.20.1.0/24 remote-subnet 10.10.1.0/24 \
    pre-shared-key <事前共有鍵>
arca-fw# commit check
arca-fw# commit
```

IPv6・複数トラフィックセレクタ・NAT-T・ESP over UDP の例:

```
arca-fw# set security ipsec profile site6 zone untrust interface host-ens20 \
    local-address 2001:db8:1::1 remote-address 2001:db8:2::1 \
    local-subnet 2001:db8:10::/64 remote-subnet 2001:db8:20::/64 \
    local-subnet 2001:db8:11::/64 remote-subnet 2001:db8:21::/64 \
    pre-shared-key <事前共有鍵> initiator \
    nat-traversal true udp-encap
```

証明書認証（RSA 署名）の例:

```
arca-fw# set ipsec local-key /etc/arca-firewall/ipsec/local.key
arca-fw# set security ipsec profile site_cert zone untrust interface host-ens20 \
    local-address 198.51.100.1 remote-address 203.0.113.2 \
    local-subnet 10.10.1.0/24 remote-subnet 10.20.1.0/24 \
    auth-method rsa-sig certificate /etc/arca-firewall/ipsec/peer.pem
```

`local-key` は VPP が IKEv2 AUTH ペイロードの署名に使う PEM 秘密鍵、
`certificate` は相手の署名検証に使う相手側 PEM X.509 証明書（公開鍵）です。
いずれも VPP から読み取れる必要があります。

プロファイルの項目:

| 項目 | 意味 |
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

VPP IKEv2 の CLI トークンパーサはハイフンを受け付けないため、プロファイル名は
英数字とアンダースコアに制限しています。

キーワードは順不同で指定できます。削除は `delete ipsec profile <name>`、グローバル
ローカル鍵パスの削除は `delete ipsec local-key` です。

## IPv6 と複数トラフィックセレクタ

- 端点は IPv4 同士または IPv6 同士である必要があります。各
  `local-subnet`/`remote-subnet` ペアは同じアドレスファミリ、プロファイル内の
  全ペアも同じアドレスファミリにします。外側端点と内側セレクタは別ファミリでも
  構いません（IPv4-in-IPv6、IPv6-in-IPv4 は IPIP トンネルと VPP が扱います）。
- `local-subnet`/`remote-subnet` を繰り返して 1 プロファイルに複数トラフィック
  セレクタを設定できます。各リモートセレクタはトンネルインターフェース経由の
  ルートとして追加されます。
- VPP 26.10 の IKEv2 プロファイルはローカル／リモート各 1 範囲のトラフィック
  セレクタのみ保持します。複数ペアの場合、arca-firewall は各側の最小の包含 CIDR を
  ネゴシエーションし、設定されたリモートセレクタだけをトンネルへルーティングします。
  保護対象通信は引き続きゾーンポリシーでフィルタされます。ペアごとの正確な TS 交渉が
  必要な場合はプロファイルを分けてください。

## NAT トラバーサル

- NAT-T は VPP IKEv2 で既定で有効です。無効にするには `nat-traversal false`
  （または `disable-natt` フラグ）を指定します。
- NAT-T 有効時、IKE と ESP は UDP 4500 を使用します。`udp-encap` は NAT-T 検出が
  ない場合も ESP を UDP にカプセル化します。
- `arca_fw` プラグインは、設定済み端点ペアに一致するローカル終端の IKE／ESP-in-UDP
  （UDP 4500 とプロトコル 50）を IPv4／IPv6 とも postrouting でバイパスします。
  内側パケットは既にゾーンポリシーで評価済みです。

## VPP への対応付け

各有効プロファイル（従来プロファイルまたは `security ipsec vpn` から導出）について
デーモンは次を行います:

1. 設定があればグローバルローカル鍵を設定（`set ikev2 local key <file>`）
2. 従来プロファイルは IPIP トンネルを作成（`create ipip tunnel src <local>
   dst <remote>`）して `ipsec-<profile>` にリネームし、VPN プロファイルは
   バインド先トンネルインターフェース（`bind-interface st0.0` なら `st0`）を使用
3. トンネルインターフェースで入力を有効にするため決定的なアドレスを割り当て
   （IPv4 内側セレクタは `169.254.0.0/16`、IPv6 内側セレクタは `fd00::/8`）
4. `arca_fw` プラグイン設定に `IFACE ipsec-<profile> <zone>` を追加
5. VPP IKEv2 プロファイル（PSK または RSA 署名／証明書、ローカル／リモート ID、
   トラフィックセレクタ、responder インターフェース・アドレス、トンネル
   インターフェース、任意の `disable natt`／`udp-encap`）を設定し、`initiator`
   指定時は SA を開始
6. 各 `remote-subnet` のルートをトンネルインターフェース経由で追加

固定変換方式:

- IKE: AES-CBC-256、HMAC-SHA2-256-128、DH グループ modp-2048
- ESP: AES-CBC-256、HMAC-SHA2-256-128

パッケージは VPP IPsec に必要な同期暗号ハンドラを提供する
`vpp-crypto-engines` に依存します。暗号エンジンパッケージの導入・更新後は VPP を
再起動してください。

## SA のライフタイムとリキー

`security ipsec vpn` または `security ike remote-access` から導出されたプロファイルでは、
IPsec プロポーザルの `lifetime-seconds` を
`ikev2 profile set <profile> sa-lifetime <seconds> 10 30 0` として VPP へ送ります:

- ESP の子 SA のライフタイムは `<seconds>` に最大 10 秒のジッターを加えた値です。
- 応答のないリキーは 30 秒ごとに再送されます。
- バイト数による上限はありません。

VPP がリキーを開始するのは SA を開始した側（`initiator`／`initiate`）だけです。
レスポンダは相手がリキーまたは削除するまで SA を保持するため、ライフタイムは開始側で
設定してください。従来の `security ipsec profile` にはプロポーザルもライフタイムの
キーワードもなく、VPP の既定値が適用されます。VPP の IKEv2 では IKE SA 自体に
ライフタイムがなく、タイマーによる再確立は行われません。

## 鍵の取り扱い

- 事前共有鍵は `show`、`show | display set`、`show | compare`、監査ログ、REST／Web の
  出力、サポートバンドル、および VPP コマンドの失敗時にデーモンが報告するエラーの中で
  `********` としてマスクされます。
- デーモンは `vppctl` を通じて VPP を設定し、事前共有鍵はそのコマンドの引数の 1 つに
  なります（`ikev2 profile set <profile> auth shared-key-mic string <key>`）。この
  コマンドの実行中は、プロセス一覧を参照できるローカルユーザーがプロセステーブルから鍵を
  読み取れます。ファイアウォールホストへのシェルアクセスはそれを前提に制限してください。
- `startup.conf` に `unix { log <file> }` を設定している場合、VPP はこのコマンドを含む
  すべての CLI コマンドを CLI ログへ書き込みます。このファイルを root だけが読めるように
  するか、このオプションを設定しないでください。
- `vppctl show ikev2 profile` は鍵を平文で表示します。
- VPP は鍵を保存する前に、CLI 入力中の `$` と `\` を展開します。事前共有鍵には英数字と
  それ以外の記号を使用してください。

## 状態と運用

- `arcafwctl show security ike` で IKE プロポーザル、ポリシー、ゲートウェイを表示し、
  `arcafwctl show security ipsec` で従来プロファイルと VPN の有効プロファイル
  （認証方式、NAT-T 状態、トラフィックセレクタ、トンネルインターフェースを含む）と
  アクティブな IKEv2 SA を表示します。
- `arcafwctl show security ipsec sa` で IKEv2 SA の状態を返します（VPP 26.10 の
  詳細表示は途中状態の SA でクラッシュする場合があるため使用しません）。
- Prometheus メトリクスに `arca_firewall_ipsec_profiles` があります。
- コミット時に設定を差分適用し、変更のないプロファイルの IKEv2 SA は維持し、
  変更・削除されたプロファイルは再作成します。トンネル／SA 停止時はリモート
  サブネットのルートが drop になり（平文へのフォールバックなし）、保護対象通信は
  漏洩せず遮断されます。
- `show configuration | display set` は新しい IPsec 項目を往復でき、NETCONF XML も
  同じ項目（複数トラフィックセレクタを含む）を公開します。

## プラグインでの扱い

- ローカル生成の IKEv2 リクエストは VPP の locally-originated フラグを持ち、
  転送ポリシーをバイパスします。
- IKEv2 レスポンスは受信バッファと RX インターフェースを再利用するため、プラグインは
  同一インターフェースの IKE UDP 500/4500 を postrouting でバイパスします（IPv4／IPv6）。
- 設定済みローカル端点ペアに一致する暗号化済み ESP（IP プロトコル 50）および
  ESP-in-UDP（UDP 4500）は、内側パケットが既にゾーンポリシーで評価済みのため
  転送ポリシーをバイパスします（IPv4／IPv6）。

## 検証結果（v0.35 追加分）

- 設定テストで IKEv2 リモートアクセスの解析、有効プロファイル導出、スプリット／
  フルトンネルのセレクタ、クライアント別 PSK 上書き、失効除外、RenderSet／
  NETCONF XML 往復、検証エラーを確認しました。
- データプレーンテストでリモートアクセスの VPP IKEv2 プロファイル／トンネル／
  ルートコマンドと失効時のプロファイル／ルート／トンネル削除、デーモンテストで
  状態とメトリクスを確認しました。WireGuard の設定／データプレーン／デーモモン
  テストでインターフェース作成、ピア／ルート、クライアント別ポリシー、スプリット／
  フルトンネル、失効、撤回を確認しました（[wireguard.ja.md](wireguard.ja.md) 参照）。

## 検証結果（v0.28.1 追加分）

- 設定テストで解析、検証、プロポーザル／ポリシーの複数ゲートウェイ・VPN での再利用、
  `st0.0` バインド、有効プロファイル導出、RenderSet と NETCONF XML 往復、階層別表示、
  削除操作を確認しました。
- データプレーンテストでプロポーザル変換を含む VPP IKEv2 コマンド、`st0` へのトンネル
  バインド、トンネルのみを経由するルート追加（WAN へのフォールバックなし）、VPN 削除時
  に interfaces 管理の `st0` を維持することを確認しました。
- デーモンテストで `show security ike`、`show security ipsec`、有効プロファイル数の
  メトリクスを、CLI テストで補完とコンテキスト検証を確認しました。

## 検証結果（v0.21）

- 自動テストで IPv6 端点・セレクタ、証明書認証の描画、NAT-T 無効化、
  `udp-encap`、複数セレクタペア、`RenderSet` 往復、NETCONF XML 往復、VPP 差分適用
  コマンド（IPv6 IPIP トンネル／アドレス、`set ikev2 local key`、
  `auth rsa-sig cert-file`、`disable natt`、`udp-encap`、セレクタ別ルート）、
  包含 CIDR 計算を確認しました。
- VPP プラグインの変更（IPv4／IPv6 ローカル端点ペア、UDP 4500／ESP バイパス）は
  VPP 26.10 ヘッダでビルド確認済みです。

## 既知の制約

- IKEv2 リモートアクセスはクライアントごとの公開エンドポイントを設定する固定トンネル／
  ゾーンのプロファイルです。動的エンドポイントのロードウォリアーは WireGuard で
  対応します。IKEv2 の CA チェーン／CRL／OCSP 失効は未実装で、失効は
  `revoked`／`disabled`／削除によりプロファイル／トンネルを切断します。
- 変換方式は IKE／IPsec プロポーザルで設定でき、ポリシーごとに 1 組です。子 SA の PFS、
  ポリシーあたり複数のプロポーザル、IKE SA のライフタイムは VPP 26.10 の IKEv2
  プロファイルでは表現できないため、コミット時に拒否されます。ESP のライフタイムは
  適用されますが、リキーを開始するのは開始側だけです。
- 証明書認証はグローバルな単一ローカル秘密鍵とプロファイルごとの相手証明書（公開鍵）を
  使用します。CA チェーン、CRL/OCSP、複数ローカル鍵は未対応です。IKEv2 AUTH は RSA
  署名を使用し、証明書チェーンは送信しません。
- NAT-T は UDP 4500 を使用します。カスタムの `ipsec-over-udp` ポートは設定できません。
- 複数トラフィックセレクタは上記のとおり VPP IKEv2 プロファイルで包含 CIDR を使用
  します。VPP 26.10 は 1 プロファイルに複数 TS エントリを保持できません。
- ローカル IPsec の端点ペアは転送ポリシーをバイパスしますが、通過 ESP は
  ゾーンポリシー（`protocol esp`）でフィルタされます。ESP フィルタとトンネル停止
  検証は [management.ja.md](management.ja.md) を参照してください。
- HA は IPsec SA を同期しません。設定プロファイルはスタンバイへ同期され、フェイル
  オーバー後はピアとの間で IKEv2 が SA を再ネゴシエーションします。
