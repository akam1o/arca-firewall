# サイト間 IPsec VPN（v0.8、v0.21 更新）

[English](ipsec.md) | 日本語

v0.8 では、VPP の IKEv2／IPsec プラグインを使用する IPv4 IKEv2 サイト間 IPsec
VPN プロファイルを追加しました。v0.21 では IPv6 端点・トラフィックセレクタ、
証明書（RSA 署名）認証、NAT トラバーサル（NAT-T）、ESP over UDP、1 プロファイル
での複数トラフィックセレクタ対応を追加しました。

## 設定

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

各プロファイルについてデーモンは次を行います:

1. 設定があればグローバルローカル鍵を設定（`set ikev2 local key <file>`）
2. IPIP トンネルを作成（`create ipip tunnel src <local> dst <remote>`）し、
   `ipsec-<profile>` にリネーム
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

## 状態と運用

- `arcafwctl show security ipsec` で設定済みプロファイル（認証方式、NAT-T 状態、
  トラフィックセレクタを含む）とアクティブな IKEv2 SA を表示します。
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

## 検証結果（v0.21）

- 自動テストで IPv6 端点・セレクタ、証明書認証の描画、NAT-T 無効化、
  `udp-encap`、複数セレクタペア、`RenderSet` 往復、NETCONF XML 往復、VPP 差分適用
  コマンド（IPv6 IPIP トンネル／アドレス、`set ikev2 local key`、
  `auth rsa-sig cert-file`、`disable natt`、`udp-encap`、セレクタ別ルート）、
  包含 CIDR 計算を確認しました。
- VPP プラグインの変更（IPv4／IPv6 ローカル端点ペア、UDP 4500／ESP バイパス）は
  VPP 26.10 ヘッダでビルド確認済みです。

## 既知の制約

- IPsec はサイト間 IKEv2 のみです。IKEv2 クライアント（ロードウォリアー）は未対応です。
- 変換方式は固定です（プロファイルごとのアルゴリズム選択なし）。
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
