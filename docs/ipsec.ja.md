# サイト間 IPsec VPN（v0.8）

[English](ipsec.md) | 日本語

v0.8 では、VPP の IKEv2／IPsec プラグインを使用する IPv4 IKEv2 サイト間 IPsec
VPN プロファイルを追加しました。

## 設定

両方のファイアウォールに IPsec プロファイルを設定し、トンネルインターフェースを
ゾーンへ割り当てます。トンネルを通過する通信も通常のゾーンポリシー（ステートフル
セッションを含む）で評価されるため、保護対象サブネットを許可するルールが必要です。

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

プロファイルの項目:

| 項目 | 意味 |
| --- | --- |
| `name` | プロファイル名（英数字とアンダースコア、最大 48 文字） |
| `zone` | トンネルインターフェース `ipsec-<name>` を割り当てるゾーン |
| `interface` | ローカル IKE 端点のアドレスを持つ VPP インターフェース |
| `local-address` / `remote-address` | トンネルの IPv4 WAN 端点 |
| `local-id` / `remote-id` | 任意の IKE ID（既定は端点アドレス。IPv4 または FQDN） |
| `local-subnet` / `remote-subnet` | IPv4 トラフィックセレクタ（CIDR） |
| `pre-shared-key` | IKEv2 事前共有鍵（8〜128 文字、空白なし） |
| `initiator` | 片側に指定して IKEv2 SA を開始 |
| `protocol` / `port-range` | 任意のトラフィックセレクタ絞り込み（`any`、`tcp`、`udp`、`icmp`） |

VPP IKEv2 の CLI トークンパーサはハイフンを受け付けないため、プロファイル名は
英数字とアンダースコアに制限しています。

キーワードは順不同で指定できます。削除は `delete ipsec profile <name>` です。

## VPP への対応付け

各プロファイルについてデーモンは次を行います:

1. IPIP トンネルを作成（`create ipip tunnel src <local> dst <remote>`）し、
   `ipsec-<profile>` にリネーム
2. トンネルインターフェースで IPv4 入力を有効にするため、決定的なリンクローカル
   `/32`（`169.254.0.0/16` 内）を割り当て
3. `arca_fw` プラグイン設定に `IFACE ipsec-<profile> <zone>` を追加
4. VPP IKEv2 プロファイル（PSK、ローカル／リモート ID、トラフィックセレクタ、
   responder インターフェース・アドレス、トンネルインターフェース）を設定し、
   `initiator` 指定時は SA を開始
5. `remote-subnet` のルートをトンネルインターフェース経由で追加

v0.8 の固定変換方式:

- IKE: AES-CBC-256、HMAC-SHA2-256-128、DH グループ modp-2048
- ESP: AES-CBC-256、HMAC-SHA2-256-128

パッケージは VPP IPsec に必要な同期暗号ハンドラを提供する
`vpp-crypto-engines` に依存します。暗号エンジンパッケージの導入・更新後は VPP を
再起動してください。

## 状態と運用

- `arcafwctl show security ipsec` で設定済みプロファイルとアクティブな IKEv2 SA を
  表示します。
- `arcafwctl show security ipsec sa` で IKEv2 SA の状態を返します（VPP 26.10 の
  詳細表示は途中状態の SA でクラッシュする場合があるため使用しません）。
- Prometheus メトリクスに `arca_firewall_ipsec_profiles` があります。
- コミット時に設定を差分適用し、変更のないプロファイルの IKEv2 SA は維持し、
  変更・削除されたプロファイルは再作成します。

## プラグインでの扱い

- ローカル生成の IKEv2 リクエストは VPP の locally-originated フラグを持ち、
  転送ポリシーをバイパスします。
- IKEv2 レスポンスは受信バッファと RX インターフェースを再利用するため、プラグインは
  同一インターフェースの IKE UDP 500/4500 を postrouting でバイパスします。
- ローカル IPsec の端点ペアに一致する ESP（IP プロトコル 50）は、内側パケットが既に
  ゾーンポリシーで評価済みのため転送ポリシーをバイパスします。通過 ESP は
  ゾーンポリシー（`protocol esp`）でフィルタされます。

## 検証結果（v0.8）

Debian 13 amd64、VPP 26.10、`vpp-crypto-engines` を使用し、ファイアウォール 2 台、
trust ホスト、リモート LAN ホストで確認しました。

- 両ノードで IKEv2 プロファイルを適用し、WAN 端点間で IKEv2 SA が確立。
  `ipsec-<profile>` トンネルインターフェースがリンクローカルアドレス付きでアップ。
- trust ホストからリモート LAN ホストへの IPv4 HTTPS と ICMP が IPsec トンネルを
  通過。両ノードで ESP 暗号化／復号カウンタが増加し、両ファイアウォールでゾーンポリシー
  の一致とセッションを確認。
- ポリシーに一致しない通信はゾーンポリシーで拒否されたまま。
- `arcafwctl show security ipsec` でプロファイルとアクティブ SA を表示。

## 既知の制約

- IPsec は IPv4 サイト間 IKEv2 の事前共有鍵認証のみです。IPv6 IPsec、証明書／RSA
  認証、IKEv2 クライアント（ロードウォリアー）は未対応です。
- v0.8 では変換方式は固定です（プロファイルごとのアルゴリズム選択なし）。
- NAT トラバーサルは明示的に設定していません。WAN 端点間で直接 IPv4 到達可能な構成を
  使用してください。
- ローカル IPsec の端点ペアは転送ポリシーをバイパスしますが、通過 ESP は
  ゾーンポリシー（`protocol esp`）でフィルタされます。ESP フィルタとトンネル停止
  検証は [management.ja.md](management.ja.md) を参照してください。
- HA は IPsec SA を同期しません。設定プロファイルはスタンバイへ同期され、フェイル
  オーバー後はピアとの間で IKEv2 が SA を再ネゴシエーションします。
- 1 プロファイルにつき 1 組のトラフィックセレクタサブネットのみ対応します。
