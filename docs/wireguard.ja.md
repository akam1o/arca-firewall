# WireGuard VPN（v0.35）

[English](wireguard.md) | 日本語

v0.35 では VPP の WireGuard プラグインを使用する WireGuard インターフェースと
ピアを追加し、ゾーンポリシーによるクライアント別アクセス制御、スプリット／フル
トンネルの構成方法、資格情報失効に対応します。

## 設定

```
set security zones security-zone vpn
set security zones security-zone trust
set security zones security-zone untrust
set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 zone untrust

set security policies from-zone vpn to-zone trust policy allow-client1 \
    match source-address 10.8.0.2/32 protocol tcp destination-port 443
set security policies from-zone vpn to-zone trust policy allow-client1 then permit
set security policies from-zone vpn to-zone trust policy deny-client2 \
    match source-address 10.8.0.3/32 protocol tcp destination-port 443
set security policies from-zone vpn to-zone trust policy deny-client2 then deny

set security wireguard interface wg0 listen-port 51820 \
    private-key <base64-private-key> source-address 198.51.100.1 \
    address 10.8.0.1/24 zone vpn mtu 1420
set security wireguard peer wg0 client1 public-key <base64-public-key> \
    endpoint 192.0.2.10 port 51820 allowed-ip 10.8.0.2/32 keepalive 25
set security wireguard peer wg0 client2 public-key <base64-public-key> \
    endpoint 192.0.2.11 port 51820 allowed-ip 10.8.0.3/32
```

- `security wireguard interface <name>` は VPP の WireGuard インターフェースを
  作成します。`listen-port` は UDP 待ち受けポート（既定 51820）、`private-key` は
  32 バイトの base64 キー、`source-address` は外側の IPv4 送信元アドレス、
  `address` は内側の IPv4 CIDR、`zone` はインターフェースのゾーンです。`mtu` は
  任意、`disabled` は設定を保持したまま適用を抑止します。
- `security wireguard peer <iface> <peer>` は 32 バイトの base64 `public-key`、
  IPv4 `endpoint` と UDP `port`（既定 51820）、1 つ以上の IPv4 `allowed-ip`、
  任意の `preshared-key`、`persistent-keepalive`（別名 `keepalive`）を持つピアを
  追加します。ピアはインターフェースごとに保持されます。
- `revoked`／`disabled` はピアを設定・監査表示に残したまま有効な VPP 設定から
  除外します。`delete security wireguard interface <name> [peer <peer>]` で削除
  できます。
- `show configuration | display set` と NETCONF XML は WireGuard 設定を往復します。
  人間向け表示と `show security wireguard` は秘密鍵・事前共有鍵を表示しません。

## クライアント別アクセス制御

WireGuard インターフェースはゾーン（例: `vpn`）に所属します。各ピアは内側送信元
アドレス（`allowed-ip`）で識別されるため、通常のゾーン間ポリシーで
`source-address <client-ip>/32` を指定すればクライアントごとの許可／拒否を設定
できます。例では `client1` は保護された HTTPS サービスへ到達でき、`client2` は
拒否されます。クライアントごとに異なるゾーンポリシーが必要な場合は、別々の
WireGuard インターフェースとゾーンを使用してください。

## スプリット／フルトンネル

- **スプリットトンネル:** クライアントの `AllowedIPs` を保護ネットワーク（例:
  `10.10.0.0/24`）にし、サーバーピアの `allowed-ip` をクライアント内側アドレス
  （`10.8.0.2/32`）にします。保護ネットワーク宛ての通信だけがトンネルへ入ります。
- **フルトンネル:** クライアントの `AllowedIPs = 0.0.0.0/0`（IPv6 を使う場合は
  IPv6 も）にします。サーバーではクライアント送信元アドレスに対する
  `vpn -> untrust` ポリシーを許可し、インターネット出口用に SNAT／DNAT を設定
  します。サーバー側では従来どおり `allowed-ip <client-address>/32` をクライアント
  内側アドレスの認証・経路用に使用します。

## VPP への反映と失効

コミット時（および VPP 再起動復旧後）にデーモンは次を実行します:

1. `wireguard create listen-port <port> private-key <key> src <source-address>` で
   インターフェースを作成し、VPP が別の `wgN` 名を割り当てた場合は設定名へ
   リネーム、MTU／アドレス設定と up 化
2. 有効な各ピアを `wireguard peer add <iface> [preshared-key <psk>] public-key
   <pub> endpoint <ip> allowed-ip <cidr>... dst-port <port>
   [persistent-keepalive <n>]` で追加
3. 各ピアのプレフィックスへ `ip route add <allowed-ip> via <iface>` を登録
4. プラグインへ `IFACE <iface> <zone>` を描画しゾーンポリシーを適用

変更のないインターフェースは再作成しません。ピアの追加・変更・失効・無効化時は
失効ピアとそのルートを含めない構成でインターフェースを再作成し、失効ピアの
WireGuard セッションを即時切断します。インターフェース削除・無効化時も同様です。
`show security wireguard` はインターフェース、ピア、許可 IP、`active`／`revoked`／
`disabled` 状態を表示し、メトリクスは `arca_firewall_wireguard_interfaces` と
`arca_firewall_wireguard_peers` を公開します。

## 鍵の取り扱い

- インターフェースの秘密鍵とピアの事前共有鍵は、`show`、`show | display set`、
  `show | compare`、監査ログ、REST／Web の出力、サポートバンドル、および VPP コマンドの
  失敗時にデーモンが報告するエラーの中で `********` としてマスクされます。
- デーモンは `vppctl` を通じて VPP を設定し、どちらの鍵も上記のコマンドの引数になります。
  コマンドの実行中は、プロセス一覧を参照できるローカルユーザーがプロセステーブルから鍵を
  読み取れます。ファイアウォールホストへのシェルアクセスはそれを前提に制限してください。
- `startup.conf` に `unix { log <file> }` を設定している場合、VPP はこれらを含む
  すべての CLI コマンドを CLI ログへ書き込みます。このファイルを root だけが読めるように
  するか、このオプションを設定しないでください。
- `vppctl show wireguard interface` は秘密鍵を平文で表示します。

## 制約

- 本連携の VPP WireGuard は IPv4 の外側エンドポイントと IPv4 の内側アドレス／
  プレフィックスのみ対応します。IPv6 WireGuard エンドポイントは未対応です。
- ピアにはエンドポイント IPv4 アドレスと UDP ポートの設定が必要です。エンドポイント
  未指定での動的学習は公開していません。
- 1 つの WireGuard インターフェースに設定できる内側 CIDR は 1 つです。追加の内側
  サブネットには別の WireGuard インターフェースを使用してください。
- デーモンはクライアント設定ファイルを生成しません。クライアントにはピアの公開鍵、
  エンドポイント、`AllowedIPs`、任意の事前共有鍵／keepalive を設定してください。
