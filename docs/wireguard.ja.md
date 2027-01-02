# WireGuard VPN

[English](wireguard.md) | 日本語

arca-firewall は VPP の WireGuard プラグインを使って、WireGuard のインターフェースと
ピアを VPP に作成します。WireGuard インターフェースはゾーンに属するため、各ピアが
到達できる範囲は通常のゾーンポリシーで決まります。エンドポイントと内側の
プレフィックスは IPv4 です。

WireGuard は Experimental です。リリース時の試験では WireGuard トンネルに通信を
流していません。対応状況は[機能対応表](feature-matrix.ja.md)を参照してください。

Junos SRX には WireGuard がありません。`security wireguard` 階層は arca-firewall
独自のものです。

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

デーモンは鍵を生成しません。WireGuard のツールで作成し、base64 で入力して
ください。

### インターフェース

`set security wireguard interface <name>` でインターフェースを定義します。
`interfaces` 配下のインターフェースと同じ名前は使えません。

| キーワード | 意味 |
| --- | --- |
| `listen-port <port>` | インターフェースが待ち受ける UDP ポートです。1-65535、既定値は 51820 です。 |
| `private-key <key>` | インターフェースの秘密鍵です。32 バイトを base64 で表したもので、パディングは有無どちらでも構いません。必須です。 |
| `source-address <ip>` | ファイアウォールが外側の送信元アドレスとして使う IPv4 アドレスです。必須です。 |
| `address <cidr>` | インターフェースの内側の IPv4 プレフィックスです。必須です。ホスト部は捨てられます。`10.8.0.1/24` は `10.8.0.0/24` として保存され、VPP はインターフェースに `10.8.0.0/24` を割り当てます。 |
| `zone <zone>` | インターフェースのゾーンです。`local` 以外の設定済みゾーンを指定します。必須です。 |
| `mtu <bytes>` | インターフェースのパケット MTU です。68-65535。指定しなければ VPP の既定値になります。 |
| `disabled` | インターフェースを設定に残し、VPP には作成しません。`enabled true` で解除します。 |

### ピア

`set security wireguard peer <interface> <peer>` で、設定済みのインターフェースに
ピアを定義します。

| キーワード | 意味 |
| --- | --- |
| `public-key <key>` | ピアの公開鍵です。32 バイトを base64 で表したものです。必須です。 |
| `endpoint <ip>` | ピアの IPv4 アドレスです。必須です。 |
| `port <port>` | ピアの UDP ポートです。1-65535、既定値は 51820 です。別名: `dst-port`。 |
| `allowed-ip <cidr>` | ピアの内側の IPv4 プレフィックスです。1 つ以上必要です。キーワードを繰り返すと追加できます。 |
| `preshared-key <key>` | 任意の事前共有鍵です。32 バイトを base64 で表したものです。 |
| `keepalive <seconds>` | キープアライブの送信間隔です。0-65535。0 のとき、または指定しないときは送信しません。別名: `persistent-keepalive`。 |
| `revoked`、`disabled` | ピアを設定に残し、VPP からは外します。 |

- 1 つのインターフェースの中で、失効も無効化もされていないピアの公開鍵と
  `allowed-ip` のプレフィックスは、それぞれ重複できません。
- `set security wireguard interface <interface> peer <peer> ...` はピアの
  ステートメントの別名です。`show | display set` は
  `peer <interface> <peer>` の形式で表示します。
- `delete security wireguard interface <name>` はインターフェースとそのピアを
  削除します。`delete security wireguard peer <interface> <peer>` と
  `delete security wireguard interface <interface> peer <peer>` はピアを 1 つ
  削除します。
- ピアの `revoked` や `disabled` を解除するステートメントと、`allowed-ip` を
  1 つだけ削除するステートメントはありません。ピアを削除して定義し直して
  ください。
- VPP が `wireguard_plugin.so` をロードしていない場合、有効な WireGuard
  インターフェースを含む設定は commit できません。
  [システムの機能診断](capabilities.ja.md)を参照してください。

## クライアント別アクセス制御

WireGuard インターフェースはゾーンに属します。例では `vpn` です。ピアは内側の
送信元アドレス（`allowed-ip`）で識別できるため、`source-address <client-ip>/32` を
指定したゾーンポリシーで、クライアント単位の許可と拒否を設定できます。例では、
`client1` は HTTPS サービスへ到達でき、`client2` は拒否されます。クライアントの
グループごとに異なるポリシーの組が必要な場合は、WireGuard インターフェースと
ゾーンを分けてください。

## スプリットトンネルとフルトンネル

- スプリットトンネル: クライアント側で `AllowedIPs` に保護対象のネットワーク
  （例: `10.10.0.0/24`）を設定します。ファイアウォール側では、ピアの `allowed-ip` に
  クライアントの内側アドレス（`10.8.0.2/32`）を設定します。そのネットワーク宛ての
  通信だけがトンネルに入ります。
- フルトンネル: クライアント側で `AllowedIPs = 0.0.0.0/0` を設定します。
  ファイアウォール側では `allowed-ip <client-address>/32` のままにして、`vpn` から
  `untrust` へクライアントを許可し、必要に応じてインターネット接続用の送信元 NAT を
  追加します。

## 設定の反映

デーモンは、無効化されていないインターフェースごとに、次の順で `vppctl` コマンドを
実行します。

1. インターフェースを作成し
   （`wireguard create listen-port <port> private-key <key> src <source-address>`）、
   VPP が設定と異なる名前を返した場合は名前を変更します。
2. MTU が設定されていればそれを設定し、内側のプレフィックスを割り当てて、
   インターフェースを up にします。
3. 失効も無効化もされていないピアごとに、ピアを追加し
   （`wireguard peer add <interface> [preshared-key <key>] public-key <key> endpoint <ip> allowed-ip <cidr>... dst-port <port> [persistent-keepalive <seconds>]`）、
   そのプレフィックスごとにルートを追加します
   （`ip route add <cidr> via <interface>`）。

プラグイン設定では、インターフェースをゾーンに対応付けます。

commit のとき、デーモンは各インターフェースとその有効なピアを直前の設定と比較
します。変更のないインターフェースには手を加えません。インターフェースまたは
その有効なピアのいずれかが変わった場合、デーモンはインターフェースをルートごと
削除し（`wireguard delete <interface>`）、作り直します。そのため、その
インターフェースのすべてのピアはセッションを失い、ハンドシェイクをやり直します。
削除または無効化したインターフェースは、ルートとともに VPP から削除されます。
VPP の再起動後など、VPP に存在しないインターフェースは作り直されます。

## 失効

クライアントを失効させるには、そのピアに `revoked` または `disabled` を設定するか、
ピアを削除して commit します。インターフェースは、そのピアとそのルートを含めずに
作り直され、失効したピアのセッションは終了します。同じインターフェースのほかの
ピアも再ネゴシエーションします。

## 鍵の取り扱い

- インターフェースの秘密鍵とピアの事前共有鍵は、`show | display set`、
  `show | compare`、監査ログ、Web UI、REST の応答、サポートバンドルで `********` と
  表示されます。`show configuration` と `show security wireguard` は鍵を出力
  しません。NETCONF と gNMI は空の値を返します。VPP コマンドの失敗時にデーモンが
  報告するエラーにも鍵は含まれません。
- デーモンは `vppctl` で VPP を設定し、どちらの鍵も上記のコマンドの引数になります。
  コマンドの実行中は、プロセス一覧を見られるローカルユーザーが
  `/proc/<pid>/cmdline` から鍵を読み取れます。ファイアウォールホストへのシェル
  アクセスを制限してください。
- `startup.conf` に `unix { log <file> }` を設定していると、VPP はこれらを含む
  すべての CLI コマンドを CLI ログへ書き込みます。そのファイルを root だけが
  読めるようにするか、このオプションを設定しないでください。
- `vppctl show wireguard interface` は秘密鍵を平文で表示します。

## 状態の確認

```
arca-fw> show security wireguard
WireGuard interface wg0: zone=vpn listen-port=51820 source=198.51.100.1 address=10.8.0.0/24 mtu=1420 state=up peers=1
  PEER     ENDPOINT    PORT   ALLOWED-IPS  KEEPALIVE  STATE
  client1  192.0.2.10  51820  10.8.0.2/32  25         active
  client2  192.0.2.11  51820  10.8.0.3/32  0          revoked
WireGuard active: interfaces=1 peers=1
```

- 出力は稼働中の設定の内容で、VPP 内の状態ではありません。`state` は、
  インターフェースでは `up` または `disabled`、ピアでは `active`、`revoked`、
  `disabled` のいずれかです。`peers` は、失効も無効化もされていないピアの数です。
  `mtu=0` は MTU を設定していないことを表します。
- このコマンドでは、ハンドシェイクが完了したかどうかは分かりません。
  `vppctl show wireguard peer` で確認してください。
- WireGuard インターフェースがなければ、`WireGuard: disabled` と表示します。
- メトリクス: `arca_firewall_wireguard_interfaces` は無効化されていない
  インターフェースの数、`arca_firewall_wireguard_peers` はそれらの有効なピアの数
  です。
- `show configuration | display set` と NETCONF XML は、WireGuard のすべての
  ステートメントを扱います。

## 制限事項

- 外側のエンドポイント、インターフェースの内側のプレフィックス、`allowed-ip` は
  IPv4 だけです。
- ピアにはエンドポイントのアドレスとポートの設定が必要です。アドレスが事前に
  分からないピアは定義できません。
- インターフェースの内側のプレフィックスは 1 つで、ホスト部は捨てられます。
  内側のサブネットを増やすには、インターフェースを追加してください。
- インターフェースまたはそのピアの 1 つを変更すると、そのインターフェースの
  すべてのピアの通信が中断します。
- プラグインには、IPsec プロファイルの IKE と ESP をゾーンポリシーの対象外にする
  処理に相当するものが、トンネルの暗号化済み UDP パケットに対してはありません。
  トンネルに通信を流す試験がないため、それらのパケットにどのゾーンポリシーが
  必要かは確認できていません。
- デーモンは鍵もクライアント設定ファイルも生成しません。クライアントには、
  ファイアウォールの公開鍵、エンドポイント、`AllowedIPs` と、使用する場合は
  事前共有鍵とキープアライブを設定してください。

## 検証

現在のツリーにある WireGuard の確認は、すべて Go の試験です。`go test` で実行でき、
VPP は不要です。現在のツリーでは VPP を相手にした試験を何も実行していません。
VPP でのインターフェース作成、ハンドシェイク、トンネルを通る通信、稼働中の
セッションに対する失効の効果は、L3 と L4 で `NOT_RUN` です。判定試験に WireGuard の
項目はなく、WireGuard のラボ試験の記録もありません。

L1 の試験は 1 つのパッケージを対象にします。L2 の試験は、模擬データプレーンまたは
代用の `vppctl` を相手にデーモンや VPP ドライバーを動かし、送信されるはずの
コマンドを照合します。

| 対象 | 区分 | 試験 |
| --- | --- | --- |
| 構文、検証、ラウンドトリップ | L1 | `internal/config` の `TestWireGuardConfigPerClientPoliciesSplitFullAndRoundTrip`、`TestWireGuardAndRemoteAccessValidation`。`internal/netconf` の `TestVPNConfigXMLRoundTrip` |
| VPP へ送るコマンド | L2 | `internal/dataplane` の `TestWireGuardReconcilePeerRevocationAndWithdraw`、`TestWireGuardRenderInterfaceZone` |
| 失効 | L1、L2 | `internal/config` の `TestWireGuardAndIKERevocationExcludesEffectiveConfig`。`internal/dataplane` の `TestWireGuardReconcilePeerRevocationAndWithdraw`。`internal/daemon` の `TestVPNDaemonStatusAndRevocation` |
| 状態表示とメトリクス | L2 | `internal/daemon` の `TestVPNDaemonStatusAndRevocation` |
| 鍵のマスク | L1、L2 | `internal/config` の `TestRedactedCloneClearsSecretsAndPreservesStructure`。`internal/daemon` の `TestRedactSecretsCoversEverySecretStatement`、`TestRedactSecretsAbbreviatedKeywordsAndCommandText`、`TestSecretStatementsAreMaskedInAuditAndDisplaySet`。`internal/dataplane` の `TestSecretArgumentsReachVppctlUnchanged`、`TestVPPRefusalEchoingSecretIsScrubbed` |
