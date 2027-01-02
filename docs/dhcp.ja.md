# DHCP と IPv6 アドレッシング

[English](dhcp.md) | 日本語

> **状態: Experimental（L2）。実ネットワーク上では動作しません。**
> arca-firewall は、ここで説明する DHCPv4 サーバー・リレー・クライアント、
> DHCPv6 プレフィックス委譲（PD）クライアント、ルーター広告（RA）の設定を
> 受け付けて検証・コミットし、`show system dhcp` と
> `show system router-advertisement` に表示します。メッセージ処理は
> `internal/dhcp` の Go モデルとして実装されており、リース状態を保存する場所も
> デーモンの状態ファイルにあります。ただし、デーモンは DHCP のポート
> （UDP 67、68、546、547）を開かず、ルーター広告も送信しません。VPP プラグインも
> DHCP と RA を扱いません。そのため、実ネットワーク上のクライアントが
> arca-firewall からアドレス、プレフィックス、RA を受け取ることはなく、設定した
> DHCP クライアントでファイアウォール自身がアドレスを取得することもありません。
> 本番環境では外部の DHCP サーバー、DHCP リレー、RA デーモンを使ってください。

各機能のサポート状況は[機能対応表](feature-matrix.ja.md)にまとめています。

## 設定

設定はすべて `system services` 配下にあります。効果が及ぶのはモデルの内部だけで、
コミットすると保存され、`show` コマンドで確認できるようになります。

### DHCPv4 サーバー

```
set system services dhcp server lan interface eth1 pool 192.0.2.100-192.0.2.200 gateway 192.0.2.1 dns 192.0.2.53 lease-time 3600 server-id 192.0.2.1
```

| キーワード | 既定値 | 意味 |
| --- | --- | --- |
| `interface` | （必須） | サーバー設定を割り当てるインターフェース |
| `pool` | （必須） | `開始-終了` 形式の IPv4 範囲（両端を含む） |
| `gateway` | （必須） | クライアントへ返すルーターアドレス |
| `dns` | なし | クライアントへ返す DNS サーバーの IPv4 アドレス |
| `netmask` | `255.255.255.0` | クライアントへ返すサブネットマスク |
| `lease-time` | `86400` | リース時間（秒、1〜31536000） |
| `server-id` | ゲートウェイのアドレス | DHCP サーバー識別子 |

### DHCPv4 リレー

```
set system services dhcp relay branch interface eth2 server 192.0.2.10 address 192.0.2.2
set system services dhcp relay branch option82 off
```

| キーワード | 既定値 | 意味 |
| --- | --- | --- |
| `interface` | （必須） | クライアント側のインターフェース |
| `server` | （必須） | DHCP サーバーの IPv4 アドレス |
| `address` | なし | `giaddr` に入れるリレーエージェントのアドレス |
| `option82` | `on` | リレーエージェント情報（オプション 82）を挿入する |

### DHCPv4 クライアント

```
set system services dhcp client uplink interface eth0 hostname wan0 renew-time 1800
```

| キーワード | 既定値 | 意味 |
| --- | --- | --- |
| `interface` | （必須） | クライアント設定を割り当てるインターフェース |
| `hostname` | なし | 送信するホスト名 |
| `renew-time` | なし | 更新時間（秒、1〜31536000） |

クライアント設定は保存と表示だけに使われます。デーモンはこの設定に対応する
クライアント状態を作らないため、アドレスを要求することも、インターフェースに
設定することもありません。

### DHCPv6 プレフィックス委譲クライアント

```
set system services dhcpv6-pd client wan-pd interface eth0 prefix-length 56 renew-time 1800
```

| キーワード | 既定値 | 意味 |
| --- | --- | --- |
| `interface` | （必須） | クライアント設定を割り当てるインターフェース |
| `prefix-length` | `64` | 要求する委譲プレフィックス長（1〜128） |
| `renew-time` | なし | 更新時間（秒、1〜31536000） |

### ルーター広告

```
set system services router-advertisement eth1 pd-client wan-pd prefix-length 64 lifetime 1800 valid-lifetime 3600 preferred-lifetime 1800 managed other-config
```

| キーワード | 既定値 | 意味 |
| --- | --- | --- |
| `pd-client` | なし | 委譲プレフィックスを広告に使う PD クライアント |
| `prefix-length` | `64` | 広告する LAN プレフィックスの長さ（1〜128） |
| `lifetime` | `1800` | ルーター有効期間（秒、0〜9000） |
| `valid-lifetime` | `1800` | プレフィックスの有効期間（秒） |
| `preferred-lifetime` | `900` | プレフィックスの推奨期間（秒） |
| `managed` | 無効 | M フラグを立てる |
| `other-config` | 無効 | O フラグを立てる |

### 設定の削除

```
delete system services dhcp server lan
delete system services dhcp relay branch
delete system services dhcp client uplink
delete system services dhcpv6-pd client wan-pd
delete system services router-advertisement eth1
```

同じ設定は JSON と NETCONF XML でも扱えます。`show configuration | display set`
は上記と同じ形式で設定を出力します。

## 検証

`commit check` と `commit` は次の設定を拒否します。

- `interface`、`pool`、`gateway` のいずれかがないサーバー、IPv4 の `開始-終了`
  形式になっていないプール、`netmask` のもとでプールとゲートウェイが同じ
  サブネットに入らない設定
- `interface` または `server` がないリレー、`server` や `address` が IPv4 では
  ないリレー
- リース時間、更新時間、各有効期間が上の表の範囲から外れている設定
- `preferred-lifetime` が `valid-lifetime` より長い設定
- `pd-client` が設定済みの DHCPv6-PD クライアントを指していない設定

## モデルの動作

`internal/dhcp` は次のプロトコル処理を実装しています。この処理が動くのは、
呼び出し側がデコード済みのメッセージを渡したときだけです。デーモンにはその
呼び出し元がないため、以下の動作が回線上で起きることはありません。

- **サーバー**: DISCOVER に OFFER、REQUEST に ACK または NAK で応答し、既存
  リースを更新し、RELEASE と DECLINE を処理します。応答にはリース時間、T1
  （リース時間の 1/2）、T2（リース時間の 7/8）、サブネットマスク、ルーター、
  DNS サーバー、サーバー識別子が入ります。
- **リレー**: `giaddr` を設定してホップ数を 1 増やします。`option82 off` を
  指定していなければ、インターフェース名を回線 ID、クライアントのハードウェア
  アドレスをリモート ID としてオプション 82 を挿入します。サーバーからの応答は
  `giaddr` がリレーアドレスと一致する場合だけ、オプション 82 を取り除いてから
  渡します。
- **DHCPv6-PD クライアント**: Solicit、Request、Renew を組み立て、Advertise と
  Reply に含まれる委譲プレフィックスと有効期間を保持します。
- **ルーター広告**: 委譲プレフィックスを LAN 側の `prefix-length` でマスクした
  ものを広告プレフィックスとします。`prefix-length` は委譲プレフィックス長以上で
  なければなりません（例: `/56` の委譲から `/64`）。プレフィックスオプションには
  on-link フラグと autonomous フラグが立ち、ホップ制限は 64 です。

## 状態表示

```
arca-fw> show system dhcp
arca-fw> show system router-advertisement
```

- `show system dhcp` は、設定がなければ `DHCP services: disabled` と表示します。
  設定があれば、DHCPv4 サーバー（インターフェース、プール、ゲートウェイ、DNS、
  リース時間、割り当て・更新・ACK・NAK の各カウンタ、続けてリースごとに
  1 行）、リレー、DHCPv4 クライアント、DHCPv6-PD クライアントと委譲プレフィックスを
  一覧にします。
- `show system router-advertisement` は、設定がなければ
  `Router advertisements: disabled` と表示します。設定があれば、RA
  インターフェースごとに PD クライアント、プレフィックス長、各有効期間、フラグ、
  導出したプレフィックスを表示します。

モデルにパケットが届かないため、稼働中のシステムではカウンタは 0 のままで、
リースも委譲プレフィックスも表示されません。

## 状態の保存

モデルが持つ DHCPv4 リースと委譲プレフィックスは、デーモンの状態ファイル
`/var/lib/arca-firewall/state.json` の `dhcp.server_leases` と
`dhcp.pd_prefixes` に保存されます。デーモンは起動時にこれを復元します。期限切れの
リース、プール外のリース、重複したリースは復元しません。コミットをまたいで状態を
引き継ぐのは、設定が変わっていないサーバーと PD クライアントだけです。稼働中の
システムではリースが作られないため、これらの項目は空です。

## 制約

- デーモンは DHCP のソケットを開かず、ルーター広告も送信しません。どの
  オプションやフラグを設定しても、アドレス、プレフィックス、RA はクライアントに
  届きません。
- DHCPv4 クライアントの設定は保存と表示だけです。
- VPP プラグインには DHCP リレー、DHCP スヌーピング、RA の機能がありません。
- リリース判定試験の `dhcp` 項目は、テスト自身が開いたソケットに対して Go モデルを
  動かすものです。arca-firewall が DHCP を提供できることを示すものではありません。
- `host-inbound-traffic system-services` の `dhcp` キーワードは、これらの
  サービスとは関係がありません。ファイアウォールのホスト上で別に動かす DHCP
  サーバー向けに、UDP 67 と 68 を `to-zone local` の許可ポリシーの対象として
  残すだけです。
