# DHCP と IPv6 アドレッシング（v0.46、v0.48.1・v0.48.5 更新）

[English](dhcp.md) | 日本語

arca-firewall は `system services` 配下で DHCPv4 サーバー・リレイ・クライアント、
DHCPv6 プレフィックス委譲クライアント、IPv6 ルーター広告を設定します。
コントロールプレーンのランタイムはリース・更新・委譲プレフィックスを検証し、
現在委譲されているプレフィックスからルーター広告ペイロードを生成します。

## 設定

### DHCPv4 サーバー

```
set system services dhcp server lan interface eth1 \
  pool 192.0.2.100-192.0.2.200 gateway 192.0.2.1 dns 192.0.2.53 \
  lease-time 3600 server-id 192.0.2.1
```

- `interface` はサービスを提供するインターフェースです。
- `pool` は両端を含む IPv4 の `start-end` 範囲です。プールとゲートウェイは
  `netmask`（既定 `255.255.255.0`）配下で同じサブネットに属する必要があります。
- `gateway`、`dns`、`lease-time`、`server-id` は OFFER/ACK に含まれます。
  `server-id` の既定値はゲートウェイです。
- DISCOVER/OFFER、REQUEST/ACK/NAK、更新（既存リースに対する ciaddr または
  要求 IP）、RELEASE、DECLINE に対応します。

### DHCPv4 リレイ

```
set system services dhcp relay branch interface eth2 server 192.0.2.10 address 192.0.2.2
```

リレイは `giaddr` を設定し、ホップ数を加算し、既定でオプション 82（回路 ID は
インターフェース、リモート ID はクライアントのハードウェアアドレス）を挿入します。
サーバー応答の `giaddr` がリレイのアドレスと一致する場合、クライアントへ返す前に
オプション 82 を削除します。`option82 off` で挿入を無効にできます。

### DHCPv4 クライアント

```
set system services dhcp client uplink interface eth0 hostname wan0 renew-time 1800
```

クライアントは DISCOVER/OFFER/REQUEST/ACK でアドレスを取得し、T1（オプション 58、
設定時は `renew-time`）で `ciaddr` を使った REQUEST により更新します。

### DHCPv6 プレフィックス委譲クライアント

```
set system services dhcpv6-pd client wan-pd interface eth0 prefix-length 56 renew-time 1800
```

クライアントは Solicit を送信し、Advertise を処理して Request を送信し、Reply の
IA_PD/IAPREFIX からプレフィックスとライフタイム・T1 を保存し、Renew で更新します。
`prefix-length` は要求する委譲長です（既定 `/64`）。

### 委譲プレフィックスに基づく LAN ルーター広告

```
set system services router-advertisement eth1 pd-client wan-pd \
  prefix-length 64 lifetime 1800 valid-lifetime 3600 preferred-lifetime 1800 \
  managed other-config
```

RA ビルダーは委譲プレフィックスを LAN の `prefix-length` でマスクして広告
プレフィックスを導出します（委譲長以上である必要があります。例: `/56` 委譲 ->
`/64` LAN）。PD クライアントが更新で別のプレフィックスを受け取ると、次に生成する
RA は新しいプレフィックスとライフタイムを含みます。`managed` と `other-config` は
RA の M/O フラグを設定します。

## 検証と状態表示

`commit check`／`commit` はサービス名、インターフェース、IPv4 プール、ゲートウェイ／
サブネットマスク、リレイアドレス、ライフタイム、`pd-client` 参照を検証します。

```
arca-fw> show system dhcp
arca-fw> show system router-advertisement
```

- `show system dhcp` は DHCPv4 サーバーのプール／リースカウンタと有効リース、
  リレイ、クライアント、DHCPv6-PD クライアントと委譲プレフィックスを表示します。
- `show system router-advertisement` は RA インターフェース、紐付く PD クライアント、
  フラグ／ライフタイム、現在導出されるプレフィックスオプションを表示します。

設定は set／human 表示、JSON、NETCONF XML の往復でも保持されます。

## 実通信検証とリース永続化（v0.48.1）

- DHCPv4 リースと DHCPv6-PD 委譲プレフィックスはデーモンの状態ファイル
  （`dhcp.server_leases`／`dhcp.pd_prefixes`）に保存され、変更のないサーバー／PD
  設定では起動時に復元されます。期限切れリースは無視され、復元リースは更新可能で、
  復元された PD プレフィックスは再起動後も LAN ルーター広告に反映されます。
- `scripts/dhcp-ipv6-live-validation.sh` は root、`ip`、`dnsmasq`、`dhclient` が
  利用可能な場合に自己完結した Linux ネットワーク名前空間スモークテストを実行し、
  DHCPv4 の取得・更新とルーター広告の IPv6 LAN プレフィックスを確認します。ラボの
  前提条件がない場合は `SKIP` を表示し、ホスト非依存検証に影響しません。
- テストはランタイムのスナップショット／復元、期限切れリース除外、復元後の更新、
  デーモン再起動をまたぐ PD プレフィックス／RA 継続、`show system dhcp` の保存結果を
  確認します。

## 応答サーバとしてのエンドツーエンド試験（v0.48.5）

- `internal/dhcp.UDP4Responder` は実 UDP の DHCPv4 メッセージをハンドラへ渡し、応答を
  送信元へ返します。デーモンのエンドツーエンドテストでは arca-firewall 自身を応答
  サーバとして起動し、別の UDP クライアントが DISCOVER/OFFER/REQUEST/ACK と更新を
  実行します。さらにリレイ応答サーバがクライアント要求をサーバ UDP ソケットへ転送し、
  エンジンのリレイ処理（`giaddr`／オプション 82）経由で応答を返し、エンジン再起動後の
  リース永続化と DHCPv6-PD／RA プレフィックス更新を確認します。
- 実 `dnsmasq`／`dhclient` を使うライブ名前空間スクリプトもラボ向けに維持します。
  動的 WAN アドレス取得後の NAT 通信は VPP ラボが必要であり、ホスト非依存の転送試験
  ではなく設定／ポリシー試験で確認します。

## テスト範囲と制限

- `internal/dhcp` のテストは DHCPv4 のリース割り当て・更新を直接およびリレイ経由
  （giaddr、オプション 82、サーバー応答配送）で確認し、プール枯渇と期限切れ後の
  再割り当て、DHCPv6-PD の Solicit/Advertise/Request/Reply、更新、RA プレフィックス
  変化を確認します。
- `internal/daemon` のテストは `show system dhcp`、`show system
  router-advertisement`、PD 更新後の RA 変化をデーモンランタイム経由で確認します。
- VPP の DHCP スヌーピーピング／リレイオフロードは実装しておらず、DHCP と RA は Go
  コントロールプレーンランタイムで処理します。ホストの UDP 67/68 パケット入出力と
  VPP インターフェース上での生 ICMPv6 RA 送信は、本リリースのホスト非依存検証では
  バインドしていません。実機通信はラボネットワークで確認してください。
