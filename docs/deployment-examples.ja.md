# 構成例

[English](deployment-examples.md) | 日本語

よくある構成ごとに、そのまま使える設定一式を示します。`set ...` のブロックは、
空の候補設定へ `load set terminal` で読み込み、`commit check detail` で検査し、
`commit confirmed` で反映できます。

どの例も文書用のアドレス範囲（`192.0.2.0/24`、`198.51.100.0/24`、
`203.0.113.0/24`、`2001:db8::/32`）を使っています。インターフェース名、アドレス、
鍵は環境に合わせて置き換えてください。

例を使う前に、次の点を確認してください。

- 各例には Stable の機能と Experimental の機能が混在しています。Experimental の
  部分は、それぞれの例の下の注記に示します。機能ごとのサポート状況は
  [機能対応表](feature-matrix.ja.md)にまとめています。
- データ用インターフェース（`host-eth1`、`host-eth2` など）は、あらかじめ VPP に
  存在している必要があります。作成とアドレスの割り当ては
  `/etc/arca-firewall/vpp-ifaces.conf` で指定します（[install.ja.md](install.ja.md)
  を参照）。`set interfaces ...` で設定するアドレスは Experimental です。
- ファイアウォール自身に宛てた通信は、`to-zone local` のポリシーで許可しない限り
  破棄されます。そのため、どの例も `mgmt` ゾーンからの SSH を許可しています。

## 1. 単体のルーテッド境界ファイアウォール（IPv4/IPv6 + SNAT + 管理）

構成:

- `eth0`（Linux の管理用 NIC、ゾーン `mgmt`、管理ネットワーク `203.0.113.0/24`）
- `host-eth1`（VPP の LAN 側インターフェース、ゾーン `trust`、`192.0.2.1/24` と `2001:db8:1::1/64`）
- `host-eth2`（VPP の WAN 側インターフェース、ゾーン `untrust`、`198.51.100.1/24` と `2001:db8:2::1/64`）

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24
set interfaces host-eth1 unit 0 family inet6 address 2001:db8:1::1/64
set interfaces host-eth2 unit 0 family inet address 198.51.100.1/24
set interfaces host-eth2 unit 0 family inet6 address 2001:db8:2::1/64
set management allowed-source 203.0.113.0/24
set security zones security-zone mgmt host-inbound-traffic system-services ssh
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security address-book global address lan 192.0.2.0/24
set security address-book global address lan 2001:db8:1::/64
set security policies from-zone trust to-zone untrust policy allow-https match source-address lan application arca-https
set security policies from-zone trust to-zone untrust policy allow-https then permit
set security policies from-zone trust to-zone untrust policy allow-https then log session-init
set security policies from-zone trust to-zone untrust policy allow-dns match source-address lan application arca-dns
set security policies from-zone trust to-zone untrust policy allow-dns then permit
set security nat source rule-set wan-snat from zone trust
set security nat source rule-set wan-snat to zone untrust
set security nat source rule-set wan-snat rule lan-outbound match source-address 192.0.2.0/24
set security nat source rule-set wan-snat rule lan-outbound then source-nat address 198.51.100.1
```

管理アクセスに影響する変更には、必ず `commit confirmed` を使ってください。新しい
設定で接続できなくなっても、タイマーが切れると元の設定に戻ります。

```sh
arcafwctl configure
# load set terminal -> 上のコマンドを貼り付ける
# show | compare
# commit check detail
# commit confirmed 5
# SSH と外向きの HTTPS を確認してから:
# commit
# exit
arcafwctl request system configuration rescue save
```

注記:

- `management allowed-source` は SSH だけでなく、ファイアウォール自身への新しい
  接続すべてに適用されます。一覧にない送信元は、`to-zone local` のポリシーを
  評価する前に破棄されます。
- 送信元 NAT が変換するのは IPv4 だけです。`2001:db8:1::/64` からの IPv6 通信は
  変換せずに転送します。
- ルーテッド構成のフィルタリングと IPv4 の送信元 NAT は Stable です。アドレス帳の
  名前と、`arca-https` などの組み込みアプリケーションは Experimental です。

## 2. DNAT、1:1 静的 NAT、スクリーンを使う DMZ

構成:

- `host-eth1`（`trust`）、`host-eth2`（`untrust`）、`host-eth3`（`dmz`）、`eth0`（`mgmt`）
- 公開 HTTPS（`198.51.100.10:443`）を DNAT で DMZ の Web サーバー `192.0.2.20` へ変換
- 公開アドレス `203.0.113.10` を DMZ のアプリケーションホスト `192.0.2.40` へ 1:1 で対応付け
- スクリーンプロファイル `edge` を `untrust` に適用

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set security zones security-zone dmz
set security zones security-zone dmz interfaces host-eth3
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security screen ids-option edge tcp syn-flood attack-threshold 100
set security screen ids-option edge tcp land
set security zones security-zone untrust screen edge
set security nat destination pool dmz-web address 192.0.2.20
set security nat destination rule-set inbound-web from zone untrust
set security nat destination rule-set inbound-web to zone dmz
set security nat destination rule-set inbound-web rule web-https match destination-address 198.51.100.10 destination-port 443
set security nat destination rule-set inbound-web rule web-https then destination-nat pool dmz-web
set security nat static rule-set inbound-static from zone untrust
set security nat static rule-set inbound-static to zone dmz
set security nat static rule-set inbound-static rule app-1to1 match destination-address 203.0.113.10
set security nat static rule-set inbound-static rule app-1to1 then static-nat prefix 192.0.2.40
set security policies from-zone untrust to-zone dmz policy allow-dmz-https match destination-address 192.0.2.20/32 application arca-https
set security policies from-zone untrust to-zone dmz policy allow-dmz-https then permit
set security policies from-zone untrust to-zone dmz policy allow-dmz-app match destination-address 192.0.2.40/32 application arca-https
set security policies from-zone untrust to-zone dmz policy allow-dmz-app then permit
set security policies from-zone trust to-zone dmz policy allow-admin-dmz match protocol tcp destination-port 443
set security policies from-zone trust to-zone dmz policy allow-admin-dmz then permit
```

注記:

- 宛先 NAT と静的 NAT はポリシー評価より前に宛先を変換します。そのため、
  `untrust` → `dmz` のポリシーでは内部アドレス `192.0.2.20/32` と
  `192.0.2.40/32` を指定します。
- スクリーンは Experimental です。実際に適用されるのは `land` と、SYN フラッド、
  UDP フラッド、IP スイープのしきい値だけです。ほかのスクリーンオプションも
  パーサーは受け付けますが、効果がないため、この例では使っていません。
  [dos.ja.md](dos.ja.md) を参照してください。
- IPv4 の DNAT は Stable です。静的 NAT は Experimental です。

## 3. 透過型 L2 ブリッジファイアウォール

構成:

- `host-eth1`（`trust`）と `host-eth2`（`untrust`）を VPP のブリッジドメイン `100` でブリッジ
- ホストの IP アドレスとデフォルトゲートウェイはそのまま。ARP、IPv6 近隣探索、ICMPv6 エラーは通過し、IPv4 と IPv6 のフローはステートフルにフィルタリング
- ブリッジのメンバーには L3 アドレスを設定しない

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set bridge-domain br100 domain-id 100 interface host-eth1 host-eth2
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security policies from-zone trust to-zone untrust policy allow-web match application arca-https
set security policies from-zone trust to-zone untrust policy allow-web then permit
```

注記:

- タグなしブリッジでのフィルタリングは Stable です。ブリッジを通る通信には NAT と
  QoS が適用されません。
- 複数の VLAN をブリッジする場合は、VLAN ごとに dot1q サブインターフェース
  （`host-eth1.100` と `host-eth2.100`）とブリッジドメインを用意します
  （[network.ja.md](network.ja.md) を参照）。VLAN タグ付きのブリッジドメインは
  リリース試験の対象外です。

## 4. 冗長ウィットネスを使うアクティブ／スタンバイ HA ペア

構成:

- 管理ネットワーク `192.0.2.0/24` 上の 2 台のファイアウォール `fw1`（`192.0.2.11`）と `fw2`（`192.0.2.12`）
- `arcafw-witness` を動かす 3 台のウィットネスホスト（`192.0.2.51` ～ `192.0.2.53`）

ファイアウォールの設定です。両方のノードに読み込んでください。アクティブ側が
コミット済みの設定を送るには、スタンバイ側で同期用ポート `tcp/9443` があらかじめ
許可されている必要があります。

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security policies from-zone mgmt to-zone local policy allow-ha-sync match source-address 192.0.2.0/24 protocol tcp destination-port 9443
set security policies from-zone mgmt to-zone local policy allow-ha-sync then permit
set security policies from-zone trust to-zone untrust policy allow-https match application arca-https
set security policies from-zone trust to-zone untrust policy allow-https then permit
```

ウィットネスと HA の設定は、この設定には含まれません。各ノードの
`/etc/arca-firewall/ha.env` に書き、`arca-firewalld.service` が起動時に読み込み
ます。`/usr/share/doc/arca-firewall/ha.env.example` をコピーして編集してください。
`fw1` では次のようにします。

```sh
ARCA_HA_ENABLED=1
ARCA_HA_NODE_ID=fw1
ARCA_HA_PREFERRED=active
ARCA_HA_LISTEN=192.0.2.11:9443
ARCA_HA_PEER=https://192.0.2.12:9443
ARCA_HA_WITNESS=https://192.0.2.51:9500,https://192.0.2.52:9500,https://192.0.2.53:9500
ARCA_HA_TOKEN=<openssl rand -hex 32 の出力>
ARCA_HA_TLS_CERT=/etc/arca-firewall/ha-cert.pem
ARCA_HA_TLS_KEY=/etc/arca-firewall/ha-key.pem
ARCA_HA_TLS_CA=/etc/arca-firewall/ha-ca.pem
```

`fw2` では `ARCA_HA_NODE_ID=fw2`、`ARCA_HA_PREFERRED=standby`、
`ARCA_HA_LISTEN=192.0.2.12:9443`、`ARCA_HA_PEER=https://192.0.2.11:9443` と
します。このファイルは root だけが読めるようにし（`chmod 600`）、変更したら
`arca-firewalld` を再起動してください。

各ウィットネスホストでは、`/usr/share/doc/arca-firewall/witness.env.example` を
`/etc/arca-firewall/witness.env` にコピーして編集します。`192.0.2.51` では次のように
します。

```sh
ARCA_WITNESS_LISTEN=192.0.2.51:9500
ARCA_WITNESS_TOKEN=<ARCA_HA_TOKEN と同じ値>
ARCA_WITNESS_TLS_CERT=/etc/arca-firewall/witness-cert.pem
ARCA_WITNESS_TLS_KEY=/etc/arca-firewall/witness-key.pem
```

そのうえで、ウィットネスを有効にします: `sudo systemctl enable --now arcafw-witness`

注記:

- 3 台のウィットネスは、同時に故障しない場所に分けて配置してください。ノードは、
  過半数（3 台中 2 台）のウィットネスからリースを得ている間だけアクティブに
  なります。
- `arcafw-witness.service` は、`ARCA_WITNESS_LISTEN` を設定するまで
  `127.0.0.1:9500` で待ち受けます。`ARCA_WITNESS_TOKEN` がなければ起動しません。
- トークンは必須です。`ARCA_HA_TOKEN` が空、またはサンプルの値のままでは、HA は
  起動しません。ループバックの外を通るノード間の同期とウィットネスへの要求には
  TLS が必要です。各サーバー証明書には、URL で使うアドレスをサブジェクト代替名
  として含めます。`ARCA_HA_TLS_CA` には、ノードが対向ノードとウィットネスの検証に
  使う CA 証明書、またはサーバー証明書そのものを置きます。ノードの
  `ARCA_HA_INSECURE_PLAINTEXT=1` とウィットネスの
  `ARCA_WITNESS_INSECURE_PLAINTEXT=1` を指定すると、検証環境向けに平文の HTTP を
  使えます。この場合、トークンと設定は平文でネットワークを流れます。
  [ha.ja.md](ha.ja.md#認証と-tls) を参照してください。
- ノードをアップグレードする前にメンテナンスモードへ切り替え、リースを解放
  させてください（[ha.ja.md](ha.ja.md) を参照）。
- ウィットネス 1 台の HA ペアは Stable です。冗長ウィットネス、メンテナンス
  モード、仮想 MAC アドレスは Experimental です。

## 5. 拠点間 IPsec VPN と WireGuard

構成:

- `host-eth1`（`trust`、LAN `192.0.2.0/24`）と `host-eth2`（`untrust`、`198.51.100.1`）
- `198.51.100.2` との拠点間 IKEv2/IPsec トンネル。ゾーン `site-b` の `st0.0` に関連付け、対向のネットワークは `203.0.113.0/24`
- WireGuard インターフェース `wg0`（`10.8.0.1/24`、ゾーン `vpn`）と、`198.51.100.50` にあるピア 1 台

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set security zones security-zone site-b
set security zones security-zone vpn
set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 zone untrust
set interfaces st0 tunnel source 198.51.100.1 destination 198.51.100.2
set interfaces st0 unit 0 zone site-b
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15 lifetime-seconds 28800
set security ike policy ike_pol proposals ike_prop pre-shared-key replace-with-strong-psk
set security ike gateway site_b_gw ike-policy ike_pol local-interface host-eth2 local-address 198.51.100.1 remote-address 198.51.100.2 initiator
set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-gcm-256 authentication-algorithm none lifetime-seconds 3600
set security ipsec policy ipsec_pol proposals esp_prop
set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 203.0.113.0/24 initiate
set security policies from-zone trust to-zone site-b policy allow-to-site-b match source-address 192.0.2.0/24 destination-address 203.0.113.0/24 application arca-https
set security policies from-zone trust to-zone site-b policy allow-to-site-b then permit
set security policies from-zone site-b to-zone trust policy allow-from-site-b match source-address 203.0.113.0/24 destination-address 192.0.2.0/24 application arca-https
set security policies from-zone site-b to-zone trust policy allow-from-site-b then permit
set security wireguard interface wg0 listen-port 51820 private-key AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= source-address 198.51.100.1 address 10.8.0.1/24 zone vpn mtu 1420
set security wireguard peer wg0 laptop1 public-key AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= endpoint 198.51.100.50 port 51820 allowed-ip 10.8.0.2/32 keepalive 25
set security policies from-zone vpn to-zone trust policy allow-vpn-https match source-address 10.8.0.2/32 application arca-https
set security policies from-zone vpn to-zone trust policy allow-vpn-https then permit
```

注記:

- トンネルに出入りする通信にも、ほかの通信と同じくゾーンポリシーが適用され
  ます。トンネルを通せる通信は、`trust` と `site-b` の間のポリシーと、`vpn` から
  `trust` へのポリシーで決まります。
- IPsec と WireGuard は Experimental です。リリース試験では、どちらのトンネルにも
  通信を流していません。
- IPsec プロポーザルの `lifetime-seconds`（この例では 3600）は、ESP の子 SA の
  ライフタイムになります。リキーを始めるのは、トンネルを開始した側だけです。
  VPP の IKEv2 には IKE SA のライフタイムがないため、IKE プロポーザルでは既定値の
  28800 だけを `commit` できます。この例で両方の値を指定しているのは、1 行ずつ
  入力したプロポーザルに `lifetime-seconds` がないと `commit check` が失敗する
  ためです（`load set` では既定値が補われます）。
- `perfect-forward-secrecy` と、1 つのポリシーに複数のプロポーザルを指定する
  設定は `commit` で拒否されるため、この例では使っていません。
  [ipsec.ja.md](ipsec.ja.md) を参照してください。
- WireGuard は IPv4 だけに対応します。ピアごとに固定のエンドポイントアドレスと
  ポートが必要で、アドレスが変わるピアは接続できません。
- この例の鍵と事前共有鍵は仮の値です。

構文の全体は [ipsec.ja.md](ipsec.ja.md) と [wireguard.ja.md](wireguard.ja.md) を
参照してください。

## 6. BGP（FRR）による動的ルーティングと静的 ECMP

構成:

- `host-eth1`（`trust`、`192.0.2.1/25`）。`host-eth2`（`198.51.100.1/24`）と `host-eth3`（`203.0.113.1/24`）は `untrust`
- FRR による 2 台の上流ルーターとの eBGP セッション: `198.51.100.2`（AS `65002`）と `203.0.113.2`（AS `65003`）
- 内部サブネット `192.0.2.128/25` への静的 ECMP ルート（`192.0.2.2` と `192.0.2.3` 経由）

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set security zones security-zone untrust interfaces host-eth3
set interfaces host-eth1 unit 0 family inet address 192.0.2.1/25
set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 family inet address 198.51.100.1/24
set interfaces host-eth2 unit 0 zone untrust
set interfaces host-eth3 unit 0 family inet address 203.0.113.1/24
set interfaces host-eth3 unit 0 zone untrust
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security policies from-zone untrust to-zone local policy allow-bgp-a match source-address 198.51.100.2/32 protocol tcp destination-port 179
set security policies from-zone untrust to-zone local policy allow-bgp-a then permit
set security policies from-zone untrust to-zone local policy allow-bgp-b match source-address 203.0.113.2/32 protocol tcp destination-port 179
set security policies from-zone untrust to-zone local policy allow-bgp-b then permit
set routing frr enabled true
set routing-options autonomous-system 65001
set routing-options router-id 192.0.2.1
set routing-options static route 192.0.2.128/25 next-hop 192.0.2.2
set routing-options static route 192.0.2.128/25 next-hop 192.0.2.3
set protocols bgp group EBGP type external
set protocols bgp group EBGP neighbor 198.51.100.2 peer-as 65002
set protocols bgp group EBGP neighbor 203.0.113.2 peer-as 65003
set security policies from-zone trust to-zone untrust policy allow-outbound match application arca-https
set security policies from-zone trust to-zone untrust policy allow-outbound then permit
```

学習したルートと BGP セッションは `arcafwctl show route` と
`arcafwctl show bgp summary` で確認します。

注記:

- FRR は別パッケージで、インストールが必要です。FRR による BGP、静的ルート、
  ECMP は Experimental です。
- `allow-bgp-a` と `allow-bgp-b` は、上流ルーターから開始される BGP セッションを
  許可するポリシーです。ファイアウォールから開始するセッションにポリシーは
  要りません。
- HA ペアでは、学習したルートはノード間で同期されません。
- この例では、Multi-WAN フェイルオーバー（`routing-options wan-link`）と
  ポリシーベースルーティングの代わりに、2 つの BGP 上流で冗長化しています。
  この 2 つの機能は Experimental です。ポリシーベースルート 1 つを、リリース
  判定試験とは別のラボで実通信により実行しました。WAN のフェイルオーバーは
  実通信で実行していません。[routing.ja.md](routing.ja.md#検証結果) を参照
  してください。

ルートポリシーと広告するプレフィックスは [routing.ja.md](routing.ja.md) を参照
してください。
