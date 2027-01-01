# 構成例（v0.49.1）

[English](deployment-examples.md) | 日本語

代表的なネットワーク構成に対する `arcafwctl` の設定例をまとめる。各 `set ...` ブロックは空の候補設定へ `load set terminal` で読み込み、`commit check detail` で検証したうえで `commit confirmed` により安全に適用できる。

すべての例では文書用アドレス範囲（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`、`2001:db8::/32`）を使用している。実環境ではインターフェース名、アドレス、鍵を置き換えて使う。

## 1. 単体ルーティング境界ファイアウォール（IPv4／IPv6＋SNAT＋管理制限）

構成:

- `eth0`（Linux 管理 NIC、ゾーン `mgmt`）
- `host-eth1`（VPP LAN インターフェース、ゾーン `trust`、`192.0.2.1/24` および `2001:db8:1::1/64`）
- `host-eth2`（VPP WAN インターフェース、ゾーン `untrust`、`198.51.100.1/24` および `2001:db8:2::1/64`）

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
set management allowed-source 192.0.2.0/24
set security zones security-zone mgmt host-inbound-traffic system-services ssh
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security address-book global address lan-v4 192.0.2.0/24
set security policies from-zone trust to-zone untrust policy allow-https match source-address lan-v4 application arca-https
set security policies from-zone trust to-zone untrust policy allow-https then permit
set security policies from-zone trust to-zone untrust policy allow-https then log session-init
set security policies from-zone trust to-zone untrust policy allow-dns match source-address lan-v4 application arca-dns
set security policies from-zone trust to-zone untrust policy allow-dns then permit
set security nat source rule-set wan-snat from zone trust
set security nat source rule-set wan-snat to zone untrust
set security nat source rule-set wan-snat rule lan-outbound match source-address 192.0.2.0/24
set security nat source rule-set wan-snat rule lan-outbound then source-nat address 198.51.100.1
```

検証と安全な適用手順:

```sh
arcafwctl configure
# load set terminal で上記コマンドを貼り付ける
# show | compare
# commit check detail
# commit confirmed 5
# SSH 接続と外部 HTTPS 通信を確認したうえで確定する
# commit
# exit
arcafwctl request system configuration rescue save
```

## 2. DMZ 公開構成（DNAT・静的 1:1 NAT・セキュリティスクリーン）

構成:

- `host-eth1`（`trust`）、`host-eth2`（`untrust`）、`host-eth3`（`dmz`）、`eth0`（`mgmt`）
- 公開 HTTPS（`198.51.100.10:443`）を DNAT で DMZ サーバー `192.0.2.20` へ変換する
- 公開 IP `203.0.113.10` を静的 1:1 NAT で DMZ ホスト `192.0.2.40` へ対応付ける
- `security screen ids-option` プロファイルを `untrust` ゾーンへ適用する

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
set security screen ids-option edge icmp ping-of-death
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
set security policies from-zone trust to-zone dmz policy allow-admin-dmz match protocol tcp destination-port 443
set security policies from-zone trust to-zone dmz policy allow-admin-dmz then permit
```

宛先 NAT はポリシー評価より前に実行されるため、`untrust` → `dmz` のポリシーでは変換後の内部アドレス `192.0.2.20/32` を指定する。

## 3. 透過型 L2 ブリッジファイアウォール

構成:

- `host-eth1`（`trust`）と `host-eth2`（`untrust`）を VPP ブリッジドメイン `100` に収容する
- 端末の IP アドレスやデフォルトゲートウェイを変更せず、ARP と IPv6 ND／ICMPv6 エラーを通過させながら IPv4／IPv6 通信をステートフル検査する
- 透過ブリッジ通信には NAT を適用せず、ブリッジメンバーには L3 アドレスを設定しない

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

複数 VLAN を分離して透過ブリッジする場合は、VLAN ごとに dot1q サブインターフェース（`host-eth1.100`／`host-eth2.100`）と別々のブリッジドメインを作成する。詳細は [network.ja.md](network.ja.md) を参照。

## 4. アクティブ／スタンバイ HA と冗長 Witness

ファイアウォール設定（アクティブからスタンバイへ同期する。`mgmt` の `tcp/9443` 許可が必要）:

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

ノード 1 の `/etc/arca-firewall/ha.env`（ノード 2 では `NODE_ID`、`SYNC_LISTEN`、`PEER_SYNC_ADDR` を入れ替える）:

```sh
ARCA_HA_ENABLED=true
ARCA_HA_NODE_ID=fw1
ARCA_HA_WITNESS_URLS=http://192.0.2.51:9445,http://192.0.2.52:9445,http://192.0.2.53:9445
ARCA_HA_SYNC_LISTEN=192.0.2.11:9443
ARCA_HA_PEER_SYNC_ADDR=192.0.2.12:9443
ARCA_HA_SYNC_TOKEN=replace-with-shared-secret
ARCA_HA_VIRTUAL_MAC=02:00:5e:00:01:01
```

運用上の注意点:

- 2/3 クォーラムを維持するため、3 台の `arcafw-witness` は独立した障害ドメインに配置する。
- パッケージ更新時はメンテナンスモードでアクティブノードをドレインしてリースを解放してから 1 台ずつ更新する。手順は [ha.ja.md](ha.ja.md) を参照。

## 5. 拠点間 IPsec VPN と WireGuard リモートアクセス

構成:

- `st0.0` にバインドした拠点間 IKEv2／IPsec トンネル（保護対象通信はトンネル経路に留め、WAN への平文フォールバックを防ぐ）
- リモートアクセス用の WireGuard インターフェース `wg0`（`vpn` ゾーン。Debian 12/13 の L4 再検証完了まで `Experimental`）

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set security zones security-zone vpn
set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 zone untrust
set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2
set interfaces st0 unit 0 zone untrust
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15 lifetime-seconds 28800
set security ike policy ike_pol proposals ike_prop pre-shared-key replace-with-strong-psk
set security ike gateway site_b_gw ike-policy ike_pol local-interface host-eth2 local-address 192.0.2.1 remote-address 198.51.100.2 initiator
set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-gcm-256 authentication-algorithm none lifetime-seconds 3600
set security ipsec policy ipsec_pol proposals esp_prop perfect-forward-secrecy keys group15
set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 203.0.113.0/24 initiate
set security wireguard interface wg0 listen-port 51820 private-key AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= source-address 198.51.100.1 address 10.8.0.1/24 zone vpn mtu 1420
set security wireguard peer wg0 laptop1 public-key AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= endpoint 203.0.113.50 port 51820 allowed-ip 10.8.0.2/32 keepalive 25
set security policies from-zone vpn to-zone trust policy allow-vpn-https match application arca-https
set security policies from-zone vpn to-zone trust policy allow-vpn-https then permit
```

証明書認証、NAT-T、クライアント失効の詳細は [ipsec.ja.md](ipsec.ja.md) および [wireguard.ja.md](wireguard.ja.md) を参照。

## 6. 動的ルーティング（BGP／FRR）とマルチ WAN 冗長化

構成:

- FRR による上流ルーター（`198.51.100.2`、AS `65002`）との BGP ピアリング
- 内部サブネット（`203.0.113.128/25`）向けの静的 ECMP ルート
- ヘルスプローブ付き 2 回線 WAN（`wan1`、`wan2`）とポリシーベースルーティング

```
set security zones security-zone mgmt
set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone mgmt interfaces eth0
set security zones security-zone trust interfaces host-eth1
set security zones security-zone untrust interfaces host-eth2
set security zones security-zone untrust interfaces host-eth3
set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24
set interfaces host-eth1 unit 0 zone trust
set interfaces host-eth2 unit 0 family inet address 198.51.100.1/24
set interfaces host-eth2 unit 0 zone untrust
set interfaces host-eth3 unit 0 family inet address 203.0.113.1/24
set interfaces host-eth3 unit 0 zone untrust
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
set routing frr enabled true
set routing-options autonomous-system 65001
set routing-options router-id 192.0.2.1
set routing-options static route 203.0.113.128/25 next-hop 192.0.2.2
set routing-options static route 203.0.113.128/25 next-hop 192.0.2.3
set protocols bgp group EBGP type external
set protocols bgp group EBGP neighbor 198.51.100.2 peer-as 65002
set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.2 probe 198.51.100.254 interval 2 failure-threshold 3 success-threshold 2 priority 10 table 1001
set routing-options wan-link wan2 interface host-eth3 gateway 203.0.113.2 probe 203.0.113.254 interval 2 failure-threshold 3 success-threshold 2 priority 20 table 1002
set routing-options policy-based-route web-primary from-zone trust source-address 192.0.2.0/24 protocol tcp destination-port 443 then wan-link wan1
set security policies from-zone trust to-zone untrust policy allow-outbound match application arca-https
set security policies from-zone trust to-zone untrust policy allow-outbound then permit
```

学習経路と BGP セッションは `arcafwctl show route` および `arcafwctl show bgp summary` で確認できる。詳細は [routing.ja.md](routing.ja.md) を参照。
