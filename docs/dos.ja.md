# DoS 対策・レート制限・送信元詐称対策（v0.16）

[English](dos.md) | 日本語

v0.16 では VPP `arca_fw` プラグインに、ゾーンごとの DoS 閾値、新規セッション／
パケットのレート制限、送信元アドレス詐称対策を追加しました。

## 設定

ゾーンごとの設定は `security zones security-zone <zone> protection` 配下で行います:

```
set security zones security-zone trust protection max-sessions 1000
set security zones security-zone trust protection session-rate 100
set security zones security-zone trust protection session-burst 200
set security zones security-zone trust protection packet-rate 10000
set security zones security-zone trust protection packet-burst 20000
set security zones security-zone trust protection anti-spoof
set security zones security-zone trust protection allowed-source 192.0.2.0/24
```

- `max-sessions <n>`: このゾーンから開始される同時セッション数の上限。上限超過の
  新規セッションは破棄され、既存セッションは継続します。
- `session-rate <n>` / `session-burst <n>`: このゾーンからの新規セッション毎秒の
  トークンバケット。バースト省略時はレートと同じ値です。既存セッションは対象外です。
- `packet-rate <n>` / `packet-burst <n>`: このゾーンに到着する新規フローパケット
  （既存セッションに一致しないパケット）のトークンバケット。確立済みセッションは
  対象外です。バースト省略時はレートと同じ値です。
- `anti-spoof` はゾーンの送信元詐称対策を有効にします。送信元アドレスが
  `allowed-source` に含まれないパケットはセッション検索前に破棄されます。
  `allowed-source` は IP/CIDR またはグローバル／従来のアドレス帳名を受け付け、
  `anti-spoof` 有効時は 1 件以上の指定が必要です。
- `delete security zones security-zone <zone> protection [field]` でフィールドまたは
  保護設定全体を削除します。

`show configuration | display set` で全フィールドを往復できます。

## カウンタと表示

プラグインはゾーンごとのカウンタを返します:

```
show security zones protection
show security zones
```

表には設定閾値、許可送信元、カウンタを表示します:

- `SESSION-DROPS`: `max-sessions` による新規セッション破棄数
- `RATE-DROPS`: `session-rate`／`session-burst` による新規セッション破棄数
- `PACKET-DROPS`: `packet-rate`／`packet-burst` による新規フローパケット破棄数
- `SPOOF-DROPS`: `anti-spoof` によるパケット破棄数

Prometheus メトリクスも同じカウンタを公開します:

```
arca_firewall_zone_drops_total{zone="trust",reason="session_limit"}
arca_firewall_zone_drops_total{zone="trust",reason="rate_limit"}
arca_firewall_zone_drops_total{zone="trust",reason="packet_rate"}
arca_firewall_zone_drops_total{zone="trust",reason="spoof"}
```

## Security Screen（v0.27.1）

再利用可能な Screen プロファイルを `security screen ids-option` で定義し、
複数のゾーンへ割り当てます:

```
set security screen ids-option edge-screen tcp syn-flood attack-threshold 100 timeout 60
set security screen ids-option edge-screen tcp land
set security screen ids-option edge-screen icmp ping-of-death
set security screen ids-option edge-screen icmp ip-sweep threshold 50
set security screen ids-option edge-screen udp flood threshold 200
set security screen ids-option edge-screen ip source-route-option
set security zones security-zone trust screen edge-screen
set security zones security-zone untrust screen edge-screen
```

- 対応オプションは `tcp syn-flood`（任意の `attack-threshold`、
  `source-threshold`、`destination-threshold`、`timeout`）、`tcp land`、
  `tcp winnuke`、`tcp tcp-sync`、`icmp ping-of-death`、`icmp ip-sweep
  [threshold <n>]`、`icmp fragment`、`icmp large`、`udp flood [threshold <n>]`、
  `ip source-route-option`、`ip tear-drop`、`ip unknown-protocol`、
  `ip spoofing` です。
- 同じプロファイルを複数ゾーンへ割り当てられ、各ゾーンにプロファイル設定が
  VPP プラグイン設定（`SCREEN <zone> <profile> <syn-flood> <ip-sweep>
  <udp-flood> <flags> <active>`）として渡されます。ゾーンから参照中のプロファイル
  削除は拒否されます。
- VPP プラグインは TCP land、SYN flood、UDP flood、IP sweep の閾値をゾーン別
  カウンタで適用します。`show security screen` はプロファイル、割り当てゾーン、
  オプションを表示し、Prometheus は
  `arca_firewall_zone_drops_total{zone="<zone>",reason="screen"}` を公開します。
- `delete security screen ids-option <name> [option]` でプロファイルまたは
  オプションを削除し、`delete security zones security-zone <zone> screen` で
  割り当てを解除します。

## 動作と制約

- すべてのチェックは VPP 転送データプレーンで送信元ゾーンごとに適用されます。
  Linux 管理プレーン（`to-zone local`）は従来の管理許可リストの動作を維持します。
- 既存セッションはこれらの閾値で失効・制限されず、新規フローパケット／セッションのみが
  レート制限と詐称チェックの対象です。
- レート制御は秒単位のトークンバケット（`arca_now` の秒）を使用します。
- ゾーン閾値は IPv4/IPv6 で同じゾーンカウンタを独立に適用します。
- 送信元詐称対策は `allowed-source` に設定した送信元プレフィックスを検査するもので、
  接続サブネットを自動学習しません。
- Screen プロファイルは上記オプションを保持・表示しますが、v0.27.1 の VPP プラグインで
  適用するのは TCP land、SYN flood、UDP flood、IP sweep の閾値です。ping-of-death、
  WinNuke、TCP sync、ICMP fragment／large、IP source-route、tear-drop、
  unknown-protocol、spoofing は設定互換のため受け付け、今後のパケット単位適用に備えます。
