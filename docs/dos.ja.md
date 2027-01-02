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
set security screen ids-option edge-screen tcp syn-flood attack-threshold 100
set security screen ids-option edge-screen tcp land
set security screen ids-option edge-screen icmp ip-sweep threshold 5000
set security screen ids-option edge-screen udp flood threshold 200
set security zones security-zone trust screen edge-screen
set security zones security-zone untrust screen edge-screen
```

- データプレーンが適用するオプションは `tcp land`、`tcp syn-flood attack-threshold
  <n>`、`udp flood threshold <n>`、`icmp ip-sweep threshold <n>` の 4 つです。
  正確な意味は Junos SRX と異なるため、[Screen が適用する内容](#screen-が適用する内容)
  を参照してください。
- パーサーは、`attack-threshold` のない、または `source-threshold`、
  `destination-threshold`、`timeout` を伴う `tcp syn-flood`、`tcp winnuke`、
  `tcp tcp-sync`、`icmp ping-of-death`、閾値のない `icmp ip-sweep` と `udp flood`、
  `icmp fragment`、`icmp large`、`ip source-route-option`、`ip tear-drop`、
  `ip unknown-protocol`、`ip spoofing` も受け付けます。これらは通信に何の効果も
  持たないため、いずれかを含むコミットは `security screen ids-option <name> <option> is
  not enforced by the data plane; delete it` で拒否されます。これらをすでに含む保存済みの
  設定は引き続き読み込めます。デーモンは起動時にそれぞれをログへ記録し、
  `show security screen` は `(not enforced)` と表示し、削除するまで次のコミットを
  拒否します。
- 同じプロファイルを複数ゾーンへ割り当てられ、各ゾーンにプロファイル設定が
  VPP プラグイン設定（`SCREEN <zone> <profile> <syn-flood> <ip-sweep>
  <udp-flood> <flags> <active>`）として渡されます。ゾーンから参照中のプロファイル
  削除は拒否されます。
- `show security screen` はプロファイル、割り当てゾーン、オプションを表示し、
  Prometheus は `arca_firewall_zone_drops_total{zone="<zone>",reason="screen"}` を
  公開します。
- `delete security screen ids-option <name> [option]` でプロファイルまたは
  オプションを削除し、`delete security zones security-zone <zone> screen` で
  割り当てを解除します。

### Screen が適用する内容

Screen は、割り当てられたゾーンから届き、確立済みセッションに属さないパケットに対して
検査されます。確立済みセッションのパケットが Screen で破棄されることはありません。

| オプション | データプレーンでの効果 |
| --- | --- |
| `tcp land` | 送信元と宛先のアドレスが等しく、送信元と宛先のポートも等しい TCP パケットを破棄します。 |
| `tcp syn-flood attack-threshold <n>` | SYN フラグ付き TCP パケットを毎秒 `<n>` 個に制限します。 |
| `udp flood threshold <n>` | UDP パケットを毎秒 `<n>` 個に制限します。 |
| `icmp ip-sweep threshold <n>` | ICMP に限らず、すべてのプロトコルのパケットを毎秒 `<n>` 個に制限します。 |

- 制限はゾーン内のすべての送信元と宛先をまとめて数えます。送信元別・宛先別の追跡、
  SYN プロキシや SYN クッキー、1 つの送信元が多数のアドレスを探索する動作の検知は
  ありません。
- TCP SYN または UDP のパケットは、それぞれの制限で数えられた後に `ip-sweep` の制限でも
  数えられます。そのため `ip-sweep threshold` はゾーンからの新規フロー全体のレートを
  制限することになり、想定される新規フローのレートより大きい値を設定する必要があります。
- 各制限は 1 秒ごとに補充されるトークンバケットで、バーストは閾値と同じです。バケットは
  セッションテーブルの 64 個の分割ごとに別々に保持され、パケットはアドレス、プロトコル、
  ポートのハッシュで分割へ割り当てられます。同じフローのパケットは 1 つのバケットを
  共有しますが、多数のフローに分散した通信はゾーン全体で閾値の最大 64 倍に達することが
  あります。
- 破棄されたパケットはゾーンごとに集計されます（`reason="screen"`）。

SRX との差異: Junos では `syn-flood attack-threshold` は宛先に対する SYN プロキシを
開始する閾値、`udp flood threshold` は 1 つの宛先へのパケット数、`ip-sweep threshold` は
1 つの送信元が 10 個のアドレスへ ICMP を送る時間間隔（マイクロ秒）です。本製品では
3 つとも、ゾーン単位の単純なパケットレート（パケット毎秒）です。

## 動作と制約

- すべてのチェックは VPP 転送データプレーンで送信元ゾーンごとに適用されます。
  Linux 管理プレーン（`to-zone local`）は従来の管理許可リストの動作を維持します。
- 既存セッションはこれらの閾値で失効・制限されず、新規フローパケット／セッションのみが
  レート制限と詐称チェックの対象です。
- レート制御は秒単位のトークンバケット（`arca_now` の秒）を使用します。
- ゾーン閾値は IPv4/IPv6 で同じゾーンカウンタを独立に適用します。
- 送信元詐称対策は `allowed-source` に設定した送信元プレフィックスを検査するもので、
  接続サブネットを自動学習しません。
- Screen が適用するのは、TCP land と、[Screen が適用する内容](#screen-が適用する内容)で
  述べた SYN flood、UDP flood、IP sweep のレート制限です。ping-of-death、WinNuke、
  TCP sync、ICMP fragment／large、IP source-route、tear-drop、unknown-protocol、
  spoofing、および SYN flood の送信元／宛先閾値とタイムアウトは適用されず、コミット
  できません。
