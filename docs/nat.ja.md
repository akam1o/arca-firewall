# NAT プール・Twice NAT・ヘアピン NAT（v0.20）

[English](nat.md) | 日本語

**v0.49.2（Experimental）:** Debian 12/13 の[実通信試験](vpp-binary-api.ja.md)で TCP・UDP の `198.51.100.40:41004` を `192.0.2.2:41005` へ DNAT し、変換後の宛先で許可ポリシーに一致することを確認した。別の SNAT ルールでは宛先ポート 41006 の通信で `192.0.1.2` を `192.0.1.9` に変換した。プール・Twice NAT・ヘアピン NAT はこの試験の対象外。

v0.20 では IPv4 NAT に、名前付き SNAT アドレスプール、送信元・宛先の同時変換
（Twice NAT）、内部クライアントが公開アドレス経由で内部サーバへ接続するヘアピン NAT
を追加しました。

## NAT プール

```
set security nat pool web-pool address 198.51.100.1
set security nat pool web-pool address 198.51.100.2
set security nat pool web-pool port-range 40000-40100
set security nat snat snat-pool from-zone trust to-zone untrust protocol tcp destination-port 443 translate source-pool web-pool
delete security nat pool web-pool address 198.51.100.2
delete security nat pool web-pool
```

- プールは最大 16 個の IPv4 アドレスと任意の既定ポート範囲を持ちます。
- SNAT ルールは `translate source <ip>` の代わりに `translate source-pool <name>`
  を使用します。ルール側の `port-range` はプールの既定範囲を上書きします。
- 新規セッションは、空き変換ポートがある最初のプールアドレスを選択します。全アドレス／
  ポートが枯渇すると新規フローを破棄して NAT 変換失敗カウンタを加算し、既存セッションは
  維持します。
- `show security nat` はプール変換を `pool:<name>` と表示し、NAT 変換失敗件数を
  `show security nat`／Prometheus で確認できます。

## 送信元ポートの変換

送信元 NAT（`snat`、`twice`、`hairpin`、および `source` ルールセットのルール）は 1 つの
変換後アドレスを多数のフローで共有するため、送信元ポートを常に変換します。ポートは、
次のうち最初に設定されている範囲から選ばれます:

1. ルールの `port-range`
2. プールを使うルールでは、プールの `port-range`
3. いずれもなければ 1024-65535

そのため、`port-range` を設定していない場合も含め、元の送信元ポートは維持されません。
`show security nat` は有効な範囲を表示します（例: `source 198.51.100.1:1024-65535`）。
スタティック NAT はアドレスを 1 対 1 で対応付け、ポートは変換しません。

## Twice NAT

```
set security nat twice twice-web from-zone trust to-zone untrust protocol tcp destination-port 8080 destination-address 203.0.113.10 translate source 192.0.2.1 translate destination 10.0.0.20 translate-port 80
```

- `twice` ルールは変換前の送信元・宛先に一致し、宛先をポリシー評価前（DNAT と同様）、
  送信元をポリシー許可後（SNAT と同様）に変換します。
- ポリシー判定は変換前の送信元と変換後の宛先／ポートを見ます。
- 応答パケットは同じセッションエントリで逆変換され、双方向の変換を提供します。
- 宛先ポートは `translate-port`（未指定なら変更なし）を使用します。変換後の送信元
  ポートはルールの `port-range` から、未設定の場合は 1024-65535 から選ばれます。

## ヘアピン NAT

```
set security nat hairpin hairpin-web from-zone trust to-zone trust protocol tcp destination-port 443 destination-address 198.51.100.10 translate source 192.0.2.1 translate destination 10.0.0.30 translate-port 443
set security policies from-zone trust to-zone trust policy allow-hairpin match protocol tcp destination-port 443 destination-address 10.0.0.30
set security policies from-zone trust to-zone trust policy allow-hairpin then permit
```

- `hairpin` は `twice` と同じ双方向変換動作を使用し、送信元・宛先ゾーンが同じ
  （例: trust→trust）で内部クライアントがファイアウォールの公開アドレスへ接続する
  場合に使用します。
- パケットはポリシー評価前に宛先変換され、ポリシー許可後に送信元変換されるため、
  内部サーバの応答はファイアウォールを経由して逆変換されクライアントへ戻ります。
- 変換後の内部アドレスへの経路・近隣解決はファイアウォール側で設定する必要があります
  （例: 内部インターフェース経由のルートと、VPP の隣接／ネイバーエントリ）。

## パケット診断と表示

- `show security packet-trace` / `show security flow trace` はポリシー判定とともに
  `snat-pool`、`twice`、`hairpin` の変換を予測します。
- `show configuration | display set` でプールと全 NAT 種別を往復できます。

## NAT ルールセット（v0.27.1）

NAT ルールは `security nat source`、`destination`、`static` 配下の順序付き
ルールセットとしても設定できます:

```
set security nat source pool web-pool address 198.51.100.1
set security nat source rule-set rs1 from zone trust
set security nat source rule-set rs1 to zone untrust
set security nat source rule-set rs1 rule broad match source-address 192.0.2.0/24 protocol tcp destination-port 443
set security nat source rule-set rs1 rule broad then source-nat pool web-pool
set security nat source rule-set rs1 rule narrow match source-address 192.0.2.10/32 protocol tcp destination-port 443
set security nat source rule-set rs1 rule narrow then source-nat address 198.51.100.9

set security nat destination pool in-pool address 192.0.2.20
set security nat destination rule-set ds1 from zone untrust
set security nat destination rule-set ds1 to zone trust
set security nat destination rule-set ds1 rule first match destination-address 198.51.100.10 destination-port 443
set security nat destination rule-set ds1 rule first then destination-nat pool in-pool

set security nat static rule-set ss1 from zone untrust
set security nat static rule-set ss1 to zone trust
set security nat static rule-set ss1 rule first match destination-address 203.0.113.10
set security nat static rule-set ss1 rule first then static-nat prefix 192.0.2.40
```

- `source` ルールセットのルールは `then source-nat pool <pool>` または
  `then source-nat address <ip>`（任意で `port-range <start>-<end>`。
  [送信元ポートの変換](#送信元ポートの変換)を参照）を使います。
- `destination` ルールセットのルールは `then destination-nat pool <pool>` または
  `then destination-nat address <ip>`（任意で `port <port>`）を使います。宛先プールは
  既存の `security nat pool` モデルを再利用し、単一アドレスの VPP DNAT 変換には
  プールの先頭アドレスを使用します。
- `static` ルールセットのルールは `destination-address <external-ip>` に一致し、
  `then static-nat prefix <internal-ip>` を使います。ルールセットの `from zone` が
  外部ゾーン、`to zone` が内部ゾーンです。`to zone` を省略し、他のゾーンが 1 つだけの
  場合は自動的に補完されます。
- ルールはルールセットの順序、ルールセット内のルール順で評価されます。順序は
  `show configuration | display set`、`show security packet-trace`、
  `show security nat`、VPP プラグイン設定で保持され、最初に一致したルールが適用
  されます。
- `set security nat source pool ...` と `set security nat destination pool ...` は
  `set security nat pool ...` のエイリアスとして受け付けます。
- `delete security nat <source|destination|static> rule-set <rs> [rule <name> [match ...|then] | from|to zone <zone>]`
  でルールセット、ルール、指定フィールドを削除できます。

## 制約

- NAT プールは IPv4 専用です。宛先 NAT プールの DNAT 変換にはプールの先頭アドレスを使用します。
- Twice／hairpin ルールの送信元変換は単一アドレスのみ（プール不可）です。
- ヘアピン NAT の変換後内部アドレスへのルーティングと ARP／近隣設定は環境側の責務で、
  プラグインは変換のみを行いルーティングは行いません。
- 既存セッションは有効期限まで割り当て済みのプールアドレス／ポートを維持します。
  NAT ルールを削除した場合は設定再読み込みで関連セッションが失効します。
