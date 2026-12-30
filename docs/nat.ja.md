# NAT プール・Twice NAT・ヘアピン NAT（v0.20）

[English](nat.md) | 日本語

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
- 新規セッションは、空き変換ポートがある（ポート範囲未指定時は同じ送信元ポートが
  空いている）最初のプールアドレスを選択します。全アドレス／ポートが枯渇すると新規
  フローを破棄して NAT 変換失敗カウンタを加算し、既存セッションは維持します。
- `show security nat` はプール変換を `pool:<name>` と表示し、NAT 変換失敗件数を
  `show security nat`／Prometheus で確認できます。

## Twice NAT

```
set security nat twice twice-web from-zone trust to-zone untrust protocol tcp destination-port 8080 destination-address 203.0.113.10 translate source 192.0.2.1 translate destination 10.0.0.20 translate-port 80
```

- `twice` ルールは変換前の送信元・宛先に一致し、宛先をポリシー評価前（DNAT と同様）、
  送信元をポリシー許可後（SNAT と同様）に変換します。
- ポリシー判定は変換前の送信元と変換後の宛先／ポートを見ます。
- 応答パケットは同じセッションエントリで逆変換され、双方向の変換を提供します。
- 宛先ポートは `translate-port`（未指定なら変更なし）、送信元ポートは任意の
  `port-range` で選択します。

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

## 制約

- NAT プールは IPv4 のみで、DNAT 宛先プールは未実装です。
- Twice／hairpin ルールの送信元変換は単一アドレスのみ（プール不可）です。
- ヘアピン NAT の変換後内部アドレスへのルーティングと ARP／近隣設定は環境側の責務で、
  プラグインは変換のみを行いルーティングは行いません。
- 既存セッションは有効期限まで割り当て済みのプールアドレス／ポートを維持します。
  NAT ルールを削除した場合は設定再読み込みで関連セッションが失効します。
