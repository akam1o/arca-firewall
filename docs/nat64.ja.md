# NAT64・DNS64・NPTv6・CGNAT（v0.36）

[English](nat64.md) | 日本語

v0.36 では、DNS64 プレフィックス設定を伴うステートフル NAT64、NPTv6
プレフィックス変換、および枯渇時の動作を備えた決定的な CGNAT ポートブロック
割り当てを追加しました。

## ステートフル NAT64 と DNS64

```
set security zones security-zone inside
set security zones security-zone outside
set interfaces host-eth1 unit 0 zone inside
set interfaces host-eth2 unit 0 zone outside

set security nat64 prefix 64:ff9b::/96
set security nat64 pool 203.0.113.10-203.0.113.12
set security nat64 inside-interface host-eth1
set security nat64 outside-interface host-eth2
set security nat64 static-bib web ipv6 2001:db8:64::10 ipv6-port 80 \
    ipv4 192.0.2.10 ipv4-port 8080 protocol tcp
set security nat64 dns64
```

- `prefix` は NAT64 の IPv6 プレフィックスです（既定 `64:ff9b::/96`、対応長は
  32、40、48、56、64、96）。`dns64` は DNS64 合成に同じプレフィックスを使う
  ことを記録します。リゾルバ自体は外部です。DNS64 リゾルバがこのプレフィックスで
  AAAA を合成するよう設定してください（例: `/96` なら `192.0.2.10` →
  `64:ff9b::c000:20a`）。デーモンはプレフィックスを検証し、RFC 6052 の合成／
  抽出ヘルパー（`NAT64SynthesizeIPv6`、`NAT64ExtractIPv4`）を提供します。
- `pool` は IPv4 アドレスまたは両端を含む `start-end` 範囲を追加します（複数指定
  可）。`inside-interface`（IPv6）と `outside-interface`（IPv4）は異なる
  ゾーン割り当て済みインターフェースである必要があります。`static-bib` は
  IPv4 起点通信向けの静的 BIB エントリ（`tcp`、`udp`、`icmp`）を作成します。
  `ipv6-port`／`ipv4-port` は内側／外側ポートです。
- コミット時、デーモンは VPP の NAT64 プラグインへ `nat64 add prefix`、
  `nat64 add pool address`、`nat64 add static bib`、`set interface nat64 in
  <inside> out <outside>` を適用し、削除・変更されたエントリを先に削除します。
  VPP の `nat64` プラグインを VPP 起動設定で有効にする必要があります。ゾーン
  ポリシーは内側／外側インターフェースの通信に引き続き適用されます。IPv6
  クライアントが NAT64 プレフィックスを使い、IPv4 通信が外側インターフェースへ
  到達するよう経路を設定してください。
- `show security nat64` はプレフィックス、DNS64 状態、インターフェース、プール、
  静的 BIB を表示します。Prometheus は `arca_firewall_nat64_enabled` を出力します。

## NPTv6

```
set security zones security-zone site
set interfaces host-eth3 unit 0 zone site
set security nptv6 binding site interface host-eth3 \
    internal fd00:1::/48 external 2001:db8:1::/48
```

- `binding <name> interface <iface> internal <prefix> external <prefix>` は
  インターフェースごとに 1 件の NPTv6 バインドを設定します。両プレフィックスは
  IPv6 で長さ 1..64、かつ異なる必要があります。インターフェースは既にゾーンへ
  割り当て済みである必要があります。
- コミット時、デーモンは `set npt66 binding interface <iface> internal <prefix>
  external <prefix>` を VPP へ適用し、削除されたバインドを削除します。VPP の
  `npt66` プラグインは既定で無効なので、VPP 起動設定で有効にしてください。
  実際のステートレス変換は VPP が行います。
- `show security nptv6` はバインド一覧を表示します。Prometheus は
  `arca_firewall_nptv6_bindings` を出力します。

## CGNAT

```
set security cgnat rule cgn1 inside-prefix 10.0.0.0/30 \
    outside-pool 203.0.113.10-203.0.113.11 block-size 64 \
    from-zone inside to-zone outside
```

- `rule <name> inside-prefix <ipv4-cidr> outside-pool <start>[-<end>]
  block-size <n> [from-zone <zone>] [to-zone <zone>]` は内側 IPv4 ホストを
  決定的な外側 IPv4／ポートブロックへ対応付けます。`block-size` は 1..64512、
  使用可能ポートは 1024..65535（64512 ポート）なので、外側アドレスあたり
  `floor(64512 / block-size)` ブロックです。
- 内側ホストは `inside-prefix` の先頭から添字付けされます。割り当ては外側
  アドレスをラウンドロビンします。ホスト添字 `i` は外側アドレス
  `outside_start + (i mod outside_count)`、ポートブロック
  `i div outside_count`（ポート 1024 起点）を使います。block-size 64、外側
  アドレス 2 個の場合、`10.0.0.0` は `203.0.113.10:1024-1087`、`10.0.0.1` は
  `203.0.113.11:1024-1087`、`10.0.0.2` は `203.0.113.10:1088-1151` となり
  ます。
- 総ブロック容量（`outside_count * blocks_per_ip`）が内側ホスト数より小さい
  場合、容量を超えるホストは枯渇となります。新規フローを破棄し、プラグインの
  NAT 失敗カウンタ（`nat_failures`）を加算します。既存セッションは維持され
  ます。ホストのブロック内でのフロー別ポート割り当ては既存の NAT ポート所有
  テーブルを使い、ブロック内ポートが全て使用中の場合も失敗カウンタを加算します。
- デーモンは `CGNAT <name> <from> <to> <inside-start> <inside-end>
  <outside-start> <outside-end> <block-size>` を VPP プラグインへ描画し、
  プラグインは送信ポリシー処理で SNAT ルールより先に CGNAT を適用します。
  プラグインは最大 128 件の CGNAT ルールを保持します。
- `show security cgnat` はルール、ブロックサイズ、IP あたりブロック数、総容量
  を表示します。Prometheus は `arca_firewall_cgnat_rules` を出力します。

## 表示・NETCONF・JSON

- `show configuration | display set` は NAT64／NPTv6／CGNAT の全階層を往復
  できます。JSON と NETCONF XML は `nat64`、`nptv6_bindings`、`cgnat_rules` を
  含みます。
- `delete security nat64 [prefix|pool ...|inside-interface|outside-interface|
  static-bib <name>|dns64]`、`delete security nptv6 binding <name>`、
  `delete security cgnat rule <name>` で個別に削除できます。`delete security
  nat64` はセクション全体を削除します。

## 制約

- DNS64 合成は外部リゾルバが行い、デーモンは DNS を提供しません。NAT64 の
  ステートフル変換は VPP の `nat64` プラグイン、NPTv6 は VPP の `npt66`
  プラグインに依存します（両方を VPP 起動設定で有効にしてください。`npt66` は
  既定で無効です）。
- CGNAT は内側ホストごとの決定的な静的ポートブロック割り当てであり、内側
  ホストのアイドル後にブロックを動的に再割り当てしません。HA のセッション同期は
  個別の CGNAT ブロックリースを運ばず、両ノードで決定的に再計算されます。
- NAT64／NPTv6 以外の IPv6 NAT/NAPT は引き続き未対応で、従来の NAT ルールは
  IPv4 のみです。
