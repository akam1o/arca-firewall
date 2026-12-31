# データプレーンの採用判断: VPP

[English](feasibility.md) | 日本語

arca-firewall は arca-router や arca-lb など他の Arca プロジェクトと同様に、
エンタープライズ利用と高い転送性能を目指します。そのため転送データプレーンには
FD.io VPP 26.10 を採用しています。

## 設計上の条件

- 2 インターフェース（ゾーンペア）をまたぐ IPv4/IPv6 デュアルスタックの
  TCP/UDP/ICMP/ICMPv6 Echo ステートフル検査と先頭一致ポリシー。
- IPv6 の近隣探索（ND）と経路 MTU 探索（ICMPv6 Packet Too Big）。
- 装置自身への管理通信の別ポリシー。
- ルールごとの一致件数。
- 変換前後の両端、プロトコル、適用ルール、有効期限、判定理由を含むセッション表示。
- 許可ルール削除時の既存セッション失効と、無関係なセッションの維持。
- セッションテーブル上限と、追跡できない新規通信の拒否・拒否件数記録。
- IPv4 の SNAT、DNAT、静的 NAT、セッションでの変換前後表示、SNAT ポート枯渇時の
  変換失敗記録と既存通信の維持。

## 専用 VPP プラグインを採用した理由

VPP 標準の ACL プラグインはステートレス ACL とインターフェース単位の
`permit+reflect` を提供します。しかしステートフル反射はインターフェース／
ルックアップコンテキスト単位であり、ゾーンペアをまたぐステートフルポリシー、
ルール削除時のセッション失効、適用ルール・有効期限を含むセッション表示、
NAT 変換情報との統合をそのまま表現できません。

そこで `arca_fw_plugin` を VPP プラグインとして実装し、v0.1〜v0.3 の要件を
VPP グラフ内で直接処理します。

- `arca-fw-prerouting` は `ip4-unicast` フィーチャアーク（ルート検索前）で
  セッション検索、DNAT／静的 NAT の内向き変換を処理します。
- IPv6 は `ip6-unicast` の `arca-fw-prerouting-v6` と `ip6-output` の
  `arca-fw-postrouting-v6` で、同じ 40 バイト 5 タプルのセッションテーブルと
  ポリシーエンジンを使用します。ICMPv6 エラーメッセージ（タイプ 1〜4）は
  PMTUD と近隣探索のため許可します。
- `arca-fw-postrouting` は `ip4-output` フィーチャアーク（ルート検索後、入力・
  出力インターフェースが確定）で先頭一致ゾーンペアポリシー、セッション作成、
  SNAT／静的 NAT の外向き変換、カウンタと変換失敗の記録を行います。
- セッションは送信・応答の 5 タプルをキーに VPP の bihash で保持し、変換前後の
  両端、プロトコル、適用ルール、有効期限を保持します。
- カウンタ、NAT 試行・失敗件数、セッションは CLI（`arca-fw show rules`、
  `arca-fw show sessions`）で取得し、Go デーモンが解釈します。設定は
  `arca-fw load <file>` で原子的に読み込みます。

## 管理プレーン

管理 NIC は VPP に渡さず Linux に残します。`to-zone local` ポリシー（管理 SSH など）は
専用の Linux nftables テーブル（`arca_fw_local`）と conntrack mark で適用します。
転送・NAT 通信は Linux を経由しません。

## IPsec

v0.8 では VPP の IKEv2／IPsec プラグインを使用した IPv4 サイト間 VPN を実装します。
デーモンはプロファイルごとに IPIP トンネルを作成して `arca_fw` プラグインのゾーンへ
割り当て、PSK と固定の AES-CBC-256／HMAC-SHA2-256-128 変換方式で IKEv2 を設定し、
リモート側トラフィックセレクタをトンネル経由でルーティングします。VPP の暗号
ハンドラには `vpp-crypto-engines` が必要です。設定と制約は `docs/ipsec.ja.md` を
参照してください。

## NETCONF

v0.9 では CLI と同じ候補／確定済みワークフローと検証・コミットエンジンを使い、
NETCONF over SSH で設定操作を提供します。XML スキーマは独自
（`urn:arca-firewall:config:1.0`）です。詳細は `docs/netconf.ja.md` を参照してください。

## 管理制御と ESP 制御

v0.11 では nftables と NETCONF サーバで適用する管理送信元許可リスト、ローカル
IPsec 端点バイパス付きの通過 ESP ゾーンポリシー、CLI／NETCONF 共有候補ロックを
追加しました。詳細は `docs/management.ja.md` を参照してください。

## Suricata と脅威情報フィード

v0.10 ではデーモンが Suricata EVE JSON アラートを追尾し、アラート送信元アドレスを
VPP プラグインのブロックリストへ反映して一時的な自動ブロックを行えます。v0.22 では
アラート観測後に検知 5-tuple を遮断するリアクティブ IPS モード（検査障害時の
フェイルオープン／フェイルクローズ付き）と IP／CIDR 脅威情報フィードを追加しました。
v0.37 では同期型インライン IPS（`mode inline`）とポリシー別の `then inspect` 判定を
追加しました。Suricata 本体は同梱せず、`mode ips` は引き続き EVE ログ駆動です。
詳細は `docs/suricata.ja.md` と `docs/threat-feeds.ja.md` を参照してください。

## 動的ルーティング

v0.25 では FRR を連携し、BGP／OSPF／BFD 設定の生成とリロード、`vtysh` による学習
ルートの読み取り、ゾーン対応付け付きの VPP FIB 同期を行います。詳細は
`docs/routing.ja.md` を参照してください。

## 制約

- IPv6 の NAT/NAPT は未対応です（NAT ルールは IPv4 のみ）。
- `arca_fw_plugin` は VPP ワーカースレッドに対応し（v0.12）、v0.29 では 64 シャードの
  セッション／NAT／カウンタテーブルを使用します。シャード別のロックレスカウンタ／
  インデックスは今後の課題です。`docs/performance.ja.md` を参照してください。
- VPP のデータインターフェース作成と IP アドレス設定はパッケージのセットアップ
  サービス／HA マネージャが行います（`/etc/arca-firewall/vpp-ifaces.conf`）。
  VPP 再起動時は systemd の順序でセットアップサービスとデーモンが再適用します。
- ポリシー変更はプラグイン設定全体を再読み込みします。変更のない許可ルールの
  セッションは維持し、削除ルールのセッションは削除します。
- 管理プレーンのフィルタリングは Linux の nftables と conntrack を使用します。
- IPv6 NAT/NAPT は未対応です。NAT64／NPTv6／CGNAT は v0.36 で追加しました
  （`docs/nat64.ja.md` 参照）。IPv6 サイト間 IKEv2 IPsec は v0.21 で対応し、
  Witness リースとセッション同期を備えたアクティブ／スタンバイ HA は v0.7、
  動的ルーティング連携は v0.25 で実装しました（`docs/ha.ja.md`、
  `docs/ipsec.ja.md`、`docs/routing.ja.md` 参照）。
