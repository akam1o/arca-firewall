# 対応環境と互換性方針

[English](compatibility.md) | 日本語

## 対応環境（v0.26）

| コンポーネント | 対応 |
| --- | --- |
| Linux ディストリビューション | Debian 12 (bookworm) / Debian 13 (trixie)、amd64 |
| VPP | FD.io VPP 26.10（プラグインは一致する VPP 開発ヘッダでビルド） |
| カーネル機能・ツール | 管理プレーン用 `nftables` / `conntrack`、`iproute2` |
| Go ビルド環境 | Go 1.27（バイナリのビルド用） |

VPP プラグインの ABI は `arca_fw_plugin.so` のビルドに使用した VPP 26.10 パッケージに
依存します。Debian パッケージは `vpp (>= 26.10), vpp (<< 26.11)` を依存関係として
宣言します。VPP のバージョンを変更する場合はプラグインを再ビルドしてください。

## パッケージとインストール方針

- `scripts/build-deb.sh` / `make deb` で `arca-firewall_<version>_amd64.deb` を生成します。
- パッケージは IPsec 暗号ハンドラ用に `vpp-crypto-engines` へ依存し、
  EVE JSON アラート生成用に `suricata`、動的ルーティング用に `frr` を推奨します
  （いずれも基本動作には必須ではありません）。
- パッケージは `/usr/bin/arca-firewalld`、`/usr/bin/arcafwctl`、
  `/usr/bin/arcafw-witness`、VPP プラグイン、systemd ユニット
  （`arca-firewalld.service`、`arca-firewall-vpp-ifaces.service`、
  `arcafw-witness.service`）、VPP インターフェース設定スクリプトをインストールします。
- HA のノード固有設定は `arca-firewalld.service` が `/etc/arca-firewall/ha.env`
  から読み込みます。設定スキーマは変更しません（[ha.ja.md](ha.ja.md) 参照）。
- NETCONF over SSH の設定は `/etc/arca-firewall/netconf.env`（待ち受けアドレス）と
  `/etc/arca-firewall/netconf_authorized_keys` から読み込みます
  （[netconf.ja.md](netconf.ja.md) 参照）。
- `/etc/arca-firewall/config.json` と `/etc/arca-firewall/vpp-ifaces.conf` は conffile
  として扱われ、更新・切り戻しでも保持されます。
- 実行時状態は `/var/lib/arca-firewall/state.json` に保存され、更新・切り戻し・再起動を
  またいで保持されます。パッケージ削除では設定・状態を残し、`apt purge` で
  `/etc/arca-firewall` と `/var/lib/arca-firewall` を削除します。
- VPP プラグインの更新・切り戻し後は VPP を再起動してください（デーモンは
  `PartOf=vpp.service` により追従して再起動します）。
- v0.x 内の更新・切り戻しは、設定の `schema_version`（現在 1）を相互に解釈できる
  場合にサポートします。大きな変更前は `arcafwctl backup` でバックアップしてください。

## 設定の互換性

- 設定は `schema_version` 付きの JSON です（省略時は 1 として扱うため、v0.1〜v0.5 の
  設定をそのまま読み込めます）。
- v0.x の新規フィールドは追加方式とし、未指定フィールドには既定値を適用します
  （`flow` の既定値、空のアドレス帳・アプリケーションセット・NAT ルール、
  無効な `suricata` セクションと `/var/log/suricata/eve.json`、300 秒の
  ブロックタイムアウトなど）。
- 未対応の `schema_version` は検証・コミット時にデータプレーンへ触れる前に拒否します。
- 未定義参照（ゾーン、アドレス帳、アプリケーション、アプリケーションセットメンバー）や
  不正な NAT・プロトコルパラメータも適用前に拒否します。
- 設定バックアップは `format: arca-firewall-backup`、`version: 1`、正規化設定の
  SHA-256 チェックサムを持ちます。復元時は形式・バージョン・チェックサム・検証を
  確認してから適用します。`suricata` セクション以前の v0.1〜v0.8 のバックアップも
  旧形式チェックサム検証により復元できます。

## CLI の互換性

- `README.md`、`docs/cli.ja.md`、`arcafwctl help` に記載したコマンドを v0.x の
  安定 CLI とします: `configure`、`show`、`show | compare`、
  `show configuration | display set`、`run show ...`、`edit`/`up`/`top`、
  `set`/`delete`、`activate`/`deactivate`、`insert`、`rename`、
  `load set|merge|override`（`terminal` を含む）、`commit check`、`commit`、
  `commit confirmed <分>`、`commit and-quit`、`rollback`、`backup`、`restore`、
  Junos SRX 風階層（標準 `interfaces` の `security zones security-zone`、
  `security policies from-zone ... to-zone ... policy ...`、
  `security address-book`、`applications`）、従来の短縮構文エイリアス、
  `set ipsec profile`、`delete ipsec profile`、`set suricata`、
  `delete suricata`、`set management allowed-source`、`delete management`、
  `show security policies`、
  `show security policy-match`、`show security flow session`、`show security nat`、
  `show security ipsec`、`show security ipsec sa`、`show security suricata`、
  `show security threat-feed`、`show security routing`、
  `show security address-book`、`show security applications`、
  `set routing frr|bgp|ospf|bfd`、`set security threat-feed`、
  `set system rbac`、`commit comment`、`rollback [N]`、`show system commit`、
  `show system audit`、`save`、`show system status`、`show system events`。
  HA／ルーティング有効時の `show system status` は HA ロール・リース情報と
  ルーティング情報を含みます。
- マイナーリリースではコマンドや出力列の追加があります。人間向けの表形式は機械可読
  API ではないため、単発コマンドの安定したフィールドを使うか、メトリクスには
  Prometheus エンドポイントを使用してください。
- コマンドエラー時は非ゼロで終了します。
- 対話プロンプトと `help` の文言は変更される場合があります。
- `load set` と `load merge` は既存の候補設定へ set 行を原子的に適用し、
  `load override` は候補設定を置換します。入力エラー時は候補設定を変更しません。
  `show configuration | display set` の出力を読み戻すとポリシー順序と無効状態が保持
  されます。
- 設定モードの `show` と `show | display set` は全設定階層（`system`、`management`、
  `telemetry`、`routing`、`interfaces`、`vrf`、`applications`、`suricata`、`security`）で
  現在の編集階層に限定され、相対 `show | display set` 出力は同じ階層で差分なく再適用
  できます。`show`/`run show` は `match`/`except`/`count` パイプを連結できます。
- v0.26.1 では階層移動、補完、`?`、省略入力、設定表示に単一の共通階層スキーマを
  使用します。コマンド・キーワードの曖昧な省略は拒否し、`interface` のような完全な
  従来エイリアスは引き続き受け付けます。
- v0.27 では `interfaces … unit … family inet|inet6 address …`、`mtu`、`vlan-id`、
  `ether-options 802.3ad`、`aggregated-ether-options lacp`、`tunnel source|destination`
  と `show interfaces [terse|<name>]` を追加します。設定フィールド（JSON/XML および
  バックアップの `interface_configs`）は追加のみで、従来の `vlan`／`lacp` 構文も
  引き続き受け付けます。
- v0.27.1 では `security nat source|destination|static rule-set` 階層、
  `security screen ids-option` プロファイルとゾーンの `screen` 割り当て、
  ゾーンの `host-inbound-traffic`、`show security screen`、Screen 破棄メトリクスを
  追加します。設定フィールド（`nat_rule_sets`、`screen_profiles`、`zone_screens`、
  `zone_host_inbound`、NAT ルールの `rule_set`／`translate_destination_pool`）は
  JSON/XML／バックアップで追加のみで、従来のフラット NAT とゾーン構文も受け付け、
  host-inbound-traffic 未設定ゾーンは従来の動作を維持します。
- v0.28 では共通の経路設定階層（`routing-options`、`protocols`、`policy-options`、
  `routing-instances`）、ECMP 付き静的ルート、BGP グループ／ネイバー／ネットワーク、
  OSPF priority／BFD、BFD プロファイル、prefix-list、policy-statement、VRF
  インスタンス、`show route [terse|<prefix>]`、`show bgp summary` を追加します。
  設定フィールド（`router_id`、`static_routes`、`prefix_lists`、`policy_statements`、
  `routing_instances`、BGP `groups` とネイバーの `group`、OSPF `priority`）は
  JSON/XML／バックアップで追加のみで、v0.25 の `set routing ...` 構文も引き続き
  受け付けます。ルート同期は next-hop IP、出力インターフェース、ECMP パス、VRF
  テーブル ID を VPP へ渡し、設定済み静的ルートも同期します。
- v0.28.1 では `ike_proposals`、`ike_policies`、`ike_gateways`、
  `ipsec_proposals`、`ipsec_policies`、`ipsec_vpns` の追加設定フィールドと、
  `security ike proposal|policy|gateway`／`security ipsec proposal|policy|vpn`
  階層、`show security ike` を追加します。従来の `security ipsec profile`／
  `set ipsec profile` も引き続き受け付け、VPN は同じ有効 VPP プロファイルモデルへ
  変換して `st0.0` などの interfaces 管理トンネルへバインドします。JSON/XML／
  バックアップ互換は追加のみで、PSK は表示・API・監査ログで伏せ字になります。
- v0.49.1 では日英文書を目的別索引（[docs/README.ja.md](README.ja.md)）、
  機能対応表（[feature-matrix.ja.md](feature-matrix.ja.md)）、CLI 対照表
  （[cli-comparison.ja.md](cli-comparison.ja.md)）、検証済み構成例
  （[deployment-examples.ja.md](deployment-examples.ja.md)）として整備します。
  実行時の設定／CLI 動作は変更しません。
- v0.49.0 では Debian 12/13 の CI ビルド／導入、CycloneDX SBOM、ライセンス
  レビュー、リリース成果物のチェックサム／署名を追加します。実行時の設定／CLI
  動作は変更しません。
- v0.48.26 では実装・検証範囲の棚卸しと機能追跡表を追加します。実行時の設定／CLI
  動作は変更しません。Binary API、IPS、診断はラボの L3/L4 証拠まで Experimental です。
- v0.48.25 では生成読み取り専用 VPP API ハンドラをプラグイン ID オフセット付きで登録し、
  IPS 初回パケットスロットをサイズ／時間で制限します。既存の設定は互換です。実 L3/L4
  検証は Experimental です。
- v0.48.24 ではフロー破棄統計、上限付きフロートレース、ワーカー別カウンタを追加します。
  既存の設定／CLI 動作は互換です。
- v0.48.23 ではルーティング／ブリッジ IPv4／IPv6 検査経路に上限付き初回パケット
  ゲート集計を統合します。既存の設定は互換です。
- v0.48.22 では読み取り専用 API の生成／ハンドラを CMake に統合し、QoS のバイナリ／
  CLI 比較ヘルパーを追加します。既存の設定は互換です。
- v0.48.21 ではプラグインのモジュール所有をヘッダで文書化し、単一翻訳単位／ABI と
  既存動作を維持します。
- v0.48.20 では IPS 判定キャッシュ／保留要求を索引化し、判定ワーカー起動失敗時の同期
  I/O フォールバックを削除します。既存の設定と障害方針は互換です。
- v0.48.19 では監視カウンタでパケット観測数とロック取得数を分離します。既存の設定と
  CLI 動作は互換です。
- v0.48.18 では読み取り専用 `arca_fw.api` 定義、ハンドラ骨格、GoVPP 互換 RPC
  リーダーアダプターを追加します。既存の設定は互換です。
- v0.48.17 では初回パケット保持／転送再開パイプラインと古い判定の無効化を追加します。
  既存の設定と障害方針は互換です。
- v0.48.16 では読み取り専用 VPP Binary API アダプター／モニターと CLI 比較ヘルパーを
  追加します。既存の設定と CLI 動作は互換です。
- v0.48.15 では `show datapath`／Prometheus 監視と厳格なベンチマーク測定検証を追加します。
  既存の設定は互換です。
- v0.48.14 では QoS 分類とクラス別レート制御ロックを分離します。設定構文と合計クラス
  レートの意味は互換です。
- v0.48.13 ではゾーンペア別ルール索引と段階的なセッション期限回収を追加します。
  先頭一致ポリシー判定と NAT 変換の動作は互換です。
- v0.48.12 では非同期判定キューの並列ワーカーと重複抑止を追加します。既存の設定は互換です。
- v0.48.11 ではインライン IPS 向けに上限付き初回パケット保持モデル／フックを追加します。
  既存の設定と障害方針は互換です。
- v0.48.10 ではセッション／NAT ポートのグローバルロックをストライプ化し、QoS 無効時の
  分類／ロックを省略します。既存の設定構文と動作は互換です。
- v0.48.9 ではインライン IPS 判定待ちを上限付き非同期キュー／キャッシュへ分離し、
  リロード時に世代を進めて古い判定を無効化します。既存の設定構文と障害方針は互換です。
- v0.48.8 では VPP 処理範囲文書、基準値収集スクリプト、ソースフック範囲テストを追加します。
  既存の設定・実行時動作は変更しません。
- v0.48.7 では `make release-validation` の JSON／JUnit XML／Markdown レポート出力と
  必須チェック阻止規則を追加します。既存のコマンドとスクリプトは互換です。
- v0.48.6 では VPP／Go の QoS 対応範囲を文書化し、未マーキング IPv4／IPv6 の DSCP
  検証と任意のライブ測定ツールを追加します。既存の設定構文は互換です。
- v0.48.5 では実 UDP の DHCPv4 応答 API とエンドツーエンドのデーモンテストを追加します。
  既存の設定・プロトコル動作は互換です。
- v0.48.4 では候補読み込み専用の `rollback load N` エイリアスを追加し、
  `commit confirmed` の分省略時を既定 10 分にしました（arca-firewall の `rollback N` は
  引き続き候補のみ）。[cli-consistency.ja.md](cli-consistency.ja.md) を参照してください。
- v0.48.3 では Suricata 検知後遮断／インライン判定の遅延指標を追加し、ライブ検証
  スクリプトを PCAP 再生時間／EVE タイムスタンプ／任意の判定アダプター確認に対応させます。
  既存の設定構文は互換です。
- v0.48.2 では QoS ポリシーを VPP プラグインへ出力し、プラグインで DSCP マーキングと
  トークンバケットのレート／ポリシング、`show qos` カウンタを実装します。既存の設定構文と
  Go QoS エンジンの動作は互換です。
- v0.48.1 では DHCPv4 リースと DHCPv6-PD プレフィックスをデーモン状態に保存して
  再起動後に復元し、任意の DHCP／RA ライブ検証スクリプトを追加します。既存の設定構文と
  コミット動作は互換です。
- v0.48 では `security pki` の CA／ローカル証明書設定、チェーン／CRL 検証、期限通知、
  更新後の管理 TLS 再読み込みと VPN 再接続、`show security pki` を追加します。mTLS
  クライアント認証は CRL 署名／期限検証を強化します。既存の設定構文は互換です。
  [pki.ja.md](pki.ja.md) を参照してください。
- v0.47 ではトップレベルの `class-of-service` 設定として分類、DSCP マーキング、
  ポリシング、シェーピングと `show class-of-service`／`show security qos` を追加します。
  既存の設定構文とコミット動作は互換です。[qos.ja.md](qos.ja.md) を参照してください。
- v0.46 では `system services` の DHCPv4（サーバー／リレイ／クライアント）、
  DHCPv6-PD、ルーター広告設定と `show system dhcp`／`show system
  router-advertisement` を追加します。既存の設定構文とコミット動作は互換です。
  [dhcp.ja.md](dhcp.ja.md) を参照してください。
- v0.45 では `set security regression-test` によるポリシー回帰テストを追加し、
  `commit check detail` で実行します。既存の設定構文と `commit`／`commit check`
  の動作は互換です。不一致は detail チェックのみを失敗させ、候補設定や稼働状態を
  変更しません。[cli.ja.md](cli.ja.md) と [operations.ja.md](operations.ja.md) を
  参照してください。
- v0.44 では `suricata mode inline` の検証を強化し、`commit check` とコミットで
  未設定・存在しない・実行不能な `verdict-command`（IPS 評価器不足）を拒否します。
  実コマンドの判定／タイムアウトテストと `scripts/suricata-live-validation.sh` を
  追加します。既存の `ids`／リアクティブ `ips` の動作と設定スキーマは互換です。
  [suricata.ja.md](suricata.ja.md) を参照してください。
- v0.43 では `request system configuration rescue save`（admin、監査対象）と
  `rollback rescue`（operator、共有ロック、候補読み込み）を追加し、`--rescue`
  （既定 `/var/lib/arca-firewall/rescue.json`）に復旧用バンドルを保存します。管理
  権限を強化し、`backup` は admin（`restore` スコープ）限定、CLI／gNMI／NETCONF の
  読み取り出力は秘密情報を伏せます（REST／Web／gRPC は既に対応）。設定スキーマと
  復旧用バンドル形式は互換です。[management.ja.md](management.ja.md)、
  [history-rbac.ja.md](history-rbac.ja.md) を参照してください。
- v0.42 では VPP プラグインの差分リロードコマンド `update <file>` と、
  `show rules`／`show sessions`／`export sessions` のシャード別統計スナップショット
  を追加します。`VPPDataPlane.Apply` と `SyncPolicyRoutes` は初回ロード後に `update`
  を使用します。設定スキーマと管理 API の変更はなく、既存の `load`、セッション、
  HA 同期形式は互換です。[performance.ja.md](performance.ja.md) を参照してください。
- v0.41 はリリース候補検証です。`scripts/release-validation.sh`、
  `scripts/operational-baseline.sh` の `candidate` モード、検証レポート
  [release-candidate.ja.md](release-candidate.ja.md) を追加します。設定スキーマ、
  永続化、CLI／API 動作、データプレーン形式の変更はなく、v0.1～v0.40 の互換性保証は
  維持されます。
- v0.40 では Web UI の構造化候補エディター（ポリシー順序、アドレス帳／
  グローバル名前付きアドレス、NAT ルール）、v0.38 の影響分析を使う候補影響
  レビュー、`/trace` と `POST /api/trace` の通信トレース（関連セッション／イベント／
  アラート／監査ログ）を追加します。Web API／スナップショット JSON には追加フィールド
  （`address_books`、`named_addresses`、`candidate_policies`、`candidate_nat_rules`、
  `impact`、トレース結果）が加わります。設定 JSON スキーマの変更はなく、既存の
  Web UI／CLI／NETCONF／API ワークフローは互換です。
  [web-ui.ja.md](web-ui.ja.md) を参照してください。
- v0.39 では組み込み YANG モジュール（`arca-firewall`、リビジョン 2026-12-31）と
  hello ケイパビリティ、ホスト名／ゾーン／インターフェース／ポリシーの NETCONF
  部分 `edit-config` 操作（従来の全体置換は既定として維持）、gNMI サーバ
  （`--gnmi-addr`）、個別 REST ゾーン／ポリシーエンドポイント、Terraform
  `arca_firewall_zone`／`arca_firewall_policy` リソースを追加します。設定 JSON
  スキーマの変更はなく、既存の NETCONF／REST／Terraform ワークフローは互換です。
  [netconf.ja.md](netconf.ja.md)、[gnmi.ja.md](gnmi.ja.md)、
  [rest-api.ja.md](rest-api.ja.md) を参照してください。
- v0.38 では読み取り専用の `commit check detail` コマンドと影響分析レポート
  （ポリシー変更、代表的なテストフロー、影響を受けるアクティブセッション、管理
  アクセス喪失の可能性）を追加します。設定スキーマ、永続化、データプレーン形式の
  変更はなく、通常の `commit check` の出力と動作も変更しません。
  [cli.ja.md](cli.ja.md) を参照してください。
- v0.37 では `suricata` の追加フィールド（`inspection_timeout`、`verdict_socket`、
  `verdict_command`）、`inline` モード値（エイリアス `sync`、`synchronous`、
  `inline-ips`）、ポリシーの `inspect` と `then inspect`、VPP プラグイン
  ディレクティブ `INLINE_SOCKET`／`INLINE_TIMEOUT_MS`／`INLINE_FAILURE`／
  `INSPECT_RULE`、`show security suricata`／`vppctl arca-fw show inline` の状態、
  `arca_firewall_suricata_verdict_*` メトリクスを追加します。既存の `ids` と
  リアクティブ `ips` の EVE 動作および従来設定は変更しません。以前の未文書化の
  `mode inline`（`ips` エイリアス）は同期型インライン IPS を選択するようになります
  （リアクティブ遮断には `mode ips` を使用してください）。
  [suricata.ja.md](suricata.ja.md) を参照してください。
- v0.36 では `nat64`、`nptv6_bindings`、`cgnat_rules` 設定を JSON／NETCONF XML
  に追加し、`security nat64`、`security nptv6`、`security cgnat` 階層、
  `show security nat64|nptv6|cgnat`、メトリクス
  （`arca_firewall_nat64_enabled`、`arca_firewall_nptv6_bindings`、
  `arca_firewall_cgnat_rules`）を追加します。VPP プラグインは `CGNAT`
  ディレクティブを追加し、既存の NAT、IPsec、ルーティング、ブリッジ設定は
  変更しません。NAT64／NPTv6 は VPP の `nat64`／`npt66` プラグインが必要で、
  DNS64 は外部リゾルバを使用します。[nat64.ja.md](nat64.ja.md) を参照して
  ください。
- v0.35 では `wireguard_interfaces`、`ike_remote_accesses` 設定を
  JSON／NETCONF XML に追加し、`security wireguard interface|peer` と
  `security ike remote-access` 階層、`show security wireguard`、
  `show security ike remote-access`、VPN メトリクスを追加します。既存の
  サイト間 IPsec と従来設定は変更せず、WireGuard／リモートアクセスの人間向け
  表示・状態表示は秘密鍵・事前共有鍵・PSK を伏せます。
- v0.34 では `routing` 配下の `wan_links`、`policy_based_routes` フィールドを
  JSON／NETCONF XML に追加し、`routing-options wan-link`／`policy-based-route` 階層、
  `show security wan`、WAN メトリクス、プラグイン `PBR` ディレクティブを追加します。
  既存のルーティング、FRR、NAT、ブリッジ設定は変更せず、旧 13／15 トークンの HA
  セッションスナップショットは PBR 固定なしとして受け付けます。
- v0.33 では `bridge_domains` 設定と `bridge-domain <name> domain-id <id>
  interface <iface>...` 階層を JSON／NETCONF XML に追加し、VPP L2 ブリッジ設定と
  プラグインの `BRIDGE` ディレクティブを追加します。既存のルーティング転送、NAT、
  インターフェース、ゾーン設定は変更しません。ブリッジメンバーはゾーン割り当て済みで、
  1 つのブリッジドメインにのみ所属できます。
- v0.32 では `snmp` 設定（`system snmp enabled|listen|engine-id|v3 user ...`）を
  JSON／XML に追加し、運用コマンド `capture`、`support-bundle`（および
  `arcafwctl support-bundle`）を追加します。既存の設定・コマンドは変更せず、
  サポートバンドルは既定で秘密情報とキャプチャを除外します。
- v0.31 では `auth` 設定（`system auth radius|tacacs|oidc|mtls|api-token`）と
  JSON／NETCONF XML の `auth` フィールドを追加します。REST／Web／gRPC 認証は外部
  RADIUS／TACACS+／OIDC、権限限定 API トークン、任意の mTLS を受け付け、従来の
  ローカルユーザーファイル Basic 認証や外部認証未設定時の gRPC 互換モードを壊しません。
  人間向け表示・API・監査ログでは認証シークレットとトークンを伏せます。
- v0.30 はノード固有の HA 設定を拡張します。`ARCA_HA_WITNESS` は Witness の
  カンマ区切りリストを受け付け（単一 URL も有効）、
  `ARCA_HA_MAINTENANCE_FILE`／`ARCA_HA_MAINTENANCE` でメンテナンスモードを制御します。
  設定スキーマ、CLI、API、永続化形式の変更は不要で、`show system status` に
  Witness／クォーラム／保持数とメンテナンス行を追加します。
- v0.29 は VPP プラグインの内部状態配置のみを変更します（64 シャードのセッション／
  NAT／カウンタテーブル、世代チェック付きグローバルセッションインデックス、グローバル
  NAT ポート所有ハッシュ）。設定、CLI、NETCONF/gRPC/REST/Web API、永続化形式は変更
  しません。`show rules` は既存行を維持し末尾に `SHARDS 64` を追加します（旧パーサは
  無視）。
- 無効化したポリシーは JSON/XML の追加任意フィールド `inactive` に保存され、
  ポリシー判定とデータプレーン描画では除外されます。
- v0.14 ではグローバル名前付きアドレス、アドレスセット、スケジュール、ポリシーの
  メタデータ／ログ指定（`description`、`scheduler_name`、`log_session_init`、
  `log_session_close`）を追加任意フィールドとして追加しました。従来の設定は引き続き
  有効です（[policies.ja.md](policies.ja.md) 参照）。
- `show security policies diagnostics` / `show security policy-diagnostics` を追加
  しました。DNS 更新とスケジュール遷移はデーモン監視間隔（5 秒）で反映され、設定
  ファイルには保存されません。
- v0.15 では VLAN サブインターフェース、LACP ボンド、VRF、インターフェース VRF
  割り当ての追加任意フィールド（`vlans`、`bonds`、`vrfs`、`interface_vrfs`）を追加
  しました。既存設定と 3 フィールドの `IFACE` VPP ディレクティブは引き続き有効で、
  VRF インターフェースは `IFACE <iface> <zone> <table>` を使用します
  （[network.ja.md](network.ja.md) 参照）。
- `vpp-ifaces.conf` は既存フィールドを維持し、任意の `vlan <id>`、
  `bond <bond-if>`、`bond <name> mode <active|passive|on>` 行を追加しました。
  既存設定は引き続き受け付けます。
- v0.16 では追加任意の `zone_protections` 設定、VPP の `ZONE_PROTECT`
  ディレクティブ、`arca-fw show rules` の `ZONE` カウンタ行を追加しました。
  ゾーン保護を設定しない既存設定・VPP 設定は引き続き有効です
  （[dos.ja.md](dos.ja.md) 参照）。
- v0.17 ではセッションイベント／出力の拡張（`SESSION` 出力へ追加したセッション別
  パケット／バイトカウンタ、旧 12 フィールドと新 14 フィールドの両方を受理するパーサ）、
  追加 CLI コマンド／出力形式（`show system telemetry`、`show security packet-trace`、
  `show security flow trace`、セッション絞り込み／summary／top-talkers、ポリシー
  detail／絞り込み、`display json`／`display xml`／`no-more`）を追加しました
  （[telemetry.ja.md](telemetry.ja.md) 参照）。
- v0.18 では後方互換の HA 同期フィールド（任意の `config`、`full`、
  `sessions_delta`）、VPP プラグインコマンド `arca-fw sync sessions <file>`、
  `vpp-ifaces.conf` の任意 `virtual-mac <mac>`（または `ARCA_HA_VIRTUAL_MAC`）、
  任意の経路監視環境変数を追加しました。全体スナップショットを送信する旧アクティブ
  ノードもスタンバイで受理します（[ha.ja.md](ha.ja.md) 参照）。
- v0.19 では任意の `rbac` 設定、デーモン状態ファイルのリビジョン／監査フィールド、
  追加 CLI コマンド（`commit comment`、`rollback N`、`show | compare rollback N`、
  `show system commit`、`show system audit`、`save`、`set system rbac ...`）、
  gRPC API（`--grpc-addr`、既定 `127.0.0.1:9444`）を追加しました。リビジョン／監査を
  持たない旧状態ファイルは初期リビジョンを追加して読み込みます
  （[history-rbac.ja.md](history-rbac.ja.md) 参照）。
- v0.20 では追加任意の `nat_pools` 設定、NAT ルール種別 `twice`／`hairpin`、
  SNAT の `translate_source_pool`、VPP ディレクティブ `SNAT_POOL`／`TWICE`、XML の
  NAT プールフィールドを追加しました。既存の SNAT／DNAT／static 設定は引き続き有効
  です（[nat.ja.md](nat.ja.md) 参照）。
- v0.21 では IPsec プロファイルに追加任意の `traffic_selectors`、`auth_method`、
  `certificate_file`、`disable_nat_traversal`、`udp_encapsulation` とグローバル
  `ipsec_local_key` フィールドを追加し、IPv6 端点・セレクタを受け付けるようにしました。
  `set ipsec local-key`／`delete ipsec local-key` を追加しています。既存の IPv4 PSK
  プロファイルは引き続き有効です（[ipsec.ja.md](ipsec.ja.md) 参照）。
- v0.22 では Suricata に追加任意の `mode`（`ids`/`ips`）と `failure_policy`
  （`pass`/`drop`）、`threat_feeds` 設定、`set security threat-feed` コマンド、
  `show security threat-feed`、CIDR 送信元ブロック・フローブロック・検査障害処理の
  プラグインディレクティブを追加しました。既存の Suricata IDS 設定とプラグイン
  コマンドは引き続き有効です（[suricata.ja.md](suricata.ja.md)、
  [threat-feeds.ja.md](threat-feeds.ja.md) 参照）。
- v0.23 では任意の Web UI HTTPS サーバ（`--web-addr`、`--web-tls-cert`、
  `--web-tls-key`、`--web-users`、既定で無効）、Web UI の設定／API ルート、候補の
  ロック・編集・検証・ハッシュ検証付き確定を行う Web 用デーモンメソッドを追加しました。
  既存の CLI／NETCONF／gRPC の挙動と設定スキーマは互換です
  （[web-ui.ja.md](web-ui.ja.md) 参照）。
- v0.24 では任意の REST API HTTPS サーバ（`--rest-addr`、`--rest-tls-cert`、
  `--rest-tls-key`、`--rest-users`、既定で無効）、冪等な完全設定エンドポイント
  （`/api/v1/config`、`/api/v1/validate`、status／監視読み取り）、`integrations/`
  配下の独立した Terraform／Ansible 連携を追加しました。既存の設定スキーマと管理
  インターフェースは互換です（[rest-api.ja.md](rest-api.ja.md) 参照）。
- v0.25 では任意の `routing` 設定（FRR、BGP、OSPF、BFD）、コミット時の FRR 設定生成／
  リロード、`vtysh` による学習ルート監視と VPP FIB ルート同期、`show security routing`
  とルーティングメトリクスを追加しました。既存の設定スキーマと管理インターフェースは
  互換です。FRR は任意の実行時依存です（`Suggests: frr`、
  [routing.ja.md](routing.ja.md) 参照）。
- v0.26 に設定スキーマ／管理 API の破壊的変更はありません。運用ベースラインの手順・
  結果を [operations.ja.md](operations.ja.md) に公開し、README と各ガイドの対応状況・
  制約を整理しました。Debian 12／13 amd64、VPP 26.10 の対応環境別の更新・切り戻し結果も
  同文書に記録しています。

## 既知の制約

- IPv6 の NAT/NAPT は未対応です（従来の NAT ルールは IPv4 のみ）。
  NAT64／NPTv6／CGNAT は v0.36 で対応しました（[nat64.ja.md](nat64.ja.md) 参照）。
- VPP プラグインは VPP ワーカースレッドに対応し、セッション／NAT／カウンタを 64 シャードに
  分割します。セッションインデックスには短時間のグローバルロック、新規 NAT ポート
  割り当てにはグローバルなポート所有ロックを使用します。シャード別のロックレス
  カウンタとロックレスなセッションインデックスは未実装です
  （[performance.ja.md](performance.ja.md) 参照）。
- HA は 1 台以上の Witness が必須（過半数クォーラム、奇数台推奨）の 2 ノード
  アクティブ／スタンバイ構成で、プリエンプションや VRRP・共通 MAC 対応はありません。
  管理プレーンのフィルタはノードローカルのため、両ノードに `tcp/9443` の管理許可
  ルールが必要です。HA の制約は [ha.ja.md](ha.ja.md) を参照してください。
- IPsec はサイト間 IKEv2 で、プロポーザルにより変換方式を選択できます。プロファイル
  単位の SA ライフタイムと PFS グループは保持・表示しますが、この連携で使用する
  VPP 26.10 の IKEv2 プロファイル CLI では公開していません。IKEv2 クライアント、
  CA チェーン／CRL 検証、複数ローカル鍵、カスタム `ipsec-over-udp` ポートは未対応です。VPP 26.10 は各側 1 範囲のトラフィックセレクタのみ交渉するため、複数
  セレクタペアでは包含 CIDR を使い、設定されたリモートセレクタだけをルーティング
  します。通過 ESP はゾーンポリシー（`protocol esp`）で評価され、ローカル IPsec 端点
  ペアは IPv4/IPv6 の ESP と ESP-in-UDP をバイパスします
  （[ipsec.ja.md](ipsec.ja.md)、[management.ja.md](management.ja.md) 参照）。
- NETCONF は `urn:arca-firewall:config:1.0` の XML／YANG モデルを使用し、v0.39 で
  組み込み YANG モジュールとホスト名／ゾーン／インターフェース／ポリシーの部分
  `edit-config` を追加しました（従来の全体置換は既定として維持）。startup
  データストア、`<copy-config>`、kill-session、サブツリーフィルタは未対応です。
  候補の `<lock>`/`<unlock>` は CLI と共有され切断時に解放されます（v0.11）。
  gNMI（v0.39）は Capabilities／Get／Set／ONCE・POLL Subscribe のみ対応します
  （[netconf.ja.md](netconf.ja.md)、[gnmi.ja.md](gnmi.ja.md) 参照）。
- 管理許可リスト（`management.allowed_sources`）は nftables と NETCONF サーバで
  新規管理接続に適用されます。設定ロックはデーモンごとのメモリ上で HA 同期されません
  （[management.ja.md](management.ja.md) 参照）。
- Suricata `mode ips` は EVE ログ駆動で、アラート観測後に検知 5-tuple フロー
  （必要なら送信元 IP）を遮断します。`mode inline`（v0.37）は `then inspect` 指定
  ポリシーに一致する新規フローを保持し、`verdict-command` または注入した評価器からの
  同期判定を設定可能なタイムアウトと `failure-policy pass|drop` で適用します。
  検査状態は EVE ログの利用可否・読み取り可否に基づきます。Suricata 本体の同梱や通信
  ミラー、ブロック／判定状態の永続化・HA 同期、イベントの重要度別フィルタはありません。
  脅威情報フィードはプレーンテキストの IP／CIDR ブロックリストで、ローカル状態
  キャッシュを持ち HA 同期は行いません（[suricata.ja.md](suricata.ja.md)、
  [threat-feeds.ja.md](threat-feeds.ja.md) 参照）。
- VPP のデータインターフェースとアドレスは
  `/etc/arca-firewall/vpp-ifaces.conf` から `arca-firewall-vpp-ifaces.service` が設定
  します（または外部で設定）。VPP 再起動時は systemd の順序でインターフェースを再作成し、
  デーモンが設定を再適用します。任意の `rx-queues <n>` で VPP ワーカー向けの
  ホストインターフェース RX キュー数を設定できます。HA モードではインターフェースを
  ダウン状態で作成し、昇格・降格を HA マネージャが行います。
- 管理プレーン（`to-zone local`）は Linux の nftables と conntrack で適用します。
  転送・NAT 通信は Linux を経由しません。
- Prometheus メトリクスは既定でループバック待ち受けで、認証はありません。
- FRR 連携は外部プロセスで、BGP／OSPF／IS-IS の動的ルートと設定済み静的ルートに
  ついて next-hop IP、出力インターフェース、ECMP パス、VRF テーブル ID を VPP FIB へ
  反映します。prefix-list／policy-statement は arca-firewall 設定で定義し FRR の
  route-map へ描画します（[routing.ja.md](routing.ja.md) 参照）。
- Web UI／REST API は HTTPS と認証（ローカル Basic ユーザー、外部 RADIUS／TACACS+
  Basic、Bearer API トークン／OIDC、任意の mTLS）および変更時の RBAC 有効化が
  必要です。OIDC の対話的ブラウザログインは未実装で、REST は完全設定の宣言的 API です
  （[history-rbac.ja.md](history-rbac.ja.md)、[web-ui.ja.md](web-ui.ja.md)、
  [rest-api.ja.md](rest-api.ja.md) 参照）。
- [operations.ja.md](operations.ja.md) の運用ベースライン値は短時間の VM 観測値で
  あり性能保証ではありません。
