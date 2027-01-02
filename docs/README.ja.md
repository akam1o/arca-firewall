# ドキュメント索引（v0.49.1）

[English](README.md) | 日本語

[設定と稼働状態の差分検知・復旧](configuration-drift.ja.md)

[データプレーン整合性とリソース警報](dataplane-health.ja.md)

[装置の機能診断と commit 時の依存関係チェック](capabilities.ja.md)

[管理経路間の整合性：競合の解消と Debian 12/13 の検証結果](management-consistency.ja.md)

arca-firewall の全ガイドを、導入、設定、運用・復旧、自動化、リファレンスの 5 つの目的別に整理した索引である。機能ごとの現行サポート区分、検証区分（L0～L6）、制約は[機能対応表（v0.49.1）](feature-matrix.ja.md)に記載している。

## 最初に読む文書

- [機能対応表（v0.49.1）](feature-matrix.ja.md) — 機能ごとのサポート区分、検証環境、L0～L6 の実施結果、HA の結果と制約を、過去の測定記録と分離して整理している。
- [CLI 対照表](cli-comparison.ja.md) — `arcafwctl`、Junos SRX、`arca-router` の操作比較と、標準構文・旧短縮構文の対応一覧。
- [構成例](deployment-examples.ja.md) — ルーティング境界、DMZ／NAT、透過型ブリッジ、HA、VPN、BGP／マルチ WAN の設定例。
- [対応環境と互換性方針](compatibility.ja.md) — Debian 12/13、VPP 26.10、更新・切り戻し、CLI・設定の互換性方針。

## 1. 導入と環境構築

| 文書 | 内容 |
| --- | --- |
| [対応環境と互換性方針](compatibility.ja.md) | Debian 12/13 amd64、VPP 26.10 ABI、パッケージ構成、conffiles、更新・切り戻し互換性 |
| [自動ビルドとリリース配布](release-automation.ja.md) | Debian 12/13 CI ビルド、`make deb`、GitHub Releases、`SHA256SUMS`、SBOM、Sigstore 署名検証 |
| [ライセンスレビュー](license-review.ja.md) | ビルド依存・実行時コンポーネントのライセンス確認、CycloneDX SBOM 生成 |
| [データプレーン選定と制約](feasibility.ja.md) | VPP 転送プレーン（`arca_fw_plugin`）と Linux nftables 管理プレーンの採用根拠 |
| [アーキテクチャ](architecture.ja.md) | コントロールプレーン、VPP プラグイン、管理プレーン、HA、テレメトリ、自動化コンポーネントの構成 |

## 2. 設定ガイド

| 文書 | 内容 |
| --- | --- |
| [Junos SRX 風 CLI](cli.ja.md) | 対話 `configure`、`edit`/`up`/`top`、補完、`?`、`load`/`save`、`commit check detail`、`commit confirmed`、パイプ |
| [構成例](deployment-examples.ja.md) | 単体境界、DMZ／NAT、透過型ブリッジ、HA、IPsec／WireGuard、BGP／マルチ WAN の設定例 |
| [ポリシー・アドレス帳・DNS・スケジュール](policies.ja.md) | グローバルアドレス帳、`dns-name`、`address-set`、組み込みアプリケーション、日次スケジュール、シャドウ／未使用診断 |
| [NAT（SNAT／DNAT／静的／プール／Twice・ヘアピン）](nat.ja.md) | IPv4 の SNAT／DNAT／静的 NAT、ルールセット、名前付きアドレスプール、Twice NAT、ヘアピン NAT、ポート枯渇 |
| [NAT64・NPTv6・CGNAT](nat64.ja.md) | ステートフル NAT64／DNS64、静的 BIB、NPTv6 プレフィックス変換、決定的 CGNAT ポートブロック |
| [インターフェース・VLAN・LACP・VRF・透過ブリッジ](network.ja.md) | `interfaces ... unit ... family`、VLAN サブインターフェース、LACP ボンド（`ae`）、VRF、透過型 L2 ブリッジファイアウォール |
| [ルーティング・FRR・BGP／OSPF／BFD・マルチ WAN／PBR](routing.ja.md) | 静的／ECMP ルート、FRR 連携（BGP／OSPF／BFD）、policy-options、マルチ WAN ヘルスプローブ、PBR |
| [DoS 対策とセキュリティスクリーン](dos.ja.md) | ゾーン別セッション／パケットレート制限、送信元詐称対策、再利用可能な `security screen ids-option` プロファイル |
| [拠点間 IPsec と IKEv2 リモートアクセス](ipsec.ja.md) | `security ike`／`security ipsec` 階層、`st0` トンネルバインド、NAT-T、RSA 署名、IPv6、リモートアクセスクライアント |
| [WireGuard VPN](wireguard.ja.md) | WireGuard インターフェース／ピア、スプリット／フルトンネル、ゾーンポリシー、失効時の即時拒否 |
| [DHCP と IPv6 ルーター広告](dhcp.ja.md) | DHCPv4 サーバー／リレイ／クライアント、リース永続化、DHCPv6-PD、LAN ルーター広告 |
| [QoS とトラフィック制御](qos.ja.md) | class-of-service 分類、DSCP マーキング、トークンバケットポリシング、シェーピング、VPP／Go の処理境界 |
| [Suricata IDS／IPS 連携](suricata.ja.md) | EVE JSON リアクティブ遮断、インライン判定ソケット／評価器、非同期キュー、初回パケット保持（`Experimental`） |
| [脅威情報フィード](threat-feeds.ja.md) | IPv4/IPv6/CIDR 動的送信元ブロックフィードと更新失敗時の前回正常データ保持 |
| [PKI と証明書管理](pki.ja.md) | CA チェーン、CRL、期限アラート、更新時の管理 TLS 再読み込みと VPN 再接続 |
| [管理プレーン・ESP・共有ロック](management.ja.md) | `to-zone local`、`host-inbound-traffic`、管理送信元許可リスト、通過 ESP、共有候補ロック |
| [設定履歴・監査ログ・RBAC・gRPC](history-rbac.ja.md) | リビジョン履歴、`rollback`、復旧用設定（rescue）、伏せ字付き監査ログ、RBAC、外部認証（RADIUS／TACACS+／OIDC）、mTLS、API トークン |

## 3. 運用・冗長化・復旧

| 文書 | 内容 |
| --- | --- |
| [運用ベースライン・更新・復旧](operations.ja.md) | 短時間負荷試験、デーモン／VPP 再起動復旧、パッケージ更新・切り戻し、ポリシー回帰テスト |
| [アクティブ／スタンバイ HA と Witness クォーラム](ha.ja.md) | 2 ノード HA、冗長 `arcafw-witness` クォーラム、差分同期、仮想 MAC、経路監視、メンテナンスモード、ローリング更新 |
| [テレメトリ・IPFIX・Syslog・SNMPv3・サポートバンドル](telemetry.ja.md) | Prometheus メトリクス、IPFIX エクスポート、RFC5424 Syslog、SNMPv3/USM、限定 PCAP キャプチャ、サニタイズ済みサポートバンドル |
| [データプレーン診断と traceoptions](diagnostics.ja.md) | `show security flow drop-statistics`、上限付き `security flow traceoptions`、ワーカー別 `show datapath` カウンタ（`Experimental`） |
| [Web UI](web-ui.ja.md) | 認証付き HTTPS ダッシュボード、構造化候補エディター、差分・影響分析、セッション／フロー追跡 |
| [リリース検証](release-validation.ja.md) | `make release-validation`、JSON／JUnit／Markdown 判定報告書、development／release プロファイル |
| [リリース候補検証（v0.41 過去記録）](release-candidate.ja.md) | v0.41 時点のセキュリティ・互換性・HA 継続性表と候補ベースライン手順 |
| [性能測定（過去記録）](performance.ja.md) | v0.12／v0.29／v0.42／v0.48.13 時点のマルチワーカー、64 シャード、差分リロード、検索性能の測定記録 |
| [安定性検証（v0.6 過去記録）](stability.ja.md) | v0.6 時点の安定性検証記録 |

## 4. 自動化と管理 API

| 文書 | 内容 |
| --- | --- |
| [REST API・Terraform・Ansible](rest-api.ja.md) | 認証付き HTTPS REST エンドポイント、ゾーン／ポリシー個別リソース、Terraform プロバイダー、Ansible モジュール |
| [NETCONF over SSH](netconf.ja.md) | 組み込み YANG モデル、全体／部分 `edit-config`、共有ロック、validate／commit／confirmed-commit RPC |
| [gNMI 管理 API](gnmi.ja.md) | RBAC と秘密情報伏せ字を備えた gNMI Capabilities／Get／Set／Subscribe |
| [設定履歴・監査ログ・RBAC・gRPC](history-rbac.ja.md) | gRPC 管理 API（`127.0.0.1:9444`）、スコープ付き Bearer トークン、mTLS クライアント認証 |

## 5. リファレンスと内部構造

| 文書 | 内容 |
| --- | --- |
| [機能対応表（v0.49.1）](feature-matrix.ja.md) | サポート区分、検証区分（L0～L6）、現行結果と過去測定の分離、HA 結果、制約 |
| [CLI 対照表](cli-comparison.ja.md) | `arcafwctl`、Junos SRX、`arca-router` の比較と、標準構文・旧短縮構文の対応 |
| [Junos 風 CLI の整合性](cli-consistency.ja.md) | `arca-router` との共通 CLI 検証と `rollback N`／`rollback load N` の動作差 |
| [実装・検証範囲の棚卸し（v0.48.26）](feature-review.ja.md) | v0.49 前の設定入力から観測までの機能追跡、未接続箇所、不足証拠 |
| [VPP 処理範囲と並列性能ベースライン](vpp-coverage.ja.md) | ルーティング／ブリッジ IPv4／IPv6 の処理主体、64 本のストライプロック、ワーカー数とシャード数の分離、測定条件 |
| [VPP プラグインの機能別構成](vpp-modules.ja.md) | セッション、NAT、QoS、IPS、統計、API モジュールの所有ヘッダとロック境界 |
| [読み取り専用 VPP Binary API](vpp-binary-api.ja.md) | `arca_fw.api`、生成ハンドラ、GoVPP 互換リーダー、Debian 12 での L3 スモーク結果と制約（`Experimental`） |
