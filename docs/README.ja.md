# ドキュメント

[English](README.md) | 日本語

ガイドを目的別にまとめています。どの機能を、どの環境で、どこまで確認して
サポートしているかは、[機能対応表](feature-matrix.ja.md)の 1 か所に記載して
います。各ガイドでは同じ内容を繰り返さず、機能対応表を参照しています。

プロジェクトの概要は [README](../README.ja.md)、リリースごとの変更は
[変更履歴](../CHANGELOG.ja.md)、脆弱性の報告方法は
[セキュリティポリシー](../SECURITY.ja.md)、v1.0 までに残っている作業は
[ロードマップ](../ROADMAP.ja.md)を参照してください。

## 最初に読む文書

- [導入](install.ja.md): リリースの検証、パッケージの導入、最初の設定までの
  手順です。
- [機能対応表](feature-matrix.ja.md): 機能ごとのサポート区分、対応環境、制約
  です。
- [構成例](deployment-examples.ja.md): そのまま読み込める設定一式です。
- [CLI](cli.ja.md): コマンドラインインターフェースと、Junos SRX との違いです。
- [運用](operations.ja.md): 日常の確認、バックアップ、更新、復旧の手順です。

## 導入

| 文書 | 内容 |
| --- | --- |
| [導入](install.ja.md) | 必要な環境、リリースの検証、パッケージの導入、VPP のインターフェース、最初の設定、アンインストール |
| [互換性の方針](compatibility.ja.md) | 対応環境と VPP のバージョン、リリース間で変わりうる範囲、更新と切り戻しの経路 |
| [機能対応表](feature-matrix.ja.md) | サポート区分、検証区分、リリース判定試験、未対応の項目 |
| [システムの機能診断](capabilities.ja.md) | `show system capabilities` と、コミット時の依存関係の確認 |

## 設定

| 文書 | 内容 |
| --- | --- |
| [CLI](cli.ja.md) | `arcafwctl` の起動、設定階層、表示と読み込み、コミットとロールバック、Junos SRX との違い |
| [Junos SRX との CLI 対応表](cli-comparison.ja.md) | よく使う操作の対応、正規の構文と従来の短縮構文 |
| [構成例](deployment-examples.ja.md) | ルーティング構成の境界、NAT を使う DMZ、透過ブリッジ、HA の 2 台構成、VPN、上流 2 回線の BGP |
| [アドレス帳、DNS 名、スケジュール、ポリシー診断](policies.ja.md) | 名前付きアドレス、アドレスセット、DNS 名、組み込みアプリケーション、スケジュール、隠れているポリシーと未使用のポリシー |
| [NAT](nat.ja.md) | 送信元 NAT、宛先 NAT、静的 NAT、ルールセット、プール、Twice NAT、ヘアピン NAT |
| [NAT64、NPTv6、CGNAT](nat64.ja.md) | NAT64 と DNS64、NPTv6 のプレフィックス変換、CGNAT のポートブロック |
| [インターフェース、VLAN、ボンド、VRF、ブリッジ](network.ja.md) | インターフェースのアドレス、VLAN サブインターフェース、LACP ボンド、VRF、透過型ブリッジファイアウォール |
| [ルーティング](routing.ja.md) | スタティックルート、FRR 連携、BGP、OSPF、BFD、マルチ WAN、ポリシーベースルーティング |
| [スクリーンとゾーン保護](dos.ja.md) | ゾーン単位の上限、送信元詐称対策、スクリーンプロファイル |
| [IPsec](ipsec.ja.md) | IKEv2 による拠点間 IPsec とリモートアクセス |
| [WireGuard](wireguard.ja.md) | WireGuard のインターフェースとピア |
| [DHCP と IPv6 アドレッシング](dhcp.ja.md) | DHCP とルーター広告の設定。実ネットワークへのサービス提供は行いません |
| [QoS](qos.ja.md) | 転送クラス、分類、DSCP マーキング、ポリシング、レート制限 |
| [Suricata](suricata.ja.md) | Suricata と連携した IDS と IPS |
| [脅威情報フィード](threat-feeds.ja.md) | URL から取得する送信元ブロックリスト |
| [PKI と証明書管理](pki.ja.md) | CA 証明書とローカル証明書、CRL、期限の警告、更新 |
| [管理アクセス](management.ja.md) | ファイアウォール自身へのアクセス、許可する送信元、ESP のフィルタ、共有の設定ロック |
| [履歴、監査ログ、RBAC、認証](history-rbac.ja.md) | リビジョン、監査ログ、ロール、外部認証、API トークン、gRPC |
| [論理システム](logical-systems.ja.md) | ゾーン、ポリシー、NAT、経路、ユーザー、資源の上限を個別に持つ仮想ファイアウォール |
| [アプリケーション識別](application-identification.ja.md) | フローの最初のバイトによるアプリケーションの識別、セキュリティポリシーの `dynamic-application` |

## 運用

| 文書 | 内容 |
| --- | --- |
| [運用](operations.ja.md) | 日常の確認、バックアップと復元、レスキュー設定、更新、前のリリースへの切り戻し、再起動 |
| [高可用性](ha.ja.md) | アクティブ／スタンバイ構成、ウィットネス、セッション同期、保守 |
| [データプレーンの状態確認](dataplane-health.ja.md) | 整合性の監査とリソース警報 |
| [設定のずれと再適用](configuration-drift.ja.md) | 設定と VPP、nftables、FRR の状態との比較、および再適用 |
| [フロー診断](diagnostics.ja.md) | 破棄カウンタ、ワーカー別カウンタ、traceoptions、フローの予測、パケットキャプチャ |
| [テレメトリ](telemetry.ja.md) | Prometheus メトリクス、IPFIX、Syslog、SNMPv3、キャプチャ、サポートバンドル |
| [Web UI](web-ui.ja.md) | HTTPS のダッシュボードと候補設定の編集画面 |
| [管理経路間の整合性](management-consistency.ja.md) | 管理インターフェース間での候補設定の共有と、競合の解消 |
| [性能](performance.ja.md) | リリースで測定した内容、まだ測定していない目標、チューニング |

## 自動化

| 文書 | 内容 |
| --- | --- |
| [REST API、Terraform、Ansible](rest-api.ja.md) | HTTPS の REST エンドポイント、Terraform プロバイダー、Ansible モジュール |
| [NETCONF](netconf.ja.md) | NETCONF over SSH と YANG モデル |
| [gNMI](gnmi.ja.md) | gNMI の Capabilities、Get、Set、Subscribe |
| [履歴、監査ログ、RBAC、認証](history-rbac.ja.md) | gRPC 管理 API、API トークン、mTLS クライアント認証 |

## リファレンス

| 文書 | 内容 |
| --- | --- |
| [アーキテクチャ](architecture.ja.md) | デーモン、VPP プラグイン、管理プレーン、パケットの経路、並行処理 |
| [VPP Binary API](vpp-binary-api.ja.md) | プラグイン API のメッセージ、デーモンでの使い方、バインディングの生成 |
| [リリース判定](release-validation.ja.md) | リリース判定試験、プロファイル、ラボでの手順 |
| [リリースの自動化](release-automation.ja.md) | リリースのビルド、署名、公開の流れ |
| [サードパーティライセンスのレビュー](license-review.ja.md) | 依存コンポーネントのライセンスと、生成される SBOM |
