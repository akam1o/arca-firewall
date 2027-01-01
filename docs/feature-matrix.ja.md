# 機能対応表（v0.49.1）

[English](feature-matrix.md) | 日本語

本書は `v0.49.1` 時点の機能ごとのサポート区分、検証環境、単体・実通信・HA 試験の結果、既知の制約を記録する。現行候補の検証結果と過去のバージョンで測定した記録は明確に分離している。

## サポート区分

- **候補（実通信再検証待ち）:** 実装と L0～L2 の自動試験、および過去バージョンでの Debian／VPP ラボ検証がある機能。v0.49.2 の Debian 12/13 配布候補による実通信・HA 試験に合格すれば v1.0 安定版の対象とするが、現時点では安定版としない。
- **Experimental:** v0.49.1 に同梱しているが、配布候補での必須 L3／L4 実通信証拠が `NOT_RUN` または `SKIP` である機能（IPS 保持パケットの VPP C ノード再投入など未実装箇所が残る機能を含む）。必須試験に合格するまで安定版のサポート範囲から外す。
- **予定／未対応:** v0.49.1 には未実装の機能（v1.1 以降の計画、または対象外）。

## 検証区分（L0～L6）

| 区分 | 内容 |
| --- | --- |
| L0 | ソース確認、スキーマ／フック存在確認、静的構文チェック |
| L1 | 単体試験（`go test ./...`、`go vet`、Terraform 単体試験、`py_compile`） |
| L2 | モデル、偽データプレーン、モック RPC、擬似ワーカー／HA 試験 |
| L3 | 実プロセス結合（実 VPP 26.10 デーモン／ソケット、FRR、Suricata、Witness プロセス） |
| L4 | Debian 12/13 配布候補での VPP 実通信転送試験 |
| L5 | 物理 NIC での実機検証 |
| L6 | 168 時間（7 日間）連続負荷試験（v1.0 公開後の予定。v1.0 リリース条件には含めない） |

主要機能で必須とする最低検証区分は次のとおりである。

- GoVPP Binary API 実接続: VPP 26.10 での **L3**（プラグインロード、メッセージ登録、実ソケットと CLI の照合、VPP 再起動後の再接続）。
- IPS インライン初回パケット配送: IPv4／IPv6 のルーティングおよび透過ブリッジでの **L4**（許可時に単発 UDP と初回 TCP SYN が再送なしで一度だけ届き、拒否時は届かないこと。満杯・期限切れ・リロード時の回収と古い判定の無効化を含む）。

## 現行候補の機能対応表（v0.49.1）

`v0.49.1` のローカル検証環境は Go ツールチェーンのみを備えるホストであり、VPP 26.10、`vppctl`、GoVPP モジュール、Suricata、FRR、root 名前空間はない。Debian 12/13 の CI ワークフロー（`.github/workflows/validation.yml`、`release.yml`）は v0.49.0 で実装済みだが、実際の GitHub Actions 実行とキーレス署名はローカルでは `NOT_RUN` である。

| 機能 | サポート区分 | 対象バージョンと検証環境 | 単体・モデル・モック（L0～L2） | 実プロセス・実通信（L3～L4） | HA 試験結果 | 既知の制約と v1.0 前に必要な証拠 |
| --- | --- | --- | --- | --- | --- | --- |
| ゾーン別ステートフル検査、ポリシー、アドレス帳、アプリケーション、スケジュール | 候補（実通信再検証待ち） | v0.49.1 ローカル Go ホスト（L0～L2）、過去 v0.26 Debian 12/13 VM | PASS（`internal/config`、`internal/daemon`、`internal/dataplane`） | 現行: ローカル L4 `NOT_RUN`。過去: v0.26 Debian 12/13 短時間 ICMP 負荷 | 単体・モデル同期 PASS、候補 L4 切替は `NOT_RUN` | Debian 12/13 配布候補でルーティング／ブリッジ経路の IPv4／IPv6 許可・拒否 L4 を再試験する（v0.49.2）。 |
| IPv4 NAT（SNAT、DNAT、静的、プール、Twice、ヘアピン） | 候補（実通信再検証待ち） | v0.49.1 ローカル Go ホスト（L0～L2）、過去 v0.12／v0.26 ラボ | PASS（ルールセット、プール、枯渇、マルチワーカーポート所有モデル） | 現行: ローカル L4 `NOT_RUN` | L1／L2 で NAT 変換情報の同期 PASS、候補 L4 切替は `NOT_RUN` | IPv4 のみ（IPv6 NAT44 は対象外）。Debian 12/13 で変換・ポート枯渇・往復別ワーカーの一意性 L4 を再試験する（v0.49.2）。 |
| NAT64、DNS64、NPTv6、CGNAT | **Experimental** | v0.49.1 ローカル Go ホスト（L0～L2） | PASS（`internal/config`、`internal/daemon`、`internal/dataplane`） | 現行: L4 `NOT_RUN` | 実 HA 切替未検証 | VPP の NAT64／NPT66 プラグインが必要。安定版化前に Debian 12/13 配布候補での L4 実通信検証が必要。 |
| インターフェース、VLAN、LACP ボンド（`ae`）、VRF、透過ブリッジ | 候補（実通信再検証待ち） | v0.49.1 ローカル Go ホスト（L0～L2）、過去 v0.26／v0.33 ラボ | PASS（`internal/config`、`internal/daemon`、`internal/dataplane`） | 現行: ローカル L4 `NOT_RUN` | 昇格／降格と VPP 再起動復旧は L1／L2 PASS、候補 L4 は `NOT_RUN` | 透過ブリッジ通信に NAT は適用しない（メンバーは L2 モード）。Debian 12/13 で VLAN／LACP／VRF／ブリッジ L4 を再試験する（v0.49.2）。 |
| ルーティング（静的／ECMP、FRR BGP／OSPF／BFD、マルチ WAN／PBR） | 候補（実通信再検証待ち） | v0.49.1 ローカル Go ホスト（L0～L2）、過去 v0.25／v0.28／v0.34 ラボ | PASS（`internal/routing`、`internal/daemon`） | 現行: ローカル L3／L4 `NOT_RUN`（FRR／VPP なし） | 経路監視降格は L1／L2 PASS、実経路切替は `NOT_RUN` | 動的経路には任意の `frr` パッケージが必要。Debian 12/13 で BGP／OSPF／マルチ WAN 切替 L3／L4 を再試験する（v0.49.2）。 |
| DoS 対策とセキュリティスクリーン | 候補（実通信再検証待ち） | v0.49.1 ローカル Go ホスト（L0～L2） | PASS（`internal/daemon`、`internal/dataplane`） | 現行: ローカル L4 `NOT_RUN` | 設定は HA 同期対象、候補 L4 は `NOT_RUN` | 実 VPP 通信でゾーン別破棄カウンタと既存セッションのバイパスを確認する（v0.49.2）。 |
| アクティブ／スタンバイ HA、冗長 Witness、差分同期、仮想 MAC | 候補（実通信再検証待ち） | v0.49.1 ローカル Go ホスト（L0～L2）、過去 v0.18／v0.30／v0.41 ラボ | PASS（`internal/ha` クォーラム、分断、同期、メンテナンス試験） | 現行: ローカル L3／L4 `NOT_RUN` | L1／L2 でスプリットブレイン防止とクォーラム PASS、候補 L4 中断時間は `NOT_RUN` | 管理ポリシーで `tcp/9443` 許可と Witness クォーラムが必要。Debian 12/13 で 2 ノード＋Witness の L4 切替を再試験する（v0.49.2）。 |
| 拠点間 IPsec と IKEv2 リモートアクセス | 候補（実通信再検証待ち） | v0.49.1 ローカル Go ホスト（L0～L2）、過去 v0.21／v0.28.1／v0.35 ラボ | PASS（`internal/daemon`、`internal/dataplane`） | 現行: ローカル L4 `NOT_RUN` | 候補でのトンネル切替は `NOT_RUN` | 実行時に `vpp-crypto-engines` が必要。Debian 12/13 でトンネル通信、再鍵、平文流出防止 L4 を再試験する（v0.49.2）。 |
| WireGuard VPN | **Experimental** | v0.49.1 ローカル Go ホスト（L0～L2） | PASS（`internal/daemon`、`internal/dataplane` ピア／失効試験） | 現行: L4 `NOT_RUN` | 実 HA トンネル切替は `NOT_RUN` | トンネル端点は IPv4 のみ（IPv6 は v1.7 予定）。Debian 12/13 での実通信・失効 L4 検証が必要。 |
| DHCPv4 サーバー／リレイ／クライアント、IPv6 DHCPv6-PD／RA | **Experimental** | v0.49.1 ローカル Go ホスト（L0～L2） | PASS（`internal/dhcp` UDP 応答、リレイ、永続化、RA 試験） | 現行: `scripts/dhcp-ipv6-live-validation.sh` は `SKIP`（root／名前空間なし） | 実 HA 切替未検証 | Debian 12/13 での名前空間／VPP 実リース・RA 検証（L3／L4）が必要（v0.49.2）。 |
| QoS 分類、DSCP マーキング、トークンバケットポリシング | **Experimental** | v0.49.1 ローカル Go ホスト（L0～L2） | PASS（`internal/qos`、`internal/daemon`、並列 QoS 試験） | 現行: `scripts/qos-live-validation.sh` は `SKIP`（VPP／iperf3 なし） | 設定は同期対象、実 HA QoS は `NOT_RUN` | VPP プラグインは DSCP マーキングとトークンバケットポリシングのみ実装。VPP のキューシェーピングと透過ブリッジ L2 QoS は未実装（Go シミュレーションのみ）。L4 検証が必要（v0.49.2）。 |
| Suricata EVE JSON リアクティブ IDS／IPS と脅威情報フィード | **Experimental** | v0.49.1 ローカル Go ホスト（L0～L2） | PASS（`internal/suricata`、`internal/threatfeed`） | 現行: `scripts/suricata-live-validation.sh` は `SKIP`（Suricata 未導入） | フィード／設定は同期対象、実 HA は `NOT_RUN` | 任意の `suricata` パッケージが必要。実 EVE アラート／再生の L4 検証が必要（v0.49.2）。 |
| Suricata インライン IPS 判定と初回パケット保持 | **Experimental** | v0.49.1 ローカル Go ホスト（L0～L2） | PASS（L0 ソースフック、L1／L2 Go パイプライン／バッファ／判定キューモデル） | 現行: `scripts/vpp-ips-live-validation.sh` は `SKIP`／**L4 `NOT_RUN`** | 実 HA は `NOT_RUN` | 保持パケットを元ワーカーへ再投入する VPP C ノード処理が未実装であり、Go モデルは意図した仕様の検証にとどまる。L4 合格まで安定版対象外。 |
| 読み取り専用 VPP Binary API（統計、セッション、QoS） | **Experimental** | v0.49.0 Debian 12 コンテナ（L3 スモーク）、v0.49.1 ローカル（L0～L2） | PASS（L0 ハンドラ確認、L1／L2 偽 RPC／モニター／再接続試験） | **v0.49.0 L3 スモーク PASS**（Debian 12／VPP 26.10 で 0・1・64・65・1,000 件のインポート済みセッション・統計・QoS 1 クラスを CLI と照合）。転送中・再起動復旧・負荷下は `NOT_RUN` | 対象外（ノードローカル API） | `go.mod` に GoVPP を含めずプローブ／CI でバインディングを生成する。静止スナップショット比較のみ対応し、先頭 12 バイトが 0 の IPv6 と IPv4 を区別できない。再起動・負荷下 L3 合格まで安定版対象外。 |
| データプレーン診断（破棄統計、traceoptions、ワーカー別カウンタ） | **Experimental** | v0.49.1 ローカル Go ホスト（L0～L2） | PASS（`internal/daemon`、パーサ／メトリクス／トレース上限試験） | 現行: **L4 `NOT_RUN`** | 対象外（ノードローカル診断） | 既知の実 VPP 通信に対し、破棄理由・適用ルール・NAT 変換・ワーカー別件数を照合する L4 検証が必要（v0.49.2）。 |
| PKI と証明書管理 | **Experimental** | v0.49.1 ローカル Go ホスト（L0～L2） | PASS（`internal/pki` CA／CRL／期限／再読込試験） | 現行: 実 TLS／VPN 更新の L3／L4 は `NOT_RUN` | 実 HA 証明書同期は `NOT_RUN` | Debian 12/13 での実管理 TLS 再読み込みと IPsec 再接続の L3／L4 検証が必要。 |
| 管理インターフェース（CLI、Web UI、NETCONF、REST、gRPC、gNMI、RBAC、rescue） | 候補（実通信再検証待ち） | v0.49.1 ローカル Go ホスト（L0～L2） | PASS（`cmd/arcafwctl`、`internal/cli`、`internal/auth`、`internal/webui`、`internal/netconf`、`internal/restapi`、`internal/grpcapi`、`internal/gnmi`） | 現行: 管理経路間の実機照合は `NOT_RUN` | 共有ロックと設定同期は L1／L2 PASS、実 HA は `NOT_RUN` | 管理経路間の共通設定整合性、RBAC、ロック、確定待ち競合、バックアップ復元は v0.49.3 で検証する。 |
| テレメトリ（Prometheus、IPFIX、Syslog、SNMPv3、PCAP、サポートバンドル） | 候補（実通信再検証待ち） | v0.49.1 ローカル Go ホスト（L0～L2） | PASS（`internal/telemetry`、`internal/snmp`、`internal/capture`） | 現行: 実コレクタとの L3／L4 照合は `NOT_RUN` | ノードローカル出力 | 実 VPP 通信に対する Prometheus／IPFIX／Syslog／SNMPv3 出力の照合を v0.49.2 で実施する。 |
| IaC 自動化（Terraform プロバイダー、Ansible モジュール） | **Experimental** | v0.49.1 ローカル Go／Python ホスト（L1） | PASS（Terraform 単体試験、Ansible `py_compile`） | 現行: 実デーモンエンドポイントへの適用は `NOT_RUN` | 実 HA 適用は `NOT_RUN` | 配布候補デーモンに対する冪等な再適用試験を v0.49.2～v0.49.3 で実施する。 |
| リリース検証、パッケージング、SBOM、CI 署名 | 候補（CI 実行確認待ち） | v0.49.1 ローカル（L0～L1）、v0.49.0 で CI 実装済み | PASS（`make release-validation` 開発プロファイル、自己試験、ライセンスレビュー、CycloneDX SBOM） | 現行: GitHub Actions の Debian 12/13 DEB 作成／導入とキーレス署名はローカル `NOT_RUN` | 対象外 | `release` プロファイル（v0.49.6）と Debian 12/13 の CI／ラボ合格まで `release_ready` は `false` を維持する。 |

### 予定／未対応機能（v0.49 系の対象外）

| 機能 | 状態 | 補足 |
| --- | --- | --- |
| 仮想ファイアウォール（Logical Systems） | 予定（v1.1） | v0.49 系は単一テナント構成 |
| L7 アプリケーション識別 | 予定（v1.2） | v0.49 系はプロトコル／ポート一致のみ |
| DNS プロキシ、DNS セキュリティ、URL フィルタリング | 予定（v1.3） | `arca-dns` 連携で計画 |
| Kubernetes／OpenStack 動的アドレスグループ | 予定（v1.4） | v0.49 系は静的／DNS アドレス帳のみ |
| EVPN／VXLAN セキュリティゲートウェイ | 予定（v1.6） | v0.49 系は VLAN と L2 ブリッジドメインのみ |
| WireGuard の IPv6 端点・ローミング | 予定（v1.7） | v0.49 系は IPv4 端点のみ |
| VPP キューシェーピングと透過ブリッジ L2 QoS | 予定（時期未定） | VPP プラグインは DSCP マーキングとトークンバケットポリシングのみ |
| 168 時間（7 日間）連続負荷試験（L6） | v1.0 後 | v1.0 リリース条件には含めず公開後に実施 |

## 過去のラボ測定記録（現行候補の L4 結果とは分離）

以下の記録は過去バージョンの隔離ラボ VM で取得した参考値であり、現行 `v0.49.1` 配布候補の L4 証拠としては数えない。

| 測定バージョン | 環境 | 検証区分 | 記録された結果 | 出典と注意点 |
| --- | --- | --- | --- | --- |
| v0.6 | Debian ラボ VM、VPP | L4（過去） | 基本的なステートフル転送と再起動安定性を確認 | [stability.ja.md](stability.ja.md)。HA、NAT ルールセット、経路制御、64 シャード化より前の構成 |
| v0.12 | Debian ラボ VM、VPP（0／1／2 ワーカー） | L4（過去） | 0w: 1145 Mbps（541.2 cps、p99 16.36 ms）、1w: 1596 Mbps、2w: 2214 Mbps | [performance.ja.md](performance.ja.md)。64 シャード化（v0.29）とストライプハッシュロック（v0.48.10）より前の測定 |
| v0.26 | Debian 12／13 amd64、4 vCPU／4 GB VM、VPP 26.10.0-58 | L3／L4（過去） | 15 秒短時間負荷で CLI 2855～3039 回成功（失敗 0）、Debian 13 で ICMP 300/300 損失 0%、デーモン／VPP 再起動約 1 秒、更新・切り戻しで設定保持 | [operations.ja.md](operations.ja.md)。短時間のスモーク負荷であり、スループット保証や全機能網羅ではない |
| v0.41.0 | ローカルホスト＋v0.26 ラボ参照 | L1／L2＋過去参照 | 自動試験 8/8 PASS、セキュリティ・互換性・HA 継続性表を整理 | [release-candidate.ja.md](release-candidate.ja.md)。新規の VM 転送測定値は取得していない |
| v0.49.0（`8622620` 起点） | 使い捨て Debian 12 コンテナ、VPP 26.10-release、GoVPP v0.13.0 プローブ | **L3** | `scripts/vpp-api-smoke.sh` PASS: 統計（0w、64 シャード）、QoS 1 クラス、インポート済み UDP セッション 0・1・64・65・1,000 件が CLI と一致 | [vpp-binary-api.ja.md](vpp-binary-api.ja.md)。インポート済みの静止スナップショット比較のみで、転送中・再起動復旧・負荷下は `NOT_RUN` |

## プラットフォーム・CI 検証状況

| 環境／対象 | ビルド・単体（L1） | プラグイン・DEB 作成（L3） | 実 VPP API スモーク（L3） | 実 VPP 通信・HA（L4） |
| --- | --- | --- | --- | --- |
| ローカル開発ホスト（macOS／Linux Go） | PASS（`make test`、`make vet`、`make release-validation`） | `NOT_RUN`（VPP 開発ヘッダなし） | `SKIP`（`vppctl`／VPP なし） | `NOT_RUN` |
| Debian 12（bookworm）amd64＋VPP 26.10 | CI 定義済み（`validation.yml`、`release.yml`） | CI 定義済み（ローカル `NOT_RUN`） | CI 定義済み、v0.49.0 手動コンテナ L3 PASS | v0.49.2 候補ラボ待ち |
| Debian 13（trixie）amd64＋VPP 26.10 | CI 定義済み（`validation.yml`、`release.yml`） | CI 定義済み（ローカル `NOT_RUN`、FD.io bookworm リポジトリ併用） | CI 定義済み（ローカル `NOT_RUN`） | v0.49.2 候補ラボ待ち |
| 物理 NIC（L5） | 対象外 | 対象外 | 対象外 | `NOT_RUN` |
| 168 時間連続負荷（L6） | 対象外 | 対象外 | 対象外 | v1.0 公開後 |

コードから観測までの詳細な追跡結果は[実装・検証範囲の棚卸し（v0.48.26）](feature-review.ja.md)、自動判定レポートは[リリース検証](release-validation.ja.md)を参照。
