# 実装・検証範囲の棚卸し（v0.48.26）

[English](feature-review.md) | 日本語

v0.48.26 では新機能追加を止め、全機能を設定入力から検証・適用、実行結果の観測まで
追跡し、未接続箇所、必要な検証区分、実施結果、残課題、サポート区分を v0.49.1 の
機能対応表向けに記録します。

検証区分は L0 ソース確認、L1 単体試験、L2 モデル・モック、L3 実プロセス結合、L4 VPP
実通信、L5 物理 NIC、L6 長時間負荷です。

## 調査方法と範囲

- Go/C ソースの `TODO`、`FIXME`、空実装・スタブハンドラ、panic プレースホルダを検索し
  ました（該当なし）。ただし生成 API コードとラボ専用スクリプトはローカルで
  コンパイル／実行されないため、下記の未接続箇所として扱います。
- 設定入力（`internal/config`、`internal/schema`）、検証・適用（`internal/daemon`、
  `internal/dataplane`）、VPP プラグイン適用／スナップショット
  （`vpp-plugin/arca_fw.c`、`arca_fw_api_handlers.c`）、観測（`show security ...`、
  メトリクス、イベント、Binary API）を追跡しました。
- モデル／モック／ソースフック依存のテストを確認し、L0/L1/L2 の証拠として扱い、
  L3/L4 の実転送証拠とは数えていません。
- ローカルホストで `make release-validation` を実行し、任意のラボスクリプトは
  vppctl／VPP 26.10／GoVPP／Suricata／root がないため `SKIP` でした。

## 機能の追跡とサポート区分

| 機能 | 設定入力 → 検証・適用 → 観測 | 実施結果（v0.48.26 ホスト） | 必要／不足している証拠 | 残課題 | サポート区分 |
| --- | --- | --- | --- | --- | --- |
| ポリシー・ゾーン・スクリーン・アドレスブック | `set security ...` → schema／設定検証 → デーモン適用／VPP CLI → `show security policies/zones/address-book`、イベント | L0/L1/L2（Go テスト、偽データプレーン） | 配布候補での経路別 L4 既知通信の許可／拒否 | Debian／VPP ラボで v0.48.25 候補を再試験 | 実通信再検証待ち |
| NAT（SNAT／DNAT／静的／CGNAT）、NAT ポート所有 | NAT ルール → 検証 → VPP 設定／適用 → `show security nat ...`、セッション変換情報 | L0/L1/L2 | L4 変換／ポート枯渇、マルチワーカー一意性 | 往復別ワーカー試験を含め候補で再試験 | 実通信再検証待ち |
| セッション・タイムアウト | `set security flow ...` → 検証 → VPP プラグイン → `show security flow session`、イベント | L0/L1/L2 | L4 セッション作成／期限切れ／タイムアウト | 候補で再試験 | 実通信再検証待ち |
| IPS インライン判定・初回パケット保持 | `inspection drop|pass`、インライン設定 → デーモン／VPP 設定 → `show security flow drop-statistics`、`arca-fw show inline/datapath` | L0 ソースフック、L1/L2 Go パイプライン／モデル、**L3/L4 NOT_RUN** | L4 ルーティング／ブリッジ IPv4／IPv6 の UDP データグラムと初回 TCP SYN の一度だけ許可／拒否なし（再送なし）、満杯／期限切れ／リロード回収 | 元ワーカーへの保持スロット実再投入を VPP C に実装し、ラボで `scripts/vpp-ips-live-validation.sh` を実行 | **Experimental**（実 L4 NOT_RUN） |
| QoS 分類・ポリシング・シェーピング／バイパス | `set class-of-service ...` → 検証 → VPP 設定 → `show qos`、`show security qos ...` | L0/L1/L2、ライブスクリプト `SKIP` | L4 クラス別パケット／バイト／破棄、キューの上限 | 候補で `scripts/qos-live-validation.sh` を再実行 | 実通信再検証待ち |
| DHCP サーバ／リレー／永続化（IPv4／IPv6） | `set system services dhcp ...` → 検証 → デーモン／DHCP → リース／イベント／メトリクス | L0/L1/L2（E2E／永続化 Go テスト）、ライブ `SKIP` | Debian／VPP での L3/L4 DHCPv4／DHCPv6 リースと永続化 | ラボで `scripts/dhcp-ipv6-live-validation.sh` を実行 | 実通信再検証待ち |
| Suricata IPS 評価器・ライブアダプター | Suricata 設定 → 検証 → 評価器／ソケット → アラート／イベント／メトリクス | L0/L1/L2、ライブ `SKIP`（Suricata 未導入） | L4 Suricata EVE アラート／再生と判定時間 | ラボの Suricata で `scripts/suricata-live-validation.sh` を実行 | 実通信再検証待ち |
| VPP Binary API（統計／セッション／QoS） | `arca_fw.api` → 生成 API ハンドラ／スナップショット → GoVPP 互換リーダー／モニター → バイナリ／CLI 比較 | L0 ハンドラ／ビルドソースフック、L1/L2 偽 RPC／再接続テスト、**L3 NOT_RUN** | L3 VPP 26.10 プラグインロード、登録メッセージ表、実ソケットでの生成 GoVPP バインディング、既知通信の CLI 照合、VPP 再起動後の再接続 | ラボビルドで生成 GoVPP アダプターを確認、64 セッション／32 QoS の固定バッチを超えるダンプのストリーミング対応、`scripts/vpp-binary-api-validation.sh` 実行 | **Experimental**（実 L3 NOT_RUN） |
| データプレーン診断（破棄統計、traceoptions、ワーカー別カウンタ） | `set security flow traceoptions ...` → 検証 → トレース記録／上限、`show security flow drop-statistics/traceoptions`、プラグイン `WORKER` カウンタ → Prometheus | L0/L1/L2（Go テスト、パーサ／メトリクス、ソースフック）、**L4 NOT_RUN** | L4 既知通信に対する破棄理由・適用ルール・NAT 変換・ワーカー別件数の照合 | ラボ既知通信でプラグインのワーカー／破棄カウンタを照合し候補で実行 | **Experimental**（実 L4 NOT_RUN） |
| ルーティング・インターフェース・ブリッジ・PBR | `set interfaces/routing-options ...` → 検証 → デーモン／VPP → `show route/interfaces` | L0/L1/L2、過去のラボ文書 | 候補でのルーティング／ブリッジ IPv4／IPv6 と経路切替の L4 | v0.49.2 ラボマトリクスで再実行 | 実通信再検証待ち |
| VPN（IPsec、IKE、WireGuard） | `set security ipsec/wireguard ...` → 検証 → デーモン／VPP → `show security ipsec/wireguard` | L0/L1/L2、過去のラボ文書 | 候補での L4 トンネル通信、再鍵、HA／切替 | Debian 12/13 ラボで再実行 | 実通信再検証待ち |
| HA・Witness・セッション同期 | `set system ha ...` → 検証 → デーモン同期 → `show system ha` | L0/L1/L2、過去のラボ文書 | 候補での L3/L4 切替中断時間、セッション／NAT 同期 | v0.49.2 HA ラボで再実行 | 実通信再検証待ち |
| CLI・NETCONF・REST・gRPC・gNMI・Web UI | 共通設定スキーマ／パーサ → 候補／確定／ロック → 各管理経路と `show` 出力 | L0/L1/L2（Go テスト）、経路間ラボ未再実行 | 共通設定、RBAC、ロック、確定待ち競合、バックアップ復元の照合 | v0.49.3 整合性マトリクスを実施 | 実通信再検証待ち |
| Terraform プロバイダー／Ansible | プロバイダー／Ansible → REST／CLI → 設定／状態 | L1 単体試験、`py_compile` | 冪等再適用とラボ実エンドポイント試験 | ラボの候補デーモンで実行 | 単体検証のみ |
| リリース検証・パッケージング | `make release-validation`、スクリプト、Debian パッケージ情報、`.github/workflows/validation.yml`／`release.yml` | L0/L1 必須チェック PASS（ライセンスレビュー／SBOM を含む）、任意ラボ `SKIP`、DEB 作成／導入と GitHub Actions／署名はローカル未実行 | CI の VPP プラグインビルド、DEB 12/13 作成／導入、実通信 release プロファイル、CI キーレス署名 | GitHub Actions で v0.49.0 ワークフローと署名付き成果物を実行確認し、release プロファイルを実装 | CI ワークフロー実装済み、ローカルは開発プロファイルのみ |

## 未接続箇所とレビュー結果

- **空実装・未登録／未使用ハンドラ:** Go/C に TODO／FIXME／panic の空実装は
  ありません。`arca_fw_api_handlers.c` は `arca_fw.api.c` と
  `setup_message_id_table()` で生成ハンドラをプラグインメッセージ ID オフセット付きで
  登録するようにしましたが、VPP ヘッダ／生成 API がある場合のみ
  （`ARCA_FW_HAVE_GENERATED_API`）コンパイルされるため、ローカル検証では登録を
  証明できません。
- **ビルド対象外のコード:** 生成 API ハンドラと GoVPP ライブトランスポートは
  ラボ／ビルド条件付きです。GoVPP モジュールは `go.mod` にないため、リポジトリは
  トランスポート非依存の `VPPBinaryRPC` リーダーと偽 RPC を使うテストのみを同梱して
  います。
- **実処理に反映されない設定:** 新設定（`security flow traceoptions`、フロー破棄
  統計、QoS／QoS バイパス、DHCP、Suricata オプション）は Go 設定／スキーマテストで
  確認していますが、全設定の VPP プラグイン適用は L4 ラボ検証が必要です。IPS の保持
  スロットは上限付きでパケット内容／メタデータを保存し解放／回収を記録しますが、
  保持パケットを元ワーカーへ再投入する VPP ノード処理は C に未実装です。Go モデルは
  意図した動作の証明に限られます。
- **モデル／モック依存のテスト:** 初回パケットパイプライン、非同期判定キュー、
  Binary API モニター／再接続、破棄統計、トレース上限は Go モデル／偽実装／
  ソースフックを使用しており、L0/L1/L2 と明記し、実転送証拠とは扱いません。
- **API・文書と実装の差異:** `arca_fw_sessions_dump`／`qos_dump` ハンドラは 1 回の
  要求で最大 64 セッション／32 QoS クラスを返します。全件ストリーミングやページングは
  残課題です。文書では v0.48.25 の Binary API と IPS を **Experimental** とし、
  L3/L4 を `NOT_RUN` と記録しています。過去のラボ結果は現候補の結果と分けて扱います。
- **未実施試験と理由:** `vpp-binary-api-validation` と `vpp-ips-live-validation` は
  `SKIP`（vppctl なし、VPP 26.10／GoVPP ラボなし）、`qos-live-validation`、
  `dhcp-ipv6-live-validation`、`suricata-live-validation` は `SKIP`（root／VPP／
  Suricata なし）、DEB 作成／導入、物理 NIC（L5）、168 時間連続負荷（L6）はローカル
  `NOT_RUN` です。合格として扱っていません。

## 安定版サポート前に必要な証拠

- VPP 26.10 での GoVPP 実接続と API 登録／照合、再起動後の再接続の L3 証拠。
- ルーティング／ブリッジ IPv4／IPv6 の IPS 初回パケット配送（UDP データグラムと
  初回 TCP SYN）の L4 証拠（拒否なし、一度だけ配送、満杯／期限切れ／リロード回収、
  古い判定の無効化）。
- 既知通信に対する破棄理由・適用ルール・NAT 変換・ワーカー別パケット数の L4 証拠。
- DHCP、QoS、Suricata、HA、VPN、ルーティングについて Debian 12/13 で配布候補の L4
  再試験を実施し、v0.49.1 機能対応表で安定版と記載する前に確認する。

関連文書: [vpp-binary-api.ja.md](vpp-binary-api.ja.md)、
[suricata.ja.md](suricata.ja.md)、[diagnostics.ja.md](diagnostics.ja.md)、
[release-validation.ja.md](release-validation.ja.md)。
