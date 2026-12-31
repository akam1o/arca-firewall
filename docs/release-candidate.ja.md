# リリース候補検証（v0.41.0）

[English](release-candidate.md) | 日本語

v0.41 では v0.26 の運用ベースラインをリリース候補検証として再実施し、自動化された
セキュリティ／互換性の結果を、ホスト／ラボ手順および既存の性能・HA ベースラインと
あわせて公開します。ホスト非依存の検査はリリース候補で実行済みです。VPP／VM に依存
する測定は Debian 12／13 のラボホストが必要で、下記スクリプトで再現できます。ローカル
開発ホストから新たな転送性能やフェイルオーバー時間の数値は主張しません。

## 候補と検証環境

- 候補: `v0.41.0` ソースツリー／タグ、Debian パッケージビルドスクリプト。
- ローカル検証ホスト: Go ツールチェーンを持つ開発ホスト（VPP／VM ラボなし）。
  ホスト非依存検査は `scripts/release-validation.sh --version 0.41.0` で実行しました。
- ラボベースライン参照: Debian 12／13 amd64、FD.io VPP 26.10、4 vCPU / 4 GB VM
  （[operations.ja.md](operations.ja.md) の v0.26 ベースライン）。

## 自動検証結果（本候補で実行）

`scripts/release-validation.sh --version 0.41.0` の結果概要:

| 検査 | 結果 |
| --- | --- |
| `go test ./...` | PASS |
| `go vet ./...` | PASS |
| 追跡 Go ファイルの `gofmt` 検査 | PASS |
| `arca-firewalld`／`arcafwctl`／`arcafw-witness` の Linux amd64 クロスビルド | PASS |
| Terraform プロバイダーテスト | PASS |
| Ansible `py_compile` | PASS |
| シェル構文（`bash -n scripts/*.sh`） | PASS |
| `git diff --check` | PASS |
| 合計 | `pass=8 fail=0` |

Go テスト全体で、設定互換／旧バックアップ、CLI、NETCONF／YANG／部分更新、gNMI、
REST／Web／Terraform、HA の Witness／クォーラム／セッション同期、IPsec／WireGuard、
NAT／NAT64／NPTv6／CGNAT、Suricata インライン IPS、ポリシー影響分析、Web UI
エディター／トレース、テレメトリ、セキュリティ／RBAC を確認しています。

## セキュリティ検証

| 領域 | 結果 | 根拠 |
| --- | --- | --- |
| 認証（ローカル、RADIUS／TACACS+／OIDC、mTLS、API トークン） | PASS | `internal/auth`、`internal/restapi`、`internal/webui`、`internal/grpcapi` テスト |
| RBAC／スコープ検査と CSRF | PASS | Web／REST／gRPC／NETCONF テスト、RBAC 無効時の変更拒否 |
| 秘密情報の伏せ字（PSK、鍵、トークン） | PASS | バックアップ／監査／表示／API／Web スナップショットの伏せ字テスト |
| 共有設定ロックと古い候補の拒否 | PASS | CLI／NETCONF／Web／REST の競合テスト（`lock-denied`、`candidate changed`、HTTP 409） |
| TLS／mTLS と管理送信元許可リスト | PASS | REST／Web／NETCONF／管理テスト |
| Suricata インライン IPS の障害方針とタイムアウト | PASS | インライン判定タイムアウト／失敗テスト |
| リリース候補スクリプト検査 | PASS | `scripts/release-validation.sh` |

## 互換性検証

| 領域 | 結果 | 根拠 |
| --- | --- | --- |
| v0.1～v0.40 の設定 JSON スキーマと旧エイリアス | PASS | `internal/config` 互換テスト、旧バックアップチェックサムテスト |
| CLI の SRX 階層と従来の短縮構文 | PASS | `internal/cli`、`cmd/arcafwctl`、設定往復テスト |
| NETCONF 全体置換、部分 `edit-config`、YANG ケイパビリティ | PASS | `internal/netconf` の往復／部分更新／競合テスト |
| gNMI の Capabilities／Get／Set／Subscribe | PASS | `internal/gnmi` テスト |
| REST 全体適用、個別ゾーン／ポリシー、Terraform プロバイダー | PASS | `internal/restapi`、`internal/daemon`、プロバイダーテスト |
| Web UI 候補ワークフロー、構造化エディター、トレース | PASS | `internal/webui`、`internal/daemon` テスト |
| v0.26 運用ベースライン（Debian 12／13、更新／切り戻し／復旧） | 参照ベースライン記録済み | [operations.ja.md](operations.ja.md) |

## 性能ベースライン

v0.12／v0.29 のラボ測定が記録済みの性能ベースラインです
（[performance.ja.md](performance.ja.md) 参照）。VPP ワーカー数別の転送測定は
ホスト／ラボ依存のため、候補パッケージで v0.12 と同じ手順を再実施してください:

| VPP ワーカー | スループット（v0.12 ベースライン） | 接続/秒 | 接続 p99 | 保持中セッション |
| --- | --- | --- | --- | --- |
| 0 | 1145 Mbps | 541.2 | 16.36 ms | 248 |
| 1 | 1596 Mbps | 513.6 | 24.14 ms | 239 |
| 2 | 2214 Mbps | 449.2 | 16.28 ms | 250 |

v0.29 はグローバルロックを 64 シャードのセッション／NAT／カウンタテーブルへ置き換え
ました。v0.29 候補の測定は同じ条件のリリース候補ホストで再実施し、この表と併記する
必要があります。

## HA 継続性マトリクス

| シナリオ | 期待する継続動作 | 根拠／ガイド |
| --- | --- | --- |
| アクティブのデーモン停止／クラッシュ | VPP プラグインリースが失効し転送停止。スタンバイが Witness クォーラムを取得して昇格 | [ha.ja.md](ha.ja.md)、`internal/ha` テスト |
| アクティブの VPP 再起動 | インターフェースユニットがインターフェース／アドレスを再作成し、デーモンがポリシーを再適用。復旧まではフェイルクローズ | [operations.ja.md](operations.ja.md)、[network.ja.md](network.ja.md) |
| 3 台中 1 台の Witness 障害 | クォーラム（2/3）が残る限りアクティブは転送継続 | `internal/ha` クォーラムテスト、[ha.ja.md](ha.ja.md) |
| Witness クォーラム喪失 | アクティブはフェイルクローズで降格。クォーラム重複によりスプリットブレインを防止 | `internal/ha` 分断テスト |
| ピア同期失敗 | 失敗後に完全セッション再同期を送信し、スタンバイが設定／セッションを適用 | [ha.ja.md](ha.ja.md)、`internal/ha` テスト |
| 経路監視失敗 | 設定回数の失敗後にアクティブが降格し、正常なスタンバイが昇格 | [ha.ja.md](ha.ja.md) |
| メンテナンスモード／ローリング更新 | アクティブがドレインしてリースを解放し、スタンバイが昇格。クォーラムを保ちつつ 1 ノードずつ更新 | [ha.ja.md](ha.ja.md) |
| アクティブでの設定コミット | 通常の検証／適用／永続化経路でスタンバイへ設定同期 | [ha.ja.md](ha.ja.md)、デーモンテスト |
| セッションフェイルオーバー | IPv4／IPv6 セッション（NAT 端点、タイムアウト、VRF を含む）をスタンバイへ同期 | [ha.ja.md](ha.ja.md)、`internal/ha` テスト |

## 運用・更新・復旧ガイド

ホスト依存の検証は Debian 12／13 と候補パッケージで再現できます:

```
# 候補パッケージをビルド／導入（VPP 26.10 ヘッダとプラグイン .so が必要）
scripts/build-deb.sh 0.41.0
sudo dpkg --force-confdef --force-confold -i dist/arca-firewall_0.41.0_amd64.deb
sudo systemctl restart vpp

# 候補で v0.26 ベースライン手順を実行:
sudo scripts/operational-baseline.sh candidate
# 候補と前バージョンのパッケージで更新／切り戻しを往復:
sudo scripts/operational-baseline.sh candidate dist/arca-firewall_0.41.0_amd64.deb dist/arca-firewall_0.40.0_amd64.deb
```

`candidate` は `check`（バージョン／サービス／status／メトリクス／バックアップ復元／
描画）、`load`（CLI／制御プレーン同時負荷と任意の通信コマンド）、`recovery`
（デーモンと VPP 再起動確認）、パッケージ指定時は設定保持付きの更新／切り戻しを実行
します。v0.26 の手順と Debian 12／13 の記録結果は
[operations.ja.md](operations.ja.md) に残しており、更新／切り戻し／復旧手順は同じです。

## 既知の制約

- ローカル検証ホストでは VPP／VM ラボ試験を実行できないため、ワーカー数別転送性能、
  複合障害時の中断時間、HA フェイルオーバー時間の新しい数値は上記スクリプトで
  Debian 12／13 の候補ホストにて記録する必要があります。
- 168 時間連続負荷試験は v1.0 公開後の計画です。
- 既存機能の制約は [operations.ja.md](operations.ja.md) と各機能ガイドに集約しています。
