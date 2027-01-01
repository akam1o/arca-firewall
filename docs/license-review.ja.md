# ライセンスレビュー（v0.49.0）

[English](license-review.md) | 日本語

v0.49.0 では自動配布の前にビルド依存と実行時コンポーネントのライセンスを確認します。
`scripts/license-review.sh` はメインバイナリと Terraform プロバイダーの Go ビルド
依存を列挙し、ライセンスファイルを判定して、不明または不許可のライセンスで失敗します。

## 概要

- メイン Go バイナリ: `openconfig/gnmi`、`grpc`、`protobuf`、`golang.org/x/*`
  と関連する推移的依存は Apache-2.0、BSD-3-Clause、MIT です。
- Terraform プロバイダー: HashiCorp Terraform plugin SDK 系は MPL-2.0（ファイル単位の
  弱いコピーレフト）または MIT／Apache-2.0／BSD-3-Clause です。プロバイダーは
  Debian パッケージとは別に配布されます。
- VPP 26.10 と `vpp-dev` は Apache-2.0 です。`arca_fw` プラグインは VPP ヘッダに
  対してビルドされ、実行時に VPP へロードされます。
- Debian 実行時依存（`nftables`、`conntrack`、`iproute2`）と任意プロセス
  （`Suricata`、`FRR`）は GPL-2.0 で、別パッケージ／別プロセスのまま使用し、
  arca-firewall のバイナリにはリンクしません。
- Go ツールチェーンは BSD-3-Clause で、ビルド済みバイナリは静的リンクです。
- **プロジェクトライセンス:** リポジトリには arca-firewall 自体のライセンスファイルが
  まだありません。公開配布前にプロジェクトライセンスの決定が必要です。本レビューでは
  選択しません。

## コマンドとレポート

```
make license-review   # build/release/license-review.md を生成
make sbom             # build/release/sbom.cdx.json を生成
```

`scripts/generate-sbom.sh` は Go ビルド依存、VPP、Go ツールチェーン、必要に応じて
Terraform プロバイダーの CycloneDX 1.5 JSON を生成します。リリースワークフローは
SBOM とライセンスレビュー報告をリリース成果物に含めます。正確なモジュールバージョンと
判定ライセンスは生成された詳細レポートを参照してください。

## 検証

- ローカルで `scripts/license-review.sh` がメインバイナリと Terraform プロバイダーに
  対して合格し、`scripts/generate-sbom.sh` が有効な CycloneDX JSON を生成しました。
- ライセンス判定は Go モジュールキャッシュ内の LICENSE／COPYING ファイルに基づきます。
  CI はクリーンチェックアウトから両レポートを再生成し、新しい依存が不明なライセンスを
  使う場合は確認・文書化までチェックを失敗させます。
- ローカルでの CI 署名／パッケージ実行は NOT_RUN です。詳細は
  [release-automation.ja.md](release-automation.ja.md) を参照してください。
