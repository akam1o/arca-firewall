# 自動ビルドとリリース配布（v0.49.0）

[English](release-automation.md) | 日本語

v0.49.0 では Debian 12／13 向けの CI ビルド・導入確認と、チェックサム、SBOM、
ライセンスレビュー、検証報告書、Sigstore 署名を公開する GitHub Releases ワークフローを
追加します。

## CI ワークフロー

- `.github/workflows/validation.yml`（push／pull request）
  - `go`: `make release-validation-selftest`、`make release-validation`、
    `go test -race ./...`、ライセンスレビュー、SBOM 生成を実行し、検証報告書と
    リリースメタデータを成果物として保存します。
  - `vpp`: Debian `bookworm`（12）と `trixie`（13）コンテナのマトリクスです。
    VPP 26.10 を導入し、`vppapigen` で `arca_fw.api` の C ヘッダ／JSON を生成して
    `arca_fw_plugin.so` をコンパイルし、生成 Go バインディングで GoVPP プローブを
    ビルドします。Debian パッケージを作成・導入し、導入プラグインを確認後、VPP API
    スモークテスト（プラグインロード、API メッセージ登録、実 GoVPP による統計／
    セッション／QoS と CLI の照合）を実行して候補パッケージを保存します。
- `.github/workflows/release.yml`（タグ `v*`）
  - `validate`: Debian 12/13 のビルドと `ci` 集計ジョブを含む `validation.yml` を再利用します。
  - タグ作成前に[実測手順](release-validation.ja.md)を実行し、ドラフトに `lab-evidence.json` を添付します。再ビルドした両パッケージのハッシュ一致と `release` 判定の合格が必須です。パッケージが変化した場合は再測定してください。
  - `publish`: `scripts/release-artifacts.sh` でリリース成果物をまとめ、各成果物を
    キーレス Sigstore（`cosign sign-blob --bundle`、OIDC `id-token: write`）で署名し、
    GitHub Release を作成します。

## CI の VPP リポジトリに関する注意

- FD.io は VPP 26.10 の Debian 12（`bookworm`）向けパッケージを公開しています。
  CI マトリクスは使い捨ての Debian 12／13 コンテナで同スイートを `[trusted=yes]`
  付きで導入します（Debian 13 の `sqv` がリポジトリの旧 SHA-1 メタデータ署名を
  拒否するため）。これは CI 専用の導入回避策で、両 Debian 版でパッケージ作成と
  スモークテストを実施します。

## リリース成果物

`scripts/release-artifacts.sh --artifacts-dir <dir> --version <v> --report-dir <dir> --output-dir <dir> [--sign]`
は次を生成します。

- v0.49.3 の次版から `arca-firewall_<version>-1.debian12_amd64.deb` と `arca-firewall_<version>-1.debian13_amd64.deb`。各 OS 上で `DEBIAN_MAJOR=12 make deb` または `DEBIAN_MAJOR=13 make deb` で作成します。CLI は Debian リビジョンを除いたバージョンを表示します。
- `SHA256SUMS` と `release-manifest.json`（名前、サイズ、SHA-256）
- `sbom.cdx.json`（CycloneDX 1.5）と `sbom-terraform-provider.cdx.json`
- `license-review.md`
- `validation-report.json`、`.xml`、`.md`
- `--sign` 指定時: 各成果物の `<asset>.sigstore.json` バンドル

ローカルホストには VPP／GoVPP ラボがなく、GitHub Actions やキーレス署名も実行できない
ため、ローカル検証はスクリプト構文、チェックサム／マニフェスト／SBOM 生成、文書・
ワークフローテスト、`make release-validation` までです。実際の Debian 12／13 CI 実行と
Sigstore 署名はタグの GitHub Actions 実行で確認する必要があり、ローカルでは合格と
主張せず NOT_RUN と記録します。

## パッケージングとライセンスレビュー

- `make deb` はビルド済み VPP プラグインと `packaging/debian/` のメタデータで Debian
  パッケージを作成します。
- `scripts/license-review.sh` と `docs/license-review.md` が依存ライセンスを記録します。
  プロジェクト自体のライセンスファイルは保守担当者が別途選択する必要があります。
