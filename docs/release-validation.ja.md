# リリース判定の自動化（v0.48.7）

[English](release-validation.md) | 日本語

`make release-validation` は開発用。終了コードと JSON の `checks_passed` は開発用必須試験の成否を示す。末尾の旧版の数値は当時の判定結果。

`make release-validation` は `scripts/release-validation.sh` を実行し、必須・任意の
試験を集計して、公開可否を JSON、JUnit XML、Markdown で出力します。

## 使い方

```
make release-validation
# または
scripts/release-validation.sh --version 0.48.7 --report-dir build/validation-report
```

環境変数:

- `GO`（既定 `go`）、`PYTHON`（既定 `python3`）
- `ARCA_ROUTER_DIR` 任意の arca-router チェックアウト（CLI 比較試験用）
- `ARCA_VALIDATION_FORCE_SKIP` 必須チェック名のカンマ区切り。該当チェックを `SKIP` に
  して公開判定が失敗することを試験するために使用
- `KEEP_TMP=1` クロスビルド用一時ディレクトリを保持

## チェックと公開可否

必須チェック（すべて `PASS` が必要。`FAIL`、`SKIP`、`NOT RUN`、欠落は公開を阻止）:

- `go-test`、`go-vet`、`gofmt-check`
- `cross-build-linux-amd64`
- `terraform-provider-tests`、`ansible-py-compile`
- `shell-syntax`、`git-diff-check`
- `license-review`、`sbom-generate`（v0.49.0 のライセンスレビューと CycloneDX SBOM 生成）
- `cli-consistency`（共通 CLI 受入試験。スクリプト内で任意の arca-router 比較を実行）

任意のラボチェック（報告対象。`SKIP`／`FAIL` でも公開を阻止しない）:

- `dhcp-ipv6-live-validation`
- `qos-live-validation`
- `suricata-live-validation`
- `vpp-binary-api-validation`
- `vpp-ips-live-validation`

レポートには次を含みます:

- 環境: OS、ホスト名、Go バージョン、git コミット／dirty、時刻、バージョン
- 個別チェック: 名前、必須フラグ、状態（`PASS`、`FAIL`、`SKIP`、`NOT RUN`）、所要時間、
  未実施／失敗理由、コマンド
- 必須／任意ごとの集計
- 公開を阻止するチェック一覧と `release_ready` 真偽値

出力ファイル:

- `validation-report.json`
- `validation-report.xml`（JUnit XML。必須の `SKIP`／`NOT RUN` は failure として出力し
  CI で公開を阻止）
- `validation-report.md`

`checks_passed` は必須の開発チェックがすべて `PASS` の場合のみ `true` となり、その場合に
終了コード `0` です。必須の `FAIL`、`SKIP`、`NOT RUN`、欠落がある場合は非ゼロで終了します。
開発用の `release_ready` は `false` です。v0.49.3～v0.49.6 の `release` 判定では
`scripts/release-gate.py` が同一コミットの開発用必須試験と main の Validation 全ジョブを照合し、全件合格時のみ `true` とします。
検証が残る機能は Experimental です。v0.49.7 以降は実通信・HA・性能試験を含む判定が必要です。GitHub Release ワークフローは
Debian 12/13 のパッケージ作成・導入・VPP API スモークマトリクスを実行し、チェックサム、
SBOM、ライセンスレビュー、検証報告書、Sigstore 署名を公開します。詳細は
[release-automation.ja.md](release-automation.ja.md) を参照してください。

## 自己試験

```
make release-validation-selftest
# または scripts/release-validation-selftest.sh
```

合成した必須成功、必須スキップ／失敗、任意スキップのチェックで `--self-test` を実行し、
非ゼロ終了と JSON／JUnit XML／Markdown の `NOT READY`、`release_ready: false`、必須
スキップの阻止／failure 記載を確認します。v0.48.7 のローカル検証では自己試験が成功し、
`make release-validation` は `pass=9 fail=0 skip=3 notrun=0 ready=true` を報告しました
（ローカルホストでは root／VPP／Suricata がないため任意のラボチェック 3 件がスキップ）。
