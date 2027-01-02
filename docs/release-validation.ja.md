# リリース判定の自動化（v0.48.7）

[English](release-validation.md) | 日本語

## v0.49.8 の公開判定

| `PROFILE` | 必須条件 | `release_ready` |
|---|---|---|
| `development`（既定） | Go テスト・vet など 11 件。既存のラボ補助試験 5 件は任意 | 常に false |
| `ci` | 上記 11 件の結果と出所、race、Debian 12/13 のプラグインビルド・DEB 導入・実ソケット試験（計 15 件） | 常に false |
| `release` | CI に加え、両 OS の実測一覧と各 7 件を再検証（計 30 件） | 全件 PASS 時のみ true |

集計時はクリーンな Git 作業ツリー、完全なコミット ID、バージョン、DEB の SHA-256 を照合します。必須項目の欠落・重複・SKIP・失敗・不正な測定値は公開を阻止します。`make release-validation-selftest` は不合格報告書が署名直前にも拒否されることを検査します。

### タグ作成前の手順

同じコミットの Validation 実行を使います。Linux amd64 の専用 VM 2 台で VPP 26.10、iproute2、Python 3、ethtool、sudo を用意します。

```sh
gh run download "$RUN_ID" -D build/evidence
make release-validation PROFILE=ci
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o af.test ./internal/dataplane
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o daemon.test ./internal/daemon
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o ha.test ./internal/ha
```

各 VM の専用ディレクトリに上記バイナリ、`scripts/release-lab.sh`、`scripts/vpp-*`、実行可能な `./ethtool`、対応する `candidate-*` の DEB と `SHA256SUMS` を配置。チェックサムの `dist/` を取り除き、`bash release-lab.sh "$SHA" 0.49.8` を実行します。異常終了したログを再利用しないでください。

- [整合性と警報](dataplane-health.ja.md)の実測を `alarms.log` に記録し、HA 同期と稼働設定の一致も確認します。

- IPv4/IPv6 ルーティング・ブリッジ、実 API/CLI、ルーティング時の QoS gold 16 件・736 バイト・破棄 0 を照合します。
- IPS は UDP と初回 SYN の許可・拒否 16 通りを照合。DHCPv4 は Go エンジンのソケットを VPP 両側の名前空間に置き、直接 6・リレー 4・転送 4 パケットと更新・永続化を確認します。HA は VM 内の 2 VPP と Witness で旧系遮断と SNAT 33 往復を確認します。
- [別 VM の TRex 手順](vpp-binary-api.ja.md)で各 OS を DUT にし、`vpp-trex-run.py` に `v2 --commit --release-lab --pps 128000` を指定します。各 5 秒・20 commit、未着ゼロ、指定負荷の 95% 以上が必要です。各 OS の `logs/` をローカルの `build/lab/12/`、`build/lab/13/` に回収し、TRex の出力を各ディレクトリの `trex-128000.log` に保存します。256k pps は公開可否に影響しない参考試験とし、未着を含む結果をリリースノートに別記します。

```sh
python3 scripts/validation_profiles.py build/evidence build/lab
make release-validation PROFILE=release
```

測定者は元ログと `build/evidence/lab-evidence.json` の公開内容を確認します。公開承認後に同ファイルを GitHub Release ドラフトに添付してからタグを push します。実測値の出所は権限を持つ測定者を信頼します。タグ CI が再度照合し、署名して公開します。物理 NIC、VM 電源断、長時間負荷や DHCPv6-PD の実回線はこの判定の対象外です。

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

`checks_passed` は選択したプロファイルの必須チェックがすべて `PASS` の場合のみ `true` となり、その場合に
終了コード `0` です。必須の `FAIL`、`SKIP`、`NOT RUN`、欠落がある場合は非ゼロで終了します。
開発用の `release_ready` は `false` です。v0.49.3～v0.49.6 の `release` 判定では
`release.yml` が同じタグで `validation.yml` を呼び出し、開発用必須試験と CI 全件が合格した場合のみ配布用報告書で `true` とします。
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
