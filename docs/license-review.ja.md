# サードパーティライセンスのレビュー

[English](license-review.md) | 日本語

サードパーティの依存関係のライセンスを確認する方法と、ソフトウェア部品表（SBOM）を生成する方法を説明します。レビューの対象は、バイナリーに組み込まれる Go モジュールと、arca-firewall と組み合わせて使う実行時のコンポーネントです。arca-firewall 自体のライセンスは Apache License 2.0 で、本文は最上位の [`LICENSE`](../LICENSE) ファイルです。

## コマンド

```sh
make license-review   # writes build/release/license-review.md
make sbom             # writes build/release/sbom.cdx.json
```

`make` のターゲットは、次のスクリプトを実行します。

```text
scripts/license-review.sh [--report <file>]
scripts/generate-sbom.sh [--output <file>] [--version <version>] [--module-dir <dir>] [--component <name>]
```

どちらのスクリプトにも `go` と `python3` が必要です。別のコマンドを使う場合は、環境変数 `GO` と `PYTHON` で指定します。モジュールがモジュールキャッシュにない場合、`go` がダウンロードします。

| スクリプト | 成功時 | 失敗時 |
|---|---|---|
| `scripts/license-review.sh` | `PASS: license review (<file>)` を出力し、終了コードは 0 です。 | 確認が必要なライセンスがある場合は、`FAIL: <n> dependency license(s) require review:` とモジュールごとの行を出力し、終了コードは 1 です。どちらの場合もレポートは書き出されます。 |
| `scripts/generate-sbom.sh` | `SBOM: <file> (<n> components)` を出力し、終了コードは 0 です。 | 失敗するのは、モジュールを列挙できない場合と、ファイルを書き出せない場合だけです。ライセンスの可否は判定しません。 |

## レビューの対象

`scripts/license-review.sh` は、バイナリーに組み込まれる Go モジュールを `go list -deps ./...` で列挙します。

- リポジトリのルートでは、`arca-firewalld`、`arcafwctl`、`arcafw-witness` が対象です。
- `integrations/terraform-provider-arca-firewall` では、Terraform プロバイダーが対象です。プロバイダーは Debian パッケージには含まれません。

試験だけが使うモジュールと、Go の標準ライブラリーは列挙されません。

スクリプトは、モジュールごとに、モジュールのディレクトリにある `LICENSE*`、`COPYING*`、`LICENCE*` という名前のファイルのうち最初の 1 つを読み、本文からライセンスを判別します。判別できるのは `Apache-2.0`、`MPL-2.0`、`AGPL-3.0-only`、`LGPL-3.0-or-later`、`GPL-3.0-or-later`、`GPL-2.0-only`、`MIT`、`ISC`、`BSD-3-Clause`、`BSD-2-Clause`、`Unlicense` です。該当するファイルがないモジュールと、本文を判別できないモジュールは `NOASSERTION` になります。

すべてのモジュールが次のいずれかのライセンスであれば、レビューは合格です。

```text
Apache-2.0  MIT  BSD-2-Clause  BSD-3-Clause  ISC  MPL-2.0  Zlib  CC0-1.0  Unlicense
```

`NOASSERTION` と、GPL、LGPL、AGPL のすべてのライセンスを含め、それ以外の結果はすべて不合格です。モジュールを受け入れるには、メンテナーがそのライセンスを確認し、スクリプトを変更する必要があります。

レポートは次の節で構成されます。

| 節 | 内容 |
|---|---|
| `## arca-firewall binaries` | パッケージに含まれる 3 つのバイナリーについて、モジュール、バージョン、判別したライセンス |
| `## terraform-provider-arca-firewall` | Terraform プロバイダーについての同じ情報 |
| `## Runtime and external components` | 固定の表。[実行時のコンポーネント](#実行時のコンポーネント)を参照してください |
| `## Project license` | arca-firewall 自体のライセンスが Apache-2.0 であることを記した固定の注記 |
| `## Disallowed or unknown licenses` | レビューが不合格の場合にだけ出力されます。確認が必要なモジュールを 1 行ずつ示します |

## 検出されたライセンス

| ビルド対象 | ライセンス | 例 |
|---|---|---|
| `arca-firewalld`、`arcafwctl`、`arcafw-witness` | Apache-2.0、BSD-3-Clause、MIT | Apache-2.0: `go.fd.io/govpp`、`google.golang.org/grpc`、`github.com/openconfig/gnmi`。BSD-3-Clause: `golang.org/x/*`、`google.golang.org/protobuf`、`github.com/fsnotify/fsnotify`。MIT: `github.com/sirupsen/logrus`。 |
| Terraform プロバイダー | Apache-2.0、BSD-2-Clause、BSD-3-Clause、MIT、MPL-2.0 | MPL-2.0: `github.com/hashicorp/terraform-plugin-sdk/v2`、`github.com/hashicorp/go-plugin` などの HashiCorp のモジュール。 |

MPL-2.0 はソースファイル単位で適用されます。該当するのは Terraform プロバイダーだけで、Debian パッケージのバイナリーには含まれません。

この表は要約です。リリースに含まれる `license-review.md` は、すべてのモジュールを正確なバージョンとともに列挙しており、そのリリースについての正式な結果です。

## 実行時のコンポーネント

レポートの `## Runtime and external components` の節は、スクリプトに書かれた固定の文面です。インストールされているパッケージから求めたものではありません。

| コンポーネント | レポートに記載のライセンス | arca-firewall との関係 |
|---|---|---|
| VPP 26.10、`vpp-dev` | Apache-2.0 | パッケージは `vpp` に依存します。プラグイン `arca_fw_plugin.so` は VPP のヘッダーを使ってコンパイルし、VPP が読み込みます。 |
| `nftables`、`conntrack`、`iproute2` | GPL-2.0 | パッケージが依存する別の Debian パッケージです。arca-firewall はこれらのコマンドを実行しますが、バイナリーにはリンクしていません。 |
| Suricata、FRR | GPL-2.0 | 任意で使う別プロセスで、それぞれの Debian パッケージで提供されます。バイナリーにはリンクしていません。 |
| Go ツールチェーン | BSD-3-Clause | コンパイラーと標準ライブラリーです。バイナリーは静的リンクで、Go のランタイムと標準ライブラリーを含みます。 |

## SBOM

`scripts/generate-sbom.sh` は、CycloneDX 1.5 の JSON 文書を書き出します。

| 部分 | 内容 |
|---|---|
| `metadata.component` | アプリケーションです。名前は `arca-firewall` または `--component` で指定した名前、バージョンは `--version` で指定した値、ライセンスは `Apache-2.0` です。`--version` を省略すると、バージョンは最上位の `VERSION` ファイルの内容になります。 |
| `components`（種別 `library`） | モジュールのディレクトリで `go list -deps ./...` が列挙した Go モジュールごとに 1 項目です。名前、バージョン、`pkg:golang/<module>@<version>` 形式の `purl`、値が `go-build-dependency` のプロパティ `arca:scope` を持ち、ライセンスを判別できた場合はその識別子も持ちます。 |
| `components`（固定の項目） | `VPP` 26.10（`pkg:deb/debian/vpp@26.10`、Apache-2.0）と `Go toolchain` 1.27（`pkg:generic/go@1.27`、BSD-3-Clause）です。 |
| `dependencies` | 1 項目です。アプリケーションがすべてのコンポーネントに依存することを示します。 |
| `serialNumber` | コンポーネント名とバージョンから求めます。同じバージョンであれば、何度実行しても同じ値になります。 |
| `metadata.timestamp` | 生成した時刻です。 |

リリースには 2 つの SBOM が含まれます。パッケージのバイナリー用の `sbom.cdx.json` と、Terraform プロバイダー用の `sbom-terraform-provider.cdx.json` です。後者は `--component terraform-provider-arca-firewall --module-dir integrations/terraform-provider-arca-firewall` を指定して生成します。

## CI とリリースでの扱い

- `license-review` と `sbom-generate` は、`development` 検証プロファイルの必須チェックです。そのため、`ci` と `release` のプロファイルでも必須です。許可リストにないライセンスの依存関係があると、リリース判定試験は不合格になります。
- `.github/workflows/validation.yml` の `go` ジョブは、プッシュとプルリクエストのたびに両方のスクリプトを実行し、結果をアーティファクト `release-metadata` としてアップロードします。
- `scripts/release-artifacts.sh` は、リリース用に `license-review.md`、`sbom.cdx.json`、`sbom-terraform-provider.cdx.json` を生成し直します。これらは `SHA256SUMS` に含まれ、署名されます。[リリースの自動化](release-automation.ja.md)を参照してください。検証の方法は[導入](install.ja.md)に記載しています。

## 制限事項

- レビューは自動チェックであり、法的な確認ではありません。ライセンスは、モジュールごとに 1 つのファイルの本文を照合して判別します。複数のライセンスを持つモジュール、サブディレクトリにあるライセンスファイル、モジュール内にコピーされた第三者のコードは検出しません。
- GPL、LGPL、AGPL の本文に付ける識別子は、すべてのバージョンを区別するわけではありません。いずれも不合格になるため、結果は変わりません。
- `Zlib` と `CC0-1.0` は許可リストにありますが、スクリプトはその本文を判別しません。該当するモジュールは `NOASSERTION` となり、不合格になります。
- 調べるのは Go モジュールだけです。VPP プラグインの C コードと、`integrations/ansible` の Ansible コレクションは調べません。
- `go list` は、スクリプトを実行した OS 向けのモジュールを報告します。リリースのレポートは Linux で生成します。ほかの OS で実行すると、列挙されるモジュールが異なる場合があります。
- 実行時のコンポーネントの表と、SBOM の 2 つの固定の項目は、スクリプトに書かれた文面です。インストールされているパッケージとは照合しません。SBOM に記載される Go ツールチェーンは `1.27` で、`go.mod` にある正確なツールチェーンのバージョンではありません。
- SBOM には、`nftables`、`conntrack`、`iproute2`、Suricata、FRR をはじめとする Debian パッケージ、ファイルのハッシュ、Go ツールチェーン以外のビルドツールは含まれません。`sbom-terraform-provider.cdx.json` には、プロバイダーが VPP を使わないにもかかわらず、固定の `VPP` の項目が入ります。
- `license-review.md` が列挙するのはライセンスの識別子だけです。また、これはリリースアセットであり、パッケージ内のファイルではありません。バイナリーに組み込まれた Go モジュールのライセンス本文は、Debian パッケージの `/usr/share/doc/arca-firewall/THIRD-PARTY-NOTICES` にあります。このファイルは `scripts/third-party-notices.sh` が書き出します。
