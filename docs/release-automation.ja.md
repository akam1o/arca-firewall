# リリースの自動化

[English](release-automation.md) | 日本語

メンテナー向けに、リリースのビルド、検査、署名、公開の流れを説明します。リリースをダウンロードして検証し、インストールする運用者は[導入](install.ja.md)を参照してください。

リリースは、Debian 12 用と Debian 13 用（amd64）の 2 つの Debian パッケージと、チェックサム、ソフトウェア部品表、リリース判定試験のレポート、ラボ測定とその生ログ、Sigstore 署名で構成されます。タグ `v<version>` をプッシュすると、`.github/workflows/release.yml` が GitHub Release として公開します。公開されるのは、タグのコミットそのものと、そこからビルドしたパッケージがリリース判定試験に合格した場合だけです。

## 検証プロファイル

コミットの合否は `scripts/release-validation.sh` が判定します。プロファイルは 3 つあり、それぞれが前のプロファイルを含みます。

```sh
make release-validation                  # PROFILE=development
make release-validation PROFILE=ci       # reads build/evidence
make release-validation PROFILE=release  # reads build/evidence
```

`EVIDENCE_DIR`（既定値 `build/evidence`）と `REPORT_DIR`（既定値 `build/validation-report`）は、`make` のコマンドラインで指定できます。

| プロファイル | 必須チェック数 | 内容 |
|---|---|---|
| `development` | 11 | ローカルのチェックを実行します。`go-test`、`go-vet`、`gofmt-check`、`git-diff-check`、`shell-syntax`、`cross-build-linux-amd64`、`terraform-provider-tests`、`ansible-py-compile`、`license-review`、`sbom-generate`、`cli-consistency` です。2 つの Go 試験のチェックは、`scripts/go-test-report.py` が試験ごとに判定します。スキップされた試験は、`scripts/expected-skips.json` で宣言されていなければ不合格になります。5 つのラボ用スクリプト（`dhcp-ipv6-live-validation`、`qos-live-validation`、`suricata-live-validation`、`vpp-binary-api-validation`、`vpp-ips-live-validation`）は任意チェックとして実行します。結果は記録しますが、合否には影響しません。 |
| `ci` | 15 | 自身では何も実行しません。証拠ディレクトリを読み、次のものを要求します。同じコミットと同じバージョンについて、変更のない作業ツリーで作成した `development` のレポート（`development-provenance`）。同じコミットでの `go test -race ./...` の実行を試験ごとに判定した結果（`go-race`）。Debian 12 と Debian 13 のそれぞれについて、そのコミットからビルドし、インストールして、スモークテストを通したパッケージ（`plugin-deb-install-api-debian12`、`plugin-deb-install-api-debian13`）。 |
| `release` | 42 | `ci` に加えて、Debian 12 と Debian 13 の 2 つだけを項目として持つ `lab-evidence.json` と `lab-logs.tar.gz`（`lab-inventory`）と、Debian のリリースごとに 13 のラボ測定を要求します。 |

各チェックの結果は `PASS`、`FAIL`、`SKIP`、`NOT RUN` のいずれかです。必須チェックが 1 つでも `PASS` 以外であれば不合格となり、コマンドは 0 以外の終了コードで終了します。スクリプトは、レポートディレクトリに `validation-report.json`、`validation-report.xml`（JUnit）、`validation-report.md` を書き出します。JSON レポートの `checks_passed` は、実行したプロファイルの必須チェックがすべて合格した場合に `true` になります。`release_ready` は、そのプロファイルが `release` の場合にだけ `true` になります。

13 のラボ測定は、CI がビルドしたパッケージを使って、Debian 12 の VM と Debian 13 の VM で実施します。測定を受け付けるのは、次の条件をすべて満たす場合だけです。コミット、バージョン、Debian のリリース、パッケージの SHA-256 が CI でビルドしたパッケージと一致する。生ログが `lab-logs.tar.gz` に入っており、判定が生ログから項目を導出し直した結果が添付の項目と一致する。ログに `SKIP`、`FAIL`、`NOT RUN` が含まれない。測定値が `scripts/release-gate.json` の閾値を満たす。

| 項目 | 要求する内容 |
|---|---|
| `routed`、`bridged` | ワーカー 2 個の VPP インスタンスとパッケージのプラグインを使い、IPv4 と IPv6 で UDP を 1 パケットずつ送ります。許可されるパケットはすべて 1 回だけ受信し、拒否されるパケットは 1 つも受信しないことを確認します。Binary API で取得したカウンタは、`vppctl` で取得した値と一致する必要があります。`routed` では QoS クラスのカウンタと、動作中の設定が同期していることも確認します。`bridged` ではブリッジの設定を確認します。 |
| `writes` | 実 VPP に対する Binary API 経由の書き込みです。リース、ブロック、セッション差分、NAT ルール（`TestVPPLeaseLive`、`TestVPPBlocksLive`、`TestVPPSessionDeltaLive`、`TestVPPNATRulesLive`）と、9 つの `arca-fw show` コマンドすべてを確認します。NAT の試験では、ポート 2 個の送信元 NAT 範囲を UDP で使い切ります。3 つ目のフローは破棄されて NAT 失敗として計上され、セッションを 1 つ削除すると、次のフローが解放されたポートを使います。 |
| `ips` | インライン IPS の初回パケットの配送を、ルーティングとブリッジ、IPv4 と IPv6 で確認します。単発の UDP パケットと最初の TCP SYN が、許可時には 1 回だけ配送され、拒否時には配送されないことを確認します。 |
| `dhcp` | VPP を経由する DHCPv4 です。直接のリースとリレー経由のリース、更新、リースの永続化を確認します。DHCP のソケットは試験自身が開きます。 |
| `ipsec` | IPsec トンネルの中身が ESP なしでファイアウォールを通過しないことを、トンネルの端点が IPv4 の場合と IPv6 の場合で確認します。トンネルに SA はありません。プラグインの設定にトンネルの端点の組があるとき、トンネルへ経路で向けた UDP パケットはファイアウォールから出ず、対向のアドレスからの平文の IP-in-IP は配送されず、どちらも破棄として計上されます。端点の組がないときは同じ 2 パケットが転送されるため、この試験が流出を検出できることも分かります。IKEv2 の SA はネゴシエーションしません。 |
| `ha` | 2 つの VPP インスタンスと witness を使います。セッション同期が両ノードで最新であることを確認します。アクティブノードの HA プロセスを停止した後、スタンバイが引き継ぐ前に送ったパケットは転送されません。その後、スタンバイが送信元 NAT の往復 33 回を転送し、旧ノードはそのどれも転送せず、引き継ぎは `ha.max_failover_ms`（7,000 ms）以内に完了します。 |
| `alarms` | 警告と重大のしきい値でのリソースアラーム、その解除、整合性監査の不整合、IPS のバッファーとキューのアラームです。[データプレーンの状態確認](dataplane-health.ja.md)を参照してください。 |
| `junos-cli` | パッケージの `arca-firewalld` とプラグインを、ワーカー 2 個の VPP インスタンスで動かし、CLI ソケット経由で操作します。`show version` が試験対象のバージョンを表示すること、`show configuration` の出力を読み込み直しても差分が出ないこと、2 つの `configure private` セッションが別々の変更をコミットでき、競合するコミットは拒否されること、`commit confirmed 1` の確認待ち中の編集がロールバックで破棄され、ロールバックがコミットの 55～90 秒後に起きることを確認します。`source-nat interface` では、UDP パケットと TCP 接続がすべて出力インターフェースのアドレスから届いて応答が返ること（アドレスの変更後と 2 つ目の出力インターフェースでも同じ）、削除したアドレスのセッションが閉じること、アドレスのないインターフェースからは 1 パケットも出ないこと（8 パケットを送り、破棄と NAT 失敗がそれぞれ 8 件）を確認します。IPv6 は変換せずに転送されます。 |
| `logical-systems` | パッケージの `arca-firewalld` とプラグインを、ワーカー 2 個の VPP インスタンスで動かし、CLI ソケット経由で操作します。`show version` が試験対象のバージョンを表示し、15 のステップがすべて合格することを確認します。ログには名前の異なる 68 のフローがあり、どのフローでも、ソケットが受信した数とインターフェースに届いた数が一致します。送信は 168 個、配送は 111 個で、19 のフローは 1 個も配送されず、8 個は送信元 NAT のアドレスから、6 個は変換前のアドレスから届きます。システムごとのカウンタ（セッション数、上限、予約、3 つの破棄カウンタ）が 7 か所で期待値と一致します。プラグインは、上限を超える予約と 33 個目の論理システムを拒否します。HA の 2 台の部分では、8 つのステップがすべて合格し、両ノードのシステムごとのカウンタが 19 か所で、17 件の送信の送信数、配送数、転送したノードが期待値と一致します。Binary API の差分の応答 4 回でセッション数が 3 から 4、4 から 4、4 から 3、3 から 4 に変わり、HA マネージャーによる切り替えが `ha.max_failover_ms` 以内に終わります。検査していない `HA_LSYS` 行がログにあれば不合格です。 |
| `application-identification` | `scripts/application-identification-live.py` を 3 回実行します。ルーティングでは、パッケージの `arca-firewalld`、`arcafwctl`、プラグインを、ワーカー 2 個の VPP インスタンスで動かします。`show version` が試験対象のバージョンを表示し、プラグインの 15 ステップ（IPv4 と IPv6 それぞれの A1 から A7 と、A8）とデーモンの 7 ステップ（B1 から B6 と、B4 の rollback）がすべて合格し、対向のスタックの間の 53 件の交換が期待どおりに終わることを確認します。32 件は期待するポリシーとアプリケーションの下で応答があり、20 件は拒否され、1 件の接続は識別されないまま残ります。ログには 32 セッションの開始行があり、拒否された 6 フローの行はありません。確認しない `commit confirmed 1` は、commit の 55 秒後から 90 秒後までの間にロールバックします。ブリッジでは、パッケージのプラグインとワーカー 2 個で、プラグインの 15 ステップがもう一度合格します。2 回の実行のそれぞれで、290 個のフレームを送り、246 個が配送され、44 個が破棄されます。どの送信でも配送数と破棄数が期待値と一致し、Binary API はステップ A8 の 5 セッションをアプリケーション付きで報告します。ワーカーなしの 2 つの VPP インスタンスによる HA の 2 台構成では、5 つのステップがすべて合格します。56 個のフレームを送り、52 個が配送され、4 個が破棄されます。待機側の Binary API は 4 セッション、続いて 6 セッションをアプリケーション付きで報告し、Binary API による差分への 4 つの応答の後のセッション数は 6、6、5、6 です。待機側のセッションは各時点で期待するアプリケーションを持ち、HA マネージャーによる切り替えは `ha.max_failover_ms` 以内に終わります。 |
| `freeze` | インストールしたパッケージと実際の systemd サービスを使います。設定を保ったままの `upgrade_from` のリリース（1.2.0）の公開パッケージからのアップグレードとダウングレード、そのリリースのバックアップの復元、並列に繰り返す CLI コマンドが 1 つも失敗しないこと、デーモンの再起動後と VPP の再起動後の復旧が `recovery.max_daemon_restart_ms` と `recovery.max_vpp_restart_ms` 以内であること、ワーカー 0、1、2 個での TCP 通信が `tcp.min_mbps`、`tcp.max_drain_ms`、`tcp.min_cps`、`tcp.max_p99_ms` を満たすことを確認します。 |
| `trex-128000` | 別の VM から毎秒 128,000 パケットを 5 秒間送り、その間に 8,192 セッションと 20 回の commit を処理します。パケットが 1 つも失われず、送信レートが指定値の 95% 以上であることを確認します。 |

閾値と `upgrade_from` は `scripts/release-gate.json` で宣言します。閾値は確定しており、このファイルの `status` は「confirmed for 1.0 on the lab VM profile」です。

| キー | 値 |
|---|---|
| `tcp.min_mbps` | 1,450 Mbps。ワーカー 0、1、2 個で共通 |
| `tcp.max_drain_ms` | スループット測定のストリームで、最後の書き込みから受信側の確認が届くまで 100 ms |
| `tcp.min_cps` | 毎秒 8,000 接続 |
| `tcp.max_p99_ms` | 接続時間の 99 パーセンタイルで 25 ms |
| `recovery.max_daemon_restart_ms` | 2,500 ms |
| `recovery.max_vpp_restart_ms` | 3,000 ms |
| `ha.max_failover_ms` | 7,000 ms |
| `upgrade_from` | 1.2.0 |

値は、4 vCPU のラボ VM での測定値から決めた退行検出用の境界です。根拠にした測定は、このファイルの `derived_from` に書いてあります。ほかのハードウェアでの性能を示す値ではありません。

ラボの手順と閾値は[リリース判定](release-validation.ja.md)を参照してください。`make release-validation-selftest` は判定ロジックそのものを検査します。必須チェックのスキップや失敗で不合格になること、不完全な証拠、書き換えた証拠、閾値に届かない証拠を拒否すること、`scripts/check-version.sh` が一致しないタグを拒否すること、署名なしのアセット組み立てでファイルが生成されることを確認します。`scripts/test-vpp-ifaces.sh` と `scripts/test-packaging.sh` も実行します。

## CI ワークフロー

### `validation.yml`

`.github/workflows/validation.yml` は、すべてのブランチへのプッシュとプルリクエストで実行され、`release.yml` からも呼び出されます。リポジトリへの権限は読み取りだけです。

| ジョブ | 実行環境 | 手順 | アーティファクト |
|---|---|---|---|
| `go` | `ubuntu-latest` | SNMPv3 マネージャーとの相互運用試験のために net-snmp をインストールし、`make release-validation-selftest`、`make release-validation`、`scripts/go-test-report.py --profile ci` 経由の `go test -race ./...`、`scripts/license-review.sh`、`scripts/generate-sbom.sh` を実行します。 | `development-report`、`release-metadata` |
| `vpp` | `debian:bookworm` と `debian:trixie` のコンテナ（イメージのダイジェストで固定） | `scripts/ci-install-vpp.sh` で固定した VPP 26.10 のパッケージをインストールし、`scripts/build-plugin.sh` で `arca_fw_plugin.so` を、`scripts/build-vpp-probe.sh` で Binary API のプローブをビルドします。`make deb` でパッケージをビルドし、`apt-get` でインストールします。インストールされたバージョン、`/etc/arca-firewall`（`0750 root:root`）と `config.json`（`0600 root:root`）のモードと所有者を確認し、インストールされたプラグインをコンパイルしたものと比較して、`scripts/vpp-api-smoke.sh` を実行します。 | `candidate-bookworm`、`candidate-trixie` |
| `ci` | `ubuntu-latest` | 上の 2 つのジョブのアーティファクトを `build/evidence` にダウンロードし、`make release-validation PROFILE=ci` を実行します。 | `validation-report` |

すべてのアクションはコミット SHA で、2 つのコンテナイメージはダイジェストで固定しています。

`vpp` ジョブは、`SOURCE_DATE_EPOCH` にコミット時刻を設定してパッケージをビルドします。これにより、同じコミットをビルドし直しても同じファイルになります。パッケージのバージョンは、常に最上位の `VERSION` ファイルの内容で、`scripts/check-version.sh` が出力します。タグ名をバージョンとして使うことはありません。ワークフローがタグで実行された場合、ジョブは `REQUIRE_LICENSE=1` を設定します。このとき、最上位に `LICENSE` ファイルがなければパッケージのビルドは失敗します。`candidate-<suite>` の各アーティファクトには、パッケージ、その `SHA256SUMS`、インストールして試験したコミット ID が入ります。

`scripts/build-plugin.sh` は、CMake で `vpp-plugin/` を構成してビルドします。`vpp-plugin/CMakeLists.txt` は、インストール済みの VPP 開発パッケージの API ジェネレーターに `arca_fw.api` を渡し、`-Wall -Wextra` を付けてコンパイルします。暗黙の宣言と、互換性のない整数・ポインター変換はエラーになります。ビルドで `arca_fw.api.json` が生成されなかった場合や、プラグインに生成された Binary API が含まれない場合、スクリプトは失敗します。`make vpp-plugin` とパッケージのビルドも同じスクリプトを使います。

`scripts/vpp-api-smoke.sh` は、このプラグインだけを有効にして VPP を起動し、設定を読み込みます。拒否された更新でプラグインの状態が変わらないことを確認し、最大 1,000 件のセッションを取り込み、GoVPP クライアントで取得した Binary API の応答を `vppctl` の出力と比較します。通信は流しません。

### `release.yml`

`.github/workflows/release.yml` は、`v*` に一致するタグがプッシュされると実行されます。

1. `version` が、タグ名を渡して `scripts/check-version.sh` を実行します。タグが `v<VERSION>` であり、`integrations/ansible/galaxy.yml` のバージョンも同じである場合にだけ成功します。一致しないタグは、何もビルドしないうちに止まります。
2. `validate` が、タグのコミットに対して `validation.yml` を呼び出します。この実行で、両方のパッケージをビルドし直します。
3. `publish` は、`validate` が成功した場合にだけ実行されます。署名の前に、次の条件を要求します。
   - そのタグの GitHub Release がドラフトとして存在する。
   - そのドラフトに `lab-evidence.json` と `lab-logs.tar.gz` が添付されている。
   - `make release-validation PROFILE=release` が合格し、レポートがこのバージョン、`release` プロファイル、`release_ready: true`、変更のない作業ツリー、タグのコミットを示している。
4. 続いて `publish` は、この実行でビルドした 2 つのパッケージを使って `scripts/release-artifacts.sh --sign` を実行します。スクリプトは、公開するファイルそのものに対して検査を繰り返し（`scripts/check-release-assets.py`）、SBOM とライセンスレビューを生成し、チェックサムを書き出して、すべてのファイルに署名します。
5. `publish` は、アセットをドラフトにアップロードし、最新のリリースとして公開します。

パッケージはタグの実行でビルドし直すため、ラボの証拠を受け付けるのは、ビルドし直したパッケージの SHA-256 がラボで試験したパッケージと同じ場合だけです。パッケージが変わるコミットでは、ラボをやり直す必要があります。

## CI の VPP パッケージ

FD.io は、VPP 26.10 のパッケージを Debian 12（`bookworm`）向けにだけ公開しています。そのため `vpp` ジョブは、Debian 12 と Debian 13 のどちらのコンテナでも、同じ `bookworm` 向けのビルドを `scripts/ci-install-vpp.sh` でインストールします。

- Debian 12 では、リポジトリの鍵をダウンロードし、その主鍵のフィンガープリントがワークフローの `FDIO_KEY_FINGERPRINT` と一致することを要求します。その後、`signed-by` を付けてリポジトリを追加し、`apt-get download` でパッケージを取得します。
- Debian 13 の `apt` は、この鍵の自己署名が SHA-1 であるため鍵を拒否します。そのため、パッケージファイルを HTTPS で直接取得します。
- どちらの場合も、すべてのパッケージファイルの SHA-256 が `scripts/vpp-packages.sha256` と一致しなければ、インストールしません。一覧にないファイルや、一覧と異なるファイルがあると、ジョブは止まります。

公開するプラグインは、このコンテナの中で、この方法でインストールした `vpp-dev` のヘッダーを使ってコンパイルします。別の VPP ビルドに移るには、レビューを経たコミットで `scripts/vpp-packages.sha256` を更新します。このスクリプトは `sysctl` を何もしないスタブに置き換えるため、使い捨ての CI コンテナ専用です。運用者は[導入](install.ja.md)の手順で VPP をインストールします。

## リリースアセット

アセットは `scripts/release-artifacts.sh` が組み立てます。

```text
scripts/release-artifacts.sh --artifacts-dir <dir> --version <version> [--report-dir <dir>] [--output-dir <dir>] [--sign]
```

`--report-dir` の既定値は `build/validation-report`、`--output-dir` の既定値は `release-assets` です。出力ディレクトリは、削除してから作り直します。

| ファイル | 内容 |
|---|---|
| `arca-firewall_<version>-1.debian12_amd64.deb`、`arca-firewall_<version>-1.debian13_amd64.deb` | `vpp` ジョブがビルドしたパッケージ |
| `validation-report.json`、`validation-report.xml`、`validation-report.md` | `release` プロファイルのレポート |
| `lab-evidence.json` | レポートの算出に使ったラボ測定 |
| `lab-logs.tar.gz` | `lab-evidence.json` の元になったラボの生ログ。ラボの項目と Debian のリリースごとに 1 つ |
| `sbom.cdx.json` | パッケージに含まれるバイナリーの Go モジュールの CycloneDX 1.5 SBOM |
| `sbom-terraform-provider.cdx.json` | Terraform プロバイダーの CycloneDX 1.5 SBOM |
| `license-review.md` | [サードパーティライセンスのレビュー](license-review.ja.md) |
| `SHA256SUMS` | 上の 10 ファイルの SHA-256 |
| `release-manifest.json` | バージョンと、上の 10 ファイルの名前、サイズ、SHA-256 |
| `<file>.sigstore.json` | Sigstore バンドル。上の 12 ファイルのそれぞれに 1 つ |

`release-manifest.json` は `SHA256SUMS` の後に書き出すため、`SHA256SUMS` には含まれません。`SHA256SUMS` もマニフェストには含まれません。どちらにも署名するので、それぞれのバンドルで検証できます。

`make release-artifacts` は、`dist/` のパッケージに対して、`--sign` を付けずにスクリプトを実行します。このローカルでの組み立ては、署名前の検査を省き、`lab-evidence.json`、`lab-logs.tar.gz`、バンドルを含みません。リリースではありません。

## 署名

`publish` ジョブは、Sigstore のキーレス署名で署名します。コマンドは `cosign sign-blob --yes --bundle <file>.sigstore.json <file>` です。署名鍵はリポジトリに保存しません。ジョブは `id-token: write` の権限で GitHub の OIDC トークンを取得し、Sigstore がそのトークンに対して短期間だけ有効な証明書を発行します。証明書には次の値が入ります。

| 項目 | 値 |
|---|---|
| 証明書の識別子 | `https://github.com/akam1o/arca-firewall/.github/workflows/release.yml@refs/tags/v<version>` |
| OIDC 発行者 | `https://token.actions.githubusercontent.com` |

したがって署名は、そのファイルが、このリポジトリの `release.yml` によってそのタグに対して作成されたことを示します。`cosign verify-blob` のコマンドは[導入](install.ja.md)に記載しています。

## 履歴の書き換え前に記録されたコミット ID

1.0.0 の公開後に、6 つのコミットの author と committer の欄を変更しました。そのうちの 1 つがリポジトリの最初のコミットだったため、すべてのコミットとタグの ID が変わりました。どのコミットでもファイルの内容は変わっていません。コミットの日時、タグの名前、リリースアセットも変わっていません。コミット ID を引用していた 2 つのコミットメッセージは、現在の ID を引用するように変わりました。

それより前に作られた次のものには、以前の ID が記録されています。

- 1.0.0 までのリリースの `validation-report.json` の `git_commit` フィールド
- それらのリリースの Sigstore 証明書。ワークフローを実行したコミットが入っています
- 当時の GitHub Actions の実行記録
- 1.0.0 までのタグの時点の文書と変更履歴、およびそれらのリリースのパッケージに含まれる変更履歴

以前の ID は、リポジトリにはもう存在しません。[導入](install.ja.md)の `cosign verify-blob` のコマンドが確かめるのは証明書の識別子と発行者で、コミットではないため、影響を受けません。以前の ID と現在の ID の対応は次の表のとおりです。ID は 7 文字に短縮しています。

| 以前の ID | 現在の ID | コミット |
|---|---|---|
| `fc9f8eb` | `140773d` | タグ `v0.49.0` |
| `1269740` | `9dc3c50` | タグ `v0.49.3` |
| `a860f84` | `fe32f68` | タグ `v0.49.4` |
| `22ff1c9` | `6126423` | タグ `v0.49.5` |
| `8bc201d` | `b3d12ce` | タグ `v0.49.6` |
| `b459306` | `dd51c27` | タグ `v0.49.7` |
| `968a2a6` | `179421e` | タグ `v0.49.8` |
| `ec87d52` | `28198bd` | タグ `v0.50.0` |
| `45cf91b` | `d8abdc3` | タグ `v1.0.0` |
| `0fc36aa` | `132d536` | 文書が引用しているコミット |
| `1d55472` | `a7dedc6` | 文書が引用しているコミット |
| `8290747` | `9874183` | 文書が引用しているコミット |
| `1b8b157` | `03b90c1` | 文書が引用しているコミット |
| `0547825` | `6044592` | 文書が引用しているコミット |
| `5978775` | `ffcb7d1` | 文書が引用しているコミット |

## リリースの手順

1. 最上位の `VERSION` ファイルと `integrations/ansible/galaxy.yml` にリリースするバージョンを設定し、変更履歴に 1 件以上の項目を持つ `## [<version>]` セクションを用意して、コミットをプッシュします。そのコミットの `Validation` ワークフローが成功するまで待ちます。タグのビルドには、最上位の `LICENSE` ファイルも必要です。
2. その実行のアーティファクトをダウンロードして確認します。

   ```sh
   gh run download <run-id> -D build/evidence
   make release-validation PROFILE=ci
   ```

3. [リリース判定](release-validation.ja.md)の手順に従い、`build/evidence` のパッケージを使って、Debian 12 と Debian 13 の VM でラボを実行します。ログを集約し、結果を確認します。最初のコマンドは、`build/evidence/lab-evidence.json` と `build/evidence/lab-logs.tar.gz` を書き出します。

   ```sh
   python3 scripts/validation_profiles.py build/evidence build/lab
   make release-validation PROFILE=release
   ```

4. タグ `v<version>` の GitHub Release をドラフトとして作成し、`build/evidence/lab-evidence.json` と `build/evidence/lab-logs.tar.gz` を添付します。
5. 検証したコミットにタグ `v<version>` を付けてプッシュします。`release.yml` が検証、署名、公開を実行します。
6. 公開されたリリースを、運用者と同じ手順で検証します。[導入](install.ja.md)を参照してください。

リリースは、`publish` の最後の手順までドラフトのままです。それより前の手順が失敗した場合は、何も公開されません。

## リリース判定試験の対象外

- IPsec と WireGuard には、判定試験での通信確認がありません。
- 通信中の NAT ポート枯渇は試験していません。
- `commit confirmed` の期限切れと `rollback rescue` は、単体試験だけで確認しています（L1）。期限切れの試験は、エンジンの実際の期限タイマーを試験用データプレーンに対して動かします。インストールした実機で実行するチェックはありません。
- `scripts/release-gate.json` の性能の閾値（TCP のスループット、接続レート、p99 遅延、再起動後の復旧時間、HA の切り替え時間）は、1 種類のラボ VM 構成に対してだけ確定した退行検出用の境界で、ほかのハードウェアでの性能を示す値ではありません。パケットレートの要件は、毎秒 128,000 パケットを損失なく転送する試験だけです。これより高いレートは判定に含まれません。
- `dhcp` の項目は、試験自身が開いたソケットを相手に合格します。実際のリンク上で動くデーモンの DHCP サービスは対象ではありません。
- 物理 NIC は使いません（L5）。ラボの項目はすべて、仮想マシンと仮想インターフェースで実行します。物理 NIC での検証は、リリースの条件ではありません。
- 長時間負荷の試験と 168 時間の連続負荷試験（L6）はありません。どちらもリリースの条件ではありません。
- ラボ測定とその生ログは、ラボを実行したメンテナーがアップロードします。ワークフローは、測定がタグのコミットとビルドし直したパッケージに対応していることを確認し、すべての項目を生ログから導出し直して閾値を適用しますが、どこでどのように測定されたかまでは証明できません。
- 署名と公開の手順は、タグに対する GitHub Actions の中でだけ実行されます。それ以外の場所で検査できるのは、`make release-validation-selftest` による署名なしのアセット組み立てだけです。

各機能の対応状況は[機能対応表](feature-matrix.ja.md)を参照してください。
