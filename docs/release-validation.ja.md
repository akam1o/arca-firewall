# リリース判定

[English](release-validation.md) | 日本語

`make release-validation` は `scripts/release-validation.sh` を実行します。対象
コミットを公開できるかを判定し、結果を JSON、JUnit XML、Markdown に出力します。
リリースはタグの push で公開します。タグのワークフローは署名の前に判定全体を
やり直します。

## プロファイル

| `PROFILE` | 必須チェック | `release_ready` |
|---|---|---|
| `development`（既定） | ローカルの 11 件 | 常に false |
| `ci` | 同一コミットの開発用 11 件の結果、race 実行、Debian 各版のパッケージ受領記録（計 15 件） | 常に false |
| `release` | `ci` の全件、ラボ一覧、Debian 各版のラボ試験 13 件（計 42 件） | 42 件すべて PASS の場合のみ true |

必須チェックはすべて `PASS` が必要です。`FAIL`、`SKIP`、`NOT RUN`、結果の欠落、
重複、任意扱いに変えられた結果はいずれも公開を阻止します。選択したプロファイルの
必須チェックがすべて合格した場合のみ、終了コードが `0`、`checks_passed` が
`true` になります。

## バージョン

最上位の `VERSION` ファイルが唯一のバージョン情報です。`make`、パッケージ作成、
SBOM、判定はこのファイルを読みます。`scripts/check-version.sh` はその値を表示し、
`integrations/ansible/galaxy.yml` のバージョンが異なる場合は失敗します。タグを
引数に渡すと、タグが `v<VERSION>` でない場合にも失敗します。リリースワークフローは
最初にこの確認を実行するため、一致しないタグでは何もビルドせずに止まります。

## 開発用プロファイル

```sh
make release-validation
# または
scripts/release-validation.sh --profile development --report-dir build/validation-report
```

環境変数:

- `GO`（既定 `go`）、`PYTHON`（既定 `python3`）
- `ARCA_ROUTER_DIR`: CLI 比較に使う arca-router のチェックアウト（既定 `../arca-router`）
- `ARCA_VALIDATION_FORCE_SKIP`: `SKIP` として記録するチェック名（カンマ区切り）。必須チェックの SKIP が公開を阻止することの確認に使用
- `KEEP_TMP=1`: ビルド用一時ディレクトリを残す

チェック:

- `go-test`、`terraform-provider-tests`: 本体モジュールと Terraform プロバイダーの Go テスト。テスト単位で判定（後述）
- `go-vet`、`gofmt-check`、`git-diff-check`
- `cross-build-linux-amd64`: linux/amd64 向けの 3 バイナリ
- `ansible-py-compile`、`shell-syntax`
- `license-review`、`sbom-generate`
- `cli-consistency`: 共通 CLI 受入テスト。arca-router との比較は別製品のテストであり、チェックアウトがない場合は `SKIP` と表示し、結果行にもその旨を出力

レポートディレクトリに出力するファイル:

- `validation-report.json`: 環境（OS、ホスト、Go バージョン、コミット、dirty、時刻）、各チェックの状態・所要時間・理由・コマンド、集計、阻止要因の一覧、`checks_passed`、`release_ready`、テスト単位の Go 結果 `go_tests`
- `validation-report.xml`: JUnit XML。必須の `SKIP`／`NOT RUN` は failure として出力
- `validation-report.md`: 同じ内容。SKIP した Go テストごとに `declared` または `UNEXPECTED` を表示

### Go テストの結果と想定 SKIP

`scripts/go-test-report.py` は `go test -json` を実行し、テストごとに判定します。
テストの失敗、合格したテストが 0 件、`go test` の非ゼロ終了、および
`scripts/expected-skips.json` でそのプロファイルに宣言されていない SKIP は
不合格です。宣言したテストが、そのパッケージを実行しても存在しなかった場合も
不合格となるため、削除済みのテスト名を一覧に残せません。

`scripts/expected-skips.json` の各項目は、テスト名、SKIP を認めるプロファイル、
必要な環境、および `release` 欄に、そのテストを実行するラボ試験か、リリース判定で
必須としない理由を記載します。リリース判定で必須としないテストは次のとおりです。

| テスト | 理由 |
|---|---|
| `TestVPPVLANLive` | タグ付きブリッジは `VPP_TEST_VLAN=1` を指定して手動で実行。判定はタグなしブリッジを対象とする |
| `TestIPSEngineLive`、`TestIPSEVELive`、`TestIPSSensorLive` | Suricata IDS/IPS は Experimental。初回パケットの配送は `ips` で確認 |
| `TestManagementIaC` | Terraform プロバイダーと Ansible コレクションは Experimental で、リリース資産に含まれない |

## CI プロファイル

`.github/workflows/validation.yml` は push と pull request のたびに実行します。

- `go`: 自己試験、開発用プロファイル、`go test -race ./...`（`ci` の想定 SKIP 一覧でテスト単位に判定）。
- `vpp`: Debian 12 と 13 のコンテナ。`scripts/ci-install-vpp.sh` が VPP 26.10 を導入し、SHA-256 が `scripts/vpp-packages.sha256` にないパッケージファイルを拒否します。FD.io は VPP 26.10 を Debian 12 向けにのみ公開しているため、Debian 13 のパッケージも同じ Debian 12 向け VPP でビルド・試験します。`scripts/build-plugin.sh` は `-Wall -Wextra` でプラグインをビルドし、暗黙の宣言と互換性のない整数・ポインター変換をエラーとし、生成された Binary API を含まない成果物を不合格にします。続いてパッケージを作成・導入し、導入されたバージョン、`/etc/arca-firewall` と `config.json` のモード、導入されたプラグインを確認し、実 VPP ソケットに対して `scripts/vpp-api-smoke.sh` を実行します。
- `ci`: 両ジョブの成果物に対して `make release-validation PROFILE=ci` を実行。

`ci` プロファイルの必須項目:

- `development-provenance`: 開発用報告書が対象コミット・バージョンのもので、作業ツリーがクリーン、`checks_passed` が true、Go の結果に失敗と未宣言の SKIP がない
- `go-race`: race 実行が対象コミットのもので、結果が同じ条件を満たす
- `plugin-deb-install-api-debian12`、`plugin-deb-install-api-debian13`: 導入記録が対象コミットを示し、パッケージが `SHA256SUMS` と一致する

### パッケージの内容

`scripts/build-deb.sh` は `/usr/share/doc/arca-firewall` に次を追加します。

- `THIRD-PARTY-NOTICES`: Go 本体と、バイナリにリンクされる全 Go モジュールのライセンスファイル。ライセンスファイルのないモジュールがあるとビルドは失敗します。
- `changelog.Debian.gz`: `CHANGELOG.md` がある場合に生成。その場合、ビルドするバージョンの `## [<version>]` セクションと 1 件以上の項目が必要です。見出しに日付がなければ、その項目にはビルド日（`SOURCE_DATE_EPOCH`）を使います。日付のない過去の項目は含めません。
- `copyright`: 最上位の `LICENSE` がある場合にその写し。タグのビルドは `REQUIRE_LICENSE=1` を設定し、`LICENSE` がなければエラーにします。

## リリースの閾値

`scripts/release-gate.json` はリリースが満たすべき値を宣言します。変更は他の
変更と同じくレビュー対象で、判定はタグ付きコミットのファイルを読みます。

| 項目 | 意味 |
|---|---|
| `upgrade_from` | 更新リハーサルの更新元かつ切り戻し先となる過去のリリース。その公開パッケージを使う。`VERSION` より小さいこと |
| `tcp.min_mbps` | VPP ワーカー 0、1、2 それぞれの TCP スループット下限（Mbps） |
| `tcp.max_drain_ms` | スループット測定のストリームで、最後の書き込みから受信側の確認が届くまでの時間の上限。末尾のセグメントが再送を待ったストリームは、この値を超えます |
| `tcp.min_cps` | TCP 新規接続数の下限（毎秒） |
| `tcp.max_p99_ms` | 接続遅延 p99 の上限 |
| `recovery.max_daemon_restart_ms`、`recovery.max_vpp_restart_ms` | 再起動後にサービスが応答するまでの時間の上限 |
| `ha.max_failover_ms` | HA 切り替え時間の上限 |

`lab_profile` は値の前提となる VM、`derived_from` は値の決め方を示します。これらは
その VM での退行検出用の境界であり、他のハードウェアでの性能を示すものでは
ありません。スループット下限の算出元の実測では、Debian 13 の 3 回すべてで
ワーカー 1 がワーカー 0 より遅い結果でした。このため、スループットの
下限はどのワーカー数でも同じ値です。HA の上限は、HA 試験自体が打ち切る 8000 ms
より小さい値です。

## タグ作成前のラボ手順

タグを付けるコミットの Validation 実行を使います。Debian 両版を、スナップショット
取得済みの専用 amd64 VM で測定します。VPP 26.10、iproute2、Python 3、ethtool、
パスワードなしの sudo が必要です。

```sh
gh run download "$RUN_ID" -D build/evidence
make release-validation PROFILE=ci
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o af.test ./internal/dataplane
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o daemon.test ./internal/daemon
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o ha.test ./internal/ha
```

### 機能試験

各 VM の専用ディレクトリに、上記 3 つのテストバイナリ、
`scripts/release-lab.sh`、`scripts/vpp-*`、`scripts/junos-cli-live.py`、`scripts/logical-systems-live.py`、`scripts/logical-systems-pair.py`、`scripts/application-identification-live.py`、実行可能な `./ethtool`、対応する
`candidate-*` 成果物のパッケージと `SHA256SUMS` を配置します。配置した
チェックサムファイルから `dist/` を取り除きます。
`bash release-lab.sh "$SHA" "$(cat VERSION)"` を実行し、`logs/*.log` を
`build/lab/12/` または `build/lab/13/` に回収します。中断した実行のログは破棄します。

どの試験も、専用の VPP を自分で起動します。VM にパッケージを導入している場合は、
先に `arca-firewalld`、`arca-firewall-vpp-ifaces`、`vpp` を停止します。これらを
動かしたままでは、メモリ 4 GiB、hugepages 2 GiB の VM で `ha` の実行中にメモリが
不足しました。

| ログ | 内容 |
|---|---|
| `routed`、`bridged` | IPv4/IPv6 の許可、遮断、フェンス、更新、失効、既定拒否を各 1 パケットで確認。ワーカー 2 での Binary API と CLI の一致。ルーティング時の QoS カウンタ（16 パケット、736 バイト、破棄 0）。ブリッジ設定 |
| `writes` | Binary API によるリース、遮断、セッション差分、NAT ルールの書き込みと、`arca-fw show` の 9 コマンド。ポート 2 個の送信元 NAT 範囲の枯渇（送信 4、受信 3、破棄 1、NAT 失敗 1、解放されたポートの再利用） |
| `ips` | 初回パケット 16 通り（UDP と初回 SYN、許可と拒否、IPv4 と IPv6、ルーティングとブリッジ）。許可は一度だけ配送、拒否は未配送 |
| `dhcp` | VPP 経由の DHCPv4: 直接 6、リレー 4、転送 4 パケット、更新と永続化 |
| `ipsec` | SA のない IPv4 と IPv6 のトンネルに、各方向 1 パケット。プラグインがトンネルの端点を知らないときは両方が平文で転送され、知っているときはどちらも転送されず、破棄が 2 件計上されること |
| `ha` | 2 つの VPP と Witness: 旧系の遮断、切り替え後の SNAT 33 往復、切り替え時間、同期 |
| `alarms` | [リソースと整合性の警報](dataplane-health.ja.md)が閾値で発生・解除されること |
| `junos-cli` | パッケージのデーモンとプラグインをワーカー 2 個で動かし、`scripts/junos-cli-live.py` が CLI ソケット経由で操作。`show version`、`show configuration <path>`、`show security match-policies`、`show configuration` の出力の `load override` での読み込み直し、`load merge`、競合がある場合とない場合の `configure private`、`configure exclusive`、`commit confirmed 1` の確認待ち中の編集と 1 分後の自動ロールバック。`source-nat interface` は IPv4 の UDP と TCP で、出力インターフェースのアドレスへの変換、アドレスの変更と削除、2 つ目の出力インターフェース、リンクダウン、アドレスがない間に送った 16 パケットの破棄と計上 |
| `logical-systems` | パッケージのデーモンとプラグインをワーカー 2 個で動かし、`scripts/logical-systems-live.py` が CLI ソケット経由で操作。ルートシステムと、同じアドレス、ゾーン名、ポリシー名を持つ 2 つの論理システムに、IPv4 と IPv6 の UDP を通す。システム内の転送とシステム間の遮断、別々のシステムに結び付けた 2 人のユーザーのセッション、ポリシー、commit、そのユーザーに対する拒否、セキュリティプロファイルの `flow-session` の上限と予約、1 つのシステムの送信元 NAT と静的経路、システムの削除。パケットはすべて 1 回だけ送り、送信数、受信数、破棄数をシステムごとのカウンタと照合。続けて、`scripts/logical-systems-pair.py` がワーカーなしの VPP 2 つを HA の 2 台として動かす。論理システムのセッションを、全体の取り込み、テキストと Binary API の差分、HA マネージャーで同期し、切り替え後に確立済みのフローを転送し上限で新しいフローを破棄すること、破棄カウンタがノードごとであること、切り替えの時間を照合 |
| `application-identification` | `scripts/application-identification-live.py` を 3 回実行。ルーティングでは、パッケージのデーモン、`arcafwctl`、プラグインをワーカー 2 個で動かす。HTTP、TLS、SSH、DNS、QUIC、NTP とシグネチャーのないフローの手組みのフレームを IPv4 と IPv6 で送り、送信数、配送数、破棄数をプラグインのカウンタと照合。識別前のパケット、順序外のデータ、SYN のないセグメント、フラグメント、識別中のポリシーの挿入と削除、Binary API 経由のセッションを確認。続けて、`dynamic-application` を持つポリシーを CLI で設定する。相対入力、`insert`、別のセッションのロック中の private の候補設定、`rollback`、確認しない `commit confirmed` を使い、両側で実際のクライアントとサーバーを動かして、応答のあった交換、そのポリシーとアプリケーション、表示コマンドとログの内容を確認。ブリッジでは、パッケージのプラグインとワーカー 2 個で、手組みのフレームをもう一度送る。ワーカーなしの 2 つの VPP インスタンスによる HA の 2 台構成では、全体の取り込み、テキストと Binary API の差分、HA マネージャーで同期したセッションのアプリケーション、切り替え後の確立済みフローの転送と新しいフローの識別、切り替えの時間を確認 |

### TRex

[性能](performance.ja.md#測定の再現)の説明に従って生成器の VM と独立したブリッジ
2 個を用意し、各 Debian 版を DUT として、`release-lab.sh` が残した配置
ディレクトリを使います。この試験では、DUT に 4 より多い vCPU を割り当てます。
VPP はワーカー 4 個で動作し、4 vCPU では起動しません。`vpp-trex-run.py` に
`v2 --commit --release-lab --pps 128000` を指定し、出力を
`build/lab/<12|13>/trex-128000.log` に保存します。判定には、128,000 pps で 5 秒間、
指定負荷の 95% 以上、未着 0、通信と重なる 20 回の commit が必要です。

### 更新リハーサル

リハーサルはパッケージの入れ替え、VPP 起動設定の編集、サービスの停止を伴います。
破棄できる VM（4 vCPU、4 GiB、`cpu { main-core 1 }`、データポートごとに RX 2 キュー、
データポートの GRO 無効、SSH は別の管理インターフェース）でのみ実行します。

1. DUT に、その Debian のリリース向けの `upgrade_from` のリリースの公開パッケージを導入し、`trust` から `untrust` への TCP/5201 許可ポリシー `bench` を設定します。パッケージのバージョンは `<upgrade_from>-1.debian<リリース番号>` です。タグからビルドし直したものなど、バージョンが異なるパッケージをスクリプトは拒否します。
2. DUT の `/var/tmp` に `arcafwctl backup previous.backup` と `arcafwctl show configuration '|' display json >previous.conf` を保存し、導入したパッケージを `previous.deb`、同じ Debian のリリース向けの候補を `candidate.deb` として、`scripts/operational-baseline.sh` とともに配置します。`/var/tmp/allow-freeze` を作成します。このファイルがなければスクリプトは実行を拒否します。
3. `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o tcp-baseline scripts/tcp-baseline.go` を実行し、別々の 1 vCPU 端点 2 台の `/var/tmp` に配置します。各端点に名前空間 `freeze` と試験用インターフェース `fw0` を作成し、サブネット間を DUT 経由でルーティングします。`fw0` には、端点のデータポート上に作った bridge モードの macvlan インターフェースを使えます。サーバー側で `ip netns exec freeze /var/tmp/tcp-baseline listen 198.18.51.2:5201` を起動します。
4. チェックアウトから、SSH 接続先を指定して `python3 scripts/freeze-lab.py DUT CLIENT SERVER "$SHA" >build/lab/12/freeze.log` を実行し、13 も同様に実行します。終了後にスナップショットから復元します。

スクリプトは候補版へ更新し、旧版のバックアップを復元し、サービスの復旧時間と
ワーカー 0、1、2 での TCP を測定し、旧版へ切り戻します。各段階の後に、JSON 形式で
表示した設定を照合します。実運用の切り戻しに備えて旧版のバックアップを保管してください。
新版固有の設定を含む構成は旧版で読み込めない場合があります。

### 証跡の収集

```sh
python3 scripts/validation_profiles.py build/evidence build/lab
make release-validation PROFILE=release
```

1 つ目のコマンドは全ログを閾値と照合し、`build/evidence/lab-evidence.json` と
`build/evidence/lab-logs.tar.gz` を作成します。ログを確認し、タグ用の GitHub
Release ドラフトを作成して両ファイルを添付してから、タグを push します。

## ラボ証跡が示すこと

各ログの先頭には、測定に使ったコミット、バージョン、Debian 版、パッケージの
SHA-256、ホスト記録（ホスト名、OS、カーネル、VPP バージョン）、開始・終了時刻が
あります。`lab-evidence.json` は試験ごとに、そのホスト記録、時刻、元ログの
SHA-256、測定行を保持します。`release` プロファイルは要約を信用しません。
`lab-logs.tar.gz` から元ログを読み、項目を再導出して閾値を適用し、添付された
項目と一致することを要求します。ログ内のパッケージハッシュは、タグの
ワークフローがビルドしたパッケージのハッシュと一致する必要があります。`SKIP`、
`FAIL`、`NOT RUN` を含むログは拒否します。両ファイルは他の資産とともに署名して
公開するため、リリースの根拠となった測定を誰でも読めます。

これはログの出所を証明しません。ログは Release ドラフトを編集できる人が添付する
テキストファイルであり、ホスト記録と時刻はラボのホスト自身が書いたものです。
ハードウェアや、試験対象が当該パッケージであったことを保証する仕組みは
ありません。したがって判定が検出するのは、不足、不整合、古い、または閾値未満の
証跡であり、出所はログを添付する人を信頼します。

## タグ付けと公開

`.github/workflows/release.yml` は `v*` タグで実行します。

1. `version`: タグが `VERSION` と一致すること。
2. `validate`: タグ付きコミットに対する Validation ワークフロー全体。
3. `publish`: Release ドラフトの存在を要求し、そこから `lab-evidence.json` と `lab-logs.tar.gz` を取得して `make release-validation PROFILE=release` を実行し、対象コミット・バージョンで `release_ready` であることを要求します。その後、パッケージ、チェックサム、SBOM、ライセンスレビュー、報告書、ラボのファイルをまとめ、それぞれを Sigstore のキーレス署名で署名して公開します。[release-automation.ja.md](release-automation.ja.md) を参照してください。

コミットが変わるとパッケージも変わるため、ラボ測定をやり直す必要があります。

## 判定の対象外

物理 NIC、VM の電源断、長時間負荷、DHCPv6-PD の実回線、タグ付きブリッジ、上記の
Experimental 機能はこの判定では測定しません。256,000 pps の試験は未着を含めて
リリースノートに記載し、公開可否には影響しません。

## 自己試験

```sh
make release-validation-selftest
```

Go と Python が必要ですが、VPP とラボは不要です。次を確認します。

- 必須チェックに SKIP または失敗がある報告書が非ゼロで終了し、3 形式すべてで公開不可と出力されること
- `check-version.sh` が、`VERSION` と異なるタグやコレクションのバージョンを拒否すること
- `scripts/test-validation-profiles.py`: プロファイルの判定が、欠落、重複、任意への格下げ、閾値未満、不一致、改変された証跡、未宣言の Go の SKIP、および署名前の公開不可の報告書を拒否すること
- `scripts/test-vpp-ifaces.sh`: インターフェース設定スクリプトが、VPP に拒否されたコマンドを報告すること（代用の `vppctl` を使用）
- `scripts/test-packaging.sh`: メンテナースクリプトが設定を意図したモードで作成・保持し、サービスを有効化も起動もしないこと、および Debian changelog への変換
- IPS 配送の組み合わせが、完全な結果を受理し、不完全な結果を拒否すること
- リリース資産の作成が、チェックサム、マニフェスト、SBOM を生成すること
