# VPP Binary API

[English](vpp-binary-api.md) | 日本語

## v0.49.3 配布候補（Experimental）

既定変更の L4 追試（436f3b3 の CI DEB 内プラグイン＋変更後の起動スクリプト、4 ワーカー）：下記のヘッダー確認に `VPP_TEST_WORKERS=4 VPP_TEST_RELOAD=1 VPP_TEST_RELOAD_NAT=1` を併用。未指定で両 OS とも `tpacket2_hdr`、20 回の更新中に Debian 12 は 294/294、13 は 283/283 配送。明示 `v2` と `default` も期待ヘッダー・全件配送を確認。IPS 初回配送は各 OS 16/16 合格。

新規 AF_PACKET ポートの既定は [V2](network.ja.md)。以下は v0.49.2 開発時からの比較記録で、表中の「既定」と試験引数 `default` は VPP 自身の既定（26.10 では V3）を指す。

### TRex STL による別 VM からの負荷試験（L4）

各行は各方式 3 試行の合計（予熱を除く）。commit は試行平均の中央値。**V2 は 12/12 合格、V3 は 12/12 配送失敗**。V2 の commit は両レートとも目標 25 ms 超。

| 条件 | 送信数 / 方式 | V3 未着 | V2 未着 | commit ms V3 / V2 |
|---|---:|---:|---:|---:|
| 定常 128k | 1,920,000 | 470,913 | 0 | — |
| 定常 256k | 3,840,000 | 875,333 | 0 | — |
| 更新 128k | 1,920,000 | 457,372 | 0 | 23.944 / 25.246 |
| 更新 256k | 3,840,000 | 1,008,758 | 0 | 28.500 / 30.896 |

V3 でも VPP 入出力数とセッション計数は送信数に一致したが、送信側 `tx frame not ready` は計 2,803,596 件（V2 は 0）。更新 256k の V3 では TRex `ierrors` 493 件も観測。未着 2,812,376 件すべての原因は確定できない。V2 にも `tx sendto temporary failure` があり、受信数との照合が必要。

Linux Bash 5 で実行する。標準出力と標準エラーを `{trex,tc}-{128000,256000}-{default,v2}-{1,2,3}.log` に保存し、`python3 scripts/vpp-trex-summary.py trex tc` で集計する。`tc` は `--commit`。失敗を含む今回の集計は終了コード 1。

`0fc36aa`＋作業差分、下記プラグイン `d0ac4079`、VPP `26.10.0-58~g939f95e2d`。Proxmox 上の Debian 13.8 で Cisco TRex 3.08（配布アーカイブ SHA-256 `d2ac73627906c4ce01127c1c6954464fab373463966ea9592509446e74972b5f`）、Debian 12.15 で VPP 4 ワーカー。各 6 vCPU・8 GiB。TRex `--software`、AF_PACKET 仮想ポート、送信 1 コア。IPv4 UDP、64 B（FCS 込み）、送信元ポート 20000～28191。8,192 件の予熱後、5 秒分の固定件数を片方向に送信。設定レートの 95% 以上、TRex 送受信数一致、ポートエラー 0、VPP 入出力数・セッション数・ルールヒットを照合。ハードウェアの無損失限界、長時間負荷、p99 はこの試験では未測定。

**再現**：外部接続のない専用ブリッジ 2 本だけを使う。両 VM の未使用・アドレス未設定の `ens21` と `ens22` を各ブリッジに接続し、MAC は `02:49:02:00:01:XX` と `02:49:02:00:02:XX`（VPP は `XX=01`、TRex は `02`）。スクリプトは MAC を照合して隔離名前空間に移動する。非対話 sudo を使用し、両 VM の非公開ディレクトリに `vpp-trex-lab.sh`、VPP 側に `arca_fw_plugin.so` と `daemon.test`、送信側に `vpp-trex-generator.sh`、`vpp-trex-stl.py`、展開した `v3.08/`、Python 3.11 を用意。送信側には空き HugePages が必要。各試行後に NIC の復帰を確認し、終了後に専用 NIC、ブリッジ、一時ファイルを撤去する。

```sh
go test -c -o daemon.test ./internal/daemon
python3 scripts/vpp-trex-run.py user@dut /tmp/dut user@gen /tmp/gen v2 --pps 128000 --python bin/python3.11
```

`default` / `v2`、`128000` / `256000` を各 3 回。`--commit` 追加時は 512 ルールで `filler1` の UDP 10001 を転送し、別ルールを 20 回変更する。最初と最後の受信数で負荷との重なりを確認し、別プロセスで保存設定を再検証。通常試験は 1 ルールで UDP 41000 を転送するため、両試験の差から commit 単独の影響は推定できない。

**同一 VM 内の補助試験**：Linux で `gcc -O2 -Wall -Wextra -Werror -static scripts/vpp-active.c -o active` を実行し、下記の active commit 試験に `VPP_TEST_GENERATOR=./active VPP_TEST_BATCH=128` を付ける。C 版は Python 版と同じ連番・送信元・宛先を検証。両 OS 計 12 試行で目標負荷を生成し、V2 の 2 試行で未着（12 は 537 件、13 は 114 件）。各回、予熱を除くセッション計数が受信数と一致した。TRex の別 VM 試験とは負荷生成・経路が異なる。未着箇所の確定には追加計測が必要。

### 高負荷追試（L3/L4）

下記 `d0ac4079`、各 VM 6 vCPU・8 GiB、4 ワーカー。`VPP_TEST_RELOAD_ACTIVE=1` の commit 試験に `VPP_TEST_BATCH=32`、`64`、`128`（毎ミリ秒の送信数）を追加し、`VPP_TEST_AF_PACKET=default` / `v2` を交互に各 3 回実行。別に SNAT 1,000 pps。各列は V3 / V2 の中央値。CPU は送信中の VPP プロセス全スレッドの `/proc/PID/stat` から算出（1 コア 100%、ポーリング含む）。

| Debian / 目標 pps | UDP p99 ms | CPU % | 平均 commit ms |
|---|---:|---:|---:|
|12 / 32k|14.633 / 4.811|403.25 / 402.81|24.992 / 25.165|
|12 / 64k|12.848 / 4.972|404.81 / 403.40|25.355 / 26.393|
|13 / 32k|12.312 / 4.047|402.45 / 403.76|21.673 / 22.893|
|13 / 64k|10.426 / 3.030|401.11 / 403.21|24.881 / 25.264|

32k・64k の 24 試行で 1,623,586 件を全件配送。128k は 12 試行中 7 試行で送信が 95% 未満。V2 は 12 で 162,816 件中 426 件、13 で 172,416 件中 718 件が未着（前者は送信不足も該当）。合格は 4/12。未着箇所と最大転送能力は未確定。

### 4 ワーカー追試：保存処理と AF_PACKET

下記と同じ `0fc36aa`＋作業差分、両 OS、VPP 26.10、プラグイン `d0ac407968d66658527095171453ee162c88dcbab07f1dfe27b57ebc4a0a039a`。`VPP_TEST_RELOAD_ACTIVE=1` の commit 試験で、内部状態の整形 JSON と一時ファイルへのコンパクト JSON 出力を交互に各 3 回比較。運用者向け設定の整形と rename は維持。24 試行、480 commit、572,631 件配送、損失 0。保存後の別プロセス読み込み・8,192 セッション・実 API 照合に合格（L3/L4）。tmpfs、各試行 20 回の平均の中央値であり、全履歴 100 件や実ディスクでの上限は未検証。

| Debian / 受信 | commit 前 → 後 (ms) | 変更後 UDP p99 (ms) |
|---|---:|---:|
|12 / V3|33.134 → 24.046|15.002|
|12 / V2|33.541 → 24.071|1.079|
|13 / V3|30.369 → 21.859|12.098|
|13 / V2|30.177 → 22.424|1.473|

`VPP_TEST_IFACES_SCRIPT=./packaging/scripts/arca-firewall-vpp-ifaces.sh VPP_TEST_PACKET_TRACE=1` をリロード試験に追加し、`VPP_TEST_AF_PACKET` 未指定、`v2`、`default` の順に V2、V2、V3 のヘッダーと通信を検証する。以前の API 試験との同時実行では両 VM で OOM が常駐 VPP を停止。自動復帰後、各 VM 内で直列に再試験し合格。systemd からの実起動は NOT_RUN。

### 設定更新中の遅延の切り分け

`0fc36aa`＋作業差分、Debian 12.15 / 13.8 amd64、各 6 vCPU、VPP `26.10.0-58~g939f95e2d`。通常版 `b0d296e3f9b1b92ee5adc14c11f1e639880133bea482748892891e41914e70ca`、診断版は統計取得変更前 `2cec7bde`、変更後 `5c35c8ba`。下記 8,192 フローと SNAT 1 フローの試験を両 VM で並行実行。全 72 試行、1,440 回の commit で計 1,643,750 件を全件配送。各試行でポリシー変更、保存設定、NAT 競合・再利用と実ソケット経由の CLI / Binary API 照合に合格（L3/L4）。

通常版は各構成で既定と V2 を交互に各 3 回実行。各試行の平均 commit 時間・8,192 フローの UDP p99 の中央値（ms）。配送数は既定 525,451 件、V2 509,339 件。UDP p99 5 ms 以下の目標は既定で 0/8、V2 で 8/8。両方式とも 4 ワーカーの commit は 25 ms 目標を超えた。

| Debian / ワーカー | commit 既定 / V2 | UDP p99 既定 / V2 |
|---|---:|---:|
|12 / 0|19.096 / 19.594|12.885 / 3.583|
|12 / 1|19.159 / 19.214|8.544 / 0.839|
|12 / 2|22.105 / 21.458|8.538 / 0.938|
|12 / 4|31.881 / 31.934|12.905 / 1.451|
|13 / 0|18.687 / 19.280|12.190 / 2.223|
|13 / 1|19.444 / 20.030|10.572 / 0.954|
|13 / 2|21.078 / 20.958|11.668 / 1.023|
|13 / 4|27.647 / 29.134|12.408 / 1.681|

診断版、4 ワーカー、各行は両 OS 合計 120 回の中央値（µs）。保持は取得直後から解放開始まで。CLI はプロセス起動を含む。`show rules` 実行中のバリア保持は変更前 240/240 回、変更後 0/240 回。既定の変更後で 5 ms 超の 85,459 件中 67,601 件は更新・統計取得のどちらとも重ならなかった。変更前の V2 でも両 OS の p99 は 1.6 ms 未満で、今回の負荷では受信方式が主な差だった。物理 NIC、最大転送能力、長時間負荷は NOT_RUN。

| 版 / 受信 | 準備 | バリア待ち | 保持 | 解放 | 統計処理 | CLI |
|---|---:|---:|---:|---:|---:|---:|
|変更前 / 既定|2441.47|1.10|1093.63|2.26|648.90|3089.89|
|変更後 / 既定|2563.80|1.01|1102.55|2.17|725.78|3332.81|
|変更前 / V2|2540.61|1.02|1098.35|2.31|661.29|3376.83|
|変更後 / V2|2366.95|0.97|1086.01|2.20|720.62|3503.37|

`arca-fw show rules` だけを VPP の暗黙のワーカーバリアから外した。設定ロック下で各シャードを順にロックして集計するため、通信中の合計値はシャードごとに取得時刻が異なる。CLI と API の厳密な照合は通信停止後に行う。他の `show` は従来どおり暗黙のバリアを使う。`VPP_TEST_WRITES=1` のルーティング試験では 9 種類すべての応答を確認する。

```sh
cmake -S vpp-plugin -B build-trace -DCMAKE_C_FLAGS=-DARCA_FW_RELOAD_TRACE
cmake --build build-trace --target arca_fw_plugin
sudo env VPP_TEST_RELOAD=1 VPP_TEST_COMMIT=1 VPP_TEST_RELOAD_ACTIVE=1 VPP_TEST_RELOAD_TRACE=1 VPP_TEST_WORKERS=4 VPP_TEST_AF_PACKET=default VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh build-trace/vpp_plugins/arca_fw_plugin.so ./af.test
```

診断ビルドだけが `CLOCK_MONOTONIC` の時刻を VPP の標準エラーに記録する。試験は 20 回の更新と統計取得が揃わなければ失敗する。`trace_ns` は順にバリア取得の有無、更新開始、取得直前、取得直後、解放直前、解放直後、統計取得時のバリア有無、`show rules` 開始・終了、`vppctl` 呼び出し開始・終了。0 ワーカー時の `apply_us` は適用処理時間。5 ms 超の UDP は送受信区間と更新（取得直前～解放直後）・統計取得区間との重なりを集計する。重なりだけでは因果関係は判定できない。

通常ビルドでは `VPP_TEST_RELOAD_TRACE` を外す。`VPP_TEST_PACKET_TRACE=1` で初回 UDP のヘッダーを検証できる。V3 はブロック単位、V2 はフレーム単位で受信する。

### 差分更新時のセッション選択とカウンタ移行（L3/L4）

`0fc36aa`＋作業差分、Debian 12.15 / 13.8 amd64、各 6 vCPU、VPP `26.10.0-58~g939f95e2d`。`cmake --build build --target arca_fw_plugin` でビルド。変更前 `bab1bc4f`、変更後 `d92bd0affb9229743be5d09b4fad931a09e0129d5b741d24c4ec70319c9416c8`。

`update` はシャードごとにルールキー・NAT 名の逆引きビットマップを参照し、変更・削除したキーと同じバケットのセッションと未解決の参照だけを検査する。完全なキーで照合し、無効なセッションと NAT ポートをその場で解放する。索引は既定サイズで 3,815,936 バイト追加。通常の生成・削除時はシャードロック、更新時は VPP バリアで保護する。`load` は従来どおり全使用中セッションを確認する。

カウンタはバリア取得前に移動・リセット対象を決め、同じ位置の未変更分は維持する。6 種類の feature は実際の登録状態を確認し、不足分のみ有効化して再確認する。バリア中には候補検査・カウンタ移動・feature 確認などが残る。

```sh
sudo env VPP_TEST_WORKERS=4 VPP_TEST_RELOAD=1 VPP_TEST_COMMIT=1 VPP_TEST_RELOAD_ACTIVE=1 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
sudo env VPP_TEST_WORKERS=4 VPP_TEST_RELOAD=1 VPP_TEST_RELOAD_IMPORT=1 VPP_TEST_RELOAD_NAT=1 bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

下記 8,192 フロー試験と同じ条件。両 VM で並行して各構成の変更前後を交互に 3 回ずつ測定。試行ごとの平均 commit 時間、全フローと別の SNAT 通信の送受信 p99 の中央値（ms）。確認用 CLI 実行中の通信も含み、バリア単体の時間は未測定。

| Debian / ワーカー | commit 前→後 | UDP p99 前→後 | SNAT p99 前→後 |
|---|---:|---:|---:|
|12 / 0|20.188 → 18.764|12.465 → 10.656|12.147 → 10.337|
|12 / 1|20.998 → 19.461|9.869 → 10.462|9.819 → 11.243|
|12 / 2|22.690 → 21.970|11.530 → 11.485|10.981 → 10.812|
|12 / 4|33.245 → 31.590|14.169 → 15.352|12.494 → 11.946|
|13 / 0|19.610 → 18.254|12.258 → 12.142|12.213 → 11.710|
|13 / 1|20.487 → 19.331|10.727 → 11.556|10.785 → 11.228|
|13 / 2|22.018 → 20.605|10.536 → 11.074|11.112 → 10.565|
|13 / 4|30.862 → 30.189|12.256 → 12.328|12.359 → 12.588|

48 試行、960 回の commit で変更前 536,520 件、変更後 526,628 件を全件配送。変更ルールの配送は許可 480/480、拒否 0/480。全試行で保存設定、既存カウンタ、NAT ポート競合・再利用、CLI と実 Binary API の 8,194 セッション一致を確認（PASS）。性能目標は commit 25 ms 以下が 6/8、UDP p99 5 ms 以下が 0/8。Debian 13・2 ワーカーでは外部無効化した feature の復旧、インターフェース再作成、未定義ルールへの HA 上書き、同一バケットの `filler19` と `filler86` の選択削除、削除・再追加時のカウンタ初期化にも合格。v0.48.10 同条件比較・新規接続性能・長時間負荷は NOT_RUN。

変更後の両 OS・4 ワーカーでも上記機能試験と下記の判定・API 回帰試験、`VPP_TEST_VLAN=1` の VLAN 分離に合格。下記の 0 ワーカー `PAIR` 再試験では切り替え / 切り戻しが Debian 12 で 67.093 / 69.595 ms、13 で 74.812 / 69.788 ms。各回 1 件の意図した破棄と 33 往復を確認。

### 判定受け渡し、設定更新、HA 切り替え（L3/L4）

`0fc36aa`＋作業差分、Debian 12.15 / 13.8 amd64、各 6 vCPU、VPP `26.10.0-58~g939f95e2d`。`cmake --build build --target arca_fw_plugin`、変更前 `c05d070c`、変更後 `bab1bc4fae372e91acb3cec9dc69aff0d9faf58497b3da20663e38f7ac7322ca`。

```sh
sudo env VPP_TEST_WORKERS=4 VPP_TEST_IPS_LIFECYCLE=1 VPP_TEST_IPS_FAILURE=1 VPP_TEST_IPS_SKEW=1 bash scripts/vpp-ips-live-validation.sh --isolated ./arca_fw_plugin.so ./af.test ./daemon.test
sudo env VPP_TEST_WORKERS=4 VPP_TEST_WRITES=1 VPP_TEST_RESTART=1 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
sudo env VPP_TEST_PAIR=1 bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

IPS の `FAILURE` と `SKEW` は別々に実行。両 OS の 4 ワーカーで IPv4/IPv6 ルーティング・ブリッジの初回配送、保持回収、世代変更、障害時ポリシー、実 API のリース・遮断・差分同期・NAT・再接続に合格。1 スレッドへ 65 フローを集中させた際、変更前は両 OS のルーティングで保持 63 件（期待 64、FAIL）。変更後は両経路とも 64 件保持、超過 1 件、更新後の残留・配送 0（PASS）。判定待ち時間の改善率は未評価。

下記 8,192 フロー試験を 4 ワーカーで変更前後交互に各 3 回実施。`update` は解析・索引作成後に VPP バリアを取得。全シャードロックは外したが、セッション走査と機能の再登録中は転送が止まる。リース期限は単一の原子操作で更新。各試行平均の commit と p99 の中央値（ms）：

| Debian | commit | UDP p99 | SNAT p99 | 配送（損失 0） |
|---|---:|---:|---:|---:|
|12|36.715 → 33.783|12.703 → 12.580|12.543 → 12.464|81,803 → 79,050|
|13|33.811 → 30.611|11.693 → 12.839|11.978 → 12.615|78,183 → 75,769|

`PAIR` は各 VM 内の専用 VPP 2 プロセス（各 0 ワーカー、同じ仮想リンク）で IPv4 UDP SNAT セッションを CLI で転送し、手動でリースを切り替える。旧系停止指示から初回往復まで、両系遮断確認の 50 ms を含め Debian 12 で 63.387 / 61.877 ms、13 で 66.998 / 65.193 ms（切り替え / 切り戻し）。各回、意図した破棄 1 件、同じ変換ポートで 33 往復、旧系セッションの増分 0。Witness による自動選出、別ホスト障害、TCP 切断中、v0.48.10 同条件比較は NOT_RUN。

### 8,192 フローへの連続送信中の commit（L4 PASS）

```sh
sudo env VPP_TEST_RELOAD=1 VPP_TEST_COMMIT=1 VPP_TEST_RELOAD_ACTIVE=1 VPP_TEST_WORKERS=2 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

`0fc36aa`＋作業差分、amd64、VPP `26.10.0-58~g939f95e2d`、プラグイン `c05d070c`。下記デーモン試験と同じ tmpfs・ホスト管理モックを使用。`vpp-active.py` はファイル記述子上限 10,000 以上が必要。509 宛先ポートへ IPv4 UDP で 8,192 セッションを作り、合計 16,000 pps 目標で順に送信した。別途 SNAT 1 フローに 1,000 pps。各試行 20 回の commit 中に全フローを最低 2 周し、連番、送受信ポート、各セッションのパケット数、ルールヒットを照合。各構成 3 回の中央値（ms）。commit は試行内平均、p99 は送信から受信まで。

| Debian / ワーカー | commit | 8,192 フロー p99 | SNAT p99 |
|---|---:|---:|---:|
|12 / 0|19.513|12.196|12.024|
|12 / 1|21.247|11.127|11.065|
|12 / 2|22.693|11.320|10.808|
|12 / 4|31.214|12.941|12.136|
|13 / 0|20.002|10.702|10.857|
|13 / 1|21.285|10.818|10.508|
|13 / 2|26.411|11.498|11.736|

初期通信を除き、8,192 フローで 438,096 件、SNAT で 27,379 件を送信し全件受信。変更ルールの配送は許可 210/210、拒否 0/210。全 21 試行で保存設定と最終適用ファイルが一致し、ポート再利用後の CLI と Binary API は 8,194 セッションで一致。短時間の仮想 NIC 試験であり、物理 NIC・長時間負荷・最大転送能力は未検証。

### 8,192 セッション保持中の commit（L4 PASS）

```sh
sudo env VPP_TEST_RELOAD=1 VPP_TEST_COMMIT=1 VPP_TEST_RELOAD_RESIDENT=1 VPP_TEST_WORKERS=2 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

`0fc36aa`＋作業差分、amd64、VPP `26.10.0-58~g939f95e2d`。変更前 `48299d83`、変更後 `c05d070c8f7f65d41c250ce604ee02907503773587600ae171d81b84c826c210`。未使用側の設定領域でルールキーと NAT 名の索引をソートし、全シャードをロックする前に変更有無を判定する。セッション走査中は二分探索し、同名なら設定順の先頭を使う。全シャードロック自体は残る。

下記のデーモン試験に、509 ルールに分散した 8,192 件のインポートを追加。連続送信は別の IPv4 UDP SNAT 1 フロー。各試行 20 回の commit 後、全件の送信元ポートとルールキーを照合した。変更前後を交互に各 3 回測定し、試行ごとの平均 commit 時間と UDP p99 の中央値を表示（ms）。

| Debian / ワーカー | commit 前→後 | UDP p99 前→後 |
|---|---:|---:|
|12 / 0|31.951 → 19.316|22.980 → 11.268|
|12 / 1|32.860 → 19.521|23.894 → 11.097|
|12 / 2|36.193 → 20.953|24.100 → 11.601|
|12 / 4|44.128 → 30.120|25.434 → 11.993|
|13 / 0|33.686 → 19.636|23.692 → 10.662|
|13 / 1|35.536 → 21.104|23.576 → 11.459|
|13 / 2|41.647 → 26.209|29.742 → 10.750|

配送は変更前 32,768/32,768、変更後 26,821/26,821。変更対象は許可 420/420、拒否 0/420 件配送。全 42 試行で保存設定の再読み込み、ポート競合・再利用後の CLI と Binary API（8,194 セッション、意図した NAT 失敗 1 件）が一致。別途、両 OS の最大試験構成で下記の `VPP_TEST_RELOAD_IMPORT=1` 試験に同名キー、NAT 変更・削除、全体ロードによるルール削除を加えて確認した。

### デーモンの commit 中の実通信（L4 PASS、Experimental）

```sh
sudo env VPP_TEST_RELOAD=1 VPP_TEST_COMMIT=1 VPP_TEST_WORKERS=2 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

`0fc36aa`＋作業差分、amd64、VPP `26.10.0-58~g939f95e2d`、プラグイン `48299d83`。試験プロセス内で `Engine.Execute`、`VPPDataPlane.Apply`、専用 VPP の `load` / `update` を実行。ホスト管理、経路操作、付随する同期処理はモック。設定保存先は専用 tmpfs。CLI クライアントとの通信や永続ディスクへの書き込み時間は含まない。

512 ルール・SNAT 2 件を初期設定し、既存の IPv4 UDP を毎秒 1,000 件目標で送信しながら別のルールを 20 回変更。各 commit 後に変更対象へ 1 件送信し、配送とルールヒットを照合した。各構成 3 回の中央値（ms）。commit は候補編集後の `commit` 呼び出しから応答までの各試行平均。UDP p99 は変更対象の確認時間を含む試行全体で測定。

| Debian / ワーカー | commit | UDP p99 |
|---|---:|---:|
|12 / 0|18.556|11.329|
|12 / 1|19.226|10.600|
|12 / 2|20.885|11.428|
|12 / 4|28.419|10.218|
|13 / 0|18.465|9.986|
|13 / 1|20.422|10.678|
|13 / 2|25.111|11.812|

計 420 回の更新で既存通信 26,539/26,539 件配送、変更先は許可 210/210、拒否 0/210 件配送。各試行で既存ルールヒット・NAT 試行各 1 件を維持し、別プロセスの保存設定から生成した内容と最終適用ファイルが一致。測定後のポート競合拒否、ルール変更後の再利用は直接 `update` で確認。v0.48.10 との同条件比較と Debian 13・4 ワーカーは NOT_RUN。

### 使用中セッションだけを対象にした設定更新（L4 PASS）

```sh
sudo env VPP_TEST_RELOAD=1 VPP_TEST_RELOAD_NAT=1 VPP_TEST_RELOAD_IMPORT=1 VPP_TEST_WORKERS=2 bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

`0fc36aa`＋作業差分、amd64、VPP `26.10.0-58~g939f95e2d`。プラグイン `6906eaff` → `48299d832cac4a4e93c5b656c6c579acc915673d2a5c7dbb77f5b472c37c8541`。各シャードのロック下で空きリストと使用中ビットマップを同時に更新し、全件インポート時は両方を初期化する。全体・ゾーン別の件数は生成・移動・解放時の集計を維持する。設定更新時の全シャードロックは残る。

各回、8,192 件をインポートし、片方のルールを変更して残る 4,096 件を送信元ポートで照合。空表に戻した後、下記と同じ 512 ルール・20 回更新を IPv4 UDP の SNAT 1 フローで測定した。各セルは 3 回の中央値（ms）。更新は `vppctl` 起動から応答までの各回平均、p99 は送信から受信まで。

| Debian / ワーカー | 更新 前→後 | UDP p99 前→後 |
|---|---:|---:|
|12 / 0|6.375 → 4.886|14.249 → 13.775|
|12 / 1|6.360 → 5.266|11.651 → 10.359|
|12 / 2|6.675 → 5.093|13.109 → 10.406|
|12 / 4|6.269 → 5.138|11.160 → 11.345|
|13 / 0|5.838 → 4.126|9.441 → 9.226|
|13 / 1|5.407 → 4.221|10.535 → 9.600|
|13 / 2|5.262 → 4.431|11.961 → 11.654|

測定中の配送は変更前 6,765/6,765、変更後 6,243/6,243。全 42 回でルールヒット・NAT 試行は各 1 件。測定後、競合 1 件を拒否し、元の通信を維持。ルール変更で対象だけを削除し、別フローによる同一ポートの再取得と無関係なセッションの維持を確認。CLI と Binary API はセッション 2 件、意図した NAT 失敗 1 件で一致した。

### 設定更新中の UDP 配送（L4、Experimental）

```sh
sudo env VPP_TEST_RELOAD=1 VPP_TEST_WORKERS=2 bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

`0fc36aa`＋作業差分、VPP `26.10.0-58~g939f95e2d`、amd64。メインスレッドが未使用側のルール・索引・NAT・PBR・CGNAT を構築し、カウンタ移行先を一度だけ照合する。設定ロックと全シャードロックの下で参照先を切り替え、旧表でセッションを検証する。次の更新で旧領域を再利用する。セッション走査と IPS 回収中は全シャードが停止する。

512 ルール・NAT 2 件の順序を `arca-fw update` で 20 回交互に変更（各回後 10 ms 待機）。IPv4 UDP を毎秒 1,000 件目標で送信し、送信直前から受信までの p99 を計測。各条件 1 回。下表は NAT なし、単位 ms。列はプラグイン SHA-256 の先頭。

| Debian / ワーカー | v0.48.10 `889620b0` | 変更前 `4464a957` | 変更後 `6906eaff` |
|---|---:|---:|---:|
|12 / 0|47.53|40.48|13.17|
|12 / 1|47.11|37.56|12.05|
|12 / 2|44.25|37.75|12.48|
|12 / 4|45.87|40.96|12.66|
|13 / 0|45.25|38.36|7.91|
|13 / 1|45.54|37.57|11.06|
|13 / 2|47.03|39.97|11.69|

基準版 `7153855` は VPP 26.10 用に欠落ヘッダーを関数宣言で補い、`type_of_service` を `tos` に変更し、CMake 出力先を指定。API 非対応のため `VPP_TEST_LEGACY=1` を追加。基準版 SNAT は初回受信タイムアウトで比較不可。変更前後は `VPP_TEST_RELOAD_NAT=1` でも測定し、既存のルールヒット・NAT 試行各 1 件、単一ポートの競合拒否と元フローの配送を確認。全 35 測定で 24,055 件送信・同数受信・損失 0。変更前後の 28 測定は CLI と Binary API も一致。デーモンの commit 全体、IPv6、連続負荷は対象外。

### フロー遮断表の一括更新（API 2.4.0、L3 PASS）

`arca_fw_replace_flows` は最大 1,024 件の 5 タプルを受け取る。Go 側で重複を除き、38 バイトの通信形式で昇順に並べる。VPP は一時領域で全件を検証し、`block_lock` の書き込みロック中に配列と件数を更新する。空配列で解除する。応答の `retval` と `applied` を照合し、接続失敗・応答喪失時には CLI で再送しない。接続した旧版に RPC がない場合は従来の全消去・再登録を使い、原子性は保証されない。

`0fc36aa`＋作業差分、VPP `26.10.0-58~g939f95e2d`、プラグイン SHA-256 `4464a957e56c49e017d5624523f5d2f543e84b8e1622bacc725ff0cba4ebde29`。下記ラボの `VPP_TEST_WRITES=1 VPP_TEST_RESTART=1` で `TestVPPBlocksLive` を実行。1,024 件を登録し、1,025 件を Go 側で拒否後も全件を CLI で確認。空表への同じ 100 件の登録時間は Debian 12（4 ワーカー）で CLI 78.605 ms／接続済み API 0.292 ms、Debian 13（2 ワーカー）で 90.042 ms／0.147 ms。各 1 回の参考値。実通信は [Suricata ガイド](suricata.ja.md) を参照。

### VPP 経由のルーティング UDP・TCP 試験（L4）

下記の手順でプラグインと `af.test` をビルドし、`iproute2`、`ethtool`、Python 3、`vpp-plugin-core` の AF_PACKET プラグインを用意した Debian 検証 VM で実行する。実行先に GCC は不要。

```sh
go test -c -o daemon.test ./internal/daemon
sudo env VPP_TEST_DAEMON=./daemon.test VPP_TEST_WORKERS=2 VPP_TEST_WRITES=1 VPP_TEST_RESTART=1 \
  bash scripts/vpp-api-traffic.sh build/vpp_plugins/arca_fw_plugin.so ./af.test
```

スクリプトはネットワーク・PID・マウント名前空間を分離し、専用 VPP と veth 両端のホストを起動する。終了時にラボを撤去する。`ETHTOOL` と `VPP_PLUGIN_DIR` でパスを指定できる。生成バインディングで更新し、各パケットの入力を QoS で照合した後に CLI と最終状態を比較する。root 実行のため信頼できる成果物のみ使用する。

IPv4・IPv6 で各 8 回、単発 UDP を送信する。許可・ブロック解除・リース更新・単独動作では各 1 回、送信元ブロック・リース 0・自然失効・既定拒否では各 0 回の受信を要求する。重複確認の観測時間は 250 ms。API の破棄数は既定拒否・上限超過・NAT 失敗の合計で、フェンシングと送信元ブロックを含まない。データパスのパケット数は処理段階ごとに加算されるため、入力数は QoS で確認する。

**L4 PASS**（`0fc36aa`＋作業差分、amd64、VPP `26.10.0-58~g939f95e2d`）。Debian 13.8 でビルドした API 2.3.0 の同一プラグイン（SHA-256 `6e55541a41a801d8d9c3491290360e1b7f339de66bf7edf796748e234829e5d3`）を両 OS でロードした。

| OS | vCPU | UDP 合格ワーカー数 | 連続更新合格 | 再接続合格 |
|---|---:|---|---|---|
| Debian 12.15 | 6 | 0/1/2/4 | 0/1/2/4 | 0/1/2/4 |
| Debian 13.8 | 4 | 0/1/2 | 0/1/2 | 0/1/2 |

各構成で期待どおり送信 16、受信 8、未配送 8、重複 0。QoS は 16 件 736 バイト、既定拒否 2 件。IPv4 セッションは 4 件 158 バイト、IPv6 は 4 件 238 バイトで API と CLI が一致。

`VPP_TEST_WRITES=1` は通信後にリース更新と 4 ホストの一覧置換を各 100 回実行し、[HA 差分同期](ha.ja.md)を検証する。`VPP_TEST_RESTART=1` は同じ読み取りクライアントを維持し、専用 VPP を空の状態で再起動する。旧接続の切断後、期待・実測とも再接続 1 回、セッション 2 → 0 件、QoS 1 → 0 クラス。再起動後の転送復旧は検証しない。

`TestVPPSessionDeltaLive` では IPv4/IPv6 ごとに UDP 41001 宛ての同期前・同期後・削除後の受信数が 0/1/0（L4）。各構成の累計は送信 22、受信 10、未配送 12、重複 0。QoS は 22 件 994 バイト、既定拒否 6 件。129 件の分割追加・削除、既存 2 セッションの保持、重複削除、VRF・PBR、NAT 競合時の適用件数 1/2 と解放後の再利用も合格（L3）。同じ 2 セッションを残し、追加・削除の組を 100 回適用した合計時間は Debian 12 で CLI 136.37～167.32 ms、接続済み API 3.10～3.59 ms、Debian 13 で CLI 153.29～179.78 ms、API 3.03～6.18 ms（各構成 1 試行、通信停止中）。

上記の累計は UDP 分。`VPP_TEST_WRITES=1` では `scripts/vpp-api-tcp.py` で TCP 41002 も検証する（Debian 12.15 の 4 ワーカー、13.8 の 2 ワーカーで L4 PASS）。IPv4・IPv6 とも両端で SYN を観測し、各試行で送信 1、同期前・同期後・`DEL` 後の受信 0/1/0 を確認。同期後のみ双方向のデータ交換に成功し、拒否 SYN 4 件で破棄数は 4 増加した。明示削除までセッションを残すため Linux `TCP_REPAIR` で切断パケットを抑制した。

同じコマンドで同期済みの新規接続を使い、クライアント発・サーバー発の RST も検証する。Debian 13 の修正前は入力処理で出力判定前にセッションを解放し、RST 送信 4、配送 0、追加破棄 4。解放を出力処理に移した版（プラグイン SHA-256 `011997e8f40d539836451c7f09c75453229c3c70c16812d0e973e69df67cc585`）は上記 TCP 両構成で送信 4、各 1 回配送、対向側 `ECONNRESET` 4、追加破棄 0、毎回セッション 3 → 2 を確認。

同版の Debian 13 で 2 番目の FIN の再送と SNAT 時の TCP 接続失敗を再現。両方向の FIN のシーケンス番号に対する ACK を確認してから解放し、TCP/UDP の NAT 変換時に RFC 1624 の差分計算でチェックサムを更新するよう修正した。両 FIN 観測後のアイドル期限は最大 30 秒。FIN の進行状態は HA スナップショットに含まれない。

**L4 PASS**（上記コマンド、TCP 両構成、プラグイン SHA-256 `7d8d0774ebd4ee2a866650bcff0829346730aeb2d46761c33a888784db0c397b`）。各 VM で正常切断 6 回（IPv4、IPv6、IPv4 SNAT で両側から開始）、半閉鎖後の通信、FIN 12 件の各 1 回配送、最終 ACK 6 件の両端観測、RST 6 件の各 1 回配送、追加破棄 0。毎回セッション数は 3 → 2。IPv4 SNAT の UDP 要求・応答も各 1 回配送。変換情報は HA 差分で投入。NAT ルール選択、DNAT、パケット損失時と切断中の HA 切り替えは NOT_RUN。

`VPP_TEST_DAEMON` と `VPP_TEST_WRITES=1` の両方を指定すると、同じビルド・TCP 両構成で `TestVPPNATRulesLive` が別途 [IPv4 の設定ルール](nat.ja.md)を検証する。各 VM で新規 4 通信（DNAT・SNAT × TCP・UDP）はそれぞれポリシーと NAT のカウンタが 1 増加し、追加破棄・NAT 失敗 0（L4 PASS）。UDP は削除前に GoVPP で変換前後を照合し、TCP はサーバー発 FIN から最終 ACK まで確認。両 VM で既存 2 セッションを維持した。

表にない構成は NOT_RUN。Debian 13 は 4 vCPU のため 4 ワーカーとメイン用コアを確保できない。ワーカー間の分散、HA ペアの切り替え、IPS 再投入は本試験の対象外。

`VPP_TEST_DAEMON` 指定時はデーモンのコマンド処理でゾーン・UDP ポリシー・QoS を設定し、`commit check`、`commit`、設定保存、VPP 設定生成を行う。試験用のホスト設定適用にはモックを使い、スクリプトが生成設定を専用 VPP にロードする。別プロセスで保存設定を再読み込みし、`show class-of-service` と `show security qos` を実行する。差分同期試験前に全構成で両方とも `gold packets=16 bytes=736 drops=0` を確認（L4 PASS、読み取り時の CLI フォールバックなし）。デーモン常駐プロセスへの外部 CLI 接続は対象外。

### タグなし透過ブリッジ（L4）

上記 `sudo env` に `VPP_TEST_BRIDGE=1` を追加する。`VPP_TEST_DAEMON` と flower 対応の `tc` が必要。デーモンのコマンド処理でブリッジドメイン 100 をコミットし、別プロセスが保存設定を再読み込みして専用 VPP に `reconcileBridgeDomains` で反映する。両端に静的近隣エントリと直結ホスト経路を設定し、ユニキャスト試験中は端末の送信フィルターで `ff02::16` 宛ての自動通知を除外する。ルーティング用の NAT・HA 差分・QoS コマンド試験は別に実行する。

**PASS**：Debian 12.15（0/1/2/4 ワーカー）・13.8（0/1/2）、上記 `7d8d0774` のプラグイン。各構成で IPv4・IPv6 合計 UDP 16 送信、8 件を各 1 回配送、8 件を遮断（送信元ブロック、フェンシング、リース失効、既定拒否）。初回 TCP SYN 6 件中 4 件を各 1 回配送しデータ交換と FIN または RST を確認、2 件を遮断。既定拒否 4 件、UDP セッション 2 件（IPv4 4 パケット 200 バイト、IPv6 4 パケット 280 バイト）、QoS 0 パケットで CLI と API が一致。VLAN・近隣探索・IPS は NOT_RUN。

### 802.1Q ブリッジの分離（L4）

上記ルーティング試験の `sudo env` に `VPP_TEST_VLAN=1` を追加するとブリッジモードになる。Linux の 802.1Q 対応と `scripts/vpp-api-vlan.py`、`scripts/vpp-api-tcp.py` が必要。デーモンでサブインターフェース 4 本をコミットし、保存設定を再読み込みして本番の `reconcileInterfaces` で専用 VPP に反映し、両ドメインの所属を照合する。Linux の両端でトランクを共用し、静的近隣と重複しないサブネットを使用する。UDP・TCP とも VLAN 100 は 41000、VLAN 200 は 41001 を許可し、それぞれ IPv4・IPv6 で両ポートに送信。4 本すべての VLAN インターフェースをパケットソケットで観測し、意図した経路の送受信も照合する。

TCP は VLAN・アドレスファミリーごとに拒否 SYN 1 件と許可接続 4 件を試す。両端からそれぞれ正常切断とリセットを開始する。各試行で SYN 送信 1 回、許可時の双方向通信と最終 ACK または対向側のリセット、別 VLAN での該当セグメント未観測を確認する。キャプチャしたフレーム数と VPP の処理数の増分を照合し、切断ごとにセッション数が元に戻ることを確認する。

**L4 PASS**（`0fc36aa`＋作業差分、タグなし試験と同じ `7d8d0774` のプラグインと 7 構成）。各構成で UDP 要求 8 件中 4 件を配送し各 1 回応答、4 件を拒否。初回 TCP SYN 20 件中 16 件を各 1 回配送、4 件を拒否。正常切断 8 件、リセット 8 件に成功し、別 VLAN での試験フレーム観測は 0 件。API と CLI は 172 パケット、破棄 8、残存 UDP セッション 4 で一致。サブネット重複、マルチキャスト、IPS は NOT_RUN。

### 先行したソケット単体の結合試験（L3）

以下の NOT_RUN は各試験実施時点の記録。

API 2.2.0 の `arca_fw_replace_blocks` は Suricata と脅威フィードの送信元一覧を 1 回の RPC で置き換える。Go で IPv4/IPv6 を正規化・重複排除し、VPP が全件を検証してから書き込みロック内で反映する。上限は 4,096 件、空配列は全削除。API 送信前に接続・互換性の確認に失敗した場合は旧 CLI の全削除・逐次追加に戻る。この経路は途中失敗時に一部だけ反映され得る。5 タプルのフローブロックは従来の CLI を使う。

下記 VM で `ARCA_TEST_ISOLATED_BLOCKS_DIR=$DIR ./af.test -test.run TestVPPBlocksLive -test.v`（空の使い捨て環境専用、終了時に全削除）。L3 PASS: `show blocks` で重複排除後 3 件、不正な `/129` の拒否後も同じ 3 件、上限 4,096 件、全削除後 0 件を内容まで照合。1,000 セッション・ワーカー 0・無通信で 4 ホストを 100 回交換し、最後の一覧も一致。CLI 370.346385 ms、接続済み API 3.279054 ms（各 1 試行の合計）。Debian 12 と実通信中の遮断・解除は NOT_RUN。

API 2.1.0 で `arca_fw_set_lease` を追加。HA フェンシングを変更できるため、ソケットのアクセス権は信頼できる管理者に限定する。`SetLease` は専用接続で戻り値・有効フラグ・残秒数を照合する。負数は `-1`（無効）、0 は期限切れ、正数は指定秒数で更新。CLI への切り替えは送信前のみ。応答喪失時は相対期限を延ばさないよう再送せずエラーを返す。エンジンの mutex とシャードロックによる直列化は残る。

下記 VM で L3 PASS。`ARCA_TEST_ISOLATED_LEASE_DIR=$DIR ./af.test -test.run TestVPPLeaseLive -test.v` は **フェンシングを変更し、無効にして終了する** ため使い捨て環境専用。`-1, 0, 300, 5, -1` の応答が期待値と一致。インポート済み 1,000 セッション、ワーカー 0、無通信で 5 秒リースの連続更新が各 100 回成功。CLI 80.039233 ms、接続済み API 2.748475 ms（各 1 試行の合計時間）。Debian 12・実パケットの遮断・HA 切り替えは NOT_RUN。

`0fc36aa` からの作業差分、Debian 13.8 amd64 VM、VPP `26.10.0-58~g939f95e2d`、GoVPP v0.13.0。Python ply を用意し `cmake -S vpp-plugin -B build && cmake --build build --target arca_fw_plugin` でビルド。バインディングの再生成は `binapi-generator --gen= --input=build --no-source-path-info --no-version-info -o internal/binapi arca_fw`。

専用 VPP に `build/vpp_plugins` を読み込み、`$DIR` に `api.sock` と `cli.sock` を配置する。`go test -c -o af.test ./internal/dataplane` の後、`ARCA_TEST_VPP_DIR=$DIR ARCA_TEST_VPP_RESTART=1 ./af.test -test.run TestVPPSocketLive -test.v` を実行。入力待ちになったら専用 VPP だけを空の状態で再起動して `ready` を入力する。

API 2.0.0 でセッションのアドレスファミリー・パケット数・バイト数、セッション上限・上限超過破棄数・NAT 失敗数を追加。外部バインディングは再生成する。`VPPDataPlane.ConntrackStats`、`Sessions`、`QoSCounters` は `/run/vpp/api.sock` を優先し、API 不在・非互換・取得失敗時は CLI に戻る。Linux 管理セッションは従来どおり conntrack で取得。

L3 PASS: 本番メソッドで VPP CLI へのフォールバックなし。インポートした IPv4 TCP・IPv6 UDP（`::1` → `::2`）計 2 件、次に UDP 1,000 件と QoS `gold` 1 クラス、再起動後はともに 0 件で期待値・CLI と一致。再接続も期待どおり 1 回。ワーカー 0、シャード 64、上限 100000、パケット・破棄・NAT 失敗 0。セッション通信量を比較し、残存時間は除外。`go test -race ./internal/dataplane` 合格。今回の Debian 12・非ゼロの通信量・実通信は NOT_RUN。

## v0.49.0 準備中（Experimental）

以下の旧版の記録と区別する。`8622620` からの作業差分で VPP 26.10-release の `vppapigen` を使い C と JSON を生成し、macOS 上の Zig CC 0.14.1 で Linux amd64 向けにビルドした。`ARCA_VPP_API_JSON=build/arca_fw.api.json GOOS=linux GOARCH=amd64 bash scripts/build-vpp-probe.sh` で GoVPP v0.13.0 のバインディングと検証クライアントを生成した。

使い捨て Debian 12 コンテナ内で `bash scripts/vpp-api-smoke.sh` を実行（L3）。実ソケット経由の統計（ワーカー 0、シャード 64、パケット 0）、QoS 1 クラス、UDP セッションの件数・アドレス・ポート・変換・ルールが CLI と一致した。期待値と実測値はともに 0、1、64、65、1,000 件。64 件は内部の一括取得単位。試験は専用 VPP の設定・セッションを変更するため運用機では実行しない。

セッションはインポートした。実転送・再起動後の再接続・負荷時の整合性は `NOT_RUN`。比較は静止状態で行う。先頭 12 バイトがゼロの IPv6 アドレスは現行 API で IPv4 と区別できない。

v0.48.16 では読み取り専用の VPP Binary API 抽象を追加し、GoVPP ベースの
リーダーで統計とセッションを取得して、arca-firewall が使用する VPP CLI スナップ
ショットと比較できるようにします。

## アダプターとモニター

- `dataplane.VPPBinaryReader` は読み取り専用の `Stats(ctx)`、`Sessions(ctx)`、
  `Close()` を定義します。GoVPP ベースの実装をデータプレーンや設定エンジンを変更せず
  注入できます。
- `dataplane.VPPBinaryMonitor` は `VPPBinaryFactory` が生成するリーダーを保持し、
  一括読み取りを直列化し、読み取りエラーを記録し、失敗時に一度再接続（旧リーダーを
  閉じて新リーダーを生成）して VPP 再起動／ソケット置換をモデル化します。
- `CompareVPPBinaryWithCLI` はバイナリ統計（`Workers`、`Shards`、`Packets`、`Drops`、
  `Sessions`）と正規化セッション一覧を CLI 結果と比較します。セッション比較は件数だけで
  なく内容を確認します。
- `CLIStatsFromVPPOutput` は `arca-fw show datapath`、`show rules`、`show sessions` の
  出力から比較用の統計／セッションを導出します。

## VPP API 定義・ハンドラ・GoVPP 互換リーダー（v0.48.18）

- 読み取り専用の `arca_fw_stats`／`arca_fw_stats_reply`、
  `arca_fw_sessions_dump`／`arca_fw_sessions_details`（`arca_fw_session`）、
  `arca_fw_qos_dump`／`arca_fw_qos_details` を定義する `vpp-plugin/arca_fw.api` を
  追加しました。
- 生成 API を使うラボビルド向け（`ARCA_FW_HAVE_GENERATED_API`）の読み取り専用統計
  応答ハンドラ骨格を `vpp-plugin/arca_fw_api_handlers.c` に追加しました。ハンドラは
  転送状態を変更せずカウンタ／セッションをスナップショットします。
- 注入した RPC トランスポートで `arca_fw_stats`／`arca_fw_sessions_dump` を呼び出し、
  共通 `Session` モデルへ変換する GoVPP 互換の読み取り専用リーダー
  `dataplane.VPPBinaryRPC`／`VPPRPCReader` を追加しました。テストは API 定義、
  ハンドラソース、RPC 呼び出し名、統計／セッション変換を確認します。
- 実 VPP 26.10 の GoVPP 結合（生成バインディング、VPP API ソケット、大量取得時の
  転送影響）は Debian／VPP ラボホストが必要です。ローカルホストには GoVPP も稼働中
  VPP もないため、`scripts/vpp-binary-api-validation.sh` は `SKIP` を表示します。

## 実 API ビルド統合と QoS 比較（v0.48.22）

- `vpp-plugin/CMakeLists.txt` は `API_FILES` で `arca_fw.api` を渡し、
  `arca_fw_api_handlers.c` をコンパイルして VPP 生成 API ヘッダ用に
  `ARCA_FW_HAVE_GENERATED_API` を定義します。
- `arca_fw_api_handlers.c` は生成 API ビルドで読み取り専用の統計、セッションダンプ、
  QoS ダンプハンドラ（`VL_API_ARCA_FW_STATS_REPLY`、
  `VL_API_ARCA_FW_SESSIONS_DETAILS`、`VL_API_ARCA_FW_QOS_DETAILS`）を使用します。
- GoVPP 互換リーダーは `VPPBinaryQoSReader.QoS`（`arca_fw_qos_dump`）と
  QoS スナップショット比較用の `ParseVPPShowQoS` を追加し、テストは CMake 統合、
  ハンドラマーカー、RPC 呼び出し名、バイナリ／CLI QoS 同等性を確認します。
- 実 VPP 26.10 の GoVPP バインディング生成、API ソケット比較、VPP 再起動後の再接続
  （L3 証拠）は Debian／VPP ラボホストが必要です。ローカル検証は生成ファイル／
  ハンドラマーカー、偽 RPC モニター再接続テストを確認し、ライブ VPP 検証は `SKIP` を
  報告します。

## 実ハンドラ登録と GoVPP 検証（v0.48.25）

- `vpp-plugin/arca_fw_api_handlers.c` は VPP 26.10 プラグイン API の方式に合わせ、
  生成される `arca_fw.api_enum.h`／`arca_fw.api_types.h` と生成 `arca_fw.api.c` の
  メッセージ表を取り込み、`setup_message_id_table()` でプラグインのメッセージ ID
  ブロックを割り当て、読み取り専用ハンドラ
  `vl_api_arca_fw_stats_t_handler`、`vl_api_arca_fw_sessions_dump_t_handler`、
  `vl_api_arca_fw_qos_dump_t_handler` を `VL_API_... + arca_fw_base_msg_id` で登録します。
- 応答は所有ロック下で統計、シャードセッション、QoS カウンタをスナップショットした後、
  `vl_api_send_msg_end` で要求元登録へ送信し、転送状態を変更しません。
- `VPPBinaryMonitor.QoS` は再接続／再試行付きの QoS スナップショット取得を追加し、
  `CompareVPPBinaryQoSWithCLI` は `arca-fw show qos` 出力とクラス件数だけでなく内容を
  照合します。
- `scripts/vpp-binary-api-validation.sh` はロード済み `arca_fw` プラグイン、登録 API
  メッセージ（`show api message-table`）、GoVPP モジュールを確認してからバイナリ／CLI
  比較テストを実行し、VPP／GoVPP がない場合は `SKIP` を表示します。
- **サポート区分: Experimental。** 実 VPP 26.10 の L3 検証（生成プラグインのロード、
  生成 GoVPP バインディングによる実 API ソケット接続、既知通信の統計／セッション／
  QoS と CLI の照合、VPP 再起動後の再接続）はローカルホストでは **NOT_RUN** です
  （VPP ヘッダ、vppctl、GoVPP モジュール、ラボなし）。ローカル証拠は L0 ソースフックと
  L1/L2 Go テストです。ラボスクリプトが合格するまで実通信確認済みとして扱わないでください。

## CI バインディング生成と実 API スモーク（v0.49.0）

- `.github/workflows/validation.yml` と `release.yml` は Debian 12/13 コンテナで
  `vppapigen` により `arca_fw.api` ヘッダ／JSON を生成し、プラグインをコンパイル、
  プローブ用 GoVPP バインディングを生成して `scripts/vpp-api-smoke.sh`（プラグイン
  ロード、API 登録、実統計／セッション／QoS と CLI の照合）を実行します。
- VPP／GoVPP のないローカルホストでは実チェックは `SKIP` のままです。CI 実行結果は
  実際のワークフロー実行から記録する必要があります。

## 検証と制限

- テストはバイナリ／CLI の同等性（件数が同じでもセッション内容が異なる場合の不一致検出を
  含む）、シミュレートした転送ループと並行する一括読み取り、VPP 再起動シミュレーション
  後の再接続（旧リーダーを閉じ、新リーダーを生成し、再接続／エラーカウンタを更新）を
  確認します。
- `scripts/vpp-binary-api-validation.sh` は GoVPP モジュールと VPP API ソケットを確認し、
  GoVPP／VPP がないホストでは `SKIP` を表示します。GoVPP モジュールは本リポジトリに
  同梱していないため、実 GoVPP アダプターはラボ／結合ビルドで用意する必要があります。
  ローカルの v0.48.16 検証ホストには GoVPP も稼働中 VPP もありません。
