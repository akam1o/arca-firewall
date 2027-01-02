# 設定と稼働状態の差分検知（v0.49.6 配布候補）

[English](configuration-drift.md) | 日本語

## 運用手順

本製品独自の運用コマンドです。`show` は稼働設定（確定待ちの一時適用を含む）を基準にします。未反映の候補変更は `show | compare` で確認してください。

```text
show system configuration-drift
request system reconcile
request system reconcile confirm <Review digest の64桁の値>
show system configuration-drift
show system audit limit 20
```

1. `in-sync` は一致、`drift` は内容の差、`unknown` は照合不能です。表示するのは対象とハッシュです。実際の差は下表の確認方法で調べ、外部変更を残す必要があれば復旧を中止してください。
2. `request system reconcile` は確認のみです。対象と差分を確認後、`confirm` に今回の `Review digest` を指定します。RBAC 有効かつ管理者権限が必要です。再照合で確認値が異なる場合や照合不能、共有ロック、未反映の候補変更、確定待ち、待機系、フェイルクローズ中は復旧できません。
3. 差のある対象を順に再適用し、全対象を再照合します。新規リビジョンは作りません。複数対象の復旧は一括トランザクションではありません。失敗時は先に反映済みの対象を監査ログで確認し、再度差分を取得してください。外部の設定変更は作業中停止してください。

| 対象 | 照合方法と制約 |
|---|---|
| `vpp` | `vppctl arca-fw show config-digest` は最後に正常に読み込んだプラグイン設定の SHA-256。現在生成すべき内容と比較します。コメントや空白でも差が出ます。VPP 全体のインターフェース・経路やセッションは対象外です。 |
| `nftables` | 隔離したネットワーク名前空間で期待ルールを正規化し、`nft -s list table inet arca_fw_local` と比較。カウンタ値は除外。`unshare --net` の権限が必要です。復旧は管理テーブル全体を置き換えます。 |
| `frr-file` / `frr-running` | FRR 有効時のみ。生成内容と管理ファイルを照合し、標準の `/usr/lib/frr/frr-reload.py --test` で稼働設定との差を検出します。稼働側のハッシュは差分出力から計算します。`vtysh -c 'show running-config'` で確認してください。復旧は管理ファイル全体を書き戻して reload するため、FRR は専用管理としてください。 |

## 検証記録

[40d6d60 の CI](https://github.com/akam1o/arca-firewall/actions/runs/52870229308) の DEB を SHA-256 照合後に展開。Debian 12/13 amd64、各 4 vCPU・8 GiB、VPP 26.10.0-58~g939f95e2d、AF_PACKET V2、2 ワーカー、FRR 8.4.4 / 10.3。以下は専用の使い捨て Linux VM 用です。FRR と frr-pythontools は導入し、常駐 FRR は起動しません。`PLUGIN`、`DAEMON` は展開した成果物です。

```sh
go test -race ./...
go test -c -o daemon.test ./internal/daemon
go test -c -o dp.test ./internal/dataplane
sudo env VPP_TEST_MANAGEMENT=1 VPP_TEST_DRIFT=1 VPP_TEST_FRR=1 VPP_TEST_WORKERS=2 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh "$PLUGIN" "$DAEMON"
for b in 0 1; do
  sudo env VPP_TEST_BRIDGE=$b VPP_TEST_WORKERS=2 VPP_TEST_DAEMON=./daemon.test bash scripts/vpp-api-traffic.sh "$PLUGIN" ./dp.test
done
```

- L1/L2：補完、権限、ロック、候補・確定待ち、待機系、照合不能、復旧失敗、再照合失敗、監査永続化を確認。HA テストの模擬インターフェースの読み取り競合を修正し、race 試験を再実行して合格。
- L3：両 OS で VPP の permit→deny、nftables の drop→reject、FRR の静的経路の次ホップ `.2`→`.3`（稼働側とファイルを別々に変更）を同件数のまま検出・復旧。閲覧者と古い確認値を拒否し、監査記録を確認。生成バインディングによる CI 試験と実ソケットの統計・セッション・QoS 照合に合格。
- L4：各 OS で管理試験の単発 UDP は 9 送信・6 受信・3 拒否（各拒否ルール 1 ヒット）。外部変更で未配送、復旧後は 1 回配送。別の IPv4/IPv6 試験はルーティング 16 件中 8 件、ブリッジ 22 件中 12 件が配送され、残りは期待どおり未配送。初回ブリッジ試験は TCP ヘルパー不足で失敗し、配置後に再実行しました。
- FRR 10.3 では mgmtd を起動し、装置のホスト名に合わせて試験しました。ホスト名が異なると復旧後も差が残る場合があります。`SKIP`：IaC。`NOT_RUN`：切り替え中の HA、動的ルーティングの復旧、物理 NIC、長時間負荷。これらの復旧シナリオは Experimental です。
