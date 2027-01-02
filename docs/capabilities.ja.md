# 装置の機能診断（v0.49.5 配布候補）

[English](capabilities.md) | 日本語

運用モードと Dashboard → System capabilities は稼働設定（確定待ちを含む）、設定モードは候補設定を使います。本製品独自の診断です。

```text
show system capabilities
show system capabilities | display json
show system capabilities | display xml
configure
set routing frr enabled true
show system capabilities
commit check
```

`Required=true` かつ `unavailable` の行は反映を妨げます。例えば `security nat64: nat64_plugin.so not loaded` では、`vppctl show plugins` で当該プラグインを確認し、必要なものを有効にしてから再検証します。未使用のオプション機能は反映を妨げません。VPP の一覧が取得できない場合、必須のファイアウォールを確認できないため反映を拒否します。

- firewall、AF_PACKET、LACP、IKEv2、WireGuard、NAT64 はロード済みプラグインを照合。NPTv6 は `set npt66 binding` のヘルプを確認します。
- FRR は reload コマンドの実行可否と `vtysh -c 'show daemons'` の zebra、設定に応じて staticd、bgpd、ospfd、bfdd を確認します。
- Inline IPS は登録済み判定器または判定コマンドの実行ビットを確認します。診断で判定コマンドや reload を実行しません。利用可能でも経路確立や判定成功は保証されません。

## 検証

[74adeff の CI](https://github.com/akam1o/arca-firewall/actions/runs/52866255648) の DEB を SHA-256 照合後に展開。Debian 12/13 amd64、各 4 vCPU、8 GiB、VPP 26.10.0-58~g939f95e2d、2 ワーカー、AF_PACKET V2。専用 Linux VM で `PLUGIN` と `DAEMON` に展開したプラグインとデーモンのパスを指定します。

```sh
go test -race ./...
go test -c -o cap.test ./internal/daemon
sudo env VPP_TEST_MANAGEMENT=1 VPP_TEST_WORKERS=2 VPP_TEST_DAEMON="$PWD/cap.test" bash scripts/vpp-api-traffic.sh "$PLUGIN" "$DAEMON"
```

- L1/L2：補完、略記、JSON/XML、プラグイン一覧の異常、FRR の不足と復旧に合格。
- L3：両 OS で CLI と閲覧者の HTTPS HTML の全 9 行が一致。NAT64、FRR、IPS 判定器が不足する各候補を `commit check` と `commit` が設定名・理由付きで拒否。稼働ハッシュとリビジョンを維持し、`rollback 0` 後の検証と 6 経路の回帰試験に合格。
- L4：各 OS で IPv4 UDP 7 件送信。診断後・ロック中・取り消し後・復元後・再起動後は各 1 件受信。確定待ちと REST 拒否では各 0 件受信、拒否ルール各 1 ヒット。後続ルール増分 0。
- `SKIP`：今回の実機試験では IaC を省略。`NOT_RUN`：実 FRR 正常系、全オプションの個別実通信、ブラウザー操作、物理 NIC。FRR 個別デーモン検出は Experimental。
