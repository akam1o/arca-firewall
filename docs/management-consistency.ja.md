# 管理経路間の整合性

[English](management-consistency.md) | 日本語

## 設定競合の解消

CLI、Web UI、NETCONF、gRPC は候補設定を共有します。NETCONF の部分編集では読み取りからマージ、候補への保存までを同じロックで保護します。REST の全体・部分更新と gNMI Set は確定設定を直接更新します。共有ロック、未反映の候補変更、確定待ちのいずれかがあれば、同じ設定の再適用も REST は HTTP 409、gNMI は `Aborted` で拒否します。権限不足はそれぞれ HTTP 403、`PermissionDenied` です。

1. `GET /api/v1/system` でロックと確定待ちを確認します。ロックを持つセッションで `show | compare` を確認し、変更を反映するか破棄するかを決めてください。セッション終了でロックを解放しても候補変更は残ります。`configure exclusive` の場合だけは破棄されます。`configure private` のセッションはロックを取得せず、その編集はほかの管理経路から見た候補変更になりません。セッションが開いている間も REST と gNMI の書き込みは成功し、専用セッションのコミットはその書き込みとマージされるか、競合として拒否されます。ロックの保持中と、共有の候補設定に未反映の変更がある間は、専用セッションのコミットを拒否します。
2. 通常の候補変更は `commit` で反映、`rollback 0` で破棄します。他の利用者の変更を自動破棄しないでください。
3. `commit confirmed` の後は、権限のある利用者が `commit` で確定するか、引数なしの `rollback` で取り消します。タイムアウトでも元に戻ります。この間も参照・`commit check`・候補編集が可能です。編集は次の `commit` まで稼働中の設定に反映されません。`commit` は編集を反映して確定し、再度の `commit confirmed` は編集を反映して期限を計り直します。タイムアウトと引数なしの `rollback` は、未確定の編集も破棄します。バックアップの復元、REST の書き込み、gNMI の `Set` は、この間は拒否します。
4. ロックを解放後、確定設定を再取得し、差分を見直してから自動化を再実行します。設定検証では CLI と同じインライン IPS 判定器・PKI の条件も確認します。

```text
configure
set security zones security-zone lab
show | compare
commit check
commit confirmed 2
commit
exit
```

## 検証記録

対象は [a7dedc6 の CI](https://github.com/akam1o/arca-firewall/actions/runs/52863223421)。Debian 12/13 amd64、各 4 vCPU・8 GiB、VPP 26.10.0-58~g939f95e2d、2 ワーカー、AF_PACKET V2。CI の SHA-256 と一致する各 DEB からデーモン・プラグインを展開し、隔離した名前空間で実行しました。

| 区分 | 期待値と結果（両 OS 共通） |
|---|---|
| L1/L2 | ローカル `go test -race ./...` 合格。並行 16 編集をすべて保持。確定待ち中の 10 操作で期限、候補・確定設定、適用回数、リビジョンを維持。判定器が存在しない場合は反映前に拒否。 |
| L3 | CLI の Unix ソケット、Web UI の HTTPS API、NETCONF/SSH、REST、gRPC、gNMI から変更し、全経路でホスト名、ゾーン、ポリシー順序を照合。読み取り専用ユーザーの変更拒否、CLI・Web・NETCONF のロック競合、確定待ちの拒否と確定が合格。 |
| L3 IaC | Terraform 1.13.5 と同梱プロバイダーで 2 回 apply、各 plan は差分なし（リビジョン 10→10）。ansible-core 2.19.5 のモジュールを 2 回実行（11→11、`changed=true`→`false`）。 |
| L4 | IPv4 UDP 41000 を各段階で 1 件送信。両 IaC、ロック中、取り消し後、復元後、デーモン再起動後は各 1 件受信。確定待ちと REST での拒否は各 0 件受信、先頭の拒否ルールが各 1 件増加。後続ルール増分 0。各 OS 計 8 送信・6 受信・2 拒否。復元後と再起動後にハッシュ一致、アドレス帳参照と順序を維持。 |

明示拒否は汎用 `show errors` に計上されず、初回の汎用カウンタ照合は失敗しました。再試験では `arca-fw show rules` の差分と受信数を照合しました。既存の許可セッションではルール再評価が省略されます。

## 再現手順

```sh
go test -race ./internal/daemon -run '^TestManagement'
bash scripts/management-iac.sh
go test -c -o mgmt.test ./internal/daemon
sudo env VPP_TEST_MANAGEMENT=1 VPP_TEST_WORKERS=2 VPP_TEST_DAEMON="$PWD/mgmt.test" \
  ARCA_TEST_IAC=1 ARCA_PROVIDER_DIR="$PWD/provider" \
  ARCA_ANSIBLE_MODULE="$PWD/integrations/ansible/plugins/modules/arca_firewall_config.py" \
  bash scripts/vpp-api-traffic.sh "$PLUGIN_SO" "$DAEMON"
```

最後のコマンドは専用 Linux VM 限定です。`PLUGIN_SO` と `DAEMON` に対象 DEB のプラグインと `arca-firewalld` を指定します。VPP、nftables、iproute2、ethtool、OpenSSL、Terraform、Python 3 と ansible-core を用意し、`go -C integrations/terraform-provider-arca-firewall build -o "$PWD/provider/terraform-provider-arca" .` でプロバイダーを作成します。`ARCA_TEST_IAC` 未指定時は IaC を `SKIP` します。

`NOT_RUN`：ブラウザー操作、外部認証基盤との統合、HA 切り替え中の IaC、全設定項目の相互変換、物理 NIC。試験用のローカル ID は認証基盤の検証を目的としません。IaC は引き続き Experimental です。
