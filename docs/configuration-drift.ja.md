# 設定のずれと再適用

[English](configuration-drift.md) | 日本語

デーモンは有効な設定を 3 つのバックエンドへ書き出します。VPP のファイアウォールプラグイン、`to-zone local` 通信用の nftables テーブル、ルーティング有効時の FRR です。`show system configuration-drift` は、各バックエンドがデーモンの書き出した内容を今も保持しているかを調べます。`request system reconcile` は、ずれているバックエンドへ書き出し内容を再適用します。どちらも arca-firewall 固有のコマンドで、Junos SRX に対応するものはありません。対応状況は[機能対応表](feature-matrix.ja.md)を参照してください。

## コマンド

```text
show system configuration-drift
request system reconcile
request system reconcile confirm <review-digest>
show system audit [limit <n>]
```

| コマンド | RBAC 有効時に必要なロール | 動作 |
|---|---|---|
| `show system configuration-drift` | `read-only` | 比較結果を表示します。何も変更しません。 |
| `request system reconcile` | `admin` | 同じ比較結果を表示します。何も変更しません。 |
| `request system reconcile confirm <review-digest>` | `admin` | ずれているバックエンドへ再適用し、もう一度比較します。 |

- `<review-digest>` は `Review digest:` 行に表示される 64 文字の値です。`confirm` は省略せずに入力します。`system` と `reconcile` は短縮できます。
- RBAC が無効の場合、`request system reconcile confirm` は拒否されます（`reconcile requires RBAC enabled`）。ロールについては[履歴と RBAC](history-rbac.ja.md)を参照してください。
- `request system reconcile` の実行は、拒否された場合も含めて結果とともに監査ログへ記録されます。`show system audit` で確認できます。

## 比較の対象

比較する値は両方とも SHA-256 のフィンガープリントです。書き出した設定には秘密情報が含まれることがあるため、設定の本文は出力しません。

| 対象 | 期待値 | 観測値 |
|---|---|---|
| `vpp` | 有効な設定から生成したプラグイン設定。 | `vppctl arca-fw show config-digest` の値。プラグインが最後に読み込んだ設定ファイルのフィンガープリントです。 |
| `nftables` | 生成したルールセットを専用のネットワーク名前空間へ読み込み、`nft -s list table inet arca_fw_local` で取得した内容。 | ホスト上で取得した同じ内容。テーブルがない場合は `missing`。 |
| `frr-file` | 有効な設定から生成した FRR 設定。 | `routing frr config-file` で指定したファイル（既定値 `/etc/frr/frr.conf`）。ファイルがない場合は `missing`。 |
| `frr-running` | 同じ FRR 設定。 | 稼働中の FRR に対する `/usr/lib/frr/frr-reload.py --test` の結果。未反映の行がなければ一致とみなします。 |

`frr-file` と `frr-running` の行は `routing frr enabled true` の場合だけ表示されます。

`vpp` が対象とするのは、プラグインが設定ファイルから読み込む内容です。フローの上限とタイムアウト、インターフェースとゾーンの対応、ブリッジドメインの所属、ゾーン保護、スクリーン、ポリシー、NAT ルール、ポリシーベースルート、インライン検査の設定が含まれます。次の状態は比較しません。

- VPP のインターフェース、アドレス、VPP 本体の L2 ブリッジ設定、経路
- `vppctl` で作成する IPsec、WireGuard、NAT64、NPTv6 のオブジェクト
- セッション、NAT ポートの割り当て、カウンタ、ブロックリスト
- テーブル `inet arca_fw_local` 以外の nftables ルール
- nftables のカウンタ（カウンタを含めない形式で取得します）

## ずれの確認

```text
arca-fw> show system configuration-drift
vpp: drift expected=cea23dd4b87e8b00d19fb9ccaaef93e97353c7353e2070f3baf05aeb3995dff4 observed=604cee807f644af47487bf2bbab442b94212ac5119f36f995f78e9e4694dae8c
nftables: in-sync
Review digest: 17ef6b010359ffb0913b9841b40af1f96ed587cd5a0174a1ccfe407d6cd8f642
```

対象ごとに 1 行を表示します。

| 行 | 意味 |
|---|---|
| `<target>: in-sync` | 期待値と観測値のフィンガープリントが一致しています。 |
| `<target>: drift expected=<sha256> observed=<sha256\|missing>` | バックエンドが書き出し内容と異なります。 |
| `<target>: unknown <reason>` | 比較できませんでした。 |

`Review digest:` 行は、ずれている対象が 1 つ以上あり、`unknown` の対象がない場合だけ表示されます。この値は有効な設定と表示された全行から計算するため、どちらかが変わると値も変わります。

`unknown` の理由は次のとおりです。

| 理由 | 原因 |
|---|---|
| `cannot read active plugin digest` | `vppctl arca-fw show config-digest` が失敗したか、フィンガープリントを返しませんでした。VPP が停止している場合などです。 |
| `cannot stage desired rules`、`cannot normalize nftables in private network namespace` | `unshare --net` と `nft` で生成したルールセットを読み込めませんでした。 |
| `cannot read managed nftables table` | テーブルがないこと以外の理由で、ホスト上の `nft` が失敗しました。 |
| `cannot read managed FRR file` | FRR 設定ファイルはありますが、読み取れません。 |
| `cannot compare FRR running configuration`、`unrecognized FRR diff output` | `/usr/lib/frr/frr-reload.py --test` が失敗したか、行の差分以外を出力しました。 |
| `zebra not running` など、[`show system capabilities`](capabilities.ja.md) が示す理由 | FRR が使えないため、稼働中の設定を取得できません。 |

再適用の前に、バックエンドが変わった理由を調べてください。よくある原因は、手動で実行した `vppctl arca-fw load` や `update`、`nft` や `vtysh` による手動変更、FRR 設定ファイルの直接編集です。フィンガープリントからわかるのは差があることだけで、差の内容はわかりません。内容を確認するには、`nft -s list table inet arca_fw_local` や `vtysh -c 'show running-config'` などでバックエンドを直接調べます。

## 再適用

```text
arca-fw> request system reconcile confirm 17ef6b010359ffb0913b9841b40af1f96ed587cd5a0174a1ccfe407d6cd8f642
reconciled vpp; verified in-sync
```

デーモンは、次の条件をすべて満たす場合だけ確認を受け付けます。満たさない場合は何も変更せず、表のエラーを返します。

| 条件 | エラー |
|---|---|
| RBAC が有効で、ユーザーが `admin` ロールを持つ | `reconcile requires RBAC enabled`、`permission denied: …` |
| 確認待ちの `commit confirmed` がない | `configuration conflict: confirmed commit pending; confirm or roll back first` |
| 設定ロックを保持しているユーザーがいない | `configuration conflict: configuration is locked by <owner>` |
| 候補設定がコミット済み設定と同じ | `configuration conflict: uncommitted candidate changes` |
| デーモンが fail-closed 状態でない | `cannot reconcile while fail-closed` |
| HA 構成ではノードがアクティブ | `cannot reconcile on standby` |
| コミット済み設定が commit 時の検証に合格する | 検証エラー。例: `missing dependencies: …` |
| `unknown` の対象がない | `unknown backend state; review configuration-drift` |
| 指定した値が、その時点で比較し直した結果の値と一致する | `stale or missing review digest; run show system configuration-drift` |

最後の条件があるため、確認後に設定かバックエンドが変わると、その値は使えなくなります。拒否された場合は、新しい比較結果を確認し、その値を指定してください。

条件を満たすと、デーモンはずれている対象だけを、表示順に再適用します。

| 対象 | 処理 |
|---|---|
| `vpp` | 生成したプラグイン設定を `/run/arca-firewall/vpp.conf` に書き込み、そのファイルを `vppctl arca-fw update` で読み込ませます。 |
| `nftables` | テーブル `inet arca_fw_local` を、生成したルールセットへ 1 回の `nft -f` トランザクションで置き換えます。 |
| `frr`（`frr-file` と `frr-running`） | FRR 設定ファイルを書き直し、設定された `routing frr reload-command` を `--reload` 付きで実行します。 |

最後の対象を処理したあと、もう一度比較します。結果は次のいずれかです。

| 出力 | 意味 |
|---|---|
| `reconciled <targets>; verified in-sync` | すべての対象が一致しました。 |
| `<target> reconcile failed; applied=[…]; recheck configuration-drift` | 対象への適用に失敗しました。`applied` に並ぶ対象は変更済みで、それより後の対象は変更していません。 |
| `verification failed after applying […]; recheck configuration-drift` | 適用は終わりましたが、比較結果にずれか `unknown` が残っています。 |

どちらのエラーの場合も、`show system configuration-drift` をもう一度実行し、原因を取り除いてからやり直してください。適用済みの対象は元に戻りません。

再適用では、候補設定、コミット済み設定、コミット履歴は変わりません。リビジョンも作成されません。VPP のインターフェース、経路、IPsec、WireGuard、NAT64、NPTv6 のオブジェクトは作り直しません。

## 通信への影響

- `vpp`: プラグインは転送を続けながら新しいファイルを解析し、VPP のワーカーバリアの中で設定を切り替えます。この間、転送が短時間止まります。新しい設定でポリシーまたは NAT ルールがなくなった、あるいは変わったセッションは閉じられます（`rule-removed`、`rule-changed`、`nat-removed`、`nat-changed`）。それ以外のセッションとそのカウンタは維持されます。インライン IPS の判定待ちで保留中のパケットは破棄されます。QoS クラスのカウンタとトークンバケット、ゾーン保護とスクリーンのレート制限は初期状態に戻ります。
- `nftables`: `to-zone local` のルールは一括で置き換わります。テーブル内のルールカウンタは 0 に戻ります。既存の conntrack エントリは維持されます。
- `frr`: `frr-reload.py` が、稼働中の設定と生成した設定の差分を適用します。ルーティングの隣接関係への影響は、差分のある行によって変わります。

比較だけでは転送は止まりません。比較に使うコマンド（`vppctl`、`nft`、`frr-reload.py --test`）は、それぞれ 1 秒で打ち切られます。

## 制限事項

- ずれは、これらのコマンドを実行したときだけ検出されます。定期的な確認、アラーム、メトリクスはありません。プラグインのフィンガープリントが異なる場合、`show security dataplane consistency` の `Configuration generation` 行にも `(drift)` と表示されます。[データプレーンの状態確認](dataplane-health.ja.md)を参照してください。
- 期待値はコマンドの実行時に生成します。スケジューラーを指定したポリシーはデーモンが 5 秒ごとに反映するため、スケジュールの切り替わりから 5 秒以内に取得した結果には、`vpp` のずれが表示されることがあります。このずれは操作しなくても解消します。
- VPP の再起動には別の仕組みで対応します。デーモンは 5 秒ごとに、設定した VPP インターフェースとプラグイン設定があるかを確認し、なければ復元します。再適用はインターフェースもトンネルも復元しないため、この用途には使えません。
- `frr-running` の比較には、`routing frr reload-command` に別のプログラムを指定していても、常に `/usr/lib/frr/frr-reload.py` を使います。このファイルがないホストでは `unknown` になります。
- 再適用はそのノードだけに作用し、HA のスタンバイノードでは拒否されます。ノードごとに確認してください。
- リリース判定試験では、これらのコマンドを実際の VPP、nftables、FRR に対して実行していません。バックエンドを模擬した単体試験で確認しています。`scripts/vpp-api-traffic.sh` に `VPP_TEST_MANAGEMENT=1 VPP_TEST_DRIFT=1` を指定すると専用の VPP インスタンスに対して実行できますが、ゲートには含まれていません。
