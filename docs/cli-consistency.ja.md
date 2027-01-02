# Junos 風 CLI の整合性（v0.48.4）

[English](cli-consistency.md) | 日本語

v0.49.6 で[運用モードの差分確認と復旧](configuration-drift.ja.md)を追加しました。既存の `show system c` と `show system co` は引き続き確定履歴を表示します。

v0.49.4 以降の[確定待ち中の操作](management-consistency.ja.md)：`commit` で確定、引数なしの `rollback` で取り消します。確定待ち中の `rollback 0` は拒否されます。

v0.48.4 では arca-router との共通 CLI 動作を記録し、階層移動、候補編集、設定の
往復、ロールバックを検証します。ローカルの arca-router チェックアウトで共通 CLI
テスト（`cmd/arca`: `TestInteractiveEditPaths`、`TestInteractiveCompletionAndHelp`、
`TestConfirmedCommitCLI`、`TestRecovery`）を実行し、すべて成功しました。
arca-firewall 側の対応テストは `scripts/cli-consistency-validation.sh` で実行します。

## 共通動作

| 項目 | arca-firewall | arca-router | 備考 |
| --- | --- | --- | --- |
| 階層移動 | `edit <path>`、`up`、`top`、独立した `[edit ...]` プロンプト行、`?`／Tab 補完、一意な短縮 | 共通階層移動 | arca-firewall は共通スキーマに加え SRX 固有階層（ゾーン、ポリシー、NAT、IPsec、QoS、DHCP、PKI）を持つ |
| 候補編集 | 編集パス配下の相対 `set`/`delete`/`activate`/`deactivate`/`insert`/`rename`、`load set|merge|override <file|terminal>`、`save <file>`、`show | compare`、`run show`、パイプ（`match`/`except`/`count`） | 同じ編集・移動モデル | `show configuration | display set` の出力を `load override` で読み戻せ、ルール順序と有効状態を保持 |
| 設定の往復 | `show | display set` -> `load override` -> `commit` で差分なし、値・ポリシー順序・inactive 状態を保持 | 共通階層で同じ往復モデル | arca-firewall は追加の SRX／機能階層も同じ往復に含む |
| ロールバック | `rollback 0` は編集破棄、`rollback N` は候補のみに読み込み、`rollback load N` は候補読み込みの互換エイリアス、`rollback rescue` は復旧候補読み込み | `rollback 0` は編集破棄、`rollback load N` は候補読み込み、`rollback N`（N > 0）は即時適用 | **製品差:** arca-firewall は安全性のため `rollback N` も候補のみ。両製品とも `rollback load N` は候補のみ |
| 確定付きコミット | `commit confirmed [分]` は省略時 10 分、期限・直前設定を切断／再起動後も保持、NETCONF confirmed-commit 対応 | 永続 SQLite で `commit confirmed [分]` は省略時 10 分、切断／再起動後も期限保持、etcd／NETCONF confirmed-commit 非対応 | **製品差:** arca-firewall は NETCONF confirmed-commit に対応し etcd バックエンドなし |
| 補完 | `commit confirmed ?` に `10`/`1`/`5`、`rollback ?` に `load`/`rescue`、`rollback load ?` にリビジョン | 共通コマンドで同等の補完 | 補完は候補設定のゾーン／インターフェース／ポリシー名を反映 |

## 検証

`scripts/cli-consistency-validation.sh` は次を実行します:

- arca-firewall の共通スキーマ／正規化／コンテキストテスト
- `arcafwctl` 対話シェルテスト（プロンプトのコンテキスト、名前付き階層の `up`、相対
  `edit`、`load set terminal`、`save`、失敗時の `commit and-quit`）
- デーモン CLI 整合性テスト: `rollback load N` の候補限定動作、`commit confirmed` の
  省略時 10 分、`show | display set` -> `load override` 往復でのポリシー順序／inactive
  状態と QoS／DHCP 設定の保持
- `../arca-router/cmd/arca` が存在する場合は対応する arca-router 共通 CLI テスト
  （存在しない場合は比較実行を `SKIP` 表示）

v0.48.4 のローカル検証では両スイートが成功しました。

## 既知の差異

- arca-firewall の `rollback N`（N > 0）は従来の v0.13.1 動作どおり候補のみです。
  arca-router の `rollback N` は即時適用です。可搬な候補読み込みには `rollback load N`
  を使用してください。
- arca-firewall は SRX 固有セキュリティ階層と `rollback rescue` を持ち、
  arca-router はルーティングインスタンス、EVPN、SQLite／etcd、アップグレード／
  バックアップ手順を持ちます。
- 両製品は `edit`／`up`／`top`、補完、`show | compare`、`load`、`save`、
  `commit confirmed`、候補／コミットモデルを共有しますが、データプレーン適用と管理 API は
  異なります。
