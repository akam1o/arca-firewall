# arca-firewall

English | [日本語](README.ja.md)

**arca-firewall** は VPP ベースのゾーン単位ステートフル IPv4 ファイアウォールです。
`arca-firewalld` が設定の永続化・候補設定とコミット・自動復旧を、`arcafwctl` が
対話形式と単発コマンドを提供します。

転送データプレーンは VPP 26.10 の `arca_fw_plugin` プラグインです。管理インターフェースは
Linux に残し、`to-zone local` ポリシーは Linux nftables の管理プレーンで適用します。
データプレーンの採用理由と制約は [docs/feasibility.ja.md](docs/feasibility.ja.md)、
実装構成は [docs/architecture.ja.md](docs/architecture.ja.md) を参照してください。

## 機能

### ステートフル検査と運用

- インターフェースのゾーン割り当て、送信元・宛先ゾーンごとの先頭一致ポリシー、
  未一致・ゾーン未割り当て通信の拒否。
- 転送ポリシーと管理通信ポリシー（`to-zone local`）の分離。
- TCP、UDP、ICMP Echo のステートフル検査とセッション有効期限の設定。
- ルールごとの一致件数（`show security policies`）と、変換前後の両端・プロトコル・
- 許可ルール削除のコミットで既存セッションを失効。
- セッションテーブル上限の設定。追跡できない新規通信を拒否し、拒否件数を記録。
- `configure` での候補編集、`show | compare`、`commit check`、`commit`、
  `commit confirmed <分>`、`rollback`。
- 確定待ちの自動ロールバックは CLI 切断、デーモン再起動、停止中の期限超過に対応。
- 適用失敗時は直前の設定を復元し、復元にも失敗した場合は転送を停止して障害を記録。

