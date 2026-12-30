# 設定履歴・監査ログ・RBAC・gRPC（v0.19）

[English](history-rbac.md) | 日本語

v0.19 では設定リビジョン履歴、シークレットを伏せた監査ログ、管理インターフェース共通の
ロールベースアクセス制御（RBAC）、gRPC 管理 API を追加しました。

## 設定履歴

```
commit comment <text>
show system commit
rollback 0
rollback 1
show | compare rollback 1
save /tmp/fw.set
load merge terminal
```

- 成功した `commit`（確定された confirmed commit を含む）ごとに、時刻・実行者・
  コメント・確定済み設定を履歴として記録します。`commit comment <text>` でコメントを
  付与し、通常の `commit` は `commit` として記録されます。
- `show system commit` は新しい順に表示します。リビジョン `0` が現在の確定済み設定、
  `1` が直前のリビジョンです。
- `rollback 0` は候補設定の未確定編集を破棄します（`rollback` と同じ）。
- `rollback N` はリビジョン `N` を候補設定へ読み込みます。`show | compare`（現在の
  確定済み設定との差分）や `show | compare rollback N`（候補設定とリビジョン N の
  差分）で確認してから commit できます。
- JSON バックアップの `restore` もリビジョンを記録します。
- 履歴はデーモンの状態ファイルへ永続化され（直近 100 件）、再起動後も保持されます。
  旧状態ファイルから更新した場合は初期リビジョンを自動追加します。
- `arcafwctl` の `save <file>` は候補／稼働設定を set 形式で保存し、
  `load merge terminal` は set 形式の行を原子的に読み込みます。

## 監査ログ

```
show system audit [limit N]
```

- 変更を伴う CLI コマンド（`set`、`delete`、`activate`、`deactivate`、`insert`、
  `rename`、`configure`、`commit`、`rollback`）、`load`／`restore`、NETCONF RPC、
  gRPC コマンドを、時刻・実行者・アクション・結果・詳細付きで記録します。権限拒否も
  エラーとして記録します。
- `pre-shared-key`、`psk`、`password`、`token`、`secret` などの値は保存・表示前に
  `********` へ置換します。
- 直近 1000 件をデーモン状態ファイルに保持します。
- 実行者の識別: `arcafwctl --user <name>`（既定は `$USER`）、NETCONF の SSH ユーザー名、
  gRPC の `user` フィールドまたは `x-arca-user` メタデータ。

## ロールベースアクセス制御（RBAC）

```
set system rbac enabled true
set system rbac default-role read-only
set system rbac user alice role admin
set system rbac user bob role operator
set system rbac user carol role read-only
delete system rbac user bob
delete system rbac
```

ロール:

- `read-only`: `show`、`run show`、`help`、`backup`、`exit`、`quit`、`save`
- `operator`: read-only に加え `configure`、`set`、`delete`、`activate`、
  `deactivate`、`insert`、`rename`、`load`、`rollback`、`validate`
- `admin`: `commit`、`restore` を含む全操作

RBAC が無効（既定）の場合は全ユーザーを許可します。有効時、`users` にないユーザーには
`default-role`（既定 `read-only`）が適用されます。CLI Unix ソケットサーバ、NETCONF
RPC、gRPC API、Web UI で検査します（Web UI は RBAC 無効時に Web からの変更をすべて
拒否します）。

## gRPC API

`arca-firewalld --grpc-addr 127.0.0.1:9444`（既定。空で無効）で gRPC サービスを公開
します:

- サービス: `arca.firewall.v1.Firewall`
- メソッド: `Execute`
- リクエスト／レスポンス: `google.protobuf.Struct`

リクエストフィールド:

- `line` (string): CLI 相当のコマンド（例: `show system status`、
  `commit comment api`、`load merge`、`restore`）
- `mode` (string): `operational` または `configure`
- `context` (string リスト): 階層表示を絞り込む設定コンテキスト
- `content` (string): `load ...` や `restore` の内容
- `user` (string): 実行者／RBAC 識別子。未指定時は `x-arca-user` メタデータ、さらに
  未指定なら `grpc`

レスポンスフィールド: `ok` (bool)、`output` (string)、`error` (string)、`user`
(string)。コマンドエラーは `ok: false` と `error` で返します。

標準 protobuf `Struct` メッセージと gRPC 既定の protobuf コーデックを使用し、サーバ
リフレクションは登録しません。

## 制約

- リビジョン履歴と監査ログはノードローカルで、HA 同期されません。
- RBAC 設定はファイアウォール設定の一部として commit されます。有効化する場合は
  admin ユーザーを設定してから commit してください。
- gRPC は平文 HTTP/2 で、呼び出し元が指定するユーザー識別子を信頼します。既定の
  ループバックまたは保護された管理ネットワーク／プロキシに限定してください。TLS、
  認証トークン、リフレクション、ストリーミング RPC は未実装です。
- NETCONF の実行者は SSH ユーザー名です。認証は従来の単一資格情報設定を維持します。
