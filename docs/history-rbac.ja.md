# 設定履歴・監査ログ・RBAC・gRPC

[English](history-rbac.md) | 日本語

このガイドでは、設定リビジョン履歴、シークレットを伏せた監査ログ、管理インターフェース
共通のロールベースアクセス制御（RBAC）、gRPC 管理 API を説明します。外部認証
（RADIUS、TACACS+、OIDC）、権限を限定した API トークン、mTLS クライアント証明書と
失効確認も扱い、いずれも RBAC ロールへ対応付けます。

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
  `1` が直前のリビジョンです。`commit confirmed` の確定待ちの間は、リビジョン `0` が
  `commit confirmed` で反映した設定になり、確定済みのリビジョンは `1` から始まります。
- `rollback 0` は候補設定の未確定編集を破棄します（`commit confirmed` の確定待ちで
  なければ `rollback` と同じ）。
- `rollback N` はリビジョン `N` を候補設定へ読み込みます。`show | compare`（現在の
  確定済み設定との差分）や `show | compare rollback N`（候補設定とリビジョン N の
  差分）で確認してから commit できます。
- JSON バックアップの `restore` もリビジョンを記録します。
- 履歴はデーモンの状態ファイルへ永続化され（直近 100 件）、再起動後も保持されます。
  旧状態ファイルから更新した場合は初期リビジョンを自動追加します。
- `arcafwctl` の `save <file>` は候補／稼働設定を set 形式で保存し、
  `load merge terminal` は set 形式の行か波括弧形式を原子的に読み込みます。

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
  gRPC／gNMI では認証済みの API トークン（`token:<name>`）または外部ユーザー。
- CLI ソケットの接続元: Linux ではデーモンが接続ごとに接続元の資格情報を読み取ります。
  root とデーモン自身のアカウントは `--user` で実行者を指定できます。ソケットを
  開けるその他のローカルアカウントは、常に自身の OS アカウント名で記録・認可されます。
  トークンの識別子は API トークン認証を経た場合にのみ成立するため、CLI ソケットでは
  `token:<name>` という実行者を拒否します。
- 論理システムに結び付けたユーザーのコマンドは、詳細の前に
  `[logical-system <name>]` を付けて記録します。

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

- `read-only`: `show`、`run show`、`help`、`exit`、`quit`、`save`
- `operator`: read-only に加え `configure`、`set`、`delete`、`activate`、
  `deactivate`、`insert`、`rename`、`load`、`rollback`、`validate`
- `admin`: `commit`、`restore`、`backup`、`request system configuration rescue save`
  を含む全操作

RBAC が無効（既定）の場合は全ユーザーを許可します。有効時、`users` にないユーザーには
`default-role`（既定 `read-only`）が適用されます。CLI Unix ソケットサーバ、NETCONF
RPC、gRPC／gNMI API、REST、Web UI で検査します。Web UI、REST、gRPC、gNMI は RBAC
無効時に設定変更をすべて拒否します。その状態で gRPC から実行できるのは `show`、
`run show`、`help`、`exit` のみです。

ログインクラスで、ユーザーを[論理システム](logical-systems.ja.md)に結び付けます。

```
set system login class ls1-admin logical-system LS1
set system login user alice class ls1-admin
```

このユーザーのロールは論理システムの中で適用され、ユーザーは CLI だけで
論理システムを管理します。`system login` が持つのはこの結び付けだけで、
パスワード、鍵、権限のステートメントはありません。

## 復旧用設定と秘密情報の伏せ字

- `request system configuration rescue save`（admin、`configure` トークンスコープ）は
  確定済み設定をチェックサム付き・モード 0600 の復旧用バンドルとして `--rescue`
  （既定 `/var/lib/arca-firewall/rescue.json`）へ保存します。
- `rollback rescue`（operator、共有設定ロックが必要）は復旧用設定のチェックサム／検証を
  確認し、適用せず候補として読み込みます。その後 `commit`（admin）で正常な管理アクセスを
  復旧します。復旧ファイルが存在しない／破損／不正な場合は候補を変更しません。
- `backup` は復元に必要な秘密情報を含むため admin（`restore` スコープ）が必要になり
  ました。
- 秘密情報の伏せ字を CLI（`show configuration`、`| display set/json/xml`、compare）、
  Web UI、REST（admin の `include_secrets` を除く）、gNMI Get、gRPC、NETCONF
  get/get-config で確認しています。NETCONF `edit-config` は設定入力として秘密情報を
  引き続き受け付けます。

## 外部認証・API トークン・mTLS

外部認証は `system auth` 配下に設定し、RBAC ロール（`read-only`、`operator`、
`admin`）へ対応付けます。ユーザー個別の対応付けがグループ対応付けより優先され、
グループ対応付けがない場合は `system rbac user` と `default-role` にフォールバック
します。

```
set system auth radius server 192.0.2.10 port 1812 secret <secret> timeout 3
set system auth radius group-role netops role operator
set system auth radius user-role alice role admin

set system auth tacacs server 192.0.2.11 port 49 secret <secret> timeout 3
set system auth tacacs group-role netops role operator

set system auth oidc provider corp issuer https://idp.example.com \
    client-id arca-fw client-secret <secret> jwks-url https://idp.example.com/jwks \
    username-claim preferred_username groups-claim groups
set system auth oidc provider corp group-role netops role operator

set system auth mtls ca /etc/arca-firewall/client-ca.pem crl /etc/arca-firewall/client-ca.crl
set system auth mtls group-role netops role operator

set system auth api-token ci token <secret> role operator scope read scope configure \
    expires-at 2030-01-01T00:00:00Z
set system auth api-token ci revoked
```

- **RADIUS**（`system auth radius server ...`）: UDP の PAP Access-Request
  （既定ポート 1812）。`secret` は必須です。すべての Access-Request に
  Message-Authenticator 属性（RFC 3579）を付け、応答は Response Authenticator と
  応答自身の Message-Authenticator の両方が共有鍵で検証できた場合のみ受け付けます。
  それ以外の応答は破棄し、`timeout` 以内に有効な応答が届かなければ認証は失敗します。
  そのため RADIUS サーバは Access-Accept と Access-Reject に
  Message-Authenticator を付ける必要があります（Blast-RADIUS、CVE-2024-3596 への
  対策）。`Filter-Id` と `Class` 属性をグループ名として扱い `group-role` で対応付け、
  `user-role` はユーザー名を直接対応付けます。
- **TACACS+**（`system auth tacacs server ...`）: TCP の ASCII ログイン
  （RFC 8907、既定ポート 49）。`secret` は必須です。パケット本体を共有鍵で難読化し、
  難読化なしと示された応答や、バージョン・種別・セッション ID・シーケンス番号・長さが
  セッションと一致しない応答は拒否します。ユーザー名は START パケットで、パスワードは
  GETPASS への応答で送ります。TACACS+ の難読化は完全性を保護しないため、共有鍵は
  16 文字以上とし、サーバは信頼できる管理ネットワークに置いてください。PASS 応答の
  メッセージとデータに含まれる語をグループ名として扱い、設定した `user-role`／`group-role` と
  あわせて RBAC ロールへ対応付けます。
- **OIDC**（`system auth oidc provider <name> ...`）: Bearer JWT を RS256/RS384/
  RS512 とプロバイダ JWKS（`jwks-url` または OpenID discovery）で検証します。
  `client-id` は必須で、トークンの `aud` クレームに含まれている必要があります。
  `exp` は必須で、`nbf` と `iat` は 60 秒までの時刻ずれを許容します。`issuer` と
  `jwks-url` は認証情報を含まない `https` の URL でなければなりません（`http` は
  ループバックホストに限り受け付けます）。discovery 文書は設定した issuer を示して
  いる必要があり、discovery やリダイレクトで得た URL が同じ規則を満たさない場合は
  鍵を取得しません。issuer、ユーザー名クレーム、グループクレームを確認し、
  ユーザー／グループをロールへ対応付けます。
- **mTLS**（`system auth mtls ca <file> [crl <file>]`）: HTTPS サーバは
  `VerifyClientCertIfGiven` でクライアント証明書を要求し、提示された証明書が設定 CA
  に対してクライアント認証用途で検証できる必要があります。CN（なければ email／
  serial）をユーザー名、Organization／OrganizationalUnit／URI ホストをグループと
  します。`crl` 設定時はリクエストごとに CRL を再読み込みし、失効シリアルを拒否します
  （CRL が読めない場合はフェイルクローズ）。
- **権限限定 API トークン**（`system auth api-token <name> ...`）: Bearer トークンを
  定数時間比較します。`role` で RBAC ロールを設定し、任意の `scope`（`read`、
  `configure`、`commit`、`restore`、`*`）で操作をさらに制限します（例:
  `role admin` でも `scope read configure` のみなら commit／restore 不可）。
  `expires-at` で RFC3339 期限を適用し、`set ... revoked` または
  `delete system auth api-token <name>` で即時拒否します。
- **API サーバ**: REST／Web UI はローカルユーザーファイルの Basic 認証、外部
  RADIUS／TACACS+ の Basic 認証、Bearer API トークン／OIDC、mTLS 設定時の
  クライアント証明書を受け付けます。gRPC と gNMI はすべての RPC に
  `authorization: Bearer <token>`（API トークンまたは OIDC）か
  `authorization: Basic <base64>`（RADIUS／TACACS+）のメタデータを要求し、どちらも
  未設定の間はすべてを `Unauthenticated` で拒否します。
  スコープ付きトークンは GET／Web 表示に `read` スコープを要求し、変更操作は
  エンジン側で残りのスコープを検査します。
- 外部プロバイダ（RADIUS、TACACS+、OIDC、mTLS）が解決したロールは、その認証から
  5 分間だけ有効で、認証済みリクエストのたびに更新されます。名前が `token:` で始まる
  外部アカウントは拒否します。
- set コマンドと NETCONF XML では、`auth` 設定のすべてを入力できます。
  `show configuration` の各表示形式、NETCONF の `get-config`、REST と Web の出力、
  監査ログでは、シークレットとトークンを伏せます。シークレットを含む設定を移す場合は、
  `arcafwctl backup` と `restore` を使ってください。

## gRPC API

gRPC サービスは既定で無効です。`--grpc-addr`（または `ARCA_GRPC_ADDR`）を設定した
ときだけ待ち受けます。

| フラグ | 環境変数 | 意味 |
| --- | --- | --- |
| `--grpc-addr` | `ARCA_GRPC_ADDR` | 待ち受けアドレス（例: `127.0.0.1:9444`）。空（既定）で gRPC は無効です。 |
| `--grpc-tls-cert` | `ARCA_GRPC_TLS_CERT` | TLS 証明書（PEM）。 |
| `--grpc-tls-key` | `ARCA_GRPC_TLS_KEY` | TLS 秘密鍵（PEM）。 |

パッケージ付属のユニットでは `/etc/arca-firewall/web.env` に変数を設定し、
`arca-firewalld` を再起動します。証明書と鍵は必ず両方指定します。指定すると
TLS 1.2 以降で待ち受け、ファイルを差し替えると次の接続から新しい証明書を使用
します。指定しない場合は平文となり、ループバックアドレスでのみ許可されます。
ループバック以外（ワイルドカードを含む）の `--grpc-addr` を証明書なしで指定すると、
デーモンは起動を拒否します。[gNMI サーバ](gnmi.ja.md)も `--gnmi-addr` で同じ規則に
従います。

すべてのリクエストに `authorization: Bearer <token>` または `authorization:
Basic <base64(user:password)>` メタデータが必要です。有効な資格情報のないリクエスト、
および API トークンも外部認証もコミットされていない間のすべてのリクエストは、gRPC
ステータス `Unauthenticated` で失敗します。コマンドは認証済みの識別子で実行され、
リクエストの `user` フィールドや `x-arca-user` メタデータは無視されます。

```
set system rbac enabled true
set system auth api-token automation token <secret> role admin
commit
```

- サービス: `arca.firewall.v1.Firewall`
- メソッド: `Execute`
- リクエスト／レスポンス: `google.protobuf.Struct`

リクエストフィールド:

- `line` (string): CLI 相当のコマンド（例: `show system status`、
  `commit comment api`、`load merge`、`restore`）
- `mode` (string): `operational` または `configure`
- `context` (string リスト): 階層表示を絞り込む設定コンテキスト
- `content` (string): `load ...` や `restore` の内容

レスポンスフィールド: `ok` (bool)、`output` (string)、`error` (string)、`user`
(string、認証済みの識別子)。コマンドエラーと権限エラーは `ok: false` と `error` で
返します。

標準 protobuf `Struct` メッセージと gRPC 既定の protobuf コーデックを使用し、サーバ
リフレクションは登録しません。

## 制約

- リビジョン履歴と監査ログはノードローカルで、HA 同期されません。
- RBAC 設定はファイアウォール設定の一部として commit されます。有効化する場合は
  admin ユーザーを設定してから commit してください。
- gRPC と gNMI は TLS クライアント証明書を識別子として使用しません。gRPC の
  リフレクションとストリーミング RPC は未実装です。平文のループバックリスナーでは、
  ループバック通信を取得できるローカルプロセスに Bearer トークンが見えます。ホストを
  他のユーザーと共有する場合は TLS を使用してください。
- CLI ソケットの接続元資格情報は Linux でのみ読み取ります。その他のプラットフォーム
  では、実行者を指定できる相手はソケットファイルのパーミッションだけで制限されます。
- `secret` のない RADIUS／TACACS+ サーバ、`client-id` のない OIDC プロバイダ、
  `https` でない OIDC の `issuer`／`jwks-url`（ループバックホストを除く）が残る
  候補設定の変更は拒否します。`secret` はサーバと同じ `set` 文で、`client-id` は
  `issuer` と同じ文で指定してください。これらの値がないまま保存された設定は起動時に
  読み込まれますが、該当するサーバ／プロバイダ経由のログインは失敗し、項目を補うか
  削除するまで以後の編集は拒否されます。
- Message-Authenticator のない RADIUS 応答は受け付けず、これを緩和する設定は
  ありません。この属性を送信できない RADIUS サーバは利用できません。各サーバへの
  問い合わせはログインごとに 1 回で、再送は行いません。Access-Challenge、
  RADIUS over TLS、TACACS+ over TLS、TACACS+ の PAP／CHAP 認証種別は未実装です。
- Basic 認証の資格情報は、いずれかが受け付けるまで、設定した RADIUS サーバ、続いて
  TACACS+ サーバへ順に提示します。あるサーバが拒否しても残りのサーバへの問い合わせは
  続きます。
- OIDC は Bearer JWT 検証のみで、対話的なブラウザ／認可コードフローやトークン
  イントロスペクションは行いません。失効は短いトークン有効期限に依存します。
  API トークンの失効と mTLS CRL の失効はリクエストごとに確認します。mTLS の CA
  ファイルはサーバ起動時に読み込み、CRL ファイルはリクエストごとに再読み込みします。
- 外部認証は REST、Web UI、gRPC、gNMI の認証に適用されます。CLI Unix ソケットと
  NETCONF は従来のローカル／SSH 資格情報モデルを維持します。
- NETCONF の実行者は SSH ユーザー名です。認証は従来の単一資格情報設定を維持します。
