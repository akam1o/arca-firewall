# REST API・Terraform・Ansible（v0.24、v0.39 更新）

[English](rest-api.md) | 日本語

v0.24 では、宣言的な設定管理のための認証付き HTTPS REST API と、Terraform
プロバイダー／Ansible モジュール連携を追加しました。同じ設定を再適用しても変更は
発生せず、無効な更新は稼働設定・候補設定・確定待ち期限・データプレーンを変更しません。

## REST API の有効化

REST API は既定で無効です。`--rest-addr` と TLS 証明書／鍵、ユーザーファイル
（Web UI と同じ形式）を指定して有効化します:

```
arca-firewalld --rest-addr 127.0.0.1:9445 \
  --rest-tls-cert /etc/arca-firewall/web-tls.crt \
  --rest-tls-key /etc/arca-firewall/web-tls.key \
  --rest-users /etc/arca-firewall/web_users
```

- HTTPS（TLS 1.2 以上）は必須で、認証はローカルユーザーファイルの Basic 認証または
  設定済み外部認証（RADIUS／TACACS+ Basic、Bearer API トークン／OIDC、任意の mTLS
  クライアント証明書）を使用します。証明書／鍵がなく、ローカルユーザーも外部認証も
  未設定の場合は起動を拒否します。
- ユーザーファイル（0600）は 1 行 1 件の `username:<bcrypt ハッシュ>`（`#` コメント可）
  です。形式、従来の平文および `sha256:<hex>` の扱い、起動時の警告は
  [Web UI](web-ui.ja.md) のユーザーファイルと同じです。警告は `REST API users file:`
  で始まる行としてログに記録します。
- 失敗したログインは送信元（IPv4 アドレス 1 個、または IPv6 の /64）ごと、および
  ユーザー名ごとに制限します。5 回目の失敗で 30 秒間ロックアウトし、以後は失敗の
  たびに 2 倍になり、上限は 15 分です。ロックアウト中の要求には認証情報を検証せずに
  `429` と `Retry-After` ヘッダーを返します。不正な API トークンは送信元の失敗として
  数え、クライアント証明書によるログインは制限の対象外です。ロックアウトの開始は
  ログに記録し、監査ログに `rest-login` として残します。規則は [Web UI](web-ui.ja.md)
  と同じですが、カウンタはサーバーごとに別です。
- API はステートレスです。Cookie を発行せず、セッションも保持せず、要求ごとに
  認証情報を検証します。応答には `X-Content-Type-Options: nosniff` と
  `Cache-Control: no-store` を付けます。
- 検証と適用のどちらのスコープも持たない API トークンは `GET` だけを使えます。
  それ以外のメソッドには、要求ボディを読む前に `403` を返します。
- 要求ボディは 8 MiB までです。それを超えるボディには `413` を返します。
- Debian のサービスは `ARCA_REST_ADDR`、`ARCA_REST_TLS_CERT`、`ARCA_REST_TLS_KEY`、
  `ARCA_REST_USERS` を渡します（既定は Web UI の証明書／ユーザーファイル。
  `web.env.example` 参照）。
- 設定の書き込みと検証には RBAC の有効化（`set system rbac enabled true`）が必要です。
  読み取りは認証済みユーザーなら可能です。検証は `operator` 以上、適用は `admin` が
  必要です。
- 秘密情報は既定で伏せます（`set` 出力）。`GET /api/v1/config?include_secrets=true`
  は RBAC 有効な `admin` のみに完全な JSON 設定と伏せ字なしの set 出力を返します。

## エンドポイント

| メソッド | パス | 説明 |
| --- | --- | --- |
| GET | `/api/v1/health` | 死活確認（`{"status":"ok"}`） |
| GET | `/api/v1/status` | システム／ダッシュボード概要、設定ハッシュ、リビジョン |
| GET | `/api/v1/config` | 確定設定: `hash`、`revision`、伏せ字の `set`。admin は `?include_secrets=true` で完全な `config`／`set` |
| PUT | `/api/v1/config` | 完全設定を検証して冪等に適用 |
| POST | `/api/v1/validate` | 提案設定を変更せずに検証 |
| GET/PUT/DELETE | `/api/v1/config/zones/{name}` | ゾーン 1 件の読み取り／追加／削除（部分適用、v0.39） |
| GET/PUT/DELETE | `/api/v1/config/policies/{from}/{to}/{name}` | ポリシー 1 件の読み取り／更新・追加／削除（部分適用、v0.39） |
| GET | `/api/v1/sessions` | アクティブ／終了済みセッション（任意で `source`、`protocol`、`limit`） |
| GET | `/api/v1/policies` | 稼働ポリシーとヒット／診断 |
| GET | `/api/v1/nat` | 稼働 NAT ルールと試行回数 |
| GET | `/api/v1/zones` | ゾーンマトリクス（有効な許可／全ルール数） |
| GET | `/api/v1/network` | 設定済みインターフェースとゾーン |
| GET | `/api/v1/system` | 装置／HA／確定待ち／ロック／RBAC 状態 |
| GET | `/api/v1/audit` | 直近の監査エントリ（新しい順） |

### 設定リクエスト形式

`PUT /api/v1/config` と `POST /api/v1/validate` はラッパー形式または生の JSON 設定を
受け付けます:

```json
{
  "format": "json",
  "config": {"schema_version": 1, "hostname": "fw1", "zones": ["trust"], "interfaces": {"eth1": "trust"}},
  "comment": "terraform apply",
  "dry_run": false
}
```

```json
{"format": "set", "content": "set system hostname fw1\nset zone trust\nset interface eth1 zone trust"}
```

- `format: "json"` は完全な設定オブジェクトを扱います（ラッパーなしの生 JSON も可）。
- `format: "set"` は SRX 風の `set`／`delete` コマンドを新しい既定設定へ適用します
  （完全な希望設定）。
- `comment` は設定変更時のリビジョンコメントになります。
- `dry_run: true`（または `?dry_run=true`）は適用せずに検証結果のみ返します。

### 冪等性と無効な更新

- サーバーは提案設定を正規化して確定設定と比較します。同一（かつ確定待ちの一時適用が
  ない）場合はデータプレーン適用・新規リビジョン・候補変更なしで
  `{"changed":false,"hash":"...","revision":N,"message":"no changes"}` を返します。
- 無効な設定は変更前に検証し、HTTP 400（設定パスと理由を含む
  `configuration check failed: ...`）を返します。確定設定、候補設定、確定待ち期限、
  リビジョン、稼働データプレーンは変更されません。
- 有効な設定のデータプレーン適用に失敗した場合は `commit` と同じ復元経路で直前の
  設定へ戻し、確定設定とリビジョンは更新しません。
- v0.49.4 以降、共有ロック中・未確定の候補変更あり・確定待ちの間は同一設定の再適用も含めて直接書き込みを拒否します（HTTP 409）。[競合の解消](management-consistency.ja.md)後に再試行してください。
- 有効な変更は原子的に適用し、認証ユーザーとコメントで
  リビジョンを記録し、`{"changed":true,"hash":"...","revision":N,"message":"configuration applied","diff":"..."}`
  （差分は伏せ字）を返します。
- 操作と失敗は監査ログ（`commit`／`validate` の実行者、時刻、結果）に記録します。

### ステータスコード

- `200`: 成功（`changed:false` と検証結果を含む）
- `400`: JSON／設定の不正、未対応形式、設定検証エラー
- `401`: 認証情報の欠落／不一致
- `403`: RBAC 無効での書き込み／検証、権限不足、要求を許可しないトークンスコープ
- `409`: `expected_hash`／`If-Match` の不一致、その他の設定競合
- `413`: 8 MiB を超える要求ボディ
- `429`: この送信元またはユーザーのログイン失敗が多すぎる。`Retry-After` の秒数が
  経過してから再試行する
- `500`: データプレーン適用／永続化失敗

## 使用例

```sh
curl -u admin:secret https://127.0.0.1:9445/api/v1/status
curl -u admin:secret https://127.0.0.1:9445/api/v1/config

curl -u admin:secret -X POST https://127.0.0.1:9445/api/v1/validate \
  -H 'Content-Type: application/json' \
  -d '{"format":"json","config":{"hostname":"fw1","zones":["trust"],"interfaces":{"eth1":"trust"}}}'

# 2 回目の同一リクエストは changed:false を返す
curl -u admin:secret -X PUT https://127.0.0.1:9445/api/v1/config \
  -H 'Content-Type: application/json' \
  -d '{"format":"json","config":{"hostname":"fw1","zones":["trust"],"interfaces":{"eth1":"trust"}},"comment":"deploy"}'
```

## Terraform プロバイダー

ソース: `integrations/terraform-provider-arca-firewall/`（独立 Go モジュール）。

- リソース `arca_firewall_config`: `configuration`（JSON 文字列または
  `format = "set"` のコマンド）、`comment`、計算属性 `hash`／`revision`／`diff`。
- 個別リソース `arca_firewall_zone`（name）と `arca_firewall_policy`
  （name／from_zone／to_zone と match／action／log／inspect フィールド）は部分 REST
  エンドポイントを使い、無関係な設定とポリシー順序を保持します。任意の
  `expected_hash` による楽観的競合拒否と計算属性 `hash`／`revision` に対応し、
  個別リソース削除は対象オブジェクトのみ削除します。
- Create/Update は `PUT /api/v1/config` を呼びます。同一設定は no-op
  （`changed:false`）。無効な更新は失敗し、サーバー状態を変更しません。JSON の
  意味的等価性は plan の差分抑制に使います。
- Read は `GET /api/v1/config?include_secrets=true` でドリフトを検出します。
- `terraform destroy` は state のみ削除し、ファイアウォール設定は保持します。
- データソース `arca_firewall_config` は稼働設定を読み取ります。

ビルド: `cd integrations/terraform-provider-arca-firewall && go build -o terraform-provider-arca .`
詳細は同ディレクトリの `README.md` と `examples/main.tf` を参照。

## Ansible モジュール

ソース: `integrations/ansible/`（コレクション `akam1o.arca_firewall`）。

- `arca_firewall_config`: 完全な JSON／set 形式設定を `PUT /api/v1/config` で適用し、
  `changed`、`hash`、`revision`、`diff` を返します。check mode は
  `POST /api/v1/validate` を呼び、適用せずに `changed`／`diff` を返します。無効な
  設定はサーバーを変更せず失敗します。
- `arca_firewall_info`: status、config、sessions、policies、NAT、ゾーン、
  ネットワーク、システム、監査を読み取ります。

`integrations/ansible/README.md` と `playbooks/example.yml` を参照。

### 個別リソース（v0.39）

`GET/PUT/DELETE /api/v1/config/zones/{name}` と
`GET/PUT/DELETE /api/v1/config/policies/{from}/{to}/{name}` は 1 オブジェクトを
同じ検証・適用経路で変更し、無関係な設定とポリシー順序を保持します。PUT は
ポリシー JSON 本文と任意の `comment`／`expected_hash` を受け付け、DELETE も任意の
`comment`／`expected_hash`（`If-Match` ヘッダーまたは `?expected_hash=` も可）を
受け付けます。同一オブジェクトの PUT 再適用は `changed:false` の冪等 no-op です。
`expected_hash`／`If-Match` が現在の確定設定ハッシュと一致しない場合は HTTP 409
競合を返し、状態を変更しません。GET は `{exists, hash, revision, ...}`（ポリシーは
`policy` オブジェクトを含む）を返し、存在しない場合は 404 ではなく `exists:false`
を返します。

## 検証結果（v0.24）

- REST API テストで HTTPS／認証、設定 GET（伏せ字／admin の秘密情報）、PUT の
  JSON／生 JSON／set 形式、dry-run 検証、不正 JSON／設定のステータスコード、
  権限エラーのマッピング、読み取りエンドポイントを確認しました。
- デーモンテストで REST の RBAC、秘密情報の伏せ字、無効更新が確定／候補／確定待ち／
  データプレーンを変更しないこと、同一設定の再適用が適用呼び出し・リビジョンを増やさ
  ないこと、有効な適用のリビジョン／差分記録、適用失敗時の復元、RBAC 無効時の拒否を
  確認しました。
- Terraform プロバイダーテストで JSON／set の差分抑制、リソースの Create/Read/無効
  Update の安全性、Delete no-op、データソース読み取りを TLS REST テストサーバーで
  確認しました。v0.39 では個別ゾーン／ポリシーリソースの CRUD、冪等再適用、
  `expected_hash` 競合拒否も確認します。
- Ansible モジュールの Python ファイルを `py_compile` で構文確認しました。

## 制約

- REST API は完全設定の宣言的更新（`PUT /api/v1/config`）に加え、v0.39 でゾーンと
  ポリシーの個別リソースに対応しました。その他のオブジェクト種別や候補ロック・編集・
  確定待ちの操作は CLI／NETCONF／Web UI／gRPC に残ります。
- REST API は HTTPS 上でローカル／外部 Basic 認証、Bearer API トークン／OIDC、任意の
  mTLS を使用します。対話的 OAuth ログインとサーバーセッションは未実装です。トークン
  のスコープ／ロールと CRL 失効はリクエストごとに検査します。
- Terraform プロバイダーは秘密情報を含む読み取りと書き込みに RBAC admin 認証情報が
  必要です。`destroy` はファイアウォール設定をリセットしません。
- Ansible モジュールは Python の Ansible 実行環境と REST API 有効化が必要で、ライブ
  `ansible-playbook` を使った専用コレクションテストは同梱していません。
