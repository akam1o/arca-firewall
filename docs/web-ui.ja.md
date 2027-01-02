# Web UI 画面案（v0.23.0、v0.40.0 更新）

[English](web-ui.md) · [ロードマップ](../ROADMAP.ja.md)

v0.49.5 の Dashboard → [System capabilities](capabilities.ja.md) は稼働設定の依存関係を表示します。候補設定は `commit check` で確認してください。

v0.23.0 でこの Web UI を実装しました。通信の調査と候補設定の編集・比較・検証・確定を CLI／NETCONF と同じ設定エンジンで扱います。v0.40 では構造化設定エディター、候補設定の影響分析、関連イベント付きの通信トレースを追加しました。画面案の数値とアドレスは架空の例です。

## Web UI の起動

Web UI は既定で無効です。`--web-addr` と TLS 証明書／鍵、ユーザーファイルを指定して有効化します:

```
arca-firewalld --web-addr 127.0.0.1:9443 \
  --web-tls-cert /etc/arca-firewall/web-tls.crt \
  --web-tls-key /etc/arca-firewall/web-tls.key \
  --web-users /etc/arca-firewall/web_users
```

- HTTPS（TLS 1.2 以上）は必須で、認証はローカルユーザーファイルの Basic 認証または
  設定済み外部認証（RADIUS／TACACS+ Basic、Bearer API トークン／OIDC、任意の mTLS
  クライアント証明書）を使用します。証明書／鍵がなく、ローカルユーザーも外部認証も
  未設定の場合は起動を拒否します。
- ユーザーファイル（0600）は 1 行 1 件の `username:password` または
  `username:sha256:<hex>`（`#` コメント可）です。
- Debian のサービスは `ARCA_WEB_ADDR`、`ARCA_WEB_TLS_CERT`、`ARCA_WEB_TLS_KEY`、
  `ARCA_WEB_USERS` を渡します（`web.env.example` 参照）。
- セッションは HttpOnly/Secure/SameSite Cookie とセッションごとの CSRF トークンを使い、
  変更要求は管理者でも CSRF トークン必須です。
- Web からの変更には RBAC の有効化（`set system rbac enabled true`）と権限が必要です。
  `operator` はロック取得・候補編集・比較・Commit Check、`admin` は Commit／
  Commit Confirmed／確定が可能です。閲覧は認証済みユーザーなら可能ですが、RBAC 無効時は
  閲覧のみで Web からの変更はすべて拒否されます。
- 候補編集は CLI／NETCONF と共有する設定ロック（所有者 `web-<session>`）と
  `load merge` 相当で行います。Compare／Commit Check／Commit はサーバー側の候補ハッシュを
  返し・検証し、比較後に候補が変わった場合は適用を拒否します。候補／確定済み／差分の
  秘密情報はサーバー側で伏せます。
- 確定待ちの一時適用は全画面にサーバーの期限・残り時間・確定操作を表示し、既存の
  デーモンの期限タイマーと永続化された状態でロールバック／確定します。

## ダッシュボードから通信を追う

![ダッシュボードとセッション詳細、候補設定の比較と確定操作](web-ui.svg)

1. **Dashboard** で装置名、HA の役割、セッション使用率、通信量、脅威検知件数を確認する。通信量上位の送信元を選ぶと、その IP で絞り込んだ **Monitor → Sessions** が開く。
2. ゾーン、送信元・宛先、プロトコル、ポート、ポリシーで検索する。検索とページ分割はサーバー側で行う。行を選ぶと右側に変換前後の通信、適用ポリシー、NAT ルール、転送量を表示する。
3. **View Policy** または **View NAT Rule** で稼働中の設定を確認する。戻ると検索条件と選択行を復元する。終了済みセッションはその旨を表示する。
4. **Security → Zone Matrix** からもゾーン間のルール一覧を開ける。セルの値は有効な許可ルール数であり、個別の通信の許可判定とは区別する。**Network** でインターフェース、**System** で装置情報と HA 同期状態を確認する。

## 候補設定を変更する

**Configuration** で共有ロックを取得し、候補設定に SRX 風の `set` / `delete` を適用する。保存だけでは転送に反映しない。Web 専用の候補設定は持たず、CLI・NETCONF と同じ設定エンジンを使う。

| 操作 | 期待する結果 |
| --- | --- |
| Compare | 確定済み設定と候補設定の差分を表示する。秘密情報はサーバー側で伏せる。 |
| Commit Check | 候補設定を検証し、失敗時には対象の設定パスと理由を示す。稼働設定も確定待ちの期限も変えない。 |
| Commit Confirmed ▼ | 分単位の期限と変更内容を確認後、一時適用する。全画面に確定期限、残り時間、確定操作を表示する。 |
| Commit | 通常は確認した候補設定を適用する。確定待ちの場合は「一時適用中の変更を確定」と明示し、その変更を確定する。 |

```text
確定待ち  残り 04:32  ·  14:35 UTC に自動復旧    [差分を確認] [Commit]
```

## 構造化エディターと影響分析（v0.40）

**Configuration** ページは生の `set`/`delete` コマンドに加えて構造化エディターを提供します。
各エディターは共有ロック、RBAC の `operator`／`admin`、CSRF トークン、任意の
`expected_hash` 楽観的検査を適用し、CLI と同等のコマンドを共有候補設定へ反映します:

- **ポリシー順序**: ポリシーを選び、同じ from-zone／to-zone 内で `up`／`down` に
  移動します。サーバーは候補のポリシー順序から
  `insert security policies ... policy <name> before|after policy <neighbor>` を生成し、
  先頭より上／末尾より下への移動は拒否します。
- **アドレス**: アドレス帳エントリの追加／削除（`set/delete security address-book
  <name> address <cidr>`）と、グローバル名前付きアドレスの追加／削除
  （`set/delete security address-book global address <name> address <cidr>`、フォームで
  `dns:` を付けた場合は `dns-name <fqdn>`）に対応します。
- **NAT**: `snat`、`dnat`、`static`、`twice`、`hairpin` ルールを
  `set/delete security nat ...` で保存／削除します。既存ルールの更新は削除＋設定で
  置換するため、省略したフィールドが残りません。候補の既存ルールも表示します。
- **差分と影響**: Compare は秘密情報を伏せた候補差分を表示し、Configuration ページと
  `GET /api/configuration` は v0.38 のポリシー影響分析
  （`config.AnalyzePolicyImpact`）の `impact` を表示します。ポリシー変更、代表的な
  テストフローの判定変化、影響を受けるアクティブセッション、管理アクセス警告を含みます。
  Commit／Commit Confirmed は確認済み候補ハッシュを要求し、古いハッシュは HTTP
  409／400 で拒否されます。
- 構造化エディター API: `POST /api/configuration/policy-move`、
  `POST /api/configuration/address`、`POST /api/configuration/nat` は HTML フォームと
  同じフィールドを JSON またはフォームで受け付け、更新後のスナップショットを返します。

## 通信トレースと関連イベント（v0.40）

- **Trace**（`/trace` と `POST /api/trace`）は from-zone、to-zone、プロトコル、
  送信元／宛先アドレス、任意の送信元／宛先ポートを受け付けます。
- 確定済み設定と候補設定のポリシー／NAT 判定（アクション、適用ルール、理由、NAT
  ルール種別、変換後端点）を並べて表示し、一致するアクティブ／終了済みセッションと
  関連イベント（セッション開始／終了イベント、フローに一致する Suricata アラート、
  適用ルール／NAT／端点を含む直近の監査ログ）を表示します。
- セッション詳細の **Trace this flow** リンクから選択セッションの値でトレースを開け、
  トレース画面の一致セッションからセッション表示へ戻れます。

## 権限と受け入れ試験

- 管理ネットワーク上の HTTPS と認証を必須とする。[既存の RBAC](history-rbac.ja.md) が無効なら Web からの変更を拒否する。`read-only` は閲覧のみ、`operator` は候補編集・比較・検証まで、`admin` は一時適用・確定も可能とする。Commit Check は適用権限を与えずに `validate` として認可する。
- ボタンの表示に加え、サーバーで要求ごとに権限と CSRF 対策を検証する。閲覧者の直接の変更要求、他セッションのロック中の編集、比較後に候補が変わった状態での適用を拒否する。変更者、時刻、結果を監査ログに残す。
- 管理接続が切れる変更を 5 分間だけ適用し、ブラウザー切断後もデーモンが期限どおりに復旧することを確認する。再接続時はサーバーの期限から残り時間を復元する。期限内に確定した場合は再起動後も設定が残ることを確認する。
