# gNMI 管理 API（v0.39）

[English](gnmi.md) | 日本語

v0.49.4 以降、Set は[設定競合](management-consistency.ja.md)で `Aborted`、RBAC 拒否で `PermissionDenied` を返します。再試行前に現在の設定を再取得してください。

gNMI サーバは、OpenConfig 風のパスで arca-firewall 設定を gRPC 経由で読み書き
します。既定では無効で、`--gnmi-addr`（または `ARCA_GNMI_ADDR`）を設定したときだけ
待ち受けます。すべての RPC は gRPC API と共通の API トークン／外部認証サービスによる
認証が必須で、`Set` にはさらに RBAC の有効化が必要です。

## 対応 RPC

- `Capabilities`: 組み込み `arca-firewall` YANG モデル（リビジョン `2026-12-31`）と
  `JSON`／`JSON_IETF`／`PROTO` エンコーディングを広告します。
- `Get`: 指定パスの値を JSON_IETF で返します。
- `Set`: `delete`／`replace`／`update` を CLI コミットと同じ検証・適用・ロールバック
  経路で原子的に適用します。同一内容の再適用は冪等 no-op です。
- `Subscribe`: `ONCE`／`POLL` スナップショット購読（現在値と sync レスポンス）に
  対応します。ストリーミング更新は未実装です。

## パス

| パス | Get | Set／Delete |
| --- | --- | --- |
| `/config` | 設定全体の JSON | 設定全体を JSON で置換 |
| `/zones` | ゾーン一覧 | - |
| `/zones/<name>` | `{name, exists}` | ゾーン追加／確保、delete で削除 |
| `/interfaces` | インターフェース→ゾーンのマップ | - |
| `/interfaces/<name>` | `{name, zone, exists}` | ゾーン設定（JSON 文字列または `{"zone":"..."}`）、delete で削除 |
| `/policies` | ポリシー一覧 | - |
| `/policies/<from>/<to>/<name>` | `{policy, exists}` | ポリシー 1 件の更新・追加／削除（JSON 本文） |

パスは従来の `element` または `name`／`id` キー付き `elem`（例:
`/zones/name=trust`）を使用できます。不正なパス／値は gRPC `InvalidArgument`、
検証／適用失敗は `FailedPrecondition` を返します。ゾーン／ポリシーの部分変更は
無関係な設定とポリシー順序を保持します。

## リスナーの有効化

| フラグ | 環境変数 | 意味 |
| --- | --- | --- |
| `--gnmi-addr` | `ARCA_GNMI_ADDR` | 待ち受けアドレス（例: `127.0.0.1:9339`）。空（既定）で gNMI は無効です。 |
| `--gnmi-tls-cert` | `ARCA_GNMI_TLS_CERT` | TLS 証明書（PEM）。 |
| `--gnmi-tls-key` | `ARCA_GNMI_TLS_KEY` | TLS 秘密鍵（PEM）。 |

パッケージ付属のユニットでは `/etc/arca-firewall/web.env` に変数を設定し、
`arca-firewalld` を再起動します。証明書と鍵は必ず両方指定します。指定すると
TLS 1.2 以降で待ち受け、ファイルを差し替えると次の接続から新しい証明書を使用
します。指定しない場合は平文となり、ループバックアドレスでのみ許可されます。
ループバック以外（ワイルドカードを含む）の `--gnmi-addr` を証明書なしで指定すると、
デーモンは起動を拒否します。

## 認証

`Capabilities` を含むすべての RPC に `authorization` メタデータが必要です。

- `authorization: Bearer <token>`: API トークン（`set system auth api-token
  <name> token <secret> role <role>`）または OIDC トークン。
- `authorization: Basic <base64(user:password)>`: 設定済みの RADIUS または
  TACACS+ サーバで検証します。

有効な資格情報のない要求は `Unauthenticated` で失敗します。API トークンも外部認証も
コミットされていない間は、すべての要求が `Unauthenticated` で失敗し、匿名アクセスには
フォールバックしません。呼び出し元の識別子は常に認証結果（`token:<name>` または
外部ユーザー名）です。`x-arca-user` メタデータは無視されます。

`Get` と `Subscribe` には `show` アクション（read-only ロール、`read` スコープ）が
必要です。`Set` には `commit` アクション（admin ロール、`commit` スコープ）が必要で、
REST の設定変更と同様に `system rbac enabled` が false の間は `PermissionDenied` で
拒否されます。平文のループバックリスナーでは、ループバック通信を取得できるローカル
プロセスに Bearer トークンが見えます。ホストを他のユーザーと共有する場合は TLS を
使用してください。

## 検証結果（v0.39）

- 実 gNMI gRPC サーバを起動するテストで、Capabilities、Get、ゾーン／ポリシー／
  インターフェースの Set 更新・置換・削除、冪等再適用、`/config` 全体取得、
  ONCE Subscribe と sync、未対応パスの `InvalidArgument` を確認します。
- デーモンテストで `GNMIApply` の冪等性、検証失敗時の安全性、リビジョン／適用動作を
  確認します。
- 実ループバックリスナーを使うテストで、資格情報なし、誤ったトークン、失効済み
  トークン、認証未設定の RPC がエンジンに到達する前に `Unauthenticated` で拒否される
  こと、`x-arca-user` で識別子が変わらないこと、read-only／operator トークンでは
  `Set` できず admin トークンではできること、RBAC 無効時は `Set` が拒否されること、
  証明書なしのループバック以外のアドレスでは起動しないことを確認します。

## 制約

- gNMI ストリーミング購読は未実装です（ONCE／POLL スナップショットのみ）。
- パスは `/config`、`/zones`、`/interfaces`、`/policies` に限定されます。その他の
  設定セクションは CLI／NETCONF／REST を使用してください。
- `Get /config` は秘密情報（PSK、秘密鍵、パスワード、トークン）を伏せた確定設定を
  返します。NETCONF と同様にアクセスは制限してください。
- TLS クライアント証明書は識別子として使用しません。mTLS クライアント認証は
  REST API のみが対象です。
