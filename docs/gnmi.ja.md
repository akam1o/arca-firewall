# gNMI 管理 API（v0.39）

[English](gnmi.md) | 日本語

v0.49.4 以降、Set は[設定競合](management-consistency.ja.md)で `Aborted`、RBAC 拒否で `PermissionDenied` を返します。再試行前に現在の設定を再取得してください。

v0.39 では、OpenConfig 風のパスで arca-firewall 設定を読み書きする gRPC 上の
gNMI サーバを追加しました。`--gnmi-addr`（既定 `127.0.0.1:9339`、空で無効）で
有効化し、外部認証設定時は gRPC API と共通の RBAC／認証サービスを使用します。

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

## 認証

認証サービス設定時は `authorization: Bearer <token>` または
`authorization: Basic <base64>` メタデータ（信頼されたローカル環境では
`x-arca-user`）を指定します。RBAC／スコープ検査は gRPC API と同じ
`show`／`commit` アクションを使用します。リスナーはループバックまたは保護された
管理ネットワークに限定してください。

## 検証結果（v0.39）

- 実 gNMI gRPC サーバを起動するテストで、Capabilities、Get、ゾーン／ポリシー／
  インターフェースの Set 更新・置換・削除、冪等再適用、`/config` 全体取得、
  ONCE Subscribe と sync、未対応パスの `InvalidArgument` を確認します。
- デーモンテストで `GNMIApply` の冪等性、検証失敗時の安全性、リビジョン／適用動作を
  確認します。

## 制約

- gNMI ストリーミング購読は未実装です（ONCE／POLL スナップショットのみ）。
- パスは `/config`、`/zones`、`/interfaces`、`/policies` に限定されます。その他の
  設定セクションは CLI／NETCONF／REST を使用してください。
- `Get /config` は秘密情報（PSK、秘密鍵、パスワード、トークン）を伏せた確定設定を
  返します。NETCONF と同様にアクセスは制限してください。
