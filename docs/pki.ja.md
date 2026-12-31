# PKI と証明書管理（v0.48）

[English](pki.md) | 日本語

arca-firewall は `security pki` 配下で信頼する CA バンドル、CRL、ローカルの
証明書／秘密鍵ペアを設定し、証明書チェーン・失効・期限切れを検証し、期限通知を
出力し、証明書更新後に管理 TLS サービスを再読み込みまたは VPN を再接続します。

## 設定

```
set security pki ca root certificate /etc/arca/root-ca.pem crl /etc/arca/root.crl warn-days 30
set security pki local web certificate /etc/arca/web.pem private-key /etc/arca/web.key ca root warn-days 30 service web
set security pki local rest certificate /etc/arca/rest.pem private-key /etc/arca/rest.key ca root service rest
set security pki local vpn certificate /etc/arca/vpn.pem private-key /etc/arca/vpn.key ca root service vpn
```

- `ca <name> certificate <file> [crl <file>] [warn-days <n>]` は信頼する CA
  バンドル（PEM、DER フォールバック）と任意の CRL ファイルを設定します。
  CRL は発行 CA の署名を検証し、期限切れ CRL は拒否します。
- `local <name> certificate <file> private-key <file> [ca <name>] [crl <file>]
  [warn-days <n>] [service <web|rest|vpn|management|auth>]` はローカルの
  証明書／秘密鍵ペアを設定します。鍵は証明書と一致する必要があります。`ca` を
  指定すると、リーフ証明書のチェーン、有効期限、CRL の署名／期限、シリアル失効を
  検証します。`warn-days` の既定値は 30 です。
- `service` は更新時の処理を紐付けます。`web` は Web UI TLS、`rest` は REST API
  TLS を再読み込みし、`management`／`auth` は全管理 TLS リスナー（mTLS クライアント
  CA プールを含む）を再読み込みし、`vpn` は IPsec／VPN プロファイルを再接続します。

`delete security pki ca|local <name>` で削除します。`commit check`／`commit` は
設定された PKI ファイルを検証し、ファイル不足、鍵不一致、期限切れ証明書、
期限切れ／署名不正 CRL、失効証明書、壊れたチェーンを拒否します。設定は set／human
表示、JSON、NETCONF XML で往復します。

## 検証と通知

- 証明書チェーンは設定済みルート（およびバンドル内の中間 CA）に対して
  `x509.Verify` で検証し、不明な認証局、期限切れ／未到達証明書、不正な用途を拒否します。
- CRL は PEM／DER から解析し、CA 署名、`thisUpdate`／`nextUpdate` の有効性、リーフの
  シリアルを確認します。失効証明書は拒否されます。mTLS クライアント認証も同じ検証を
  使用します。
- 期限チェックは `warn-days` 以内で `expiring`、`notAfter` 経過後は `expired` 通知を
  生成します。期限切れ証明書は無効となりコミットチェックを失敗させます。
- 更新検出はファイル内容のフィンガープリント比較で行い、ローカル証明書／鍵や CA／CRL
  の置き換えで `renewed` 通知／イベントを生成します。

## 実行時動作と状態表示

デーモンは PKI 状態をポーリングし（`PollPKI`、`arca-firewalld` では 5 秒ごと）、
通知と更新イベントをログに記録したうえで:

- `ReloadTLS` により新しい接続向けに Web UI／REST API の TLS 証明書と mTLS クライアント
  CA プールを再読み込みします（既存接続は切断しません）。
- VPN 証明書更新後は IPsec プロファイル設定を再適用して IPsec／VPN プロファイルを
  再接続します（`VPPDataPlane.ReconnectVPN`）。

```
arca-fw> show security pki
```

出力は CA（サブジェクト、期限、CRL 数／次回更新、有効性／エラー）、ローカル証明書
（サブジェクト、発行者、シリアル、期限、サービス、CA、有効性、期限切れ／期限間近）、
通知、エラー、最終チェックの更新／再読み込み／VPN 再接続カウンタを表示します。

## テスト範囲

- `internal/pki` のテストは中間 CA を含むチェーン、不明 CA の拒否、期限切れ証明書の
  拒否、失効シリアルの拒否、期限切れ CRL の拒否、改ざん／発行者違い CRL の拒否、
  鍵ペア不一致、期限通知、フィンガープリントによる更新を確認します。
- `internal/daemon` のテストは `commit check` が期限切れ／失効証明書を拒否すること、
  `show security pki` 出力、期限間近通知、更新後の管理 TLS 再読み込みコールバックと
  VPN 再接続コールバックを確認します。
- `internal/webui` と `internal/restapi` のテストは `ReloadTLS` が新しい接続に更新後の
  証明書を返し、再読み込み失敗時は旧証明書を維持することを確認します。
- `internal/config` と `internal/netconf` のテストは解析、検証、表示／往復、NETCONF XML
  を確認します。

## 制限

- IPsec／VPP のピア証明書チェーン検証は VPP IPsec 実装に委ねます。arca-firewall は
  コントロールプレーンで設定済みローカル証明書／鍵ペア、CA バンドル、CRL を検証します。
- Web UI／REST TLS の再読み込みは新しい TLS ハンドシェイクに反映され、既存の
  キープアライブ接続は再接続まで継続します。
