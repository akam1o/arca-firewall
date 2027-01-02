# PKI と証明書管理

[English](pki.md) | 日本語

`security pki` は、CA ファイル、CRL ファイル、ローカル証明書と秘密鍵のファイルに
名前を付けて登録する設定です。arca-firewall は登録されたファイルを commit 時に
検証し、期限切れの前に警告し、ファイルが差し替えられたときに決められた処理を
実行します。証明書をサービスへ組み込む機能ではありません。各サービスは、それぞれの
設定で指定されたファイルを読み続けます。更新時の処理を効かせるには、サービスが
使っているものと同じファイルを PKI エントリに指定してください。

この機能は Experimental（L2）です。TLS の再読み込みと VPN の再作成は、実際の対向と
組み合わせた試験をしていません。[機能対応表](feature-matrix.ja.md)を参照してください。

## 設定

```
set security pki ca root certificate /etc/arca-firewall/pki/root-ca.pem crl /etc/arca-firewall/pki/root.crl warn-days 30
set security pki local web certificate /etc/arca-firewall/web-tls.crt private-key /etc/arca-firewall/web-tls.key ca root warn-days 30 service web service rest
set security pki local vpn certificate /etc/arca-firewall/pki/vpn.pem private-key /etc/arca-firewall/ipsec/local.key ca root service vpn
```

`ca <name>`:

| キーワード | 既定値 | 意味 |
| --- | --- | --- |
| `certificate` | （必須） | CA 証明書を 1 つ以上含むファイル（PEM、または単一の DER 証明書） |
| `crl` | なし | CRL ファイル（PEM または DER） |
| `warn-days` | `30` | 期限の何日前から `expiring` アラートを出すか（0～3650。`0` は既定値として扱います） |

`local <name>`:

| キーワード | 既定値 | 意味 |
| --- | --- | --- |
| `certificate` | （必須） | 証明書ファイル。先頭の証明書をリーフ証明書として扱います |
| `private-key`（別名 `key`） | （必須） | 証明書に対応する秘密鍵ファイル |
| `ca` | なし | 証明書の検証に使う設定済み `ca` の名前 |
| `crl` | なし | CA の CRL の代わりに、この証明書に使う CRL ファイル |
| `warn-days` | `30` | 上と同じ |
| `service` | `management` | 更新時の処理。`web`、`rest`、`vpn`、`management`、`auth` のいずれか。複数指定できます |

ファイルパスは絶対パスで指定し、空白を含めないでください。エントリは
`delete security pki ca <name>` または `delete security pki local <name>` で削除します。
この設定は JSON と NETCONF XML でも扱えます。

## 検証

`commit check` と `commit` は設定されたファイルをすべて読み込み、次の場合に
`pki validation failed: ...` で失敗します。

- CA、証明書、秘密鍵、CRL のファイルが存在しない、または解析できない
- ローカルの秘密鍵が証明書と一致しない
- ローカル証明書が期限切れ、または有効期間の開始前である
- `ca` を指定したローカル証明書がその CA まで連鎖しない、またはシリアル番号が
  CRL に載っている
- CRL の署名が不正、`thisUpdate` が未来、または `nextUpdate` が過去である

ファイルを用意するときは次の点に注意してください。

- CA ファイルに含まれる証明書は、すべてトラストアンカーとして扱います。ローカル
  証明書ファイルに含めた中間証明書は連鎖の構築に使わないため、中間 CA は CA
  ファイルに入れてください。
- CA の `crl` は、CA ファイルの先頭の証明書で署名されている必要があります。
- `ca` を指定しないローカル証明書は、秘密鍵との一致と有効期間だけを検査します。
  ローカルの `crl` は、`ca` を指定しない限り使いません。
- CRL との照合は、ローカル証明書自身のシリアル番号だけが対象です。
- 期限切れの CA 証明書は `expired` アラートになりますが、それだけでは commit は
  失敗しません。その CA に連鎖するローカル証明書があれば失敗します。

## 期限アラート

デーモンは 5 秒ごとにコミット済み設定のファイルを読み直し、アラート 1 件につき
`pki <kind>: <name>: <message>` の形式でログを 1 行出力します。

| 種別 | 意味 |
| --- | --- |
| `expiring` | 証明書の期限が `warn-days` 以内に切れる |
| `expired` | 証明書が `notAfter` を過ぎている、または `notBefore` より前である |
| `invalid` | 上記以外の検証エラー |
| `renewed` | ローカル証明書または秘密鍵のファイルが変わり、新しい組が有効である |

条件が続いている間、アラートは検査のたびにログへ出力されます。CA について表示・
検査する期限は、ファイルの先頭の証明書のものです。

## 更新時の処理

ローカル証明書か秘密鍵のファイル、または CA 証明書か CRL のファイルの内容が前回の
検査から変わり、そのエントリが有効な場合に、更新として検出します。新しいファイルが
無効な間は何も実行しません。デーモン起動後の最初の検査では、ファイルの内容を記録
するだけです。

| 変更されたエントリ | 処理 |
| --- | --- |
| `service web` を持つ `local` | Web UI の TLS 設定を再読み込みする |
| `service rest` を持つ `local` | REST API の TLS 設定を再読み込みする |
| `service management` か `auth` を持つ、または `service` のない `local` | Web UI と REST API の両方を再読み込みする |
| `service vpn` を持つ `local` | すべての IKEv2/IPsec プロファイルを作り直す |
| `ca`（証明書または CRL） | Web UI と REST API の両方を再読み込みする |

- **Web UI と REST API**: リスナーは、デーモンの `--web-tls-cert`、`--web-tls-key`、
  `--rest-tls-cert`、`--rest-tls-key` で渡された証明書と秘密鍵を読み込みます。
  パッケージのサービス定義ではすべて `/etc/arca-firewall/web-tls.crt` と
  `/etc/arca-firewall/web-tls.key` です。変更するには `/etc/arca-firewall/web.env` で
  `ARCA_WEB_TLS_CERT`、`ARCA_WEB_TLS_KEY`、`ARCA_REST_TLS_CERT`、`ARCA_REST_TLS_KEY` を
  設定します。再読み込みでは、これらのファイルと mTLS のクライアント CA ファイルを
  読み直します。以後の TLS ハンドシェイクは新しい証明書を使い、確立済みの接続は
  そのまま続きます。再読み込みに失敗した場合、リスナーは以前の証明書を使い続けます。
- **mTLS クライアント認証**: `security pki ca` ではなく
  `set system auth mtls ca <file> [crl <file>]` で設定します。クライアント証明書は、
  検証のたびにその時点のファイルを読み込み、上記と同じ連鎖と CRL の規則で検証
  します。TLS ハンドシェイクで提示する受け入れ可能な CA の一覧は再読み込みのときに
  だけ更新されるため、このファイルを差し替える可能性がある場合は、同じファイルを
  指す `security pki ca` エントリを追加してください。
- **VPN**: 設定済みの IKEv2/IPsec プロファイルをすべて VPP から削除して作り直します。
  このとき VPP は、IPsec 設定で指定されたローカル秘密鍵と対向証明書のファイルを
  読み直します。確立済みのトンネルは切断され、再ネゴシエーションします。事前共有鍵を
  使うプロファイルも作り直されます。WireGuard には影響しません。
  [ipsec.ja.md](ipsec.ja.md) を参照してください。
- gRPC、gNMI、NETCONF は再読み込みしません。

## 状態表示

```
arca-fw> show security pki
```

このコマンドはファイルを改めて検証します。何も設定されていなければ `PKI: disabled` を
表示し、設定があれば次の内容を表示します。

- CA ごとに 1 行: サブジェクト、期限、残り日数、CRL の数、最も早い CRL の
  `nextUpdate`、`valid=`、エラー
- ローカル証明書ごとに 1 行: サブジェクト、発行者、シリアル番号、期限、残り日数、
  サービス、CA、`valid=`、`expired=true` または `expiring-soon=true`、エラー
- 現在のアラートとエラー
- `last-check:`: 直近の定期検査の時刻、その検査で更新を検出したエントリの数、
  デーモン起動後の再読み込みと VPN 再作成の累計回数
- `reload-error:` と `vpn-error:`: 直近の失敗内容。この 2 行はデーモンを再起動する
  まで残ります。

`renewed` アラートはログにだけ出力され、この表示には現れません。

## 制約

- `security pki` はファイルの検証と監視だけを担当します。鍵の生成、証明書の発行や
  申請、サービスへの配布はしません。
- OCSP と CRL の自動取得には対応していません。
- IKEv2 の対向が提示する証明書チェーンを arca-firewall は検証しません。IPsec の
  証明書認証では、ローカル秘密鍵 1 つと、プロファイルごとに設定した対向証明書 1 つを
  使います。
- 変更の検出には最大で 5 秒ほどかかります。証明書と秘密鍵は同時に差し替えて
  ください。両者が一致しない間、そのエントリは無効となり、処理は実行されません。
- VPN の更新処理は、更新されたファイルを使うトンネルだけでなく、すべての IPsec
  トンネルを中断します。
