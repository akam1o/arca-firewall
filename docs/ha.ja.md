# アクティブ／スタンバイ HA

[English](ha.md) | 日本語

2 台の arca-firewall ノードで、アクティブ／スタンバイのペアを構成します。Witness が
リーダーリースを与え、アクティブノードは設定とセッションを、全体と差分の両方で
スタンバイへ同期します。冗長 Witness と多数決クォーラム、仮想 MAC、経路監視、
メンテナンスモード、ローリング更新手順にも対応します。各部分の対応状況と証拠は
[機能対応表](feature-matrix.ja.md)を参照してください。

## 構成要素

- **2 台のファイアウォールノード**: 同一の VPP データインターフェースと
  `/etc/arca-firewall/vpp-ifaces.conf` を持ち、`ARCA_HA_ENABLED=1` で
  `arca-firewalld` を起動します。
- **Witness サービス**（`arcafw-witness`）: 両ノードから到達可能な第三者ホストで
  実行します。各 Witness は同時に 1 ノードへ更新可能なリースを付与します。
  `ARCA_HA_WITNESS` にカンマ区切りで複数の独立 Witness を設定できます（奇数個、
  例: 3 台を推奨）。ノードは Witness 全体の過半数（`floor(N/2)+1`）のリースを保持して
  いる間だけアクティブになります。1 台の Witness を失ってもクォーラムが残れば転送を
  継続し、クォーラムを失うとフェイルクローズで降格します。単一 Witness URL も
  引き続き利用できます（クォーラム 1）。
- **管理プレーンの許可ルール**: `mgmt` ゾーンから HA 同期 TCP 9443 を許可します。

  ```
  set security policies from-zone mgmt to-zone local policy allow-ha-sync match protocol tcp destination-port 9443
  set security policies from-zone mgmt to-zone local policy allow-ha-sync then permit
  ```

  `to-zone local` は Linux nftables 管理プレーンでフィルタするため、両ノードに
  このルールが必要です。

## リースとフェンシング

- HA ノードは起動時に VPP プラグインのリースを期限切れにし、VPP データ
  インターフェースをダウンさせます（スタンバイ、フェイルクローズ）。
- Witness のクォーラムからリースを取得したノードだけがアクティブになります。昇格時に
  VPP インターフェースとアドレスを復元し、短いプラグインリース
  （`ARCA_HA_PLUGIN_LEASE_SECONDS`、既定 3 秒）を設定します。アクティブ中は
  デーモンがリースを更新します。
- アクティブノードは期限前に全 Witness のリースを更新し、Witness が再起動・失効した
  場合は再取得を試みます。クォーラム未満しか更新／取得できない場合は、先に転送を
  停止（プラグインリース 0、データインターフェースダウン）してから到達可能なリースを
  解放し降格します。新しいアクティブも同じ Witness 群の過半数を必要とするため、
  分断された 2 つの領域が同時に転送することはありません（クォーラムの重なりにより
  スプリットブレインを防止）。
- デーモン停止・フリーズ時はプラグインリースが失効し、VPP prerouting が転送パケットを
  破棄します。降格したノードはインターフェースもダウンさせます。クォーラム取得に
  失敗した場合の部分リースは解放し、ピアの取得を妨げません。
- `ARCA_HA_PREFERRED=active` は起動時に先にリース取得を試み、`standby` は
  `ARCA_HA_STANDBY_TIMEOUT_MS`（既定 3 秒）待ってから取得を試みます。プリエンプションは
  行わないため、復旧した優先ノードは相手がリースを保持している間スタンバイのままです。

## メンテナンスモードとローリング更新

メンテナンスファイル（既定 `/var/lib/arca-firewall/ha-maintenance`、
`ARCA_HA_MAINTENANCE_FILE` で変更可能）が存在する間、ノードは Witness リースを
取得しません。アクティブ中に作成された場合は転送を停止してリースを解放し降格し、
`show system status` に `HA maintenance: enabled` を表示します。ファイルはデーモン
再起動やパッケージ更新後も維持され、削除するとスタンバイへ戻り昇格可能になります。
環境変数 `ARCA_HA_MAINTENANCE=1` でもメンテナンスモードを強制できます。

ローリング更新手順（1 ノードずつ、クォーラムを維持）:

1. 全 Witness が正常で、`show system status` のアクティブノードが
   `held >= quorum` を満たすことを確認します。
2. スタンバイノードでメンテナンスファイルを作成
   （`sudo touch /var/lib/arca-firewall/ha-maintenance`）し、パッケージを更新・
   再起動してデーモンの正常性を確認後、メンテナンスファイルを削除します。
   アクティブノードは転送とクォーラムを維持し続けます。
3. 計画切り替え: アクティブノードでメンテナンスファイルを作成します。ノードは
   ドレイン（転送停止、リース解放、インターフェースダウン）し、更新済みスタンバイが
   クォーラムを取得してアクティブになります。`HA last interruption` や通信監視で
   中断時間を記録します。
4. 旧アクティブノードを更新・再起動します（更新中はメンテナンス状態を維持）。
   正常性確認後にメンテナンスファイルを削除し、スタンバイへ戻します。
5. 新アクティブ（`role=active`、クォーラム保持）とスタンバイの `show system status`、
   セッション／設定同期を確認します。

Witness 3 台構成では、両ファイアウォールノードが残り 2 台へ到達できれば更新中に
Witness 1 台が停止しても継続できます。更新中に `N - quorum` を超える Witness を
失わないようにしてください。

0.50.0 以前から更新する場合は、最初のパッケージを導入する前に、両ノードとすべての
Witness にトークンと TLS の設定、または `ARCA_HA_INSECURE_PLAINTEXT=1` が必要です。
[0.50.0 以前からの更新](operations.ja.md#0500-以前からの更新)を参照してください。

## 設定とセッションの同期

- アクティブノードはハートビート（既定 1 秒）ごとに JSON（`/ha/sync`、共通トークンで
  認証。[認証と TLS](#認証と-tls) を参照）をピアへ送信します。設定は変更時（および全体同期時）のみ送信します。
  セッションは差分同期します:
  - 初回同期、定期的な全体同期（`ARCA_HA_FULL_SYNC_SECONDS`、既定 30 秒）、
    ピア同期失敗後の復旧では全体スナップショットを送信します
    （`full: true`、`vppctl arca-fw import sessions`）。
  - それ以降のハートビートでは差分（`sessions_delta`）のみ送信します。新規または
    構造が変化したセッションは `SYNC` 行、削除されたセッションは `DEL` 行です。
    NAT ポートの再利用のため `DEL` を先に送ります。残り有効期限のみの変化は差分とみなしません
    （スタンバイ側で期限を進めるため）。
  - 変更がない場合もアクティブ生存通知として空のハートビートを送信します。
- スタンバイは同期された設定をコミットと同じ検証・適用・永続化経路で適用し、
  セッションのスナップショットまたは差分を VPP プラグインへ適用します。
- VPP プラグインは NAT 変換後の両端、残り有効期限、応答状態、VRF ID を含む
  IPv4/IPv6 セッションをエクスポート／インポート／差分同期します
  （`vppctl arca-fw export sessions`、`import sessions <file>`、
  `sync sessions <file>`）。VRF ID のない旧スナップショットも受理します。
- アクティブ経由で確立したセッションは、スタンバイへのフェイルオーバー後も
  継続利用できます。

### 設定シーケンス

アクティブノードが送信する設定にはシーケンス番号（`config_seq`）が付きます。
スタンバイは適用した設定のシーケンスとハッシュを記録し、記録より小さいシーケンス、
または同じシーケンスで内容が異なる同期には `409 Conflict` を返します。拒否した同期は
設定もセッションも適用しないため、傍受した古い同期を再送してスタンバイを巻き戻すことは
できません。全体同期のように、適用済みの設定を同じシーケンスで再送する同期は受理します。

- 両ノードはシーケンスとハッシュを `/var/lib/arca-firewall/ha-sync.json`
  （`state.json` と同じディレクトリ）に保存するため、デーモン再起動後も同じ判定に
  なります。`/ha/status` は値を `config_seq` として返します。
- アクティブノードは、コミット済み設定が記録と異なるときに次のシーケンスを発行します。
  フェイルオーバー後の新アクティブは、スタンバイとして適用したシーケンスから続けます。
- アクティブノードがスタンバイより遅れている場合（ピアの最新コミットを受け取らずに
  引き継いだ、または `ha-sync.json` を失った）、`409` 応答はスタンバイが保持する
  シーケンスを返します。アクティブノードは `peer holds configuration sequence N` を
  記録し、その値より大きいシーケンスへ進めて次のハートビートで設定を再送します。
  リースを保持するノードの設定が優先され、旧アクティブだけが持っていたコミットは
  そのノード上で置き換えられます。
- シーケンスを持たない同期（シーケンス導入前のピアが送信）は、ノードがシーケンスを
  記録していない間だけ受理します。上記のローリング更新手順（スタンバイを先に更新して
  から切り替え）では同期が継続します。更新済みノードがシーケンスを発行した後に旧版
  ノードが再びアクティブになると、旧版ノードを更新するか更新済みノードの
  `ha-sync.json` を削除するまで、更新済みノードはその同期を拒否します。
- シーケンスを意図的にリセットするには、デーモンを停止して `ha-sync.json` を削除し、
  デーモンを起動します。`ha-sync.json` が破損している場合、HA はファイル名を含む
  エラーで起動を中止します。
- セッションのスナップショットと差分にはシーケンスがありません。トークンと TLS で
  保護します。

### 差分適用（Experimental）

スタンバイは受信した差分の形式を全件検証し、最大 128 件ずつ Binary API のメッセージ `arca_fw_sync_sessions` で送ります。先頭バッチ送信前に接続・互換性を確認できない場合のみ従来の `vppctl arca-fw sync sessions` を使います。全体のエクスポートとインポートは引き続き CLI 経由です。

差分は順次適用され、途中の競合で成功済みの操作は戻りません。応答に含まれる適用件数を照合し、応答喪失時は確認済み件数のみを報告します。失敗時は同じ差分を再送せず、送信側が次回の全体同期を要求します。各バッチは全シャードをロックするため、高負荷時の影響は未測定です。[実通信試験](vpp-binary-api.ja.md)の対象は受信側の VPP への反映です。HA ペアの切り替えは別途検証が必要です。

## 仮想 MAC

両ノードの `vpp-ifaces.conf` でデータインターフェースごとに同じ仮想 MAC を設定します
（管理対象インターフェース共通のフォールバックとして `ARCA_HA_VIRTUAL_MAC` も指定
可能）:

```
ens19 host-ens19 mac 02:00:00:00:00:19 virtual-mac 02:00:00:00:aa:19 10.10.1.1/24
ens20 host-ens20 mac 02:00:00:00:00:20 virtual-mac 02:00:00:00:aa:20 10.10.2.1/24
```

昇格時に VPP インターフェースへ仮想 MAC を設定してアップし、スタンバイはダウンを
維持します。上位スイッチはアクティブのフレームから共通 MAC を学習しますが、収束を
早めるため Gratuitous ARP／近隣更新が有効な場合があります。VRRP は未実装です。

## 経路監視

アクティブノードで上流への到達性を監視する対象を設定します:

```
ARCA_HA_PATH_TARGETS=192.0.2.1,198.51.100.1
ARCA_HA_PATH_INTERVAL_MS=1000
ARCA_HA_PATH_FAILURES=3
```

- 一定間隔で ICMP `ping` により対象を確認し、1 件以上到達できれば正常とみなします。
- `ARCA_HA_PATH_FAILURES` 回連続で失敗すると、アクティブノードは Witness リースを
  解放して降格し（インターフェースダウン、プラグインリース失効）、スタンバイが
  引き継げるようにします。
- スタンバイ側の経路監視が異常な間はリースを取得しません。
- `show system status` に経路監視の状態と直近のリーダー中断時間
  （`HA last interruption`）を表示します。

## 設定

HA 設定はノード固有の環境変数で指定し、通常は `/etc/arca-firewall/ha.env`
（`arca-firewalld.service` が読み込み）に記述します。例は
`/usr/share/doc/arca-firewall/ha.env.example` を参照してください。

| 変数 | 既定値 | 意味 |
| --- | --- | --- |
| `ARCA_HA_ENABLED` | `0` | `1` で HA 有効 |
| `ARCA_HA_NODE_ID` | `fw` | 一意なノード名（`fw-a`、`fw-b` など） |
| `ARCA_HA_PREFERRED` | `active` | 起動時の優先ロール（`active` / `standby`） |
| `ARCA_HA_LISTEN` | `:9443` | ピア同期サーバの待ち受けアドレス。HA リンク上の自ノードのアドレスを指定します（例: `192.0.2.1:9443`） |
| `ARCA_HA_PEER` | 空 | ピアのベース URL（例: `https://192.0.2.2:9443`） |
| `ARCA_HA_WITNESS` | 空 | Witness ベース URL のカンマ区切り（例: `https://192.0.2.100:9500,https://192.0.2.101:9500,https://192.0.2.102:9500`。単一 URL も有効） |
| `ARCA_HA_TOKEN` | 空 | 同期・Witness 共通の Bearer トークン。必須: 空または例示値のままでは HA は起動しません |
| `ARCA_HA_TLS_CERT` | 空 | ピア同期サーバ（HTTPS）の PEM 証明書 |
| `ARCA_HA_TLS_KEY` | 空 | `ARCA_HA_TLS_CERT` の PEM 秘密鍵 |
| `ARCA_HA_TLS_CA` | 空 | `https://` のピア／Witness URL を検証する PEM の CA バンドル、またはピン留めするサーバ証明書（空の場合はシステムのルート証明書） |
| `ARCA_HA_INSECURE_PLAINTEXT` | `0` | `1` でループバック以外の TLS なしの待ち受け・URL を許可します。安全ではありません。ラボ専用 |
| `ARCA_HA_IFACES_CONF` | `/etc/arca-firewall/vpp-ifaces.conf` | 昇格・降格で制御するインターフェース定義 |
| `ARCA_HA_HEARTBEAT_MS` | `1000` | ピア同期間隔 |
| `ARCA_HA_STANDBY_TIMEOUT_MS` | `3000` | ピア同期が途絶えてから取得を試みるまでの時間 |
| `ARCA_HA_LEASE_TTL_SECONDS` | `5` | Witness リースの TTL |
| `ARCA_HA_PLUGIN_LEASE_SECONDS` | `3` | VPP プラグインの転送リース |
| `ARCA_HA_FULL_SYNC_SECONDS` | `30` | セッション全体スナップショット再同期の間隔 |
| `ARCA_HA_PATH_TARGETS` | 空 | 経路監視の ping 対象（カンマ区切り） |
| `ARCA_HA_PATH_INTERVAL_MS` | `1000` | 経路監視の確認間隔 |
| `ARCA_HA_PATH_FAILURES` | `3` | 降格までの連続失敗回数 |
| `ARCA_HA_VIRTUAL_MAC` | 空 | インターフェース個別指定がない場合の仮想 MAC |
| `ARCA_HA_MAINTENANCE_FILE` | `/var/lib/arca-firewall/ha-maintenance` | 存在時に昇格を抑止しアクティブをドレイン |
| `ARCA_HA_MAINTENANCE` | `0` | `1` で環境変数からメンテナンスモードを強制 |

HA モードでは `arca-firewall-vpp-ifaces.service` は設定済み VPP ホスト
インターフェースをアドレスなし・ダウン状態で作成し、昇格・降格は HA マネージャが
行います。

## 認証と TLS

### トークン

ピア同期（`/ha/sync`、`/ha/status`）と Witness のリース操作はすべて
`Authorization: Bearer <トークン>` を必要とし、それ以外には `401` を返します。
トークンは定数時間で比較します。ペアで 1 つの秘密値を使い、両ノードの
`ARCA_HA_TOKEN` と全 Witness の `ARCA_WITNESS_TOKEN` に設定します。

```sh
openssl rand -hex 32
sudo chmod 600 /etc/arca-firewall/ha.env
```

`ARCA_HA_ENABLED=1` のとき、トークンが空、または例示値
`replace-with-a-shared-secret` のままではデーモンは起動しません。該当する設定名を
含む `start HA: ...` を記録して終了し、ノードはフェンスされたままです（プラグイン
リース失効、データインターフェースダウン）。以下の TLS の検査も同じ扱いです。

### TLS

- `ARCA_HA_TLS_CERT` と `ARCA_HA_TLS_KEY` を設定すると、ピア同期サーバは HTTPS
  のみで待ち受けます（TLS 1.2 以上）。
- `ARCA_HA_TLS_CA` は `https://` のピア／Witness URL の証明書を検証します。発行元の
  CA 証明書、またはサーバ証明書そのもの（ピン留め）を格納します。未設定の場合は
  システムのルート証明書を使います。
- サーバ証明書には、URL に書くアドレスまたは名前を Subject Alternative Name として
  含める必要があります。
- クライアント証明書は使いません。呼び出し元の認証はトークンで行います。
- 証明書はデーモンまたは Witness の起動時に読み込みます。差し替えた後は再起動して
  ください。

通信が暗号化されずにホスト外へ出る設定では HA は起動しません。対象は、証明書なしで
ループバック以外のアドレスで待ち受ける場合と、ループバック以外のホストを指す
`http://` のピア／Witness URL です。既定の待ち受け `:9443` はループバックではない
ため、2 ノード構成には TLS 用ファイルが必要です。ローカルのトンネル経由など、
ループバックアドレス上の HTTP には TLS は不要です。

`ARCA_HA_INSECURE_PLAINTEXT=1` はこの検査を解除します。デーモンは起動時に暗号化
されないエンドポイントごとに `WARNING` 行を記録し、トークンと設定全体（設定に含まれる
秘密情報を含む）が平文でネットワークを流れます。ラボ、全ホストを信頼できるリンク、
または HTTP のみに対応した版から両ノードを移行する間に限って使用してください。

HTTP と HTTPS の切り替えは両側をそろえて行う変更です。ノードの待ち受けとピア側の
`ARCA_HA_PEER`、Witness とそれを指す URL を同時に切り替えます。両ノードの方式が
そろうまで同期は中断し、Witness のクォーラムに到達できないノードは転送を停止します。
メンテナンス時間内に実施してください。

ペアと Witness で共用するプライベート CA の作成例:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -days 825 -subj "/CN=arca-ha-ca" -keyout ha-ca.key -out ha-ca.pem
# 各ノード・各 Witness について、それぞれのアドレスで繰り返します。
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=fw-a" -keyout ha-key.pem -out fw-a.csr
printf 'subjectAltName=IP:192.0.2.1\n' > fw-a.ext
openssl x509 -req -in fw-a.csr -CA ha-ca.pem -CAkey ha-ca.key -CAcreateserial \
  -days 825 -extfile fw-a.ext -out ha-cert.pem
```

各ホストの `/etc/arca-firewall/` に `ha-cert.pem`、`ha-key.pem`（モード 600）、
`ha-ca.pem` を配置し、`ha-ca.key` はオフラインで保管します。`fw-a` の `ha.env`:

```
ARCA_HA_ENABLED=1
ARCA_HA_NODE_ID=fw-a
ARCA_HA_PREFERRED=active
ARCA_HA_TOKEN=<openssl rand -hex 32 の出力>
ARCA_HA_LISTEN=192.0.2.1:9443
ARCA_HA_PEER=https://192.0.2.2:9443
ARCA_HA_WITNESS=https://192.0.2.100:9500,https://192.0.2.101:9500,https://192.0.2.102:9500
ARCA_HA_TLS_CERT=/etc/arca-firewall/ha-cert.pem
ARCA_HA_TLS_KEY=/etc/arca-firewall/ha-key.pem
ARCA_HA_TLS_CA=/etc/arca-firewall/ha-ca.pem
```

## Witness サービス

両ファイアウォールノードから到達可能な第三者ホストや管理ネットワーク上で
`arcafw-witness` を 1 台以上実行します。クォーラム冗長化には奇数台（例: 3 台）の
独立した Witness を配置し、両ノードの `ARCA_HA_WITNESS` に全ベース URL を列挙します。
パッケージは `/usr/bin/arcafw-witness` と任意の `arcafw-witness.service` ユニットを
導入します。各 Witness の `/etc/arca-firewall/witness.env`（例は
`/usr/share/doc/arca-firewall/witness.env.example`）に、共通トークン、ノードから
到達できる待ち受けアドレス、TLS 用ファイルを設定します。

```sh
sudo cp /usr/share/doc/arca-firewall/witness.env.example /etc/arca-firewall/witness.env
sudoedit /etc/arca-firewall/witness.env
sudo systemctl enable --now arcafw-witness
```

| フラグ | 環境変数 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `--listen` | `ARCA_WITNESS_LISTEN` | `127.0.0.1:9500` | 待ち受けアドレス。ノードから到達できるアドレスを指定します |
| `--token` | `ARCA_WITNESS_TOKEN` | なし | 共通 Bearer トークン（`ARCA_HA_TOKEN` と同じ値）。必須 |
| `--ttl` | なし | `5s` | TTL を指定しない要求に与えるリース TTL。要求はこの値の 6 倍を上限とします |
| `--tls-cert`、`--tls-key` | `ARCA_WITNESS_TLS_CERT`、`ARCA_WITNESS_TLS_KEY` | 空 | PEM 証明書と秘密鍵。設定すると HTTPS のみで待ち受けます |
| `--insecure-plaintext` | `ARCA_WITNESS_INSECURE_PLAINTEXT=1` | 無効 | ループバック以外のアドレスでの TLS なしの待ち受けを許可します。安全ではありません。ラボ専用 |

トークンが未設定または例示値のまま、あるいは待ち受けアドレスがループバック以外で
TLS も `--insecure-plaintext` も設定されていない場合、Witness は終了ステータス 2 で
起動を中止し、systemd は再起動しません。そのためパッケージのユニットは
`witness.env` でトークンを設定するまで起動せず、`ARCA_WITNESS_LISTEN` を設定する
までは `127.0.0.1:9500` のみで待ち受けます。`--insecure-plaintext` 使用時は起動時に
`WARNING` 行を記録します。

Witness のエンドポイント:

- `POST /lease/acquire`（`{"node":"fw-a","ttl_seconds":5}`）
- `POST /lease/renew`
- `POST /lease/release`
- `GET /lease/status`（`POST` も受理）
- `GET /healthz`（トークン不要）

リース操作には `Authorization: Bearer <トークン>` が必要です。取得・更新・解放は
4 KiB 以下の JSON ボディを受け取ります。`ttl_seconds` が `0` または未指定の場合は `--ttl` を使います。それより
大きい要求は `--ttl` の 6 倍（既定では 30 秒）まで認めます。応答の
`expires_unix_ms` が実際に与えた期限を示し、ノードはそれに従います。負の値または
86400 を超える値には `400` を返します。`ARCA_HA_LEASE_TTL_SECONDS` は上限以下に
設定してください。

## 運用

- `arcafwctl show system status` に HA ロール、リース期限または最終ピア同期時刻、
  Witness／クォーラム数（`HA witnesses: N quorum=Q held=H`）、メンテナンス状態を
  表示します。
- HA 有効時の Prometheus メトリクスに `arca_firewall_ha_active`（1 アクティブ、
  0 スタンバイ）が追加されます。
- 設定変更はアクティブノードで行います。スタンバイは次のハートビートで設定を受信し、
  `/var/lib/arca-firewall/state.json` と `/etc/arca-firewall/config.json` に
  永続化します。
- デーモンのクラッシュは systemd（`Restart=on-failure`）で再起動されます。Witness
  リースの失効前に復旧すればフェイルオーバーせずリーダーを再取得することがあります。
  計画フェイルオーバーの試験には `systemctl stop arca-firewalld` を使用します。
- HA 設定が拒否された場合（トークン、TLS、読み込めない証明書や `ha-sync.json`）、
  `journalctl -u arca-firewalld` に `start HA: ...` が記録され、デーモンはノードを
  フェンスしたまま終了します。systemd は起動を再試行します。`ha.env` を修正して
  デーモンを再起動してください。

## 検証結果

判定試験の `ha`（1 台の仮想マシン内の VPP 2 インスタンス）は、リリース 1.0.0 の
判定試験（コミット `d8abdc3`）で合格しました。パッケージは公開したものです。Manager の
強制終了から、もう一方のノードを通る最初の往復までは、Debian 12 で 4,972.908
ミリ秒、Debian 13 で 4,973.196 ミリ秒でした（[証拠の現状](feature-matrix.ja.md#証拠の現状)）。
以下の各項のラボ試験は、各項に示すリリースで実施したもので、その後は再実施
していません（`NOT_RUN`）。トークン、TLS、設定シーケンスの検査を
確認しているのは、Go の単体試験（L1）だけです。

### 2 ノードのラボ試験

v0.7 で、Debian 13 amd64・VPP 26.10 上で、ファイアウォール VM 2 台、trust/untrust
ホスト、別 VM の Witness を使用して確認しました。

- 優先 active／standby での 2 ノード起動。データインターフェースがアップし IPv4
  HTTPS、UDP SNAT、ICMPv6 を転送したのはアクティブのみ。
- アクティブからスタンバイへのセッション同期: スタンバイで変換前後の両端・有効期限が
  一致するセッションを確認。
- アクティブでの設定コミットがスタンバイへ同期・永続化されることを確認。
- 計画フェイルオーバー（アクティブで `systemctl stop arca-firewalld`）: リース／
  タイムアウトの範囲（約 5 秒）でスタンバイがアクティブになり転送が復旧。旧アクティブ
  経由で確立した既存 TCP セッションもフェイルオーバー後に継続利用可能。
- デーモン強制終了（`kill -9`）: systemd が再起動し、ノードがリーダーを再取得。
- Witness 停止: 両ノードが降格し転送を停止（フェイルクローズ）。Witness 再起動後に
  ノードがリースを取得し転送が復旧。
- アクティブでの VPP 再起動: `arca-firewall-vpp-ifaces` がホストインターフェースを
  再作成し、デーモンがポリシーを再適用、リースを再取得して HTTPS が復旧。

### クォーラムとメンテナンスの試験

`internal/ha` の Go テストで以下を確認します:

- 3 Witness でのクォーラム取得・更新。1 台停止でもクォーラム 2/3 でアクティブ転送を
  継続し、2 台目停止でフェイルクローズ降格。
- 旧アクティブが 2 台の Witness から分断される模擬分断で、旧アクティブのリースが
  失効するまでスタンバイが昇格せず、両ノードが同時にアクティブにならないこと。
- メンテナンスモードでアクティブがドレイン（プラグインリース 0、インターフェース
  ダウン、リース解放）し、ファイル存在中は昇格せず、削除後に昇格を再開すること。
- Witness URL のカンマ区切りとメンテナンス設定の環境変数解析。

上記ローリング更新手順はラボ HA ペアで実施し、各ノード更新時の中断時間
（`HA last interruption` と通信監視）を記録してください。自動テストは状態遷移の
検証であり、ラボ測定の代わりではありません。

### 自動切り替え（Experimental）

v0.49.2 で実施しました。

**第三 VM の Witness と同一端末での再試験（L3/L4）**：`132d536`＋作業差分、VPP `26.10.0-58~g939f95e2d`、プラグイン `d0ac4079`。Debian 12.15 / 13.8 に各 1 組の Manager・VPP（0 ワーカー、インターフェース操作はモック、ポリシー事前投入）。同一 Proxmox の別の Debian 13 VM に単一 Witness と送受信端末を置いた。隔離名前空間から SSH 経由で IPv4 Ethernet フレームを両系に複製し、転送の可否は VPP のリースで制御。既存の TCP 接続と UDP ソケットを両端で維持した。

| 現用 → 待機 | Manager 停止指示から最初の UDP 戻り受信 | 旧系 UDP/TCP 増分 | 新系 UDP/TCP 増分 |
|---|---:|---:|---:|
| 13 → 12 | 4.298 秒 | 0 / 0 | 67 / 4 |
| 12 → 13 | 4.485 秒 | 0 / 0 | 67 / 4 |

各方向 1 試行。3.3 秒後の UDP 1 件は意図どおり遮断。昇格後、UDP は戻り 1 件と 33 往復、TCP は再接続なしに逆方向・順方向のデータを確認。SNAT ポートは UDP 45000、TCP 45001。測定時間には SSH と昇格確認を含む。MAC 学習・GARP・実スイッチの収束、VM 電源断、複数 Witness の分断は NOT_RUN。

各 VM に `socat` と非対話 sudo を用意。下記の両系用ファイルに `vpp-shared-pair.py` と `./ethtool` を追加し、第三 VM に `vpp-shared-pair.py`、`witness`、`./ethtool` を配置する。毎回新しい非公開ディレクトリを使い、試験後に削除する。

```sh
python3 scripts/vpp-shared-run.py user@active /tmp/lab-a user@standby /tmp/lab-b user@witness /tmp/lab-w
```

**別 VM（L3/L4）**：同一 Proxmox 上の Debian 12.15 と 13.8（各 6 vCPU、8 GiB）。下記と同じプラグイン・リース設定で、各 VM に VPP と Manager を 1 個ずつ配置。待機 VM で Witness を起動し、SSH の Unix ソケット転送で同期・選出を接続した。現用 Manager の強制終了から、待機系で最初の逆方向 UDP を既存 SNAT セッションで変換して SSH 経由で確認するまで、12 → 13 は 4.796 秒、13 → 12 は 4.814 秒（独立試行）。旧系で 3.3 秒後と昇格後の 2 件を遮断、増分 0。新系は戻り 1 件と 33 往復で増分 67。両 VM 内でそれぞれ仮想端末を使用。共通 L2 の経路収束、VM 停止、独立した第三ホストの Witness は NOT_RUN。

両 VM で `socat` とパスワード不要の試験用 sudo を用意し、各試行で空の非公開ディレクトリに `vpp-api-traffic.sh`、`vpp-pair.py`、`arca_fw_plugin.so`、`af.test`、`ha.test`、`witness` と必要なら `ethtool` を配置する。実行例：

```sh
python3 scripts/vpp-remote-pair.py user@active /tmp/lab-a user@standby /tmp/lab-b
```

`132d536`＋作業差分、VPP 26.10 `d0ac4079`（プラグイン）、各 VM 内で 0 ワーカーの VPP 2 個、HA Manager 2 プロセス、実 Witness 1 個。リースの秒切り上げで 3.3 秒後も転送したため、64 bit 単調時計のミリ秒期限に修正。セッション同期後に現用 Manager を強制終了。3.3 秒後の UDP は未配送、Witness（TTL 5 秒）による昇格後、同じ SNAT ポート 45000 で 33 往復、旧系増分 0。終了から初回往復まで Debian 12 で 5.035 秒、13 で 4.783 秒（各 1 回、L3/L4）。インターフェース制御はモック、設定は事前投入。別ホスト・複数 Witness の分断・TCP 継続はこの試験の対象外。

```sh
go test -c -o ha.test ./internal/ha
go build -o witness ./cmd/arcafw-witness
sudo env VPP_TEST_PAIR=1 VPP_TEST_WITNESS=./witness VPP_TEST_HA=./ha.test bash scripts/vpp-api-traffic.sh ./arca_fw_plugin.so ./af.test
```

## 既知の制約

- HA は 2 ノードのアクティブ／スタンバイ構成で、プリエンプションや 3 ノード以上の
  ファイアウォールクラスタはありません。冗長 Witness は 2 ノードに対するクォーラムを
  提供するもので、転送ノードを増やすものではありません。
- Witness は転送に必須で、アクティブになるには設定した Witness の過半数が必要です。
  Witness 台数が偶数の場合は全台必要になるため、1 台障害に耐えるには奇数台（例: 3 台）
  を使用してください。`N - quorum` を超える Witness 障害時は設計上転送を停止します。
- 管理プレーンのフィルタはノードローカルのため、両ノードに TCP/9443 の管理許可
  ルール（および同一の管理設定）が必要です。
- 仮想 MAC は `vpp-ifaces.conf` のインターフェース個別指定（またはフォールバックの
  環境変数）で設定します。上位ホスト／スイッチの即時収束には Gratuitous ARP／近隣
  更新が必要な場合があります。VRRP は未実装です。
- `source-nat interface` は、VPP が出力インターフェースに持つアドレスへ変換します。
  そのため、両ノードの `vpp-ifaces.conf` に同じアドレスが必要です。スタンバイが
  受け取ったセッションは、インターフェースのアドレスが削除されても終了しません。
  この種類のルールは、HA の 2 台構成では実行していません。
  [NAT](nat.ja.md#インターフェースのアドレスへの送信元-nat)を参照してください。
- 差分同期は新規・削除・構造変化したセッションを送信し、残り有効期限やパケット／
  バイトカウンタは毎回更新せず、定期的な全体同期（`ARCA_HA_FULL_SYNC_SECONDS`）で
  更新します。
- 経路監視はホストの `ping` コマンドを使用するため、デーモン実行ユーザーが実行できる
  必要があります。監視失敗時は設計上アクティブノードを降格します。
- `commit confirmed` の確定待ち中は、確定済み設定のみを同期します。
- 再送防止の対象は設定のみです。セッションのスナップショットと差分にはシーケンスが
  ありません。
- トークンと TLS 用ファイルは起動時に読み込みます。更新にはデーモンまたは Witness の
  再起動が必要で、トークンは両ノードと全 Witness で同時に変更する必要があります。
- ノードは Witness が与えたリース期限を自ノードの時計と比較します。時計がずれて
  いると、Witness がリースをピアに与えた後も、ノードが自身のリースを有効と見なす
  ことがあり、その間は両ノードが転送します。ノードと Witness の時刻を同期して
  ください。
- トークンには最小の長さがなく、失敗した試行の回数制限も遅延もありません。
  `openssl rand -hex 32` などで作った、長いランダムな値を使ってください。
- `ARCA_HA_LISTEN` の既定値は `:9443` で、すべてのアドレスで待ち受けます。HA リンク上の
  ノードのアドレスを設定してください。
