# 運用

[English](operations.md) | 日本語

このガイドでは、日常の確認、バックアップと復元、レスキュー設定、更新、前のリリースへの切り戻し、再起動後の復旧を説明します。導入の手順は[導入ガイド](install.ja.md)に、リリース間で互換性を保つ範囲は[互換性の方針](compatibility.ja.md)にあります。

コマンドは、root のシェルで実行するか、`sudo` を付けて実行します。`arcafwctl <command>` はコマンドを 1 つ実行して終了します。引数なしの `arcafwctl` は対話型の CLI を開きます。

## 日常の確認

```sh
systemctl is-active vpp arca-firewall-vpp-ifaces arca-firewalld
sudo arcafwctl show system status
sudo arcafwctl show system alarms
sudo arcafwctl show security dataplane consistency
sudo arcafwctl show system configuration-drift
sudo arcafwctl show system commit
```

| コマンド | 確認する点 |
| --- | --- |
| `systemctl is-active …` | 3 つのユニットがすべて `active` であること |
| `show system status` | `Configuration: committed`、または確認待ちの commit の残り時間と `Rollback deadline:`。`Configuration revision:` は最後に確定した commit の番号で、`Candidate:` は共有の候補設定に未コミットの変更があるかどうかを示します。`Configuration lock:` はロックを保持しているセッションで、`configure exclusive` の場合は `(exclusive)` が付きます。`Private configuration sessions:` は `configure private` のセッション数です。どちらの行も、該当がなければ表示されません。`Forwarding stopped (fail-closed): false` であること |
| `show system alarms` | リソースのアラームが出ていないか |
| `show security dataplane consistency` | `(in-sync)` であること。プラグインが確定済みの設定で動作していることを示します |
| `show system configuration-drift` | 確定済みの設定と、VPP、FRR、nftables に実際に反映されている内容との差分 |
| `show system commit` | いつ、誰が、何を commit したか。リビジョン 0 が動作中の設定です。確認待ちの commit はリビジョン 0 として、残り時間とともに表示されます |

`sudo arcafwctl show version` は、デーモン、`arcafwctl`、動作中の VPP、ファイアウォールプラグインのバージョンをまとめて表示します。更新の前後で、デーモンと `arcafwctl` が同じバージョンであることと、VPP の 2 行が `unavailable` でないことを確認できます。

`Forwarding stopped (fail-closed): true` は、commit に失敗し、元の設定への自動復帰にも失敗したため、プラグインが通過通信をすべて破棄している状態です。デーモンのログ（`journalctl -u arca-firewalld`）で原因を調べて修正し、もう一度 commit してください。または、`rollback <n>` か `rollback rescue` で正常に動作していた設定を読み込み、commit します。

アラームと整合性確認は[データプレーンの状態確認](dataplane-health.ja.md)、差分の報告と `request system reconcile` は[設定のずれと再適用](configuration-drift.ja.md)、破棄カウンタ、トレース、サポートバンドルは[フロー診断](diagnostics.ja.md)で説明しています。監視用のカウンタは Prometheus のエンドポイント（既定では `http://127.0.0.1:9101/metrics`）から取得できます。[テレメトリ](telemetry.ja.md)を参照してください。

## バックアップと復元

### バックアップに含まれるもの

`arcafwctl backup` は、確定済みの設定を SHA-256 のチェックサムとともに 1 つの JSON ファイルへ書き出します。このファイルには、設定に含まれる鍵やパスワードが平文で入ります。ファイルはモード `0600` で作成されます。複製を保管するときも、同じように扱ってください。

次のものはバックアップに含まれません。

- 候補設定、commit 履歴、監査ログ（`/var/lib/arca-firewall/state.json`）
- `/etc/arca-firewall/vpp-ifaces.conf` と環境ファイル（`ha.env`、`web.env`、`netconf.env`、`vpp.env`、`witness.env`）
- パスで参照している証明書、秘密鍵、ユーザーファイル（`web-tls.crt`、`web-tls.key`、`web_users`、`netconf_authorized_keys` など）
- `/var/lib/arca-firewall` にある NETCONF のホスト鍵とレスキュー設定
- `/etc/vpp/startup.conf`
- セッション、NAT の対応、DHCP のリース、ブロックリストのエントリ

ホストを作り直せるようにするには、これらのファイルも複製しておきます。

```sh
sudo tar -C / -czf arca-firewall-files.tar.gz \
  etc/arca-firewall var/lib/arca-firewall etc/vpp/startup.conf
```

### バックアップの取得

```sh
sudo arcafwctl backup /root/arca-firewall-backup.json
```

`backup written to <file>` と表示されます。ファイル名に `-` を指定すると、標準出力に書き出します。バックアップは、更新の前と、大きな変更の後に必ず取ってください。RBAC を有効にしている場合、このコマンドには `admin` ロールが必要です。

内容を読んだり差分を取ったりできる形で残したい場合は、設定を set コマンド形式で保存します。この出力では秘密情報が伏せられるので、バックアップの代わりにはなりません。

```sh
sudo arcafwctl save /root/config.set
```

### 復元

```sh
sudo arcafwctl restore /root/arca-firewall-backup.json
```

`restore` は、形式とチェックサムを確かめ、設定を検証したうえで、ただちに反映します。完了すると `restore complete` と表示されます。復元した設定は確定済み設定と候補設定の両方になり、新しいリビジョンとして記録されます。そのため、`rollback 1` に続けて `commit` を実行すれば、復元前に動作していた設定へ戻せます。

- 候補設定に未 commit の変更があると、`restore` は拒否されます。変更を commit するか、設定モードの `rollback` で破棄してください。
- ほかの利用者が設定ロックを保持している間も、`restore` は拒否されます。
- 復元した設定をデータプレーンに反映できなかった場合は、元の設定に戻ります。
- 確認待ちの `commit confirmed` は、復元によって取り消されます。
- `restore` は確認を求めません。確認付き commit にもなりません。管理アクセスを失うおそれのあるバックアップを復元するときは、コンソールから操作してください。

ファイルの複製からホストを作り直すには、[導入ガイド](install.ja.md)に従ってパッケージを導入し、サービスを停止したままアーカイブを `/` に展開してから、サービスを起動します。デーモンは、復元された `state.json` の内容で起動します。

## レスキュー設定

レスキュー設定は、管理アクセスを取り戻すために、デーモンがホスト上の `/var/lib/arca-firewall/rescue.json` に保持するバックアップです。

動作中の設定に問題がないと確認できた時点で、保存しておきます。

```sh
sudo arcafwctl request system configuration rescue save
```

変更によって管理アクセスを失ったときは、コンソールから読み込みます。

```
$ sudo arcafwctl
arca-fw> configure
arca-fw# rollback rescue
arca-fw# show | compare
arca-fw# commit
```

`rollback rescue` は候補設定に読み込むだけです。`commit` するまで動作は変わりません。レスキュー設定のファイルが存在しないか壊れている場合、候補設定は変更されません。

アクセスを失うおそれのある変更には、`commit confirmed <minutes>` を使うほうが安全です。時間内に `commit` で確定しなければ、デーモンが自動的に元の設定へ戻します。途中でデーモンが再起動しても同じです。

## 更新

更新では、デーモンと VPP プラグインが置き換わります。新しいプラグインを読み込むには VPP の再起動が必要で、その間は転送が止まり、セッションはすべて失われます。作業時間帯をあらかじめ決めて実施してください。アクティブ／スタンバイ構成の場合は[高可用性](ha.ja.md)を参照してください。

1. 導入済みのバージョンから新しいバージョンまでの各リリースについて、[変更履歴](../CHANGELOG.ja.md)を読みます。

2. 現在の状態を確認し、バックアップを取ります。

   ```sh
   arcafwctl --version
   sudo arcafwctl show system status
   sudo arcafwctl backup /root/backup-before-upgrade.json
   sudo arcafwctl save /root/config.set
   sudo tar -C / -czf /root/files-before-upgrade.tar.gz \
     etc/arca-firewall var/lib/arca-firewall etc/vpp/startup.conf
   ```

   導入済みのバージョンのパッケージも残しておきます。切り戻しに必要です。導入済みのバージョンが 1.2.0 の場合は、この時点で [1.2.0 からの更新](#120-からの更新)を読みます。1.1.0 の場合は、[1.1.0 からの更新](#110-からの更新)も読みます。1.0.0 の場合は、[1.0.0 からの更新](#100-からの更新)も読みます。0.50.0 以前の場合は、[0.50.0 以前からの更新](#0500-以前からの更新)の各項目も確認します。

3. [導入ガイド](install.ja.md#リリースの検証)に従って、新しいパッケージを検証します。

4. ホスト上の設定ファイルを保持したまま、パッケージを導入します。

   ```sh
   sudo DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold \
     -i arca-firewall_<version>-1.debian<major>_amd64.deb
   ```

   `dpkg` が管理する設定ファイルは `/etc/arca-firewall/vpp-ifaces.conf` だけです。上記のオプションを付けると、ホスト上の内容が保持されます。`sudo apt install ./arca-firewall_<version>-1.debian<major>_amd64.deb` でも導入できます。この場合、`vpp-ifaces.conf` の扱いを尋ねられることがあります。導入済みのファイルを残すほうを選んでください。`/etc/arca-firewall/config.json` はパッケージに含まれません。導入スクリプトは、このファイルが存在しないときだけ作成し、既存のファイルを置き換えることはありません。導入スクリプトは、`/etc/arca-firewall` のモードを 0750 に、`config.json` のモードを 0600 に設定し、`arca-firewalld` が動作中であれば再起動します。

5. VPP を再起動します。インターフェース設定のサービスとデーモンも、あわせて再起動されます。

   ```sh
   sudo systemctl restart vpp
   ```

6. 結果を確認します。

   ```sh
   arcafwctl --version
   systemctl is-active vpp arca-firewall-vpp-ifaces arca-firewalld
   sudo vppctl show plugins | grep arca_fw
   sudo arcafwctl show system status
   sudo arcafwctl show security dataplane consistency
   sudo arcafwctl save - | diff /root/config.set -
   ```

   最後のコマンドは、更新前に保存した set コマンドと現在の設定を比較します。同じであれば何も表示されません。0.50.0 から更新した場合は、IKE の事前共有鍵と WireGuard の鍵を含む行が表示されます。新しいリリースでは、これらの鍵がマスクされるためです。1.0.0 から 1.1.0 へ更新した場合は、ホスト名の行が表示されます。1.1.0 は `set system host-name` と出力するためです。名前付きの NAT ルールと NAT ルールセットの両方を設定している場合は、NAT の行も表示されます。1.1.0 は評価順に出力するためです。続けて実際に通信を流し、`show security flow session` を確認します。

VPP を再起動するまでは、古いプラグインと新しいデーモンの組み合わせで動作します。この組み合わせはサポートしていません。

### 1.2.0 からの更新

1.2.0 の保存済みの設定とバックアップは、そのまま 1.3.0 に読み込めます。既定値も変わりません。リリース 1.3.0 は、アプリケーション識別を Experimental として追加します。ポリシーに `dynamic-application` を設定しない場合に確認する項目は、最初の 1 つです。

- **`junos-defaults`** は `match application junos-defaults` のための予約済みの名前です。この名前のアプリケーションやアプリケーションセットを持つ設定は拒否します。該当するアプリケーションは、更新の前に名前を変えてください。
- **ポリシーのヒット数**: プラグインで複数のルールになるポリシー（たとえば、複数のメンバーを持つアプリケーションセットを使うポリシー）のヒット数は、各ルールのヒット数の合計です。1.2.0 は、最後のルールの数を表示していました。
- **`dynamic-application`** には 1.3.0 のプラグインが必要です。これを使うポリシーを commit する前に、手順 5 のとおり VPP を再起動してください。1.2.0 のプラグインは、コード上、このポリシーのルールを拒否するので、再起動するまで commit は失敗します。
- **切り戻し**: 1.2.0 は `dynamic_applications` のフィールドを解釈しません。`match application` のないポリシーは、エラーなく読み込み、フィールドを無視します。このため、特定のアプリケーションだけに許可していたポリシーは、ゾーン間のすべてのプロトコルとポートを許可します。`match application junos-defaults` を含む設定は、1.2.0 が拒否します。切り戻す前に、`dynamic-application` を使うポリシーを削除するか、[前のリリースへの切り戻し](#前のリリースへの切り戻し)のとおり、更新前に取ったバックアップを復元してください。`dynamic-application` のステートメントだけを削除しても、すべてのプロトコルとポートに一致するポリシーが残ります。

リリース 1.3.0 の判定試験は、小さなラボ用の設定で、公開済みの 1.2.0 のパッケージから更新し、そのパッケージへ切り戻して、Debian 12 と 13 で合格しました。この設定に `dynamic-application` は含まれません。上記の各項目は、ラボでは更新をまたいで実行していません（`NOT_RUN`）。1.3.0 の設定に対する 1.2.0 の動作は、1.2.0 の設定処理のコードで確認しました（L1）。導入済みのパッケージでは確認していません。

### 1.1.0 からの更新

1.1.0 の保存済みの設定とバックアップは、そのまま 1.2.0 に読み込めます。既定値も変わりません。リリース 1.2.0 は、論理システムを Experimental として追加します。論理システムを設定しない場合に確認する項目は、最初の 2 つです。

- **`set system se`** はエラーになります。`services` と `security-profile` のどちらとも解釈できるためです。1.1.0 は `services` に補完していました。この省略形を使うスクリプトと set 形式のファイルは、`set system services` に直してください。
- **ゾーンのカウンタとレート制限**: プラグインは、commit をまたいで、設定に残るゾーンの破棄カウンタと、値が変わらないレート制限とスクリーンしきい値のトークンを保ちます。1.1.0 は、commit のたびにカウンタを 0 に戻し、レート制限を満たし直していました。commit でカウンタが 0 に戻ることを前提にした監視は見直してください。
- **論理システムと `flow-session` の制限**には 1.2.0 のプラグインが必要です。これらを commit する前に、手順 5 のとおり VPP を再起動してください。再起動するまで、その commit は `unknown/invalid directive LSYS` で失敗し、稼働中の設定がそのまま動作し続けます。
- **切り戻し**: 1.1.0 は `logical_systems`、`security_profiles`、`login` のフィールドを解釈しません。エラーなく読み込み、すべてのオブジェクトをルートシステムのものとして扱うので、分離、上限、ユーザーの結び付けは失われます。切り戻す前に、論理システム、ログインクラス、セキュリティプロファイルを削除するか、[前のリリースへの切り戻し](#前のリリースへの切り戻し)のとおり、更新前に取ったバックアップを復元してください。

リリース判定試験は、小さなラボ用の設定で、公開済みの 1.1.0 のパッケージから更新し、そのパッケージへ切り戻します。この設定に論理システムは含まれません。上記の各項目は、ラボでは更新をまたいで実行していません（`NOT_RUN`）。

### 1.0.0 からの更新

1.0.0 の保存済みの設定とバックアップは、そのまま 1.1.0 に読み込めます。既定値も変わりません。リリース 1.1.0 では、Junos SRX と異なっていた CLI の動作を変更しました。パッケージを導入する前に、次の各項目を確認してください。

- **`show configuration` を読み取るスクリプト**: `| display` を付けない表示は、`set` 文と同じ階層の波括弧形式になりました。`| display set` か `| display json` を読み取るようにしてください。
- **set 形式のファイル**: `| display set` と `save` は `set system host-name` を出力します。1.1.0 はどちらの形式も読み込みますが、1.0.0 が読み込めるのは `set system hostname` だけです。切り戻しに備えて、更新前に保存した set 形式のファイルを残しておいてください。
- **手で書いた set 形式のファイル**: `match application`、`application-set`、`protocol`、`destination-port` の後ろと、NAT ルールのアドレスに、角括弧のリストを指定するとエラーになります。1.0.0 は、先頭の値だけを使い、残りを捨てていました。
- **`configure exclusive`** は、セッションが設定モードを抜けるときに未コミットの変更を破棄します。**`configure private`** は、セッション専用の候補設定を編集します。1.0.0 では、どちらも `configure` と同じ動作でした。`configure` にそれ以外の語を付けるとエラーになり、`arcafwctl -c` は `configure` が拒否されるとそこで止まります。これらのコマンドを使うスクリプトを確認してください。
- **`commit confirmed`**: 確認待ちの間も候補設定を編集できます。この間、`show | compare` は候補設定を稼働中の設定と比較します。`rollback <n>` と `show system commit` では、反映済みの設定がリビジョン 0 になります。
- **gRPC**: `Execute` 要求は `configure private` を拒否します。
- **`source-nat interface`** には 1.1.0 のプラグインが必要です。このルールを commit する前に、手順 5 のとおり VPP を再起動してください。1.0.0 はこのルールを解釈しないので、切り戻すときは、[前のリリースへの切り戻し](#前のリリースへの切り戻し)のとおり、更新前に取ったバックアップを復元してください。

リリース判定試験は、小さなラボ用の設定で、公開済みの 1.0.0 のパッケージから更新し、そのパッケージへ切り戻します。上記の各項目は、ラボでは更新をまたいで実行していません（`NOT_RUN`）。

### 0.50.0 以前からの更新

リリース 1.0.0 では、既定値が変わり、0.50.0 が受け付けていた設定の一部を拒否します。パッケージを導入する前に、次の各項目を確認してください。以下のどの場合も、保存済みの設定は読み込めます。各項目には、対処するまでサービスが起動しない、ログインに失敗する、次の `commit` が拒否される、といった影響を示しています。リリース判定試験は、小さなラボ用の設定で、公開済みの 0.50.0 のパッケージから更新します。以下の各項目はラボで実行していません（`NOT_RUN`）。

管理インターフェース:

- **gRPC と gNMI** は、アドレスを設定しないかぎり無効です。0.50.0 は、既定で `127.0.0.1:9444`（gRPC）と `127.0.0.1:9339`（gNMI）で待ち受けていました。使い続ける場合は、`/etc/arca-firewall/web.env` に `ARCA_GRPC_ADDR` と `ARCA_GNMI_ADDR` を設定します。ループバック以外のアドレスには、`ARCA_GRPC_TLS_CERT` と `ARCA_GRPC_TLS_KEY`（gNMI は `ARCA_GNMI_TLS_CERT` と `ARCA_GNMI_TLS_KEY`）も必要です。設定しないと、デーモンは起動しません。
- gRPC と gNMI のすべての要求に、`authorization: Bearer <api token>`、または RADIUS か TACACS+ のユーザーの `authorization: Basic` 資格情報が必要です。要求の `user` フィールドと `x-arca-user` メタデータは無視されます。設定の変更には、それを許可するロールが必要です。クライアントごとに API トークンを作成し（`set system auth api-token <name> token <secret> role <role>`）、クライアントに設定してください。[履歴と RBAC](history-rbac.ja.md) と [gNMI](gnmi.ja.md) を参照してください。
- **Web UI と REST のユーザーファイル**: 各行は bcrypt ハッシュです。`htpasswd -nBC 12 <user>` で作成します。古い形式の行でもログインできますが、デーモンは起動時に行ごとに警告を記録します。置き換えてください。bcrypt のコストが 16 を超える行があると、デーモンはファイルを拒否します。
- `read` スコープだけの REST トークンは、`GET` 以外のすべての要求に対して `403` を受け取ります。設定を変更する自動化には、必要なスコープを持つトークンを使ってください。
- **NETCONF**: `netconf_authorized_keys` の鍵のうち `principals` がないものは、ユーザー `netconf` としてだけログインできます。共有パスワードも同じです。ほかの名前でログインする鍵には、先頭に `principals="<user>[,<user>...]"` を付けてください。`from=`、`command=`、`environment=`、`expiry-time=`、`cert-authority` を含む行は無視されます。オプションを取り除かないと、その鍵ではログインできません。[NETCONF](netconf.ja.md) を参照してください。
- **CLI ソケット**: root 以外のローカルアカウントは、`--user` の指定にかかわらず、自身のアカウント名で記録され、認可されます。ほかの実行者名を指定するスクリプトは、root で実行してください。
- `fail-apply` と `fail-restore` のファイルは読み込まれなくなりました。`--hooks-dir` は受け付けますが、無視されます。独自のユニットファイルからは、このフラグを削除してください。

高可用性:

- `ARCA_HA_TOKEN` は両方のノードで、`ARCA_WITNESS_TOKEN` はすべてのウィットネスで必須です。同じ値を設定します。値が空、または例示の値のままの場合、`ARCA_HA_ENABLED=1` のデーモンとウィットネスは起動せず、ノードはフェンスされたままになります。
- ループバック以外のアドレスで待ち受ける場合と、ループバック以外を指す URL には、TLS が必要です。ノードには `ARCA_HA_TLS_CERT`、`ARCA_HA_TLS_KEY`、`ARCA_HA_TLS_CA` を設定し、ピアとウィットネスの URL を `https://` にします。ウィットネスには `ARCA_WITNESS_TLS_CERT` と `ARCA_WITNESS_TLS_KEY` を設定します。`ARCA_HA_INSECURE_PLAINTEXT=1` と `ARCA_WITNESS_INSECURE_PLAINTEXT=1` を設定すると HTTP のまま使えますが、安全ではありません。
- パッケージのウィットネスのユニットは、`/etc/arca-firewall/witness.env` の `ARCA_WITNESS_LISTEN` で別のアドレスを指定しないかぎり、`127.0.0.1:9500` で待ち受けます。0.50.0 は、すべてのアドレスで待ち受けていました。
- パッケージを導入する前に、両方のノードの `ha.env` と、すべてのウィットネスの `witness.env` を編集します。動作中のデーモンとウィットネスがファイルを読むのは、起動時だけです。
- 0.50.0 は、ノード間とウィットネスへの通信に HTTP だけを使います。そのため、1 ノードずつ TLS に移行することはできません。TLS を設定したうえで、両方のノードとウィットネスを 1 回の作業時間帯で更新するか、2 つの `INSECURE_PLAINTEXT` を設定して 1 ノードずつ更新し、その後で [TLS](ha.ja.md#tls) の説明に従って TLS に移行します。
- [高可用性](ha.ja.md)のローリング更新手順のとおり、スタンバイのノードから更新します。トークンを設定していない 0.50.0 のノードはトークンを送らないので、更新済みのスタンバイは、もう一方のノードを更新するまで同期を拒否します。
- 0.50.0 に切り戻した後は、両方のノードで `/var/lib/arca-firewall/ha-sync.json` を削除します。新しいリリースで動作しているノードでは、先にデーモンを停止してください。0.50.0 は設定シーケンスを送らないので、シーケンスを記録しているノードは、その同期を拒否します。

認証サーバーと SNMP:

- **RADIUS と TACACS+**: すべてのサーバーに `secret` が必要です。`secret` のないサーバーを含む保存済みの設定は読み込めますが、そのサーバーを使うログインは失敗し、`secret` を設定するかサーバーを削除するまで、以降の `commit` はすべて拒否されます。更新前に `show configuration | display set | match "radius|tacacs"` で確認してください。
- RADIUS サーバーは、応答に Message-Authenticator を付ける必要があります。付いていない応答は拒否され、これを緩める設定はありません。
- TACACS+ サーバーは、共有鍵で応答を難読化する必要があります。難読化なしと示された応答は拒否されます。
- **OIDC**: プロバイダーには `client-id` が必要です。`issuer` と `jwks-url` は `https` でなければなりません（ループバックのホストを除きます）。`exp` のないトークンは拒否されます。更新前に、プロバイダーの設定を補ってください。
- **SNMPv3** の `auth-protocol SHA-256` は、RFC 7860 の 24 オクテットのタグを使います。マネージャー側では、192 ビットのタグを使う SHA-256 を選択してください（net-snmp では `-a SHA-256`。net-snmp 5.8 以降）。16 オクテットのタグを送るマネージャーは、認証に失敗するようになります。

ファイルとパッケージ:

- デーモンは、`config.json` と `state.json` のモードを 0600 に、それらのディレクトリのモードを 0750 に保ちます。これより広いモードは、起動時にログを残して狭めます。root 以外のアカウントでこれらのファイルを読んでいる場合は、読めなくなります。代わりに `arcafwctl` を使ってください。
- `arca-firewall-vpp-ifaces` は、`vpp-ifaces.conf` に不正な行がある場合と、VPP がコマンドを拒否した場合に失敗します。bond のモードは `active` と `passive` 以外を拒否します。不正な行が 1 つでもあると、何も反映されません。失敗してもデーモンは起動するので、更新後に `systemctl is-active arca-firewall-vpp-ifaces` で確認してください。
- パッケージは、`/usr/lib/sysctl.d/80-arca-firewall.conf` で `net.core.wmem_default` を 16777216 に設定します。これは、TCP を除くホスト上のすべてのソケットの送信バッファの既定値です。また、新しく作るホストインターフェースには `qdisc-bypass-disable` を付けるため、転送する通信に NIC のキューイング規則（qdisc）が適用されます。どちらも VPP がインターフェースを作成した時点で有効になるので、更新時の VPP の再起動で反映されます。[性能](performance.ja.md#チューニング)を参照してください。
- Ansible モジュール `arca_firewall_info` は、タスクに `no_log: true` も設定しないかぎり、`include_secrets: true` を拒否します。

データプレーン:

- **送信元 NAT**: ポート範囲を指定していない場合、送信元ポートを 1024-65535 の範囲に変換します。0.50.0 は送信元ポートを保持していました。通信相手が特定の範囲を前提とする場合は、`port-range` を設定してください。
- **インライン IPS**: 新しく作る設定では、検査に失敗した通信を破棄します。0.50.0 が保存した設定では `failure-policy pass` が維持されます。検査の失敗時に破棄するには、`failure-policy drop` を設定してください。
- **スクリーン**: `commit` は、プラグインが適用しないスクリーンのオプションをすべて拒否します。`show security screen` は、保存済みのそのようなオプションに `(not enforced)` と表示します。次の変更までに削除してください。使い続けられるオプションは [CLI](cli.ja.md) に挙げています。
- **IPsec**: `commit` は、`perfect-forward-secrecy`、ポリシーの 2 つ目のプロポーザル、28800 以外の IKE の `lifetime-seconds` を拒否します。削除してください。IPsec プロポーザルの `lifetime-seconds` は実際に適用されるようになりました。期限が来ると、イニシエーター側が ESP SA を鍵更新します。
- **セッション数の上限**: `commit` は、プラグインのセッションテーブルの大きさである 100000 を超える `security flow session-limit` を拒否します。100000 以下に設定してください。
- **WireGuard**: インターフェースの `address` は、ホスト部を保持するようになりました。0.50.0 は `10.8.0.1/24` を `10.8.0.0/24` として保存し、ネットワークアドレスをインターフェースに割り当てていました。保存済みの設定は値が変わりません。意図したアドレスにするには、`address` を設定し直してください。
- **bond**: `lacp on` は、LACP を使わない静的な bond を作成します。`passive` は LACP に応答するだけです。0.50.0 は、どのモードでも LACP を能動的にネゴシエートしていました。対向装置の設定を合わせるか、`active` を設定してください。
- **FRR と Suricata のコマンド**: `routing frr reload-command` と Suricata の `verdict-command` は、root が所有し、グループとその他のユーザーが書き込めない通常ファイルでなければなりません。シンボリックリンクは使えません。条件を満たさないと、`commit` は拒否されます。
- **出力ファイル**: `routing frr config-file` は `/etc/frr` の直下のファイル、フロートレースのファイルは `/var/log/arca-firewall` の直下のファイルでなければなりません。ほかの場所を指す保存済みの設定は読み込めますが、起動時に警告が記録され、修正するまで次の `commit` は拒否されます。
- **VPP が拒否した経路**を報告するようになりました。`show security routing` に `Routing error: ...` と表示され、`arca_firewall_routing_healthy` は 0 になります。0.50.0 は、導入済みとして記録していました。そのため、更新後にこのメトリクスを監視するアラートが発報することがあります。
- **ルーティングインスタンスと WAN 回線**は、それぞれ VPP のルーティングテーブルを持つようになりました。0.50.0 はテーブルを作成せず、ルーティングインスタンスに属するインターフェースの通信をメインテーブルで転送していました。更新後、デーモンは起動時にこれらのインターフェースをインスタンスのテーブルへ移し、インスタンスは自分のインターフェースの間でだけ転送します。更新前に、インスタンスとほかのテーブルをまたぐ通信を洗い出してください。更新後、方向ごとに `next-table` の経路を追加し、インスタンスの静的経路は `routing-instances <name> routing-options` の下に設定します。[テーブル間の経路](routing.ja.md#テーブル間の経路)を参照してください。ルーティングインスタンスのない設定には影響しません。
- **インターフェースのアドレス**: `commit` は、同じルーティングテーブルの中で 2 つのインターフェースのアドレスが重なる設定を拒否します。一方をルーティングインスタンスに入れるか、アドレスを変更してください。
- **`show route`** の `METRIC` の前に `TABLE` 列があります。列の位置で読み取っているスクリプトは直してください。
- **鍵**: `show configuration | display set`、監査ログ、Web UI、REST、サポートバンドルでは、IKE の事前共有鍵と WireGuard の鍵がマスクされます。復元できる複製が必要な場合は、`arcafwctl backup` を使ってください。

## 前のリリースへの切り戻し

切り戻すには、前のリリースのパッケージを導入し、更新前に取ったバックアップを復元します。前のリリースは、新しいリリースで追加された設定フィールドを解釈できません。起動時に無視し、次の commit で消してしまいます。バックアップを復元すれば、設定は前のリリース自身が書き出したとおりの内容になります。

1. 前のリリースのパッケージを導入します。`dpkg` は、古いバージョンへの入れ替えも受け付けます。

   ```sh
   sudo DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold \
     -i arca-firewall_<previous-version>-1.debian<major>_amd64.deb
   ```

2. 前のプラグインを読み込ませるために、VPP を再起動します。

   ```sh
   sudo systemctl restart vpp
   ```

3. バックアップを復元し、更新後と同じように確認します。

   ```sh
   sudo arcafwctl restore /root/backup-before-upgrade.json
   arcafwctl --version
   sudo arcafwctl show system status
   sudo arcafwctl show security dataplane consistency
   ```

新しいリリースが書いた状態ファイルでは前のデーモンが起動しない場合は、サービスを止め、ファイルの複製を書き戻してから起動し直します。

```sh
sudo systemctl stop arca-firewalld
sudo tar -C / -xzf /root/files-before-upgrade.tar.gz
sudo systemctl restart vpp
sudo systemctl start arca-firewalld
```

## 再起動と復旧

| 事象 | 動作 |
| --- | --- |
| `systemctl restart arca-firewalld` | デーモンは状態を読み込み、通過通信をすべて破棄する空のプラグイン設定を入れてから、確定済みの設定を反映します |
| `systemctl restart vpp` | セッションはすべて失われます。`arca-firewall-vpp-ifaces` が `vpp-ifaces.conf` からホストインターフェースを作り直し、デーモンも再起動して、新しい VPP プロセスに設定を反映します |
| ホストの再起動 | 3 つのユニットを有効にしていれば、VPP の再起動と同じです |
| デーモンの停止 | VPP は、最後の設定と既存のセッションのまま転送を続けます。CLI と管理 API は使えなくなり、HA のノードはリースを更新しなくなります |
| 確認待ちの commit がある状態での再起動 | デーモンは確認待ちの設定を反映して残り時間の計測を続けます。停止中に期限が過ぎていた場合は、最後に確定した設定に戻します。どちらの場合も、`commit confirmed` の後の編集は反映されません |

起動時に確定済みの設定を反映できなかった場合、デーモンはエラーで終了し、プラグインは通過通信を破棄し続けます。systemd は 2 秒おきにデーモンを起動し直します。原因は `journalctl -u arca-firewalld` で確認できます。

## リリース判定試験での測定値

リリース判定試験では、リリースのたびに、Debian 12 と Debian 13 の仮想マシンで次の一連の手順を実行します。手順には、ソースリポジトリの `scripts/operational-baseline.sh` を使います。下表はリリース 1.3.0 の判定試験の値です。公開したコミット `6441ef7` で、公開したパッケージを使って実行しました。いずれも仮想マシンで 1 回ずつ測定した値で、保証値ではありません。更新元は 1.2.0 で、公開済みのパッケージから導入しました。同じ値は、リリースに添付した `lab-evidence.json` にあります。リリース 1.2.0 の判定試験の更新元は 1.1.0、リリース 1.1.0 の判定試験の更新元は 1.0.0、リリース 1.0.0 の判定試験の更新元は 0.50.0 で、その値はそれぞれのリリースに添付した `lab-evidence.json` にあります。

| 手順 | Debian 12 | Debian 13 |
| --- | --- | --- |
| 1.2.0 からの更新。設定ファイルに変化がなく、サービスが動作中であること | 合格 | 合格 |
| 1.2.0 で取ったバックアップの復元。設定が一致すること | 合格 | 合格 |
| CLI クライアント 4 つを並列に動かし、`show system status` と `show security flow session` を繰り返し実行 | 2,465 組、失敗 0 | 2,320 組、失敗 0 |
| `systemctl restart arca-firewalld` から `show system status` が応答するまで | 1,055 ms | 1,033 ms |
| `systemctl restart vpp` からサービスとプラグインが応答するまで | 1,279 ms | 1,328 ms |
| 1.2.0 への切り戻し。設定ファイルに変化がなく、サービスが動作中であること | 合格 | 合格 |

デーモンの再起動に 2,500 ms、VPP の再起動に 3,000 ms を超える時間がかかると、判定試験は不合格になります。上限は `scripts/release-gate.json` で定めています。上表の実行は、この上限に照らして判定し、上限を満たしました。

これ以外の更新経路、HA 構成での更新、実機での `commit confirmed` の期限切れは、判定試験に含まれません。スループットの測定値は[性能](performance.ja.md)にあります。
