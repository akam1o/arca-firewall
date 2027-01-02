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
| `show system status` | `Configuration: committed`、または確認待ちの commit の残り時間。`Forwarding stopped (fail-closed): false` であること |
| `show system alarms` | リソースのアラームが出ていないか |
| `show security dataplane consistency` | `(in-sync)` であること。プラグインが確定済みの設定で動作していることを示します |
| `show system configuration-drift` | 確定済みの設定と、VPP、FRR、nftables に実際に反映されている内容との差分 |
| `show system commit` | いつ、誰が、何を commit したか。リビジョン 0 が動作中の設定です |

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
   sudo tar -C / -czf /root/files-before-upgrade.tar.gz \
     etc/arca-firewall var/lib/arca-firewall etc/vpp/startup.conf
   ```

   導入済みのバージョンのパッケージも残しておきます。切り戻しに必要です。

3. [導入ガイド](install.ja.md#リリースの検証)に従って、新しいパッケージを検証します。

4. ホスト上の設定ファイルを保持したまま、パッケージを導入します。

   ```sh
   sudo DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold \
     -i arca-firewall_<version>-1.debian<major>_amd64.deb
   ```

   `sudo apt install ./arca-firewall_<version>-1.debian<major>_amd64.deb` でも導入できます。この場合、設定ファイルがパッケージのものと異なると、どちらを使うかを尋ねられます。導入済みのファイルを残すほうを選んでください。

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

   最後のコマンドは、更新前に保存した set コマンドと現在の設定を比較します。同じであれば何も表示されません。続けて実際に通信を流し、`show security flow session` を確認します。

VPP を再起動するまでは、古いプラグインと新しいデーモンの組み合わせで動作します。この組み合わせはサポートしていません。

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
| 確認待ちの commit がある状態での再起動 | デーモンは確認待ちの設定を反映して残り時間の計測を続けます。停止中に期限が過ぎていた場合は、元の設定に戻します |

起動時に確定済みの設定を反映できなかった場合、デーモンはエラーで終了し、プラグインは通過通信を破棄し続けます。systemd は 2 秒おきにデーモンを起動し直します。原因は `journalctl -u arca-firewalld` で確認できます。

## リリース判定試験での測定値

リリース判定試験では、リリースのたびに、Debian 12 と Debian 13 の仮想マシンで次の一連の手順を実行します。手順には、ソースリポジトリの `scripts/operational-baseline.sh` を使います。下表は 0.50.0 の判定試験の値です。いずれも仮想マシンで 1 回ずつ測定した値で、保証値ではありません。

| 手順 | Debian 12 | Debian 13 |
| --- | --- | --- |
| 0.48.0 からの更新。設定ファイルに変化がなく、サービスが動作中であること | 合格 | 合格 |
| 0.48.0 で取ったバックアップの復元。設定が一致すること | 合格 | 合格 |
| CLI クライアント 4 つを並列に動かし、`show system status` と `show security flow session` を繰り返し実行 | 3,094 組、失敗 0 | 2,944 組、失敗 0 |
| `systemctl restart arca-firewalld` から `show system status` が応答するまで | 1,054 ms | 1,030 ms |
| `systemctl restart vpp` からサービスとプラグインが応答するまで | 1,306 ms | 1,294 ms |
| 0.48.0 への切り戻し。設定ファイルに変化がなく、サービスが動作中であること | 合格 | 合格 |

これ以外の更新経路、HA 構成での更新、実機での `commit confirmed` の期限切れは、判定試験に含まれません。スループットの測定値は[性能](performance.ja.md)にあります。
