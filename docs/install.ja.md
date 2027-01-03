# 導入

[English](install.md) | 日本語

このガイドでは、Debian ホスト 1 台に arca-firewall を導入し、リリースファイルを検証し、サービスを起動して最初の通信を通すまでを説明します。アクティブ／スタンバイ構成にする場合は、両方のノードでこのガイドの手順を終えてから[高可用性](ha.ja.md)に進んでください。

## 必要な環境

| 項目 | 要件 |
| --- | --- |
| OS | Debian 12（bookworm）または Debian 13（trixie）、amd64 |
| データプレーン | FD.io VPP 26.10（`26.10-release` のパッケージ） |
| インターフェース | Linux に残す管理用 NIC を 1 つと、VPP に渡す NIC を通信用ネットワークごとに 1 つ |
| 権限 | root 権限。初回起動時はコンソールから操作できること |

パッケージは `vpp`（26.10）、`vpp-plugin-core`、`vpp-crypto-engines`、`nftables`、`conntrack`、`iproute2` に依存します。`suricata`、`frr`、`tcpdump`、`iputils-ping` は任意で、これらを使う機能を利用するときだけ必要です。

検証は、AF_PACKET ホストインターフェースを使う仮想マシン上で行っています。何をどこまで検証しているかは[機能対応表](feature-matrix.ja.md)を参照してください。

## VPP の導入

FD.io が VPP 26.10 のパッケージを公開しているのは Debian 12（bookworm）向けだけです。Debian 13 でも同じ bookworm 向けパッケージを使います。

### Debian 12

FD.io のリリースリポジトリを署名鍵とともに登録し、バージョンを指定して導入します。

```sh
sudo apt-get install -y curl gnupg apt-transport-https
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://packagecloud.io/fdio/release/gpgkey \
  | sudo gpg --dearmor -o /etc/apt/keyrings/fdio_release-archive-keyring.gpg
echo "deb [signed-by=/etc/apt/keyrings/fdio_release-archive-keyring.gpg] https://packagecloud.io/fdio/release/debian bookworm main" \
  | sudo tee /etc/apt/sources.list.d/fdio_release.list
sudo apt-get update
sudo apt-get install -y \
  vpp=26.10-release libvppinfra=26.10-release \
  vpp-plugin-core=26.10-release vpp-crypto-engines=26.10-release
sudo apt-mark hold vpp libvppinfra vpp-plugin-core vpp-crypto-engines
```

`apt-mark hold` を設定しておくと、後で `apt upgrade` を実行しても、プラグインのビルド対象ではない VPP に更新されません。arca-firewall のパッケージは、26.10 以外の VPP とは同時に導入できません。

### Debian 13

Debian 13 では、`apt-get update` が FD.io のリポジトリを拒否します。リポジトリの署名に SHA-1 が使われており、Debian 13 の署名検証プログラム（`sqv`）がこれを受け付けないためです。導入方法は 2 つあります。実際の通信を扱うホストでは 1 つ目の方法を使ってください。

**検証済みのパッケージを持ち込む方法（推奨）。** apt がリポジトリを認証できる Debian 12 のホストでパッケージをダウンロードし、チェックサムと一緒に Debian 13 のホストへ運びます。

Debian 12 のホストで、上の手順でリポジトリを登録してから次を実行します。

```sh
mkdir vpp-26.10 && cd vpp-26.10
apt-get download \
  vpp=26.10-release libvppinfra=26.10-release \
  vpp-plugin-core=26.10-release vpp-crypto-engines=26.10-release
sha256sum *.deb > SHA256SUMS
```

このディレクトリを信頼できる経路で Debian 13 のホストにコピーし、次を実行します。

```sh
cd vpp-26.10
sha256sum -c SHA256SUMS
sudo apt install ./*.deb
sudo apt-mark hold vpp libvppinfra vpp-plugin-core vpp-crypto-engines
```

`apt-get download` は、署名されたリポジトリの索引と各パッケージを照合します。そのため、ここで記録するチェックサムは認証済みのパッケージのものになります。

**リポジトリを認証せずに使う方法。** リポジトリを「信頼済み」と指定すると、`apt-get update` は成功します。

```sh
echo "deb [trusted=yes] https://packagecloud.io/fdio/release/debian bookworm main" \
  | sudo tee /etc/apt/sources.list.d/fdio_release.list
```

`[trusted=yes]` を付けると、このリポジトリに対する署名検証が無効になります。apt は、配信されたパッケージが FD.io のものかどうかを確かめられないまま、root 権限で導入します。リポジトリやそこまでの通信経路を書き換えられる第三者は、ファイアウォール上で任意のコードを実行できることになります。この方法は使い捨ての試験機だけで使ってください。それでも使う場合は、先に `apt-get download` でパッケージを取得し、上の手順で Debian 12 のホストから得た SHA-256 と照合してから `sudo apt install ./*.deb` で導入し、終わったらリポジトリの定義ファイルを削除してください。

## リリースのダウンロード

<https://github.com/akam1o/arca-firewall/releases> の各リリースには、次のファイルがあります。

| ファイル | 内容 |
| --- | --- |
| `arca-firewall_<version>-1.debian12_amd64.deb` | Debian 12 向けパッケージ |
| `arca-firewall_<version>-1.debian13_amd64.deb` | Debian 13 向けパッケージ |
| `SHA256SUMS` | パッケージ、レポート、ラボ試験のファイル、SBOM の SHA-256 |
| `sbom.cdx.json`、`sbom-terraform-provider.cdx.json` | CycloneDX 形式のソフトウェア部品表（SBOM） |
| `validation-report.md`、`.json`、`.xml` | このビルドに対するリリース判定試験の結果 |
| `lab-evidence.json` | リリース判定試験の実通信試験で得た測定値 |
| `lab-logs.tar.gz` | それらの試験の生ログ |
| `license-review.md` | 依存する第三者ソフトウェアのライセンス |
| `release-manifest.json` | リリースファイルの一覧 |
| `<file>.sigstore.json` | 上の各ファイルに 1 つずつ付く Sigstore の署名バンドル |

使用する Debian 向けのパッケージと `SHA256SUMS`、それぞれの `.sigstore.json` を、空のディレクトリにダウンロードします。

## リリースの検証

リリース用のワークフローは、すべてのファイルに [Sigstore](https://www.sigstore.dev/) のキーレス署名を付けます。検証には `cosign` が必要です。[Sigstore のドキュメント](https://docs.sigstore.dev/cosign/system_config/installation/)に従って導入してください。

1. `SHA256SUMS` の署名を検証します。`<version>` は、ダウンロードしたリリースのバージョン（例: `0.50.0`）に置き換えます。

   ```sh
   cosign verify-blob SHA256SUMS \
     --bundle SHA256SUMS.sigstore.json \
     --certificate-identity "https://github.com/akam1o/arca-firewall/.github/workflows/release.yml@refs/tags/v<version>" \
     --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
   ```

   `Verified OK` と表示されれば、このリポジトリのリリース用ワークフローが、そのタグに対して署名したファイルです。それ以外の結果になったファイルは使わないでください。

2. 検証済みの一覧と、ダウンロードしたファイルを照合します。

   ```sh
   sha256sum -c --ignore-missing SHA256SUMS
   ```

   ダウンロードしたファイルがすべて `OK` になることを確かめます。`--ignore-missing` を付けると、ダウンロードしていないリリースファイルは照合の対象から外れます。

3. 必要であれば、同じ ID と発行者を指定して、パッケージの署名も直接検証します。

   ```sh
   cosign verify-blob arca-firewall_<version>-1.debian12_amd64.deb \
     --bundle arca-firewall_<version>-1.debian12_amd64.deb.sigstore.json \
     --certificate-identity "https://github.com/akam1o/arca-firewall/.github/workflows/release.yml@refs/tags/v<version>" \
     --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
   ```

`release-manifest.json` は `SHA256SUMS` に含まれません。使う場合は、そのファイル自身の署名バンドルで検証してください。

`sbom.cdx.json` には、デーモン、CLI、Witness に組み込まれている Go モジュールが、`sbom-terraform-provider.cdx.json` には Terraform プロバイダーのものが列挙されています。どちらも CycloneDX の JSON で、この形式に対応した脆弱性スキャナーに読み込めます。利用する前に、パッケージと同じ方法で検証してください。

## パッケージの導入

```sh
sudo apt install ./arca-firewall_<version>-1.debian12_amd64.deb
```

Debian 13 では `debian13` のファイルを使います。パッケージは次のファイルを導入します。

| パス | 内容 |
| --- | --- |
| `/usr/bin/arca-firewalld`、`/usr/bin/arcafwctl`、`/usr/bin/arcafw-witness` | デーモン、CLI、HA 用の Witness |
| `/usr/lib/x86_64-linux-gnu/vpp_plugins/arca_fw_plugin.so` | VPP プラグイン |
| `/etc/arca-firewall/vpp-ifaces.conf` | 通信用インターフェースの対応付け（更新しても保持されます） |
| `/usr/lib/sysctl.d/80-arca-firewall.conf` | `net.core.wmem_default = 16777216`。VPP のホストインターフェースの送信バッファです。[性能](performance.ja.md#チューニング)を参照してください |
| `/usr/share/arca-firewall/config.json` | 最初の設定のひな形 |
| `/usr/share/doc/arca-firewall/` | 環境ファイルと設定のサンプル、ライセンス（`copyright`）、第三者ソフトウェアのライセンス表示、変更履歴 |
| `arca-firewalld.service`、`arca-firewall-vpp-ifaces.service`、`arcafw-witness.service` | systemd ユニット |

`/etc/arca-firewall/config.json` がなければ、インストール時にひな形から作成され、デフォルトルートを持つ Linux のインターフェースが `mgmt` ゾーンに割り当てられます。割り当てたインターフェースは出力に表示され、デフォルトルートがないホストでは警告が表示されます。すでにある `config.json` は、更新でも再インストールでも置き換えられません。インストール時に、`/etc/arca-firewall` はモード 0750、`config.json` はモード 0600 に設定されます。

導入しただけでは、どのサービスも有効化も起動もされません。

## 通信用インターフェースの対応付け

`/etc/arca-firewall/vpp-ifaces.conf` には、VPP に渡す Linux の NIC を書きます。`arca-firewall-vpp-ifaces.service` は VPP が起動するたびにこのファイルを読み、1 行につき 1 つの VPP ホストインターフェースを作成します。

```
# <linux-interface> <vpp-interface> [options] <address/prefix> [<address/prefix> ...]
ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
ens20 host-ens20 198.51.100.1/24 2001:db8:2::1/64
```

- 2 番目の項目は、VPP でのインターフェース名です。この文書では、Linux のインターフェース名の前に `host-` を付けた名前を使います。
- アドレスには、そのネットワークでファイアウォールが使うアドレスを書きます。アドレスは VPP に設定されます。同じ NIC に Linux 側でアドレスを設定しないでください。
- 管理用 NIC は書きません。管理用 NIC は Linux に残します。

オプションは、インターフェース名とアドレスの間に書きます。

| オプション | 意味 |
| --- | --- |
| `mac <mac>` | VPP インターフェースの MAC アドレス |
| `virtual-mac <mac>` | HA 構成の 2 ノードで共有する MAC アドレス |
| `rx-queues <n>` | 受信キューの数 |
| `vlan <id>` | サブインターフェース `<vpp-interface>.<id>` を作成し、アドレスをそこに設定する |
| `bond <bond-interface>` | インターフェースをボンドのメンバーにする |

ボンドは、`bond <bond-interface> [mode active|passive] [options] <address/prefix> ...` の形式で 1 行に書きます。このファイルで作るボンドは LACP だけで、それ以外のモードは拒否されます。LACP を使わない静的なボンドは CLI で設定します（`aggregated-ether-options lacp on`。[network.ja.md](network.ja.md) を参照）。ボンド名の末尾の数字が VPP のボンド ID になるので、2 つのボンドには末尾の数字が異なる名前を付けてください。

このサービスは、VPP を変更する前にファイル全体を検査します。不正な行がある場合は、何も適用せずに失敗として終了します。VPP がコマンドを拒否した場合は、エラーを報告したうえで残りの行を適用し、失敗として終了します。エラーは `systemctl status arca-firewall-vpp-ifaces` と `journalctl -u arca-firewall-vpp-ifaces` で確認できます。初回起動の後に `vppctl show interface address` で結果を確かめてください。

## サービスの起動

最初に起動する前に、管理用 NIC を確認します。インストール時に作成された設定には、`mgmt` ゾーンと、そのゾーンからファイアウォールへの SSH を許可するポリシーが 1 つずつ入っています。デーモンが起動すると、`to-zone local` のポリシーで許可していない着信はすべて Linux 側で破棄されます。

- `/etc/arca-firewall/config.json` の `"interfaces"` で、管理用 NIC が `mgmt` に割り当てられていることを確かめます（例: `"interfaces": {"ens18": "mgmt"}`）。インストール時にデフォルトルートがないという警告が表示された場合は、この対応表が空なので、管理用 NIC を自分で追加してください。デーモンがこのファイルを読むのは、最初の起動のときだけです。それ以降は `/var/lib/arca-firewall/state.json` に状態を保持し、`config.json` は commit のたびに書き直します。起動後の変更は CLI から行ってください。
- SSH が引き続き使えることを確かめるまで、ホストのコンソールから操作できる状態を保ちます。

プラグインを読み込ませるために VPP を再起動し、続けてサービスを有効にして起動します。

```sh
sudo systemctl restart vpp
sudo systemctl enable --now vpp arca-firewall-vpp-ifaces arca-firewalld
```

結果を確認します。

```sh
sudo vppctl show plugins | grep arca_fw
sudo vppctl show interface address
sudo arcafwctl --version
sudo arcafwctl show system status
```

1 つ目のコマンドに `arca_fw_plugin.so` が、2 つ目にホストインターフェースとそのアドレスが表示されることを確かめます。`show system status` には、ホスト名、`Configuration: committed`、`Forwarding stopped (fail-closed): false` が表示されます。

`/etc/vpp/startup.conf` で指定しないかぎり、VPP はワーカースレッドなしで動作します。ワーカーを追加するには、`cpu` セクションに指定して VPP を再起動します。

```
cpu {
  main-core 1
  workers 2
}
```

検証に使った仮想マシンでは、ワーカーを増やしてもスループットは伸びませんでした。変更する前に[性能](performance.ja.md)を確認してください。

## 最初の設定

通過する通信は、ポリシーで許可するまですべて破棄されます。通信用ネットワークごとにゾーンを作り、VPP インターフェースを割り当て、必要な通信を許可します。インターフェースを割り当てる前に、ゾーンを作成しておく必要があります。

```
$ sudo arcafwctl
arca-fw> configure
arca-fw# set security zones security-zone trust
arca-fw# set security zones security-zone untrust
arca-fw# set security zones security-zone trust interfaces host-ens19
arca-fw# set security zones security-zone untrust interfaces host-ens20
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443
arca-fw# set security policies from-zone trust to-zone untrust policy allow-web then permit
arca-fw# show | compare
arca-fw# commit check
arca-fw# commit confirmed 5
arca-fw# commit
arca-fw# exit
```

`show | compare` は動作中の設定との差分を表示し、`commit check` は反映せずに検証だけを行います。`commit confirmed 5` は変更を反映し、5 分以内に `commit` で確定しなければ元に戻します。自分のアクセスを失うおそれのある変更では、必ずこの方法を使ってください。

管理アクセスが使えることを確かめたら、レスキュー設定を保存しておきます。後から `rollback rescue` で読み込めます。

```sh
sudo arcafwctl request system configuration rescue save
```

コマンドの体系は [CLI](cli.ja.md) で、代表的な構成の設定例は[構成例](deployment-examples.ja.md)で説明しています。

## 転送の確認

ポリシーで許可した通信と、許可していない通信を流します。たとえば、`trust` 側のホストから `untrust` 側のサーバーへ HTTPS で接続します。ホストには、`vpp-ifaces.conf` に書いたファイアウォールのアドレスを経由する経路が必要です。

```sh
sudo arcafwctl show security flow session
sudo arcafwctl show security policies
sudo arcafwctl show security dataplane consistency
sudo arcafwctl show system alarms
```

- `show security flow session` には、許可された接続が、開いている間だけ表示されます。
- `show security policies` では、新しい接続のたびに `allow-web` の `HITS` が増えます。どのポリシーにも許可されなかったパケットは `Default transit drops` に数えられます。
- `show security dataplane consistency` は、プラグインが確定済みの設定で動作していれば `(in-sync)` と表示します。
- `show system alarms` には、リソースのアラームがあれば表示されます。

## 管理 API の有効化

CLI はローカルの Unix ソケットを使うので、準備は不要です。それ以外の管理インターフェースは Experimental で、導入直後は次のように待ち受けます。

| インターフェース | 既定 | 設定する場所 |
| --- | --- | --- |
| Prometheus メトリクス | `127.0.0.1:9101`、認証なし | ユニットファイル |
| NETCONF over SSH | `127.0.0.1:830` | `/etc/arca-firewall/netconf.env` |
| gNMI | 無効 | `/etc/arca-firewall/web.env` の `ARCA_GNMI_ADDR` |
| gRPC | 無効 | `/etc/arca-firewall/web.env` の `ARCA_GRPC_ADDR` |
| Web UI（HTTPS） | 無効 | `/etc/arca-firewall/web.env` |
| REST API（HTTPS） | 無効 | `/etc/arca-firewall/web.env` |

Web UI と REST API を有効にする手順は次のとおりです。

1. `/usr/share/doc/arca-firewall/web.env.example` を `/etc/arca-firewall/web.env` にコピーし、`ARCA_WEB_ADDR` と `ARCA_REST_ADDR` を設定します。たとえば `127.0.0.1:9443` と `127.0.0.1:9445` です。
2. TLS の証明書と鍵を `/etc/arca-firewall/web-tls.crt` と `/etc/arca-firewall/web-tls.key` に置きます。
3. `/etc/arca-firewall/web_users` をモード `0600` で作成します。各行は `username:<bcrypt ハッシュ>` の形式で、`htpasswd -nBC 12 <username>` でこの形式の行を出力できます。以前の形式である `username:password` と `username:sha256:<hex>` の行も使えますが、起動時に警告がログに出ます。
4. デーモンを再起動します: `sudo systemctl restart arca-firewalld`

gRPC と gNMI は、同じファイルで `ARCA_GRPC_ADDR` と `ARCA_GNMI_ADDR` を設定すると有効になります。すべての要求に API トークンまたは外部認証サーバーの資格情報が必要で、設定の変更には RBAC を有効にしておく必要があります。ループバック以外のアドレスを指定する場合は TLS の証明書と鍵（`ARCA_GRPC_TLS_CERT`、`ARCA_GRPC_TLS_KEY`、`ARCA_GNMI_TLS_CERT`、`ARCA_GNMI_TLS_KEY`）が必要で、指定しないとデーモンは起動しません。

ほかのホストから接続するには、ループバックではなく管理用 NIC のアドレスで待ち受けるように設定し、管理ゾーンからそのポートへの通信を許可します。

```
set security policies from-zone mgmt to-zone local policy allow-webui match protocol tcp destination-port 9443
set security policies from-zone mgmt to-zone local policy allow-webui then permit
```

公開する前に、それぞれのガイドを読んでください。[Web UI](web-ui.ja.md)、[REST API](rest-api.ja.md)、[NETCONF](netconf.ja.md)、[gNMI](gnmi.ja.md) のほか、gRPC、ロール、外部認証は[履歴と RBAC](history-rbac.ja.md)、送信元アドレスの制限は[管理通信](management.ja.md)で説明しています。

## アンインストール

```sh
sudo systemctl disable --now arca-firewalld arca-firewall-vpp-ifaces
sudo apt remove arca-firewall
sudo systemctl restart vpp
```

`apt remove` では、`/etc/arca-firewall` と `/var/lib/arca-firewall` は残ります。`sudo apt purge arca-firewall` を実行すると、設定、commit 履歴、レスキュー設定を含めて両方が削除されます。後で必要になる可能性があるなら、先に[バックアップ](operations.ja.md)を取ってください。

デーモンは、停止しても自分の nftables テーブルを削除しません。そのため、最後の設定で許可していなかった着信は、停止後も破棄され続けます。テーブルを削除するか、ホストを再起動してください。

```sh
sudo nft delete table inet arca_fw_local
```

VPP とそのリポジトリの定義は削除されません。不要であれば、`sudo apt-mark unhold vpp libvppinfra vpp-plugin-core vpp-crypto-engines` と `sudo apt remove vpp libvppinfra vpp-plugin-core vpp-crypto-engines` を実行し、`/etc/apt/sources.list.d/fdio_release.list` を削除してください。
