# arca-firewall

[English](README.md) | 日本語

arca-firewall は、転送処理を [FD.io VPP](https://fd.io/) で行う Linux 向けのゾーン型ステートフルファイアウォールです。セキュリティゾーン間の IPv4・IPv6 通信を検査し、IPv4 アドレスを変換します。設定には Junos SRX にならった CLI を使い、`set` と `delete` で候補設定を編集して、内容を確かめてから `commit` で反映します。

現在のバージョンは 1.2.0 です。最初の安定版は 1.0.0 です。各機能は **Stable** か **Experimental** のどちらかに区分しており、区分とその根拠は[機能対応表](docs/feature-matrix.ja.md)にまとめています。利用する機能がどちらに当たるかを先に確認してください。

## 対応環境

| 項目 | 対応範囲 |
| --- | --- |
| OS | Debian 12（bookworm）、Debian 13（trixie）、amd64 |
| データプレーン | FD.io VPP 26.10 |
| インターフェース | 仮想マシン上の AF_PACKET ホストインターフェース |

これまでの検証はすべて仮想マシン上で行っています。物理 NIC と DPDK ドライバーでは試験していません。

## 構成

製品は 3 つのプログラムと 1 つの VPP プラグインでできています。

- `arca-firewalld` は管理デーモンです。確定済み設定と候補設定を保持し、変更を検証してデータプレーンに反映します。反映に失敗したときは元の設定に戻します。
- `arca_fw_plugin.so` は VPP プラグインです。セッションテーブルを持ち、通過するパケットにゾーンポリシー、NAT、ブロックリスト、QoS の分類を適用します。
- `arcafwctl` は CLI です。Unix ソケットでデーモンと通信します。
- `arcafw-witness` は、アクティブ／スタンバイ構成で使う小さな調停役です。

通過する通信は VPP が転送し、Linux のネットワークスタックは通りません。ファイアウォール自身に宛てた通信（`to-zone local`。SSH や管理 API）は Linux 側のインターフェースで受け、nftables と conntrack で制御します。パケットの経路、commit の流れ、ロック、固定の上限値は[アーキテクチャ](docs/architecture.ja.md)で説明しています。

## 機能

下表の区分は概要です。「Stable（中核部分）」とした分野にも Experimental の機能が含まれます。正確な区分は[機能対応表](docs/feature-matrix.ja.md)で確認してください。

| 分野 | 内容 | 区分 | ガイド |
| --- | --- | --- | --- |
| ゾーンポリシー | IPv4・IPv6 の TCP・UDP ステートフル検査、ゾーンの組ごとの先頭一致、既定拒否 | Stable（中核部分） | [ポリシー](docs/policies.ja.md) |
| ポリシーの構成要素 | アドレス帳、DNS 名、アプリケーション、スケジュール、回帰試験、変更影響分析 | Experimental | [ポリシー](docs/policies.ja.md) |
| 透過ブリッジ | タグなしのブリッジメンバー間の検査 | Stable（中核部分） | [ネットワーク](docs/network.ja.md) |
| NAT | IPv4 の送信元 NAT と宛先 NAT | Stable（中核部分） | [NAT](docs/nat.ja.md) |
| NAT の拡張 | 静的 NAT、プール、インターフェースのアドレスへの送信元 NAT、Twice NAT、ヘアピン NAT、NAT64、NPTv6、CGNAT | Experimental | [NAT](docs/nat.ja.md)、[NAT64](docs/nat64.ja.md) |
| インターフェース | `vpp-ifaces.conf` によるホストインターフェース | Stable（中核部分） | [導入](docs/install.ja.md) |
| インターフェース管理 | CLI からの VLAN、ボンド、トンネル、VRF の設定 | Experimental | [ネットワーク](docs/network.ja.md) |
| 経路制御 | 静的経路、FRR による BGP・OSPF・BFD、マルチ WAN | Experimental | [経路制御](docs/routing.ja.md) |
| 高可用性 | Witness を使うアクティブ／スタンバイ構成、フェンシング、セッション同期 | Stable（中核部分） | [高可用性](docs/ha.ja.md) |
| VPN | IPsec（IKEv2）の拠点間接続とリモートアクセス、WireGuard | Experimental | [IPsec](docs/ipsec.ja.md)、[WireGuard](docs/wireguard.ja.md) |
| スクリーンと DoS 対策 | フラッドやスイープのしきい値、ゾーン別の上限 | Experimental | [DoS 対策](docs/dos.ja.md) |
| 脅威対策 | アドレスブロックリストとフローブロックリスト | Stable（中核部分） | [脅威情報フィード](docs/threat-feeds.ja.md) |
| IDS／IPS 連携 | 脅威情報フィード、Suricata の EVE ログに基づく遮断、インライン判定 | Experimental | [Suricata](docs/suricata.ja.md) |
| QoS | 分類、DSCP の書き換え、ポリシング | Experimental | [QoS](docs/qos.ja.md) |
| DHCP と IPv6 アドレス設定 | 設定モデルのみ。デーモンはクライアントに応答しません | Experimental | [DHCP](docs/dhcp.ja.md) |
| 論理システム | 設定、ルーティングテーブル、セッション、ユーザー、資源の上限を分けた仮想ファイアウォール。リリース 1.2.0 で追加しました | Experimental | [論理システム](docs/logical-systems.ja.md) |
| アプリケーション識別 | フローの最初のバイトから 7 つのアプリケーションを識別し、セキュリティポリシーの `dynamic-application` で一致させます。リリース 1.2.0 には含まれず、main ブランチだけにあります | Experimental | [アプリケーション識別](docs/application-identification.ja.md) |
| CLI | 候補設定、commit、確認付き commit、rollback、load、バックアップと復元 | Stable（中核部分） | [CLI](docs/cli.ja.md) |
| 管理 API | Web UI、REST、gRPC、gNMI、NETCONF、RBAC、監査ログ | Experimental | [管理通信](docs/management.ja.md)、[REST API](docs/rest-api.ja.md)、[NETCONF](docs/netconf.ja.md)、[gNMI](docs/gnmi.ja.md)、[Web UI](docs/web-ui.ja.md)、[履歴と RBAC](docs/history-rbac.ja.md) |
| 可観測性 | Prometheus メトリクス、リソースアラーム、整合性確認 | Stable（中核部分） | [データプレーンの状態確認](docs/dataplane-health.ja.md)、[テレメトリ](docs/telemetry.ja.md) |
| テレメトリの出力 | IPFIX、syslog、SNMPv3、パケットキャプチャ、サポートバンドル | Experimental | [テレメトリ](docs/telemetry.ja.md)、[フロー診断](docs/diagnostics.ja.md) |
| 自動化 | Terraform プロバイダー、Ansible モジュール | Experimental | [REST API](docs/rest-api.ja.md) |
| PKI | 管理サービスと VPN で使う証明書と CRL の管理 | Experimental | [PKI](docs/pki.ja.md) |

## クイックスタート

管理用 NIC が 1 つ、通信用 NIC が 2 つある Debian 12 または 13 の仮想マシンを例に、最短の手順を示します。リリース署名の検証を含む詳しい手順は[導入ガイド](docs/install.ja.md)にあります。

1. FD.io のリポジトリから VPP 26.10 を導入し、続けて Debian のバージョンに合ったパッケージを導入します。

   ```sh
   sudo apt install ./arca-firewall_<version>-1.debian12_amd64.deb
   ```

2. `/etc/arca-firewall/vpp-ifaces.conf` に通信用 NIC を書きます。1 行に、Linux のインターフェース名、それに対応して作成する VPP インターフェース名、アドレスの順で並べます。

   ```
   ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
   ens20 host-ens20 198.51.100.1/24 2001:db8:2::1/64
   ```

3. インストール時に `/etc/arca-firewall/config.json` が作成されます。この設定は `mgmt` ゾーンからの SSH を許可し、デフォルトルートを持つインターフェースを `mgmt` ゾーンに割り当てます。割り当てたインターフェースはインストール時の出力に表示され、デフォルトルートがないホストでは警告が表示されます。最初に起動する前にこのファイルを確認してください。デーモンが起動すると、`to-zone local` のポリシーで許可していない着信は Linux 側で破棄されるので、コンソールから操作できる状態にしておきます。そのうえで、プラグインを読み込ませるために VPP を再起動し、サービスを有効にします。パッケージは自動では起動しません。

   ```sh
   sudo systemctl restart vpp
   sudo systemctl enable --now vpp arca-firewall-vpp-ifaces arca-firewalld
   sudo arcafwctl show system status
   ```

4. ゾーンを 2 つ、ポリシーを 1 つ作って commit します。`commit confirmed` で反映した変更は、指定した分数のうちに `commit` で確定しなければ元に戻ります。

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
   ```

5. `trust` 側のホストから `untrust` 側のサーバーへ TCP 443 番ポートで通信し、ファイアウォールがその通信を扱ったことを確かめます。

   ```sh
   sudo arcafwctl show security flow session
   sudo arcafwctl show security policies
   sudo arcafwctl show security dataplane consistency
   ```

   1 つ目のコマンドにセッションが表示され、2 つ目では `allow-web` の `HITS` が増えます。2 つのゾーン間のそれ以外の通信は破棄され、`Default transit drops` に数えられます。

代表的な構成の設定例は[構成例](docs/deployment-examples.ja.md)にまとめています。

## ドキュメント

| 内容 | 文書 |
| --- | --- |
| 導入、署名の検証、アンインストール | [docs/install.ja.md](docs/install.ja.md) |
| 更新、切り戻し、バックアップと復元 | [docs/operations.ja.md](docs/operations.ja.md) |
| サポート範囲と検証の到達度 | [docs/feature-matrix.ja.md](docs/feature-matrix.ja.md) |
| 互換性の方針 | [docs/compatibility.ja.md](docs/compatibility.ja.md) |
| 脆弱性の報告方法、セキュリティ強化の要点 | [SECURITY.ja.md](SECURITY.ja.md) |
| リリースごとの変更点 | [CHANGELOG.ja.md](CHANGELOG.ja.md) |
| 今後の計画と 1.0 のリリース基準 | [ROADMAP.ja.md](ROADMAP.ja.md) |
| 目的別のガイド一覧 | [docs/README.ja.md](docs/README.ja.md) |

## ソースからのビルド

ビルドには `go.mod` で指定した Go ツールチェーンが必要です。VPP プラグインと Debian パッケージを作る場合は、さらに VPP 26.10 と `vpp-dev` を導入した Debian ホストが必要です。

```sh
make test
make build        # bin/arca-firewalld, bin/arcafwctl, bin/arcafw-witness (linux/amd64)
make vpp-plugin   # build/vpp-plugin/vpp_plugins/arca_fw_plugin.so
DEBIAN_MAJOR=$(. /etc/os-release; echo "$VERSION_ID") make deb
```

ビルドが満たすべき検証項目は[リリース検証](docs/release-validation.ja.md)、リリースの作成手順は[リリースの自動化](docs/release-automation.ja.md)を参照してください。

## 制約

機能ごとの既知の不足は機能対応表に挙げています。そのうち、導入時に影響しやすいものは次のとおりです。

- 検証は仮想マシン上だけで行っています。物理 NIC での結果も長時間負荷の結果もなく、スループットを保証する値はありません。測定した仮想マシンでは、VPP のワーカーを増やしてもスループットは伸びませんでした。[性能](docs/performance.ja.md)を参照してください。
- データプレーンは IP フラグメントを扱えません。
- NAT は IPv4 専用です。送信元 NAT は送信元ポートを必ず変換し、ポート範囲を設定しなければ 1024～65535 から割り当てます。範囲に空きポートがないとき、新しいフローは破棄され、`nat-translation-failures` に計上されます。
- セッション、ルール、ゾーン、NAT の各テーブルの大きさはプラグインに固定で組み込まれています（セッション 100,000、ルール 4,096、ゾーン 64、NAT ルール 256）。
- DHCP のサーバー・リレー・クライアント、DHCPv6 プレフィックス委譲、ルーター広告は設定できますが、デーモンはこれらのためのソケットを開きません。
- QoS にキューはありません。`rate` を超えたパケットは遅延させずに破棄し、優先度とキュー長は動作に反映されません。ブリッジ経路の通信には QoS を適用しません。トークンバケットのコードは v0.50.0 より後に変更しており、速度を超える通信を送る試験はありません。
- スクリーンが適用するのは、land の検査と、ゾーン全体に対する 3 つのレート制限（SYN フラッド、UDP フラッド、IP スイープ）です。送信元ごとの追跡はしません。これ以外のスクリーンオプションは `commit` が拒否します。
- IPsec はポリシーごとにプロポーザルを 1 つだけ使い、PFS はありません。PFS、2 つ目のプロポーザル、28800 秒以外の IKE ライフタイムは `commit` が拒否します。IPsec と WireGuard には、リリース判定試験での実通信の確認がありません。
- ルーティングインスタンスとマルチ WAN の回線は Experimental です。インスタンスで使える経路は静的経路だけです。実通信で実行したのは、リリース判定試験とは別のラボ実行 1 回で、VPP のワーカースレッドはありません。
- 高可用性は 2 ノードのアクティブ／スタンバイ構成で、Witness と共有トークンが必要です。ノード間およびノードと Witness の間の通信は、ループバックに閉じない限り TLS が必要です。検証は 2 ノードを 1 台の仮想マシンに置いた構成で行っています。
- `commit confirmed` の期限切れと `rollback rescue` を確かめているのは単体試験だけです。
- CLI 以外の管理 API は Experimental です。Web UI、REST API、gRPC、gNMI は既定で無効です。メトリクスのエンドポイントには認証がなく、既定ではループバックで待ち受けます。

## ライセンス

arca-firewall のライセンスは Apache License 2.0 です。本文は [LICENSE](LICENSE) を参照してください。依存するソフトウェアのライセンスは[サードパーティライセンスのレビュー](docs/license-review.ja.md)に記載しています。
