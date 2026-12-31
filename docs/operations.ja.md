# 運用ベースライン：短時間負荷・障害復旧・更新・切り戻し（v0.26、v0.41 検証）

[English](operations.md) | 日本語

v0.26 では v0.25 系の短時間運用ベースラインを公開し、README と各機能ガイドの
対応状況・制約を整理します。これは短時間の運用確認であり、長時間のソーク試験や
スループット測定ではありません。168 時間（7 日間）の連続負荷試験は v1.0 公開後の
計画です。

## リリース候補検証（v0.41）

v0.41 では v0.26 ベースライン手順をリリース候補で再実施し、検証レポートを
[release-candidate.ja.md](release-candidate.ja.md) に公開します。ホスト非依存検査
（`scripts/release-validation.sh`）はテスト、vet、整形、Linux amd64 クロスビルド、
Terraform／Ansible、シェル／差分検査を実施します。Debian 12／13 の候補ホストでは
次の手順で v0.26 シーケンスを実行できます:

```
sudo scripts/operational-baseline.sh candidate
# 任意で候補と前バージョンの更新／切り戻しを往復:
sudo scripts/operational-baseline.sh candidate <candidate.deb> <previous.deb>
```

`candidate` は `check`、`load`、`recovery` と、指定時の設定保持付きパッケージ
更新／切り戻しを実行します。下記の v0.26 Debian 12／13 結果は記録済みのラボ
ベースラインとして維持し、v0.41 の新しいラボ測定（監視／設定変更中のワーカー別
転送、複合障害時の中断時間、HA 継続性の時間）は同じ手順で候補ホストにて記録します。

## 対応環境と試験条件

| 環境 | VPP | 試験ホスト |
| --- | --- | --- |
| Debian 13 (trixie)、amd64 | FD.io VPP 26.10.0-58 | 4 vCPU / 4 GB VM、systemd サービス、VPP ホストインターフェース |
| Debian 12 (bookworm)、amd64 | FD.io VPP 26.10.0-58 | 4 vCPU / 4 GB VM、systemd サービス、VPP ホストインターフェース |

パッケージはリポジトリの `scripts/build-deb.sh` で VPP 26.10 開発ヘッダを使って
ビルドしました。以下の結果は代表的なサイト設定を持つ隔離ラボ VM での観測値であり、
性能保証ではありません。実環境では CPU、NIC、ワーカー数、有効機能の影響を受けます。

ベースライン確認は `scripts/operational-baseline.sh` で再現できます（ファイアウォール
ホスト上で `sudo` 付きで実行）:

```
sudo scripts/operational-baseline.sh check
sudo scripts/operational-baseline.sh load
sudo scripts/operational-baseline.sh recovery
sudo scripts/operational-baseline.sh upgrade /path/to/arca-firewall_0.26.0_amd64.deb
sudo scripts/operational-baseline.sh downgrade /path/to/arca-firewall_0.25.0_amd64.deb
sudo scripts/operational-baseline.sh candidate
```

`check` はパッケージ／CLI バージョン、`vpp`／`arca-firewall-vpp-ifaces`／
`arca-firewalld` のサービス状態、`arcafwctl show system status`、Prometheus
メトリクス、バックアップ／復元の往復、設定描画を確認します。`load` は指定時間
（既定 10 秒、4 ワーカー）だけ `arcafwctl show system status` と
`show security flow session` を並列実行し、デーモンと VPP の RSS、サービス状態を
確認し、必要なら `ARCA_BASELINE_TRAFFIC_CMD` で同じ時間帯に通信を生成します。
`recovery` は `arca-firewalld` と `vpp` を再起動し、サービス、デーモンソケット／
status、`vppctl arca-fw show rules` を確認します。`upgrade`／`downgrade` は
`.deb` を非対話（既存 conffile を保持）で導入し、対応するプラグインを読み込むため
VPP を再起動し、サービス／status を待って `/etc/arca-firewall/config.json` が
保持されたことを確認します。

## 短時間負荷の手順と結果

手順:

1. サービスが稼働し `arcafwctl show system status` が成功することを確認する。
2. 短時間の管理／制御プレーン負荷（`operational-baseline.sh load`）を 15 秒、
   4 CLI ワーカーで実行する。
3. 転送通信は、該当するゾーン許可ルール（必要に応じ ICMP/TCP）を設定し、クライアント
   側から短時間の通信を流す（例: `ping -i 0.05 -c 300 -W 1 <peer-ip>`、約 20 pps で
   15 秒）。パケット損失と RTT を記録する。
4. サービスが稼働継続し、CLI 失敗がなく、VPP RSS が安定し、メトリクス／セッション
   表示が読めることを確認する。

記録結果（15 秒の短時間負荷）:

| 環境 | バージョン | 制御プレーン CLI ペア（status+session） | 失敗 | デーモン RSS | VPP RSS | 通信確認 |
| --- | --- | --- | --- | --- | --- | --- |
| Debian 13 | 0.25.0 | 3004 成功 | 0 | 19944 → 22612 KB | 524036 KB（安定） | - |
| Debian 13 | 0.26.0 | 2855 成功 | 0 | 20476 → 22164 KB | 528296 KB（安定） | ICMP Echo 300/300、損失 0%、RTT min/avg/max/mdev 4.485/8.406/12.741/2.288 ms（15.186 秒） |
| Debian 12 | 0.25.0 | 2877 成功 | 0 | 17160 → 21572 KB | 364420 KB（安定） | - |
| Debian 12 | 0.26.0 | 3039 成功 | 0 | 19340 → 22856 KB | 371416 KB（安定） | - |

すべてのサービス（`vpp`、`arca-firewall-vpp-ifaces`、`arca-firewalld`）は試験中
稼働を維持しました。CLI 照会負荷中にデーモン RSS が増加しました（プロセス内の
セッション／イベント／監査／状態バッファ）。VPP RSS は変化しませんでした。通信確認は
許可ポリシー経由の単純な ICMP ストリームで、VPP を通る短時間負荷のスモーク確認であり
スループット測定ではありません（ワーカー数別の観測は
[performance.ja.md](performance.ja.md) を参照）。

## 障害復旧の手順と結果

手順:

1. ベースライン健全性（`check`）を確認する。
2. デーモンを再起動する: `systemctl restart arca-firewalld`。ソケットと
   `arcafwctl show system status` を待ち、経過時間を記録する。
3. VPP を再起動する: `systemctl restart vpp`（systemd の順序でインターフェース設定
   ユニットとデーモンが追従）。サービス、status、`vppctl arca-fw show rules` を待ち、
   経過時間を記録する。
4. ホスト再起動は再起動後に `vpp`、インターフェース設定、デーモンが順に起動し、
   `show system status` と通信が動作することを確認する。

記録結果（`operational-baseline.sh recovery`、時刻分解能 1 秒）:

| 環境 | バージョン | デーモン再起動 | VPP 再起動 | 復旧後確認 |
| --- | --- | --- | --- | --- |
| Debian 13 | 0.25.0 | 1000 ms | 1000 ms | サービス稼働、status ok |
| Debian 12 | 0.25.0 | 1000 ms | 1000 ms | サービス稼働、status ok |
| Debian 12 | 0.26.0 | 1000 ms | 1000 ms | サービス稼働、status ok |

デーモン起動時はフェイルクローズの VPP 設定を先に導入し、その後、永続化された確定設定を
再適用します。VPP 再起動時はインターフェース設定ユニットがホストインターフェース／
アドレスを再作成し、プラグイン設定を再読み込みします。HA フェイルオーバー復旧は
[ha.ja.md](ha.ja.md) を参照してください。

## 更新・切り戻しの手順と結果

手順:

1. `check` を実行し、パッケージ／CLI バージョン、設定チェックサム、サービス状態を
   記録する。`arcafwctl backup <file>` で設定をバックアップする。
2. 対象パッケージを conffile 保持の非対話オプションで導入する
   （`dpkg --force-confdef --force-confold -i <deb>`）。既存の
   `/etc/arca-firewall/vpp-ifaces.conf` と `config.json` を保持する。
3. パッケージ版に一致する VPP プラグインを読み込むため VPP を再起動し
   （`systemctl restart vpp`）、`vpp`、`arca-firewall-vpp-ifaces`、
   `arca-firewalld` の稼働を待つ。
4. `arcafwctl --version`、`show system status`、設定チェックサム保持、バックアップ／
   復元、通信を確認する。切り戻しも前パッケージで同様に実施する。
5. 再更新し、最終バージョンを確認する。

記録結果:

| 環境 | 経路 | 設定保持 | 再起動後サービス | 事後確認 |
| --- | --- | --- | --- | --- |
| Debian 13 | 0.25.0 → 0.26.0 → 0.25.0 → 0.26.0 | 保持 | 稼働 | バージョン／status／バックアップ復元／描画 PASS |
| Debian 12 | 0.25.0 → 0.26.0 → 0.25.0 → 0.26.0 | 保持 | 稼働 | バージョン／status／バックアップ復元／描画 PASS |

ベースライン中に確認した旧パッケージからの更新メモ:

- Debian 13 の v0.11.0、Debian 12 の v0.6.0 からの更新では設定／状態は保持されます。
  conffile プロンプトでは既存 `vpp-ifaces.conf` を保持するか
  `--force-confdef --force-confold` を使用してください。
- v0.6 は `vpp-crypto-engines` に依存していなかったため、そのようなホストでは
  v0.25/v0.26 へ更新する前に `apt-get install -y vpp-crypto-engines` で依存関係を
  導入してください。
- パッケージ更新／切り戻し後はプラグイン ABI を実行中 VPP に合わせるため必ず VPP を
  再起動してください。再起動しない場合、デーモンは未対応プラグインコマンドのエラーを
  ログに記録します。

ポリシー変更を適用する前に、`commit check detail` でテストフローの判定変化、
影響を受けるアクティブセッション、管理アクセス喪失の可能性を含む読み取り専用の
影響レポートを確認できます。[cli.ja.md](cli.ja.md) を参照してください。

## PKI と証明書管理（v0.48）

`set security pki ...` で信頼する CA／CRL とローカル証明書を設定し、
`commit check` で検証、`show security pki` で期限通知と更新状態を確認します。
管理証明書更新時は新しい接続向けに Web UI／REST TLS を再読み込みし、VPN 証明書
更新時は IPsec／VPN プロファイルを再接続します。[pki.ja.md](pki.ja.md) を参照して
ください。

## QoS とトラフィック制御（v0.47）

class-of-service の分類、DSCP マーキング、ポリシング、シェーピングを設定し、
`commit check` で検証、`show class-of-service` で確認します。混雑時のクラス別
スループット、遅延、破棄、送出 DSCP はテスト／ツールから
`Engine.RunQoSSimulation` で評価できます。[qos.ja.md](qos.ja.md) を参照してください。

## DHCP と IPv6 アドレッシング（v0.46）

`system services` 配下で DHCPv4 の各ロール、DHCPv6-PD、ルーター広告を設定し、
`commit check` で検証、`show system dhcp` と `show system router-advertisement` で
実行時状態を確認します。構文、更新、RA プレフィックス動作は
[dhcp.ja.md](dhcp.ja.md) を参照してください。

## ポリシー回帰テスト（v0.45）

重要な通信の期待判定を定義し、コミット前に候補設定の変更を検証します:

```
arca-fw# configure
arca-fw# set security regression-test https-ok from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 expect permit
arca-fw# set security regression-test http-denied from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 80 expect deny
arca-fw# commit
```

ポリシー変更後に `commit check detail` を実行すると、候補設定に対して全回帰テストを
評価し、各テスト名・期待判定・実際の判定・一致したルールを表示します。不一致時は
試験フローと説明を表示してエラーを返しますが、候補設定・確定済み設定・稼働中の
データプレーンは変更しません。通常の `commit check` と `commit` はテストを実行しません。

## 復旧用設定と管理アクセス復旧（v0.43）

危険な管理変更の前に、正常な確定済み設定を保存します（admin RBAC、監査対象）:

```
arca-fw# request system configuration rescue save
```

変更により管理アクセスやポリシーが壊れた場合は、設定モードから復旧用設定を候補へ
読み込み（operator、共有ロック必要）、admin でコミットします:

```
arca-fw# configure
arca-fw# rollback rescue
arca-fw# show | compare
arca-fw# commit
```

`rollback rescue` は復旧用バンドルのチェックサム／検証を確認して候補のみを置き換え、
ファイルが存在しない／不正な場合は候補を変更しません。既定の復旧パスは
`/var/lib/arca-firewall/rescue.json`（`--rescue`）です。
[management.ja.md](management.ja.md)、[history-rbac.ja.md](history-rbac.ja.md) を
参照してください。

## 既知の制約（v0.26 文書整理）

各機能ガイドの制約を統合します:

- IPv6 の NAT/NAPT は未対応です（従来の NAT ルールは IPv4 のみ。
  [nat.ja.md](nat.ja.md) 参照）。NAT64／NPTv6（v0.36）は VPP の
  `nat64`／`npt66` プラグインに依存し（`npt66` は既定で無効）、DNS64 合成は
  外部、CGNAT はポート 1024..65535 のホスト別決定的ポートブロックを使用します。
  [nat64.ja.md](nat64.ja.md) を参照してください。
- IPsec はサイト間 IKEv2 の固定変換方式のみです。IKEv2 クライアント、プロファイル別
  変換方式、CA チェーン／CRL 検証、複数ローカル鍵、カスタム `ipsec-over-udp` ポートは
  未対応です。VPP 26.10 は各側 1 範囲のトラフィックセレクタのみ交渉するため、複数
  セレクタペアでは包含 CIDR を使い、設定されたリモートセレクタだけをルーティング
  します（[ipsec.ja.md](ipsec.ja.md) 参照）。
- HA は 1 台以上の Witness が必須（過半数クォーラム、奇数台推奨）の 2 ノード
  アクティブ／スタンバイ構成で、プリエンプションや VRRP はありません。
  `N - quorum` を超える Witness 障害時は設計上転送を停止します。メンテナンス
  モードとローリング更新手順は [ha.ja.md](ha.ja.md) を参照してください。
- 統合インターフェース管理（v0.27）は CLI／設定から VPP のホストインターフェース、
  ボンド、VLAN サブインターフェース、IPIP トンネル、MTU、アドレスを作成・復旧し、
  VPP 再起動後にインターフェースとゾーン／VRF 割り当てを自動復元します。
  `vpp-ifaces.conf` は MAC／RX キュー／HA 状態制御用として引き続き利用できます
  （[network.ja.md](network.ja.md) 参照）。
- VPP プラグインはワーカースレッドに対応し、セッション／NAT／カウンタを 64 シャードに
  分割します。セッションインデックスには短時間のグローバルロック、新規 NAT ポート
  割り当てにはグローバルなポート所有ロックを使用します。シャード別のロックレス
  カウンタとロックレスなセッションインデックスは今後の課題です
  （[performance.ja.md](performance.ja.md) 参照）。
- FRR 連携は外部プロセスです。arca-firewall は FRR 設定を生成し設定済みの
  `frr-reload.py` 互換コマンドでリロードします。ルート同期は BGP／OSPF／IS-IS の
  動的ルートと設定済み静的ルートについて、next-hop IP、出力インターフェース、ECMP
  パス、VRF テーブル ID（`ip route ... table <id> via <next-hop> <interface>`）を
  VPP FIB へ反映します。prefix-list／policy-statement は arca-firewall 設定で定義し
  FRR の route-map へ描画します。ルートテーブル／カウンタはメモリ上のみで HA 同期
  されません（[routing.ja.md](routing.ja.md) 参照）。
- Suricata `mode ips` は EVE ログ駆動で、アラート観測後に検知 5-tuple を遮断します。
  `mode inline`（v0.37）は `then inspect` 指定ポリシーに一致する新規フローを保持し、
  `verdict-command` または注入した評価器からの同期判定を設定可能なタイムアウトと
  `failure-policy pass|drop` で適用します。検査状態は EVE ログの利用可否・読み取り
  可否に基づきます。Suricata 本体の同梱や通信ミラーはなく、ブロック／判定状態は
  メモリ上のみで HA 同期されません。脅威情報フィードはプレーンテキストの IP／CIDR
  ブロックリストでローカル状態キャッシュを持ち HA 同期はありません
  （[suricata.ja.md](suricata.ja.md)、[threat-feeds.ja.md](threat-feeds.ja.md) 参照）。
- Web UI／REST API は既定で無効で、HTTPS と認証（ローカル／外部 Basic、Bearer API
  トークン／OIDC、任意の mTLS）および変更時の RBAC 有効化が必要です（Web UI は CSRF
  トークンと共有設定ロックも使用）。OIDC の対話的ブラウザログインは未実装です。
  v0.40 の Web UI はポリシー順序、アドレス、NAT の構造化エディター、影響レビュー、
  通信トレースを提供し、その他のセクションは生の `set`／`delete` で編集します。REST は
  完全設定の宣言的 API と個別ゾーン／ポリシーリソースです
  （[history-rbac.ja.md](history-rbac.ja.md)、[web-ui.ja.md](web-ui.ja.md)、
  [rest-api.ja.md](rest-api.ja.md) 参照）。
- NETCONF は `urn:arca-firewall:config:1.0` の YANG／XML モデルを使用し、v0.39 で
  組み込み YANG モジュールとホスト名／ゾーン／インターフェース／ポリシーの部分
  `edit-config` を追加しました（従来の全体置換は既定として維持）。startup
  データストア、`<copy-config>`、kill-session、サブツリーフィルタは未対応です。
  候補の `<lock>`／`<unlock>` は CLI と共有され切断時に解放されます。gNMI（v0.39）は
  Capabilities／Get／Set／ONCE・POLL Subscribe のみ対応します
  （[netconf.ja.md](netconf.ja.md)、[gnmi.ja.md](gnmi.ja.md) 参照）。
- 管理プレーン（`to-zone local`）は Linux の nftables／conntrack で適用し、転送・NAT
  通信は Linux を経由しません。管理送信元許可リストは新規接続に適用され、設定ロックは
  デーモンごとのメモリ上で HA 同期されません（[management.ja.md](management.ja.md)
  参照）。
- Prometheus メトリクスは既定でループバック待ち受けで認証はありません。保護された
  Prometheus ネットワークへ公開する場合は `--metrics-addr` を指定してください。
- ポリシー／設定変更は VPP プラグイン設定全体を原子的に再読み込みし、差分適用では
  ありません。
- Terraform プロバイダーと Ansible モジュールは REST API と RBAC admin 認証情報が
  必要です。Terraform の `destroy` は state のみ削除しファイアウォール設定を保持し、
  ライブ `ansible-playbook` によるコレクションテストは同梱していません
  （[rest-api.ja.md](rest-api.ja.md) 参照）。
- WireGuard は IPv4 の外側／内側のみ対応し、ピアのエンドポイント設定と
  インターフェースごとに 1 つの内側 CIDR が必要です。IKEv2 リモートアクセスは
  クライアントごとの固定公開エンドポイント／トンネルを使用します（動的
  エンドポイントは WireGuard）。資格情報失効は `revoked`／`disabled`／削除で
  行い、ピア／プロファイルのルートとトンネルを削除します
  （[wireguard.ja.md](wireguard.ja.md)、[ipsec.ja.md](ipsec.ja.md) 参照）。
- マルチ WAN のヘルスプローブはホストの `ping` を使用します（`iputils-ping` を導入）。
  フェイルオーバーは新規フローの PBR／デフォルトルートを更新し、確立済みセッションは
  期限切れ／TCP クローズまで元の WAN テーブルに固定されます。SNAT 変換はセッションに
  紐付いたままです。WAN ごとの SNAT には出力ゾーンごとのルールが必要です
  （[routing.ja.md](routing.ja.md) 参照）。
- 透過ブリッジのフィルタリングは NAT を適用せず、ブリッジされる IPv4／IPv6 通信へ
  ゾーンポリシーとステートフルセッションを適用します。ARP／非 IP フレームと IPv6 ND／
  ICMPv6 エラーは近隣探索と PMTUD のため通過します。VLAN ごとに別々の dot1q
  サブインターフェースとブリッジドメインを使用してください（[network.ja.md](network.ja.md)
  参照）。
- SNMPv3 は読み取り専用の Get/GetNext/GetBulk（SHA/SHA-256 + AES-128-CFB）のみで、
  SNMPv1/v2c、SET、トラップは未実装です。パケットキャプチャはホストの `tcpdump` を
  使用し、`/var/lib/arca-firewall/captures/` にファイルを書き込みます。サポート
  バンドルは既定で秘密情報とキャプチャを除外し、明示指定は監査ログに記録されます
  （[telemetry.ja.md](telemetry.ja.md) 参照）。
- 本ドキュメントのベースライン値は短時間の VM 観測値であり性能保証ではありません。
  168 時間連続負荷試験は v1.0 公開後の計画です。
