# arca-firewall ロードマップ

[English](ROADMAP.md) | 日本語

arca-firewall は、ゾーン間の通信をセッション単位で制御する Linux 向けファイアウォールを目指す。最初の利用例は、社内ネットワークから外部への HTTPS 接続とその応答を許可し、外部からの新規接続を拒否する構成とする。

## v0.49.1 時点の実装状況

単体構成に加え、[HA](docs/ha.ja.md)、[拠点間 IPsec](docs/ipsec.ja.md)、[NETCONF](docs/netconf.ja.md)、[Suricata 連携](docs/suricata.ja.md) を実装した。現状の主な制約と対応予定は以下のとおり。

- 通過 ESP はゾーンポリシー（`protocol esp`）で評価され、ローカル IPsec の ESP は維持される。管理送信元許可リストを適用し、CLI と NETCONF は切断時に解放される共有設定ロックを使用する（v0.11）。
- CLI は文脈依存補完と `?`、論理階層単位の `edit`/`up`/`top`、`match`/`then` の個別編集、`insert`/`activate`/`deactivate`/`rename`、現在階層に限定した `show`/`show | display set`、既存候補へ原子的に適用する `load set`/`load set terminal` と置換の `load override`、標準 `interfaces` と一意な省略入力、`commit and-quit`、`match`/`except`/`count` パイプ、従来の短縮構文エイリアスを備えた Junos SRX 風階層を提供する。詳細は [docs/cli.ja.md](docs/cli.ja.md) を参照（v0.13/v0.13.1）。
- SRX ポリシーモデルはグローバル名前付きアドレス、DNS 名、アドレスセット、組み込みアプリケーション、毎日のスケジュール、ポリシーの説明・ログ指定、シャドウ／未使用診断と DNS・スケジュールの定期更新に対応する。詳細は [docs/policies.ja.md](docs/policies.ja.md) を参照（v0.14）。
- VLAN サブインターフェースをゾーンへ割り当て、LACP ボンドを設定して `vpp-ifaces.conf`／HA インターフェースで作成し、VRF テーブル ID により VPP プラグインでアドレスが重複するセッション空間を分離する。詳細は [docs/network.ja.md](docs/network.ja.md) を参照（v0.15）。
- ゾーンごとの DoS 閾値、新規セッション／パケットのレート制限、送信元詐称対策を VPP プラグインで適用し、ゾーン別破棄カウンタと Prometheus メトリクスを公開しつつ既存セッションを維持する。詳細は [docs/dos.ja.md](docs/dos.ja.md) を参照（v0.16）。
- WireGuard インターフェース／ピアと IKEv2 リモートアクセスクライアントが、クライアント別のゾーン／ポリシーによるアクセス制御、スプリット／フルトンネル設定、資格情報失効時のピア／プロファイル／ルート／トンネル削除による即時拒否を提供する。詳細は [docs/wireguard.ja.md](docs/wireguard.ja.md) と [docs/ipsec.ja.md](docs/ipsec.ja.md) を参照（v0.35）。
- DNS64 プレフィックス設定と静的 BIB エントリを備えたステートフル NAT64、NPTv6 プレフィックスバインド、枯渇時計上を備えた決定的な CGNAT ポートブロック割り当てを実装し、VPP の NAT64／NPT66 プラグインとプラグインの CGNAT 経路へ反映する。詳細は [docs/nat64.ja.md](docs/nat64.ja.md) を参照（v0.36）。
- Suricata 同期型インライン IPS（`mode inline`）が `then inspect` 指定ポリシーに一致する新規フローを VPP プラグインで保持し、転送前にフロー単位の判定を適用する。設定可能なタイムアウト、判定ソケット／コマンド、`failure-policy pass|drop`、メトリクス／状態表示を備え、v0.22 のリアクティブ EVE 遮断と併存する。詳細は [docs/suricata.ja.md](docs/suricata.ja.md) を参照（v0.37）。
- `commit check detail` が候補設定を検証し、追加／削除／変更／順序変更されたポリシー、代表的なテストフローの判定変化、影響を受けるアクティブセッション、ポリシーや管理許可リスト変更による管理アクセス喪失の可能性を表示する。詳細は [docs/cli.ja.md](docs/cli.ja.md) を参照（v0.38）。
- 組み込み YANG モデル、ゾーン／ポリシー／インターフェース／ホスト名の NETCONF 部分 `edit-config` 更新（競合拒否付き）、gNMI API、ゾーン／ポリシーの個別 REST／Terraform リソースを実装し、CLI と整合する検証と冪等な再適用を提供する。詳細は [docs/netconf.ja.md](docs/netconf.ja.md)、[docs/gnmi.ja.md](docs/gnmi.ja.md)、[docs/rest-api.ja.md](docs/rest-api.ja.md) を参照（v0.39）。
- Web UI にポリシー順序、アドレスエントリ、NAT ルールの構造化候補エディターを追加し、コミット前に候補差分と v0.38 のポリシー影響分析を表示する。通信トレースでは確定済み／候補の判定を比較し、一致セッション、セッションイベント、Suricata アラート、監査ログを関連付ける。詳細は [docs/web-ui.ja.md](docs/web-ui.ja.md) を参照（v0.40）。
- リリース候補検証として `scripts/release-validation.sh` と `scripts/operational-baseline.sh candidate` を追加し、自動セキュリティ／互換性結果、性能ベースライン、HA 継続性マトリクス、運用／更新／復旧手順を [docs/release-candidate.ja.md](docs/release-candidate.ja.md) に公開する（v0.41）。
- VPP プラグインの差分 `update` リロードが影響のないセッション、NAT 変換／ポート所有、変更のないルール／NAT カウンタを保持し、`VPPDataPlane.Apply`／`SyncPolicyRoutes` が差分更新を使用する。`show rules`／`show sessions`／`export sessions` は全シャードロックを保持せずシャード単位でスナップショットする。詳細は [docs/performance.ja.md](docs/performance.ja.md) を参照（v0.42）。
- 管理権限と復旧用設定として、admin 限定・監査付きの `request system configuration rescue save`、共有ロックを守る `rollback rescue` の候補読み込みと admin によるコミット復旧、admin 限定の backup、CLI／gNMI／NETCONF 読み取り出力の秘密情報伏せ字を追加する。詳細は [docs/management.ja.md](docs/management.ja.md) と [docs/history-rbac.ja.md](docs/history-rbac.ja.md) を参照（v0.43）。
- IPS 評価器検証が `commit check`／コミットで未設定・存在しない・実行不能な `verdict-command` を拒否し、判定ソケット経由の実コマンド allow／drop とタイムアウト／障害方針を確認する。実機 Suricata 検証スクリプトと、新規フロー判定／パケット・ストリーム検査の対応範囲文書を追加する。詳細は [docs/suricata.ja.md](docs/suricata.ja.md) を参照（v0.44）。
- ポリシー回帰テストが `set security regression-test` で期待許可／拒否を持つ名前付きフローを定義し、`commit check detail` で候補設定に対して評価して、不一致時にテスト名・期待／実際の判定・一致ルールを候補や稼働状態を変更せず報告する。詳細は [docs/cli.ja.md](docs/cli.ja.md) と [docs/operations.ja.md](docs/operations.ja.md) を参照（v0.45）。
- DHCP と IPv6 アドレッシングが DHCPv4 サーバー／リレイ／クライアントのリース割り当て・更新、DHCPv6-PD クライアント、更新された委譲プレフィックスを反映する LAN ルーター広告を提供し、`show system dhcp` と `show system router-advertisement` で状態を表示する。詳細は [docs/dhcp.ja.md](docs/dhcp.ja.md) を参照（v0.46）。
- QoS とトラフィック制御が class-of-service の分類、DSCP マーキング、トークンバケットポリシング、クラス別シェーピングを設定でき、QoS エンジンが混雑時のクラス別スループット、遅延、破棄、送出 DSCP を確認し、`show class-of-service` が設定済みクラスとクラシファイアを表示する。詳細は [docs/qos.ja.md](docs/qos.ja.md) を参照（v0.47）。
- PKI と証明書管理が CA チェーン、CRL、期限切れ、失効を検証し、期限通知、更新後の管理 TLS 再読み込みと VPN 再接続、`show security pki` 状態表示を提供する。詳細は [docs/pki.ja.md](docs/pki.ja.md) を参照（v0.48）。
- DHCP・IPv6 の実通信検証として、デーモン再起動をまたぐリース／委譲プレフィックス永続化、実 DHCPv4 クライアントと IPv6 RA 観測向けのライブ名前空間検証スクリプト、再起動／復元テストを追加する。詳細は [docs/dhcp.ja.md](docs/dhcp.ja.md) を参照（v0.48.1）。
- VPP データプレーンへの QoS 適用として、クラス／クラシファイアポリシーをプラグインへ出力し、IPv4/IPv6 DSCP マーキング、トークンバケットのレート／ポリシング、`show qos` のクラス別パケット／バイト／破棄統計を実装する。詳細は [docs/qos.ja.md](docs/qos.ja.md) を参照（v0.48.2）。
- IPS 検査範囲の検証として、検知後遮断タイミングとインライン判定遅延の指標、PCAP 再生時間／EVE タイムスタンプ／判定アダプター確認に対応したライブ Suricata スクリプト、新規フロー判定とパケット／ストリーム検査の対応範囲文書を追加する。詳細は [docs/suricata.ja.md](docs/suricata.ja.md) を参照（v0.48.3）。
- Junos 風 CLI の整合性として、`rollback load N` エイリアス、`commit confirmed` の既定 10 分、階層移動／編集／往復／ロールバックの共通テスト、CLI 整合性検証スクリプト、arca-router との動作差を記録した文書を追加する。詳細は [docs/cli-consistency.ja.md](docs/cli-consistency.ja.md) を参照（v0.48.4）。
- DHCP・IPv6 RA のエンドツーエンド試験として、arca-firewall 自身を UDP DHCPv4 応答サーバとする別クライアント取得・リレイ転送・更新・再起動永続化・DHCPv6-PD／RA 更新を追加する。詳細は [docs/dhcp.ja.md](docs/dhcp.ja.md) を参照（v0.48.5）。
- QoS の実測と対応範囲として、VPP／Go のマーキング・ポリシング・キューシェーピング・L2 対応を文書化し、未マーキング IPv4／IPv6 の一致 DSCP と未一致保持を検証し、ライブ QoS スクリプトに任意の iperf3／DSCP 測定を追加する。詳細は [docs/qos.ja.md](docs/qos.ja.md) を参照（v0.48.6）。
- リリース判定の自動化として、`make release-validation` で必須／任意チェックを集計し JSON・JUnit XML・Markdown の公開可否レポートを出力し、必須のスキップ／失敗で公開を阻止する自己試験を追加する。詳細は [docs/release-validation.ja.md](docs/release-validation.ja.md) を参照（v0.48.7）。
- VPP 処理範囲と並列性能の棚卸しとして、ルーティング／ブリッジ別 IPv4／IPv6 の処理主体・ロック・同期 I/O・未対応機能、ライブ基準値収集スクリプト、範囲テスト、ワーカー数 0／1／2／4 の測定条件を追加する。詳細は [docs/vpp-coverage.ja.md](docs/vpp-coverage.ja.md) を参照（v0.48.8）。
- IPS 判定待ちと転送ワーカーの分離として、上限付き非同期判定キュー／キャッシュと専用ワーカー、世代による古い判定の無効化、遅延／障害／満杯時の障害方針、無関係な確立済み通信のテストを追加する。詳細は [docs/suricata.ja.md](docs/suricata.ja.md) を参照（v0.48.9）。
- セッション・NAT・QoS の並列化として、セッション参照のグローバルロックを 64 本のストライプハッシュロックへ、NAT ポート割り当てをストライプ状ロックと回転ヒントへ変更し、QoS 無効時の分類／ロック省略と有効時の合計クラスレート維持、並行設定更新／統計参照テストを追加する。詳細は [docs/vpp-coverage.ja.md](docs/vpp-coverage.ja.md) を参照（v0.48.10）。
- IPS 初回パケット保持として、上限付き初回パケットバッファモデル／テスト（許可時の一度だけ配送、拒否、満杯／期限切れ／設定変更時の回収）と VPP バッファ／リロードフックを追加する。詳細は [docs/suricata.ja.md](docs/suricata.ja.md) を参照（v0.48.11）。
- IPS 判定の並列化として、複数判定ワーカー、フロー索引による重複抑止、非ブロッキング登録、並行／遅延／起動失敗テストを追加する。詳細は [docs/suricata.ja.md](docs/suricata.ja.md) を参照（v0.48.12）。
- ポリシー・NAT 検索とセッション期限管理として、ゾーンペア別ルール候補インデックスと段階的な上限付き期限回収、先頭一致／NAT 変換同等性回帰テストを追加する。詳細は [docs/performance.ja.md](docs/performance.ja.md) を参照（v0.48.13）。
- QoS の並列化として、ロックなし分類とクラス別レート制御ロックを分離し、ワーカー間の合計クラス上限維持と無関係クラス分離を並行／ソースフックテストで確認する。詳細は [docs/qos.ja.md](docs/qos.ja.md) を参照（v0.48.14）。
- データプレーンの監視と性能測定として、ワーカー数とシャード数の区別、パケット数・ロック待ち・IPS 判定カウンタの `show datapath`／Prometheus 公開、通信生成失敗・測定欠落を拒否するベンチマーク検証を追加する。詳細は [docs/vpp-coverage.ja.md](docs/vpp-coverage.ja.md) を参照（v0.48.15）。
- 読み取り専用 VPP Binary API として、CLI との統計／セッション比較、再起動時再接続モニター、一括読み取り／転送テスト、ラボ検証スクリプトを追加する。詳細は [docs/vpp-binary-api.ja.md](docs/vpp-binary-api.ja.md) を参照（v0.48.16）。
- IPS 初回パケット保持と転送再開として、非同期判定キューと上限付きバッファを組み合わせ、一度だけの許可再開、拒否破棄、回収、リロード時の古い判定無効化を追加する。詳細は [docs/suricata.ja.md](docs/suricata.ja.md) を参照（v0.48.17）。
- GoVPP と実 VPP の接続として、読み取り専用 `arca_fw.api` 定義、ハンドラ骨格、GoVPP 互換 RPC リーダーアダプターと API／RPC／セッションテストを追加する。実 VPP 26.10 の GoVPP 検証はラボ前提。詳細は [docs/vpp-binary-api.ja.md](docs/vpp-binary-api.ja.md) を参照（v0.48.18）。
- データプレーン統計の精度として、ノード別パケット観測数とシャードロック取得数・競合を `show datapath`、Go パーサ、Prometheus で分離し、照合テストを追加する。詳細は [docs/vpp-coverage.ja.md](docs/vpp-coverage.ja.md) を参照（v0.48.19）。
- IPS 判定経路の最適化として、VPP の判定キャッシュ／処理中要求をハッシュバケットで索引化して重複要求を抑止し、ワーカー起動失敗時は同期 I/O にフォールバックせず障害方針を適用する。詳細は [docs/suricata.ja.md](docs/suricata.ja.md) を参照（v0.48.20）。
- VPP プラグインの機能別分割として、セッション／NAT／QoS／IPS／統計／API の所有ヘッダ、ロック・バッファ所有と分割前後比較の文書化、単一翻訳単位維持を追加する。詳細は [docs/vpp-modules.ja.md](docs/vpp-modules.ja.md) を参照（v0.48.21）。
- [読み取り専用 VPP Binary API](docs/vpp-binary-api.ja.md) は `arca_fw.api` の生成とハンドラーのビルドを CMake に追加し、モックで比較処理を試験した。ハンドラー登録、セッション・QoS 応答、実 GoVPP 接続は v0.48.25 で完成させる（v0.48.22）。
- [IPS 初回パケット保持](docs/suricata.ja.md) は Go モデルで転送再開を試験し、VPP のルーティング・ブリッジ経路に判定処理とカウンタを追加した。実バッファの保持と元ワーカーでの転送再開は v0.48.25 で完成させる（v0.48.23）。
- データプレーン診断として、`show security flow drop-statistics`、上限付き `security flow traceoptions`、`show datapath`／Prometheus のワーカー別パケットカウンタと診断／トレース上限テストを追加する。詳細は [docs/diagnostics.ja.md](docs/diagnostics.ja.md) を参照（v0.48.24）。
- VPP Binary API と IPS の実処理統合として、生成読み取り専用ハンドラ登録と保留／拒否を区別した上限付き保持スロットを追加する。ローカルでは実 L3/L4 検証が `NOT_RUN` のため **Experimental** とし、ラボ前提とする。詳細は [docs/vpp-binary-api.ja.md](docs/vpp-binary-api.ja.md) と [docs/suricata.ja.md](docs/suricata.ja.md) を参照（v0.48.25）。
- 実装・検証範囲の棚卸しとして、機能追跡、検証区分、未接続箇所、残課題、サポート区分を [docs/feature-review.ja.md](docs/feature-review.ja.md) に記録する。v0.48.25 の Binary API、IPS、診断はローカルで L3/L4 が `NOT_RUN` のため **Experimental** を維持する（v0.48.26）。
- 日英文書と機能対応表として、目的別ドキュメント索引（[docs/README.ja.md](docs/README.ja.md)）、機能対応表（[docs/feature-matrix.ja.md](docs/feature-matrix.ja.md)）、CLI 対照表（[docs/cli-comparison.ja.md](docs/cli-comparison.ja.md)）、検証済み構成例（[docs/deployment-examples.ja.md](docs/deployment-examples.ja.md)）を公開し、現行候補の結果と過去測定を分離して必要な実通信試験を終えていない機能を `Experimental` と明記する（v0.49.1）。
- 自動ビルドと配布として、Debian 12/13 の CI ビルド／導入・実 VPP API スモークテスト、CycloneDX SBOM／ライセンスレビュー、GitHub Release のチェックサム／署名手順を追加する。ローカルの GitHub Actions 実行とキーレス署名は `NOT_RUN`。詳細は [docs/release-automation.ja.md](docs/release-automation.ja.md) と [docs/license-review.ja.md](docs/license-review.ja.md) を参照（v0.49.0）。
- ヘルスプローブ付きマルチ WAN リンクとポリシーベースルーティングが、回線状態と順序付きポリシーに従って新規フローを迂回し、メインテーブルのデフォルトルートを更新しつつ、固定セッション用の WAN 別テーブルルートを維持する。既存セッション、戻り経路、SNAT の扱いを明記する。詳細は [docs/routing.ja.md](docs/routing.ja.md) を参照（v0.34）。
- 透過型ブリッジファイアウォールがゾーン割り当て済み VPP インターフェースを L2 ブリッジドメインへ収容して端末の IP・ゲートウェイを変えずにゾーンポリシーとステートフルセッションを適用し、VLAN サブインターフェースをブリッジドメインごとに分離しつつ ARP と IPv6 ND／ICMPv6 エラーを通過させる。詳細は [docs/network.ja.md](docs/network.ja.md) を参照（v0.33）。
- 読み取り専用 SNMPv3/USM エージェントが CLI／Prometheus と整合する識別情報、HA、セッション、破棄、NAT、設定カウンタを公開し、対象・サイズ限定の PCAP キャプチャと秘密情報／キャプチャを既定で除外するサポートバンドルを提供する。詳細は [docs/telemetry.ja.md](docs/telemetry.ja.md) を参照（v0.32）。
- IPFIX フローエクスポートと Syslog セッションログ、セッション別パケット／バイトカウンタ、通信量上位、セッション／ポリシー絞り込み、パケット診断、JSON/XML 構造化表示と `no-more` に対応する。詳細は [docs/telemetry.ja.md](docs/telemetry.ja.md) を参照（v0.17）。
- HA は冗長 Witness の多数決クォーラム、アクティブをドレインして昇格を抑止するメンテナンスモード（ファイルまたは環境変数）、1 ノードずつのローリング更新手順に対応する。クォーラムが残る限り Witness 1 台停止でも転送を継続し、分断試験で両ノードが同時にアクティブにならないことを確認する。詳細は [docs/ha.ja.md](docs/ha.ja.md) を参照（v0.30）。
- HA 同期は差分同期と定期／失敗時の全体再同期に対応し、アクティブ／スタンバイのデータインターフェースに仮想 MAC を設定でき、経路監視により上流到達性障害時はアクティブを降格できる。詳細は [docs/ha.ja.md](docs/ha.ja.md) を参照（v0.18）。
- 外部認証が RADIUS、TACACS+、OIDC の利用者／グループを RBAC ロールへ対応付け、権限限定 API Bearer トークン（ロール＋read/configure/commit/restore スコープ、有効期限、失効）と mTLS クライアント証明書（CA＋CRL 失効）を REST／Web／gRPC API で適用する。詳細は [docs/history-rbac.ja.md](docs/history-rbac.ja.md) を参照（v0.31）。
- 設定リビジョン履歴、シークレットを伏せた監査ログ、CLI／NETCONF／gRPC 共通の RBAC、gRPC 管理 API を実装した。詳細は [docs/history-rbac.ja.md](docs/history-rbac.ja.md) を参照（v0.19）。
- 名前付き SNAT アドレスプール、Twice NAT、ヘアピン NAT を実装し、双方向のセッション変換と、既存フローを維持したプール枯渇時の変換失敗計上に対応した。詳細は [docs/nat.ja.md](docs/nat.ja.md) を参照（v0.20）。
- `security ike`（`proposal`、`policy`、`gateway`）と `security ipsec`（`proposal`、`policy`、`vpn`）の階層を分離し、プロポーザル／ポリシーを複数拠点で再利用でき、VPN を `st0.0` のような interfaces 管理トンネルへバインドして、保護対象通信をトンネルルートのみに留め WAN への平文フォールバックを防ぐ。詳細は [docs/ipsec.ja.md](docs/ipsec.ja.md) を参照（v0.28.1）。
- IPsec の NAT-T／ESP over UDP、証明書（RSA 署名）認証、IPv6 端点・セレクタ、複数トラフィックセレクタペアを実装した。トンネル停止時は保護対象通信をトンネルの drop ルートに留める。詳細は [docs/ipsec.ja.md](docs/ipsec.ja.md) を参照（v0.21）。
- Suricata インライン IPS モードは検知した 5-tuple フローを遮断し、検査障害時のフェイルオープン／フェイルクローズと通知に対応する。脅威情報フィードは IPv4/IPv6/CIDR の送信元ブロックを登録し、更新失敗時に前回の正常データを保持する。詳細は [docs/suricata.ja.md](docs/suricata.ja.md) と [docs/threat-feeds.ja.md](docs/threat-feeds.ja.md) を参照（v0.22）。
- 認証付き HTTPS Web UI がダッシュボード、ポリシー／NAT へのセッション追跡、ゾーンマトリクス、ネットワーク／システム／監査表示、共有ロックと RBAC／CSRF 検証付きの候補編集（Compare、Commit Check、Commit Confirmed、Commit）を提供する。詳細は [docs/web-ui.ja.md](docs/web-ui.ja.md) を参照（v0.23）。
- 認証付き HTTPS REST API が冪等な完全設定適用と検証（無効更新時の安全性を含む）を提供し、Terraform プロバイダーと Ansible モジュールを追加した。詳細は [docs/rest-api.ja.md](docs/rest-api.ja.md) を参照（v0.24）。
- arca-router と共通の経路設定階層（`routing-options`、`protocols`、`policy-options`、`routing-instances`）が ECMP 付き静的ルート、BGP グループ／ネイバー／ネットワーク、OSPF インターフェース、BFD プロファイル、prefix-list、policy-statement、VRF に対応し、静的・動的ルートの next-hop IP、出力インターフェース、ECMP パス、VRF テーブル ID を VPP FIB へ反映して `show route`／`show bgp summary` で確認できる。詳細は [docs/routing.ja.md](docs/routing.ja.md) を参照（v0.28）。
- FRR 連携が BGP／OSPF／BFD 設定を生成し変更時に FRR をリロード、vtysh から学習ルートを読み取ってゾーン対応付きで VPP FIB へ同期し、ルート変更・収束後に正しいゾーンポリシーを適用する。詳細は [docs/routing.ja.md](docs/routing.ja.md) を参照（v0.25）。
- Debian 12／13 amd64 向けの短時間負荷・障害復旧・更新・切り戻しの運用ベースライン手順と結果を再現スクリプト付きで公開し、README と機能別ガイドの制約を整理した。詳細は [docs/operations.ja.md](docs/operations.ja.md) を参照（v0.26）。
- NAT ルールセット（`security nat source|destination|static rule-set`）が変換順序を保持し、再利用可能な `security screen ids-option` プロファイルを複数ゾーンで共有でき、ゾーンの `host-inbound-traffic` 許可と `to-zone local` ポリシーを組み合わせて装置宛て通信を制御できる。詳細は [docs/nat.ja.md](docs/nat.ja.md)、[docs/dos.ja.md](docs/dos.ja.md)、[docs/management.ja.md](docs/management.ja.md) を参照（v0.27.1）。
- インターフェース管理の統合により `interfaces … unit … family …` を arca-router と揃え、IPv4/IPv6 アドレス、MTU、VLAN ID、リンク集約（`ae`）、IPIP トンネル（`st`）を設定できる。VPP インターフェースを作成し、VPP 再起動後もインターフェースとゾーン／VRF 割り当てを自動復旧する。詳細は [docs/network.ja.md](docs/network.ja.md) を参照（v0.27）。
- 共通の設定階層スキーマが全設定階層の `edit`/`up`/`top`、相対 `set`/`delete`、階層別 `show`、補完、`?`、一意な省略入力、設定表示を統一し、従来の短縮構文も互換エイリアスとして維持する。詳細は [docs/cli.ja.md](docs/cli.ja.md) を参照（v0.26.1）。
- VPP プラグインはセッション、NAT ポート状態、ルール／NAT カウンタ、ゾーン／Screen 保護を 64 個のロック保護シャードへ分割し、世代チェック付きグローバルセッションインデックスで双方向セッションの所有権を、グローバルな NAT ポート所有ハッシュで SNAT ポートの一意性を維持する。設定リロード／CLI は全シャードロックを順序取得し、`show rules` はシャード別カウンタを集計する。詳細は [docs/performance.ja.md](docs/performance.ja.md) を参照（v0.29）。
- VPP プラグインは複数 VPP ワーカーに対応し、共有状態をスレッドセーフに保護する。ワーカー数別のスループット、接続/秒、セッション数、p99 遅延のラボ測定結果は [docs/performance.ja.md](docs/performance.ja.md) に公開（v0.12）。HA はセッションを差分同期し、定期および失敗時に全体再同期する（v0.18）。

## v0.49.2 以降の開発計画案

v0.49.1 の状況: 日英文書を目的別索引（[docs/README.ja.md](docs/README.ja.md)）、機能対応表（[docs/feature-matrix.ja.md](docs/feature-matrix.ja.md)）、CLI 対照表（[docs/cli-comparison.ja.md](docs/cli-comparison.ja.md)）、構成例（[docs/deployment-examples.ja.md](docs/deployment-examples.ja.md)）として整備した。Debian 12 / VPP 26.10 の API 結合試験で 0・1・64・65・1,000 件のインポート済みセッションを CLI と照合した（L3）。[検証手順と制約](docs/vpp-binary-api.ja.md)を参照。Debian 12/13 の CI ワークフロー、SBOM、ライセンスレビュー、リリース成果物のチェックサム／署名手順は実装済みだが、実際の GitHub Actions 実行とキーレス署名はローカルでは `NOT_RUN`。IPS 初回配送（L4）と Debian 12/13 の CI／ラボ実行は合格まで未完了。

v0.48.24 で新機能の追加を一区切りとし、v0.48.25～26 で既存機能の実装と検証の不足を解消する。v0.49 系はリリース準備と品質保証を優先する。VPP プラグインの実処理の分割は、転送性能と動作の同等性を確認しながら段階的に進める。

バージョンは開発順序の目安で、リリース日は未定。設定履歴、監視、API は arca-router と操作方法を揃える方針とする。

| 段階 | 開発範囲 | 完了条件 |
| --- | --- | --- |
| v0.49.2 | Debian 12/13・VPP 結合試験と VPP 残課題 | 両 OS で HA、VPN、経路切り替え、DHCP、QoS、IPS、Web UI、Terraform、Ansible を実行し、下記の VPP 残課題（IPS 保持パケットの C 側実再投入、`vppctl` から Binary API への移行、設定リロードのダブルバッファ化）を完了する。環境・手順・判定結果を v0.48.7 の報告書に集約し、サポート対象の実通信試験をリリース時必須とする |
| v0.49.3 | VPP・IPS・HA 改善版（配布候補） | v0.49.2 で進めた Binary API、設定更新、初回配送、HA 差分同期を統合する。両 OS の配布候補で必須試験を満たし、TRex の未着と未検証範囲を報告する |
| v0.49.4 | 管理経路間の整合性（配布候補） | [Debian 12/13 検証記録](docs/management-consistency.ja.md)：CLI・Web UI・NETCONF・REST・gRPC・gNMI の共通設定、RBAC、共有ロック、確定待ちの競合、IaC 再適用、バックアップ復元後のルール順序と参照関係を確認。各 OS で単発 UDP 8 送信・6 受信・2 拒否。HA 中の IaC は未検証 |
| v0.49.5 | 装置ごとの機能・依存関係診断（配布候補） | [Debian 12/13 検証](docs/capabilities.ja.md)：`show system capabilities` と Web UI の 9 項目が一致。NAT64 プラグイン、FRR、IPS 判定器の不足時に `commit check` と `commit` が該当設定と理由を表示。実 FRR 正常系は未検証 |
| v0.49.6 | 設定と稼働状態の差分検知（配布候補） | [Debian 12/13 検証](docs/configuration-drift.ja.md)：`show system configuration-drift` で VPP・FRR・nftables の同件数の変更を検出。`request system reconcile` の確認値、権限拒否、復旧後の再照合と監査記録を確認。HA 切り替え中の操作は未検証 |
| v0.49.7 | 検証プロファイル | タグ作成前に `release.yml` の暫定的な `release_ready=true` を削除し、既定を `false` に戻す。`development`、`ci`、`release` ごとに必須試験を定義し、実通信を含む必須試験の欠落・スキップ・失敗時に公開されないことを自動試験する |
| v0.49.8 | データプレーン整合性とリソース警報 | `show security dataplane consistency` で設定世代、セッション索引、NAT ポート所有、IPS キュー、HA 同期を確認する。セッション・NAT・バッファ・キューの使用率に応じた警告、重大警報、復旧を `show system alarms` で検証する |
| v0.50.0 | 安定版候補の機能凍結と最終検証 | 配布候補で `release` プロファイルを実行し、v0.41 の試験条件で性能と復旧時間を測定する。HA・セキュリティ・互換性の結果も公開し、v0.48.0 からの更新、切り戻し、バックアップ復元を確認する |
| v1.0.0 | 安定版公開 | 下記のリリース基準を満たし、対応範囲、既知の制約、互換性方針とともに検証済みパッケージを公開する |

### 検証範囲と公開判定

v0.49.1 の機能対応表と検証報告書に、対象バージョン、環境、検証区分、結果、制約を記録する。区分は L0 ソース確認、L1 単体試験、L2 モデル・モック、L3 実プロセス結合、L4 VPP 実通信、L5 物理 NIC、L6 長時間負荷とする。GoVPP の実接続には L3、IPS 初回パケットの配送には L4 の結果を必要とする。

- `development`：Go テストと `go vet` を必須とする。ラボ試験は任意とし、未実施の理由を記録する。
- `ci`：開発用の必須試験に加え、競合検出、VPP プラグインのビルド、DEB の作成・導入を必須とする。
- `release`：v0.49.3～v0.49.6 は同一コミットの開発用必須試験と CI 全件の合格を公開条件とし、検証が残る機能は Experimental と明記する。v0.49.7 以降はさらに Debian 12/13 で VPP 実通信、HA、性能測定、サポート対象の IPS・DHCP・QoS 等の実通信試験を必須とする。

### v0.48.25～26 の完了条件

- **Binary API（L3）:** VPP 26.10 に読み取り専用ハンドラーを登録する。生成した GoVPP バインディングで実 API ソケットに接続し、既知の通信で統計・セッション・QoS の応答内容を CLI と照合する。VPP 再起動後の再接続も確認する。
- **IPS（L4）:** 保留と拒否を区別し、保持量・時間を制限して実 VPP バッファを管理する。IPv4/IPv6 のルーティング・透過ブリッジで、許可時は元ワーカーから単発 UDP と初回 TCP SYN が再送なしで一度だけ届き、拒否時は届かないことを確認する。満杯・期限切れ・設定変更時の回収と古い判定の無効化を検証する。
- **棚卸し:** 空実装、未登録・未使用の処理、ビルド対象外のコード、実処理に反映されない設定、モデル・モック依存の試験、API・文書と実装の差異を確認する。未実施の試験は理由を記録し、実通信の証拠がない機能を実通信確認済みとしない。

### v0.49 系の VPP 検証環境

- **v0.49.0:** CI で Binary API と Go バインディングを生成し、ビルドしたプラグインを VPP にロードして API 登録と実際の統計取得を確認する。モック試験の成功やソケットの存在だけでは合格としない。
- **v0.49.1:** 機能対応表で現行仕様と過去の測定結果を分ける。必要な実通信試験を終えていない機能は安定版のサポート範囲から外し、提供する場合は `Experimental` と明記する。
- **v0.49.2:** Debian 12/13 でクライアント、HA ペア、Witness、上流ルーター、サーバーを含むラボを再構築できるようにする。構成、起動・試験・撤去手順を公開し、v0.48.24 の診断と v0.48.25 の実接続・実通信試験を配布候補で再実施する。

### v0.49.2 の VPP 開発と v0.49.3 配布候補

以下は開発中の検証記録。v0.49.3 の公開判定は上記の暫定基準を使用する。

Experimental: [GoVPP](docs/vpp-binary-api.ja.md) を本番の接続追跡統計・セッション取得・QoS 表示・HA リース更新・動的送信元ブロック一覧の一括更新・HA セッション差分適用に組み込んだ。読み取り再接続・連続更新（L3）、IPv4/IPv6 ルーティング UDP の遮断・解除・リース失効・差分追加と削除による配送変化・CLI 照合（L4）は Debian 12 でワーカー 0/1/2/4、Debian 13 で 0/1/2 に合格。HA ペア切り替え、負荷時の影響、残りの通信構成は未検証。

v0.49.1 時点で完了済みの項目（`vpp-plugin/arca_fw.c`、`arca_fw_api_handlers.c`、`arca_fw_snapshot.h`）: 全 6 ノードの `nexts_buf[VLIB_FRAME_SIZE]` スタック化、キャッシュライン整列した `arca_shard_t` とワーカー別 `arca_worker_stats_t`、`fw_shard_lock_timed` の `clib_spinlock_trylock` 高速経路、`hash_lookup` の `clib_bihash` ロックフリー化と `fw_owner_shard_hint4`/`6`、2 パケット先プリフェッチ、`n_blocks_active`/`n_flow_blocks_active` による空ブロック表バイパス、非 NAT セッションの `fw_session_add_keys`/`del_keys` 重複削減、動的ブロック表専用の `clib_rwlock_t block_lock`、ワーカー別イベントリング（`arca_worker_events_t`）、カーソル式 `arca_fw_api_snapshot_qos`、`inline_verdict_async` の `pthread_mutex_trylock` 非ブロッキング化、`ips_buffer_lock` 外での `vlib_buffer_contents` コピー。

HA 差分同期の IPv4/IPv6 ルーティング TCP は Debian 12・13（各 4 ワーカー）で初回 SYN、双方向通信、両側からの FIN・RST とセッション解放を確認。両環境で CLI 設定からの IPv4 DNAT・SNAT ルール選択、TCP 正常切断、UDP 往復にも合格（L4）。タグなし透過ブリッジと VLAN 100/200 の分離は IPv4/IPv6 UDP・TCP とも Debian 12（0/1/2/4 ワーカー）・13（0/1/2 ワーカー）で L4 合格。[試験アダプターによる IPS 初回配送](docs/suricata.ja.md)は両 OS の 4 ワーカーで原子操作への変更後も合格。

IPS 判定待ちの IPv4 DNAT は上記 7 構成で UDP 往復・TCP 初回 SYN と正常切断・両プロトコルの拒否に合格（L4、試験アダプター）。同一マッピングの並行再利用は未検証。

IPS 判定期限は全 7 構成の両経路で L4 合格（IPv4 UDP、試験アダプター）。キュー待ち後の遅延許可・部分応答で期限を過ぎても、後続パケットを新たに判定することを確認。障害時の `pass`／`drop` はタイムアウト・応答前切断・明示拒否の 364 ケースで L4 合格。実 Suricata の停止は未検証。

CLI 保存設定の再読み込みからデーモンの判定ソケット、試験用 `verdict-command`、実 VPP の配送と運用表示まで、上記 7 構成で計 252 試行に合格（L4）。Suricata 7.0.10 のオフライン PCAP 解析と EVE 障害・再試行・復旧は UDP 84 件で合格。リアルタイムキャプチャと検知後のフロー遮断・期限解除は IPv4/IPv6 UDP 112 件で合格。プロセス停止検知は未検証。

遮断表更新の再試行は送信元表で L2。API 2.4.0 のフロー表一括切替は 1,024 件の実ソケット試験（L3）と Debian 12/13 全 7 構成の不正更新拒否・旧表維持・再試行 UDP 140 件（L4）に合格。旧版 CLI では原子性を保証しない。

[設定更新と HA の測定](docs/vpp-binary-api.ja.md)：設定更新とリース変更から全シャードロックを除去。セッション走査中の VPP バリアは残る。両 OS の 4 ワーカーで commit 時間が短縮、Debian 13 の UDP p99 は増加。各 VM 内の VPP ペアで手動の切り替え・切り戻しに合格（L4）。Witness 自動選出、TCP 切断中の切り替え、同条件の v0.48.10 比較は NOT_RUN。

使用中セッションのビットマップ導入後、SNAT 1 フローで全 7 構成の更新時間が短縮（L4）。変更前後計 13,008 件の損失 0。Debian 12・4 ワーカーの UDP p99 は 11.160 → 11.345 ms に増加。8,192 件からの選択削除は機能確認のみ。

Go の IPS 判定キューで評価中の要求を容量と重複抑止の対象に追加。飽和・同一フローの再登録・リロード世代分離を race 有効で 100 回確認（L2）。VPP は判定用 mutex を廃止。1 スレッドへの 65 要求集中時に 64 件保持、超過 1 件、更新後の残留 0（L4）。

ルール・NAT 索引導入後、8,192 セッション保持中の commit は全 7 構成で短縮（L4）。別の SNAT 1 フローの UDP p99 は 22.98～29.74 ms → 10.66～11.99 ms。変更前後で 59,589 件の損失 0。別試験で全 8,192 フローと SNAT 1 フローに送信し、420 回の commit 中に 465,475 件を全件受信（L4）。長時間負荷は NOT_RUN。

差分更新に逆引き索引による即時削除、カウンタの差分移行、未登録 feature のみの有効化を導入。両 OS の 0/1/2/4 ワーカーで平均 commit 時間の中央値は短縮し、変更前後で 1,063,148 件の損失 0（L4）。UDP p99 は 5 構成で増加。更新候補の検査中はバリアが残り、5 ms 目標は未達。

[遅延の切り分け](docs/vpp-binary-api.ja.md)：`show rules` の暗黙のバリアを除去。4 ワーカーの更新バリア保持時間は中央値約 1.1 ms。通常版の 8 構成で UDP p99 は既定 AF_PACKET V3 が 8.54～12.91 ms、試験用 V2 が 0.84～3.58 ms（L4）。既定での 5 ms 目標と 4 ワーカーでの commit 25 ms 目標は未達。運用設定は変更していない。

追試（Experimental）：内部状態の JSON 保存を軽量化し、4 ワーカーの平均 commit 時間の中央値は 21.859～24.071 ms（4/4 構成で 25 ms 以下）。V2 を選択可能にした。既定 V3 の遅延目標は未達。単一 Witness と同一 VM 内の 2 系で UDP SNAT の自動切り替えを確認。別ホスト障害は未検証。

同一 VM の補助測定：32k・64k pps で V2 の UDP p99 中央値は 5 ms 以下、平均 commit は一部 25 ms 超。[別 VM の自動昇格](docs/ha.ja.md)は両方向で確認（Manager 停止、ローカル仮想端末）。VM 停止・共通 L2 の収束は未検証。

v0.49.3 配布候補で新規 AF_PACKET ポートの既定を V2 に変更。既存ポートは再作成まで変わらない。`ARCA_VPP_AF_PACKET=default` で VPP 既定（26.10 では V3）に戻せる。

別 VM の [TRex STL 追試](docs/vpp-binary-api.ja.md)（128k / 256k pps、定常・commit）では Debian 12 の V2 が 12/12 全件配送、V3 は 12/12 未着あり。V2 の高負荷 commit は 25 ms 超。第三 VM に単一 Witness と端末を置いた試験では、同じ TCP 接続・UDP ソケットで両方向の昇格後に通信を確認。実スイッチ収束、VM 電源断、物理 NIC は未検証。

v0.49.2 では Debian 12/13 ラボ試験と並行して、次の 3 件を完了する。

1. **IPS 保持パケットの C 側実再投入とロックフリー受け渡し（`vpp-plugin/arca_fw.c`）:** 保持スロット（`arca_ips_held_t`）から `vlib_buffer_alloc` でバッファを復元し、`vlib_put_frame_to_node` または `vlib_frame_queue` で元の転送ワーカー（`h->worker`）へ実再投入する処理を実装する。あわせて共有 `ips_buffer_lock`／`verdict_mu` の競合をワーカー別ロックフリーリングまたはワーカー別スロットへ分離する。**完了条件（L4）:** Debian 12/13・VPP 26.10 で `scripts/vpp-ips-live-validation.sh` に合格し、IPv4／IPv6 のルーティング・透過ブリッジで単発 UDP と初回 TCP SYN が許可時に再送なしで一度だけ届き、拒否時は届かず、満杯・期限切れ・リロード時の回収と古い判定の無効化が成立すること。
2. **コントロールプレーンの `vppctl` から Binary API への移行（`internal/dataplane/vpp.go`、`vpp-plugin/arca_fw.api`、`vpp-plugin/arca_fw_api_handlers.c`）:** 読み取り専用 `arca_fw.api`（GoVPP）を `VPPDataPlane` の統計・セッション・QoS 取得の本番経路に昇格させ（VPP 再起動後の自動再接続を含む）、高頻度な操作（HA リース更新、セッション差分同期、動的ブロック追加・削除）を Binary API RPC へ移行して `exec.Command("vppctl", ...)` の fork/exec 負荷と VPP メインスレッドの CLI 占有を解消する。**完了条件（L3）:** 実通信下で GoVPP 読み取りと CLI スナップショットが一致して VPP 再起動後に再接続でき、Debian 12/13 で高頻度な HA／ブロック更新が CLI 互換を保ったまま Binary API 経由で完了すること。
3. **設定リロードの停止時間短縮（`vpp-plugin/arca_fw.c`）:** `update` 時の `lock_all_shards()`（ルール／NAT／PBR／CGNAT 配列の書き換え中に全 64 シャードを停止）を、不変スナップショットのダブルバッファと世代ポインタ切替（または最小限の `vlib_worker_thread_barrier_sync` によるポインタ入替）へ置き換える。**完了条件（L4）:** Debian 12/13 でワーカー数 0／1／2／4 の並行 `commit` 中のパケット損失と p99 遅延を v0.48.10 基準と比較記録し、影響を受けない既存セッション、NAT ポート所有、変更のないルール／NAT カウンタが維持されること。

### VPP とマルチワーカーの受け入れ条件

v0.48.10 を比較基準とし、各変更後に同じ条件で測定する。測定結果に基づいて最適化の範囲を決める。

- パケットごとの判定・書き換え・帯域制御には VPP 標準機能または `arca_fw` を使う。キューによるシェーピングと透過ブリッジの QoS は実際に適用できる経路を明記する。Go 側のシミュレーションのみで転送対応と判定しない。設定管理、経路制御、DHCP のリース管理、外部サービス連携は転送処理から分離する。
- 同一の機材・RX キュー割り当て条件でワーカー数 0（メインのみ）・1・2・4 を比較する。ワーカー別の処理件数、ロック待ち時間、転送量、新規接続数/秒、損失、p99 遅延を記録する。設定反映、セッション一覧取得、HA 同期、IPS 判定遅延の影響を個別に測る。
- 往復が異なるワーカーに届く場合もセッションの二重作成、NAT ポートの重複割り当て、帯域上限のワーカー数倍への増加がないことを確認する。判定待ち中の設定変更や期限切れ後に届いた古い応答で転送を再開しない。v0.49.2 で再試験し、未測定の構成は明記する。

### arca-router との CLI 共通化試験

[arca-router の v1.8～v1.12 計画](https://github.com/akam1o/arca-router/blob/main/ROADMAP.ja.md) と共通の操作例を用意し、各製品で同じ入力から期待する設定と動作が得られるかを検証する。

- **v0.26.1:** `[edit …]` の別行表示、名前付き階層の `up`、Tab・`?`・省略入力、`run show`、パイプ処理、`load` / `save` を試験する。`rollback N` は候補への復元を維持する。arca-router v1.7 での同等操作は `rollback load N` であり、即時適用の `rollback N` と区別する。
- **v0.27～v0.28:** `interfaces … unit … family …`、静的経路、BGP、OSPF、VRF、経路ポリシーの例を共有する。`show interfaces terse`、`show route`、`show bgp summary` の絞り込みと表示項目を照合する。
- **v0.29 以降:** 入力解析・補完・階層移動・設定表示を共通 Go モジュールに切り出せるか評価する。SRX 固有のセキュリティ階層、設定の永続化、確定処理、転送への反映は製品側で管理する。

### v0.29 以降の新機能に共通する CLI 受け入れ条件

- SRX 風の設定階層を共通スキーマに定義する。arca-router と共通の機能は語順と階層を揃え、動作が異なる場合は日英の使用例に明記する。
- 最上位からの入力と `edit` 後の相対入力で同じ候補設定が得られることを確認する。従来の短縮構文は互換エイリアスとして維持する。
- `show configuration | display set` の出力を空の候補設定に読み戻し、設定値・ルール順序・有効状態が一致することを確認する。共有ロック、`commit check`、`commit confirmed`、`rollback` も回帰試験に含める。

### 性能測定の目標案

短時間の個別試験で、転送 10 Gbps、新規接続 10 万件/秒、同時セッション 100 万件、NAT セッション 50 万件、ポリシー 1 万件、アドレスオブジェクト 10 万件、HA 切り替え時の通信中断 1 秒以内を目安とする。実測値や一括達成の保証ではない。CPU、NIC、ワーカー数、パケット長・混合比、使用機能とともに結果を記録する。

### v0.13.1 の CLI 受け入れ試験（v0.13.1 で確認済み）

1. `up` は名前を含む階層単位で戻る。`security-zone trust` から `security zones` へ、`policy allow-web` から該当するゾーンの組へ戻ることを確認する。`[edit …]` は入力プロンプトの前の行に表示する。
2. 設定モードの `show` は現在の階層だけを表示する。`show | display set` の相対コマンドを同じ階層で再適用しても差分が生じない。
3. `load set` と `load set terminal` は既存の候補設定にコマンドを適用し、入力エラー時には変更を残さない。`load override` は候補設定全体を置き換える。
4. ゾーン設定では `interfaces` を標準とし、従来の `interface` と同じ結果になることを確認する。省略入力は一意に決まる場合だけ受け付ける。
5. `commit and-quit` は成功時だけ設定モードを終了する。`match`、`except`、`count` をパイプで連結し、絞り込み後の件数を確認する。

### 後続の CLI 拡張と確認項目

- **v0.14（v0.14.0 で確認済み）:** `security address-book global` 配下に名前付きアドレス、`dns-name`、`address-set` を定義し、ポリシーから名前で直接参照する。`any`、`[ office-a office-b ]`、組み込みアプリケーション（`arca-https` など）の一致判定を確認する。`description`、`scheduler-name`、`then log session-init` / `session-close` を個別に設定し、時間帯とログ出力を検証する。
- **v0.17（v0.17.0 で確認済み）:** `show security policies` の詳細・ヒット数・ゾーン別表示と、`show security flow session` の集計・プレフィックス・ポート・プロトコル別の絞り込みを実データと照合する。`display json`、`display xml`、`no-more` に対応する。
- **v0.19（v0.19.0 で確認済み）:** `commit comment` と `show system commit` で履歴を追跡する。`rollback 0` で未確定の編集を破棄し、`rollback 1` と `show | compare rollback 1` で前世代の復元と差分を検証する。`load merge terminal` と `save` による設定の入出力も確認する。

### v0.13 の CLI 受け入れ試験（v0.13.0 で確認済み）

1. `security zones`、`security policies`、`security address-book`、`applications` で Tab 補完と `?` が現在の階層に合った候補を示す。履歴からコマンドを再編集できる。
2. `edit`、`up`、`top` で移動し、`set` / `delete` で `match` と `then` を個別に編集する。`run show security policies` で稼働状態を確認し、`show | compare` で未適用の差分を確認する。
3. `insert`、`activate`、`deactivate`、`rename` でポリシーを編集し、`commit check` と `commit` 後に優先順位と有効状態が判定に反映されることを確認する。
4. `show configuration | display set` の出力を `load set` で空の候補設定に読み戻す。`load merge` と `load override` の差を検証し、旧構文でも同じポリシーを再現する。

## v1.0 のリリース基準案

上記の全機能を必須とはせず、安定版としてサポートする範囲を明示し、以下を満たすことを条件とする。

- 必須試験はすべて `PASS` とする。`FAIL`、`ERROR`、`SKIP`、`NOT_RUN`、`UNSUPPORTED` を区別し、必須項目に結果の欠落や `PASS` 以外の状態があれば公開を保留する。
- Debian 12/13 amd64 で VPP プラグインのビルド・起動と DEB の新規導入を確認する。IPv4/IPv6 転送、NAT 変換・枯渇、ポリシー変更の影響を受けない既存通信の維持を実通信で検証する。
- 管理経路ごとの RBAC、`commit confirmed` の期限切れ、`rollback rescue` による管理接続の復旧を確認する。
- `LICENSE`、`SECURITY.md`、日英の導入・運用ガイド、リリースノート、署名付き配布物と検証手順を公開する。

- 拒否すべき通信、VPN の平文流出防止、設定の自動復旧、HA 切り替えを含む受け入れ試験に合格する。
- 機器構成と負荷条件ごとに性能・復旧時間の合格基準を事前に定め、再現手順と測定結果を公開する。
- CLI・設定・API の互換性方針、更新・切り戻し・バックアップ復元の手順を公開し、対応環境で検証する。

## v1.0 リリース後の計画案

**168 時間（7 日間）の連続負荷試験は v1.0 公開後に実施し、v1.0 のリリース条件には含めない。** メモリ使用量、セッションと NAT 資源の回収、パケット損失、遅延、HA 同期の推移を記録し、試験条件と結果を公開する。

| 段階 | 検討する機能 |
| --- | --- |
| v1.1 | 仮想ファイアウォール（Logical Systems）：テナントごとの設定・セッション・権限・資源の分離 |
| v1.2 | L7 アプリケーション識別とポリシー連携 |
| v1.3 | arca-dns 連携、DNS プロキシ、DNS セキュリティ、URL フィルタリング |
| v1.4 | Kubernetes・OpenStack 連携、ラベルやタグに基づく動的アドレスグループ、arca-lb の VIP を参照するポリシー |
| v1.5 | 集中管理基盤（arca-manager 構想）との連携、共有オブジェクト、段階的な設定配布、装置認証と自動復旧を備えたゼロタッチ導入 |
| v1.6 | EVPN／VXLAN セキュリティゲートウェイ：VNI と VRF・ゾーンの対応付け、テナント間通信の検査 |
| v1.7 | リモートアクセス VPN の拡張：WireGuard の IPv6 対応、IKEv2 の動的クライアント、ローミング |
| v1.8 | マルチ WAN／SD-WAN：Junos RPM 風のプローブで VRF 別に遅延・ジッター・損失を測定し、回線選択と切り替え時のセッション管理に利用する |
| v1.9 | arca-lake 連携：セッション、NAT、脅威検知、監査ログの長期保存とポリシー別検索 |
| v1.10 | 利用者 ID による通信制御：VPN・ディレクトリの利用者やグループを通信元に対応付け、期限切れ時に解除する |
| v1.11 | ポリシーのライフサイクル管理：永続 UUID、変更者、最終ヒット日時、レビュー期限、一時許可の自動失効 |
| v1.12 | 設定グループと外部アーカイブ：`apply-groups` による継承、`display inheritance`、確定時の自動バックアップと失敗通知 |
| 時期未定 | `configure private` による管理者別の候補編集と競合検出、宣言的なコミットポリシーによる管理接続の保護 |
| 時期未定 | 障害・復旧・証明書期限・設定変更の外部通知（Webhook、SMTP、Alertmanager など）と重複抑制 |
| 時期未定 | VPP Binary API の設定更新・HA 同期への拡張、インライン IPS のパケット内容・ストリーム検査、キューによるシェーピングと優先制御 |
| v2.0 | 次世代ファイアウォール（NGFW）としてアプリケーション制御・脅威対策・分析を統合し、arca-router の FlowSpec と連携 |

## v0.10 までの当初の計画と受け入れ条件

以下は当初の目標であり、試験結果は各機能のドキュメントと[安定性試験](docs/stability.ja.md)に記載する。

| 段階 | 開発範囲 | 完了条件 |
| --- | --- | --- |
| 技術検証 | VPP によるセッション追跡とポリシー更新 | 2 ゾーンの試験を再現でき、採用するデータプレーンと制約を設計記録に残す |
| v0.1 | IPv4 のステートフル検査、`arcafwctl`、設定の自動復旧 | 下記の通信試験と復旧試験に合格する |
| v0.2 | アドレス帳、アプリケーションセット、ポリシーの運用 | 複数のルールが一致する場合に、適用したルールと判定理由を確認できる。未定義の参照は適用前に検出する |
| v0.3 | IPv4 の SNAT、DNAT、静的 NAT | 変換前後のアドレスとポートを同じセッションで確認できる。変換用ポートが枯渇しても既存の通信を維持し、新規の変換失敗を記録する |
| v0.4 | IPv6、ICMPv6、デュアルスタック | IPv6 でも v0.1 の通信試験に合格し、近隣探索と経路 MTU 探索が機能する |
| v0.5 | セッション開始・終了ログ、Prometheus、設定のバックアップと復元 | 許可・拒否件数とセッション数を監視できる。別のホストに設定を復元し、同じ通信試験に合格する |
| v0.6 | 単体構成の安定性検証 | 対応環境ごとにインストール、更新、切り戻し、障害復旧、長時間負荷試験を実施し、結果と既知の制約、CLI と設定の互換性方針を公開する |
| v0.7 | Active/Standby HA・Session Sync | 切り替え後も同期済みの TCP 接続と NAT の対応情報を維持し、二重稼働を防ぐ |
| v0.8 | 拠点間 IPsec VPN（IKEv2） | 鍵の更新中も接続を維持し、トンネル停止時に保護対象の通信を平文で送信しない |
| v0.9 | NETCONF | CLI と設定ロックを共有し、未確定の変更を期限切れで自動的に戻す |
| v0.10 | Suricata IDS/IPS 連携 | IDS での検知と IPS での遮断を確認し、検査停止時の転送方針を検証する |

## 技術検証：VPP の採用条件

`trust` と `untrust` に端末を 1 台ずつ置き、往復とも試験対象のファイアウォールを経由させる。静的経路を使い、NAT を無効にして、ポリシー判定とセッション追跡を個別に確認する。

1. VPP の既存機能で、許可した接続の応答と逆方向の新規接続を区別できるか確認する。複数のワーカーを使う場合も同じ試験を行う。
2. 通信中に許可ルールを削除し、既存セッションの失効、新規接続の拒否、更新中のパケットの扱いを記録する。データプレーンの再起動時は、ポリシーの復元前に転送が始まらないことを確認する。
3. CPU、NIC、ワーカー数、パケット長、ルール数を記録し、スループット、新規接続数/秒、同時セッション数、遅延の p99 を測定する。

VPP を第一候補とする。既存機能で v0.1 の条件を満たせない場合は、VPP プラグインの追加と Linux の nftables / conntrack を同じ試験で比較する。採用理由と残る制約を記録してから実装に進む。

## v0.1 の受け入れ試験

`arca-firewalld` が設定を永続化し、`arcafwctl` から対話形式と単発コマンドの両方で操作できるようにする。転送トラフィックと装置自身への管理通信には別々の許可条件を設ける。

### 通信とセッション

- インターフェースをゾーンに割り当て、送信元・宛先ゾーンの組ごとに上から最初に一致したルールを適用する。一致しない通信とゾーン未割り当てのインターフェースからの転送は拒否する。
- `trust` から `untrust` への TCP/443 だけを許可する。接続と応答が通り、逆方向の新規接続と TCP/80 が拒否されることを両端で確認する。
- UDP と ICMP Echo は個別のルールで試験する。セッションの有効期間内は対応する応答を許可し、失効後に届いた応答は拒否する。
- 許可ルールを削除してコミットすると、該当する既存セッションも失効する。セッションテーブルが満杯のときは、追跡できない新規通信を拒否し、拒否件数を記録する。
- `arcafwctl show security policies` でルールごとの一致件数を、`arcafwctl show security flow session` で通信の両端、プロトコル、適用ルール、有効期限を確認する。

### 設定変更と復旧

1. `configure` で候補設定を編集し、`show | compare` と `commit check` で差分と妥当性を確認する。この段階では転送動作を変えない。
2. 管理接続を遮断する変更を `commit confirmed 5` で適用する。5 分以内に `commit` で確定しなければ、直前の確定済み設定に自動で戻り、再接続できることを確認する。
3. 確定待ちの間に CLI を切断する場合とデーモンを再起動する場合でも、元の期限までに自動で戻ることを確認する。期限後に起動した場合は、確定済み設定から復旧する。
4. 期限内に確定した変更は再起動後も維持する。適用途中に失敗した場合は直前の設定を復元し、復元できなければ転送を停止して障害を記録する。

## v0.7 〜 v0.10 の受け入れ試験

| 機能 | 実装範囲 | 完了条件 |
| --- | --- | --- |
| Active/Standby HA・Session Sync | 稼働系から待機系に確定済み設定、セッション、NAT の対応情報を同期する | 稼働系の停止後も同期済みの TCP 接続が同じ NAT 変換で継続し、通信の中断時間を測定できる。同期回線の断線時に両系が同時に転送しないことを確認する |
| 拠点間 IPsec VPN（IKEv2） | 経路ベースのトンネルをゾーンに割り当て、復号後の通信にポリシーを適用する | 鍵の更新中も許可した TCP 接続が継続する。トンネル停止時に保護対象の通信が平文で外部に流れないことを確認する |
| NETCONF | CLI と候補設定を共有し、ロック、検証、`confirmed-commit`、ロールバックに対応する | NETCONF で取得したロックが CLI からの競合更新を防ぐ。未確定の変更は期限切れで元に戻り、両方のインターフェースで同じ設定を確認できる |
| Suricata IDS/IPS 連携 | まず IDS のアラートをセッションと適用ルールに対応付け、次に IPS による遮断に対応する | 同じ試験通信を IDS モードでは記録して通し、IPS モードでは記録して遮断する。検査プロセスの停止時には設定した障害時の転送方針に従い、障害を通知する |
