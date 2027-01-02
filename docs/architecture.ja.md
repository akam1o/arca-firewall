# アーキテクチャ

[English](architecture.md) | 日本語

arca-firewall は、Debian 12／13（amd64）の FD.io VPP 26.10 上で動くゾーンベースの
ステートフルファイアウォールです。設定を管理する Go 製デーモン（`arca-firewalld`）、
CLI クライアント（`arcafwctl`）、HA 用の witness（`arcafw-witness`、任意）、C で書かれた
VPP プラグイン（`arca_fw_plugin.so`）で構成します。プラグインは、通過する通信に対して
ポリシーの適用、セッションの追跡、アドレス変換を受け持ちます。

通信は 2 つのプレーンに分けて処理します。ファイアウォールを通過するパケットは、VPP 内の
プラグインが処理します。ファイアウォール自身に宛てたパケット（`to-zone local`。SSH、
NETCONF、Web UI など）は、Linux カーネルの nftables テーブルと conntrack が処理します。
デーモンは、同じコミット済み設定からこの両方を生成します。各機能の対応状況は
[feature-matrix.ja.md](feature-matrix.ja.md) を参照してください。

## 構成要素

| 構成要素 | 役割 | 配置 |
|---|---|---|
| `arca-firewalld` | デーモン。候補設定とコミット済み設定を保持し、検証とコミット、VPP と nftables への反映、管理インターフェースの提供を受け持つ | `/usr/bin/arca-firewalld`、ユニット `arca-firewalld.service` |
| `arcafwctl` | 運用モードと設定モードを持つ CLI クライアント。Unix ソケット経由で、1 行 1 件の JSON 要求をデーモンへ送る | `/usr/bin/arcafwctl`、ソケット `/run/arca-firewall/arcafw.sock` |
| `arcafw-witness` | HA ノードが転送の可否を決めるために参照するリースサーバー。3 台目のホストで動かす | `/usr/bin/arcafw-witness`、ユニット `arcafw-witness.service` |
| `arca_fw_plugin.so` | VPP プラグイン。ゾーンポリシー、セッション、IPv4 NAT、分類とポリシング、ゾーン保護、ブロックリスト、インライン IPS の判定待ち、HA リースによる遮断 | `/usr/lib/x86_64-linux-gnu/vpp_plugins/` |
| `arca-firewall-vpp-ifaces.service` | `vpp.service` の後、デーモンの前に `/usr/lib/arca-firewall/vpp-ifaces.sh` を 1 回実行するユニット。`/etc/arca-firewall/vpp-ifaces.conf` を読み、AF_PACKET ホストインターフェース、VLAN サブインターフェース、ボンドを VPP に作成する | `/usr/lib/systemd/system/` |
| VPP | 転送エンジン。必須パッケージは `vpp`、`vpp-plugin-core`、`vpp-crypto-engines` | `vpp.service`、CLI `vppctl`、Binary API ソケット `/run/vpp/api.sock` |
| nftables、conntrack、iproute2 | Linux 側の管理プレーン。必須 | `nft`、`conntrack` |
| FRR | 任意。静的経路と動的ルーティング。FRR のリロードスクリプトで設定し、`vtysh` で読み取る | `/etc/frr/frr.conf` |
| Suricata | 任意。IDS／IPS のアラートを EVE ログから読み取る | `/var/log/suricata/eve.json` |
| `tcpdump`、`ping` | 任意。パケットキャプチャ、WAN と HA 経路の疎通確認 | — |

デーモンが使うファイルは、`/etc/arca-firewall`（設定と環境ファイル）、
`/var/lib/arca-firewall`（状態、レスキュー設定、キャプチャ）、`/run/arca-firewall`
（ソケットと、生成したプラグイン設定）に置きます。インストール手順は
[install.ja.md](install.ja.md) を参照してください。

## 独自の VPP プラグインを使う理由

VPP 標準の ACL プラグインが提供するのは、ステートレス ACL とインターフェース単位の
リフレクティブ ACL です。この方式では、ゾーンベースのファイアウォールに必要な次の動作を
表現できません。

- 入力側と出力側の両方のインターフェースで決まる、ゾーンの組に対するポリシー
- 各フローを許可したルールを記録するセッションテーブル。ルールを 1 つ変更したとき、
  そのルールが作ったセッションだけを終了できる
- 適用ルール、残り時間、NAT 変換をまとめて表示するセッション一覧

そのためプラグインは、ポリシー、セッション、NAT を 1 つのセッションエントリで扱います。
VPP がすでに備えている機能（IKEv2／IPsec、WireGuard、NAT64、NPTv6、LACP、ブリッジ、
ルーティング）はそのまま使い、デーモンが設定します。管理通信を Linux 側に残すのは、
管理用デーモンが通常の Linux ソケットを使っており、nftables と conntrack でステートフルに
フィルタリングできるためです。

## 設定モデルとコミットの流れ

### 候補設定とコミット済み設定

デーモンは、稼働中のコミット済み設定と、`set`、`delete`、`load` で編集する候補設定を
保持します。管理インターフェース（CLI、NETCONF、gNMI、gRPC、REST、Web UI）はすべて
同じ候補設定を編集します。編集のたびに正規化と検証を実行し、通ったものだけを受け付けます。

候補設定は 1 つの共有ロックで保護します。NETCONF の `<lock>`、Web UI、CLI の
`configure` コマンドが所有者名を付けてロックを取得します。取得中は、ほかの所有者による
編集とコミットが `configuration is locked by <owner>` で失敗します。CLI セッションは、
設定モードを抜けるか切断したときにロックを解放します。

### 検証とコミット

`commit check` は、何も反映せずに `commit` と同じ検証を実行します。検証の対象は、
設定モデルそのもの、ホストの機能確認（必要な VPP プラグインと、ルーティングプロトコルを
設定している場合は FRR のデーモン。不足は `missing dependencies` と報告します）、
参照している証明書と鍵です。`commit check detail` は、変更によって終了するセッションの
一覧も表示し、設定に保存されたポリシーテストも実行します。

`commit` は候補設定を反映し、成功するとそれをコミット済み設定にします。派生形として
`commit confirmed [minutes]`（既定 10 分）、`commit comment <text>`、`commit and-quit` が
あります。`commit confirmed` の後、時間内に通常の `commit` を実行しなければ、自動で
前の設定に戻ります。確認待ちの間は、ほかの編集を受け付けません。

### コミットがデータプレーンに届くまで

`internal/dataplane` は、決まった順序で設定を反映します。

1. FRR: `frr.conf` を生成し、FRR のリロードスクリプトを実行する。
2. VPP インターフェース: ボンド、VLAN サブインターフェース、ブリッジドメイン、アドレス、
   MTU、状態を、前の設定との差分で反映する。
3. VPP 上の WireGuard、NAT64、NPTv6、IPsec の各オブジェクト。
4. プラグイン: 行単位の設定を `/run/arca-firewall/vpp.conf` に書き出し、初回は
   `vppctl arca-fw load <file>`、2 回目以降は `arca-fw update <file>` を実行する。
   応答が `OK` でなければ失敗とする。
5. 管理プレーン: 生成した nftables テーブルを 1 回の `nft -f` トランザクションで読み込み、
   削除されたローカル許可ポリシーの conntrack エントリを消す。

プラグインは、転送を続けたまま、使用していない側のテーブルにファイルを読み込みます。
VPP のワーカーバリアを取るのは、新しいテーブルへ切り替える処理だけです。構文エラーが
あれば、稼働中の設定は変わりません。`update` はセッション、NAT ポートの確保、カウンタを
維持し、ルールまたは NAT ルールが削除・変更されたセッションだけを終了します。

いずれかの段階で失敗すると、デーモンは前の設定を反映し直します。それも失敗した場合は、
フェイルクローズ用のプラグイン設定を入れ、転送を停止したことを報告します。この設定には
ゾーンもルールもないため、通過する通信はすべて破棄されます。

稼働中に頻繁に発生する要求には `vppctl` を使いません。HA リース、ブロックリスト、
セッションの差分同期は、`/run/vpp/api.sock` 経由でプラグインの Binary API を使います。
CLI に切り替えるのは、要求を送信できなかった場合だけです。統計、セッション、QoS
カウンタの読み取りも Binary API を優先します。詳細は
[vpp-binary-api.ja.md](vpp-binary-api.ja.md) を参照してください。

### 永続化、履歴、復旧

| ファイル | 内容 |
|---|---|
| `/var/lib/arca-firewall/state.json` | コミット済み設定と候補設定、確認待ちのコミット、直近 100 件のリビジョン、直近 1000 件の監査記録、脅威フィードの状態。モード 0600 で、アトミックに置き換える |
| `/etc/arca-firewall/config.json` | コミット済み設定の写し。起動時に読むのは `state.json` がない場合だけ |
| `/var/lib/arca-firewall/rescue.json` | `request system configuration rescue save` で書き出す、チェックサム付きのバックアップ |

`rollback <n>` は保存済みのリビジョンを、`rollback rescue` はレスキュー設定を候補設定に
読み込みます。`commit` するまで稼働中の設定は変わりません。手順は
[operations.ja.md](operations.ja.md) と [history-rbac.ja.md](history-rbac.ja.md) を参照してください。

### 起動

デーモンは状態を読み込み、フェイルクローズ用のプラグイン設定を入れてから、コミット済み
設定を反映します。確認待ちのコミットがあれば、その設定を反映してタイマーを再開します。
停止中に期限が切れていた場合は、前の設定に戻します。反映に失敗すると、フェイルクローズの
設定を残したままデーモンはエラーで終了します。`arca-firewalld.service` は `PartOf=` で
`vpp.service` に連動するため、VPP を再起動するとデーモンも再起動し、新しい VPP
プロセスへ設定を反映します。

## 通過通信のデータプレーン（VPP プラグイン）

### パケットの経路

プラグインは、6 つのグラフノードをすべてのインターフェースで有効にします。これとは別に、
入力ノード `arca-ips-resume` が、インライン IPS の判定待ちから解放されたパケットを再投入します。

| 経路 | ノード | VPP フィーチャーアーク | 処理内容 |
|---|---|---|---|
| ルーティング IPv4、経路決定前 | `arca-fw-prerouting` | `ip4-unicast` | 分類とポリシング、リース確認、ブロックリスト、送信元詐称対策、セッション検索と戻り方向の変換、新規フローの宛先 NAT、ポリシーベースルーティングのテーブル選択 |
| ルーティング IPv4、経路決定後 | `arca-fw-postrouting` | `ip4-output` | 新規フローのゾーン間ポリシー、IPS 判定待ち、セッション数制限、送信元 NAT、セッション作成、行き方向の変換 |
| ルーティング IPv6、経路決定前 | `arca-fw-prerouting-v6` | `ip6-unicast` | 分類とポリシング、リース確認、ブロックリスト、送信元詐称対策、セッション検索 |
| ルーティング IPv6、経路決定後 | `arca-fw-postrouting-v6` | `ip6-output` | ゾーン間ポリシー、IPS 判定待ち、セッション数制限、セッション作成 |
| ブリッジ IPv4 | `arca-fw-l2-ip4` | `l2-output-ip4` | リース確認、ブロックリスト、送信元詐称対策、セッション検索、ゾーン間ポリシー、IPS 判定待ち、セッション作成 |
| ブリッジ IPv6 | `arca-fw-l2-ip6` | `l2-output-ip6` | ブリッジ IPv4 と同じ |

- ポリシーは、入力側と出力側のインターフェースで決まるゾーンの組のルールを、先頭から順に
  照合します。どちらかのインターフェースにゾーンがない場合と、一致するルールがない場合は、
  パケットを破棄します。
- IPv4 では、変換前の送信元と変換後の宛先でルールを照合します。宛先 NAT は経路決定の前、
  送信元 NAT はポリシー判定の後に実行するためです。
- ブリッジ経路では、NAT、分類とポリシング、ポリシーベースルーティングを適用しません。
  多段の VLAN タグを読み飛ばして IP ヘッダーを探します。
- 次のパケットはポリシーを照合せずに通します。ICMPv6 エラー（タイプ 1～4）。ブリッジ
  IPv6 の近隣探索（タイプ 133～136）。ルーティング経路では、設定済み IPsec トンネルの
  両端アドレス間の ESP と UDP 4500、および受信したインターフェースから出ていく
  UDP 500／4500。VPP 自身が送信するパケット。

### セッションと NAT

セッションテーブルは 64 個のシャードに分かれています。最初のパケットの 5 タプルの
ハッシュで、セッションを所有するシャードが決まります。共有の索引が、1 セッションにつき
最大 4 つのキー（変換前と変換後のタプル、それぞれの行きと戻り）をシャードとスロットに
対応付けるため、戻りのパケットが別のワーカーに届いても同じエントリが見つかります。

各セッションは、自分を許可したルールと NAT ルールを記録します。設定の更新でそのどちらかが
削除・変更されると、セッションは理由 `rule-removed`、`rule-changed`、`nat-removed`、
`nat-changed` のいずれかで終了します。ほかのセッションは継続します。

タイムアウトはプロトコルごと（TCP 確立済み、TCP 応答なし、UDP、ICMP）に設定します。
TCP のリセットを受けたときと、FIN の交換が完了したときは、すぐにセッションを閉じます。
期限切れのセッションを削除するのは、検索で見つけたとき、シャードに空きスロットがないとき、
セッション数の上限に達したときです。定期的な掃除は、ルーティング IPv6 のノードからしか
動きません。ルーティング IPv6 の通信がない環境では、アイドルになったセッションの
`timeout` 終了イベントの通知が遅れることがあります。

NAT の対象は IPv4 だけです。送信元 NAT（単一アドレスまたはプール。ポート範囲の指定も可）、
宛先 NAT、静的 NAT、twice NAT、決定的なポートブロックを使う CGNAT に対応します。
変換後のポートは専用のハッシュで確保するため、2 つのワーカーが同じポートを払い出すことは
ありません。空きポートがなければパケットを破棄し、NAT 失敗として数えます。詳細は
[nat.ja.md](nat.ja.md) を参照してください。

セッションの開始と終了のイベントは、スレッドごとのリングを経て 1 つのリングに集まります。
デーモンはこれを 1 秒ごとに取り出し、ログ、Syslog、`show system events` に使います。

### ロックと所有関係

| ロック | 保護対象 |
|---|---|
| シャードごとのスピンロック（64 個） | そのシャードのセッション、空きスロット、カウンタ、ゾーン保護とスクリーンのトークンバケット |
| `hash_locks`（64 ストライプ） | セッション索引への書き込み。読み取りはロックを取らない |
| `nat_port_locks`（64 ストライプ） | NAT ポートの確保 |
| `block_lock`（読み書きロック） | 送信元ブロックリストとフローブロックリスト |
| スレッドごとのイベントロック、`event_lock` | イベントリング |
| `qos_class_locks`（クラスごと） | 転送クラスのトークンバケットとカウンタ |
| `fw_main.lock` | 設定テーブルの切り替えと `show rules` |

`qos_lock` は宣言と初期化だけがあり、取得する処理はありません。

パケットは、ポリシーとセッションの処理の間、所有シャードのロックを保持します。分類と
ポリシングはその前に実行します。設定の切り替えは、シャードロックではなくワーカーバリアと
`fw_main.lock` の下で実行します。セッションの全消去、取り込み、同期と、検査失敗時の
ポリシー変更は、すべてのシャードロックを番号順に取得します。統計とセッションの出力は
シャードを 1 つずつロックするため、合計値はある一瞬の状態を表すものではありません。

転送スレッドはソケット I/O を実行しません。インライン IPS の判定は、4 本の専用スレッドが
問い合わせます。判定を待つ間、転送スレッドは最初のパケットの写しを保持し、元のパケットは
破棄します。判定が `allow` であれば、`arca-ips-resume` が同じスレッドで写しを 1 回だけ
再投入します。設定を切り替えると、保持中のパケットと判定のキャッシュを破棄します。

### モジュールヘッダー

プラグインは、`vpp-plugin/arca_fw.c` と Binary API ハンドラー `arca_fw_api_handlers.c` から
なる 1 つの翻訳単位です。ヘッダーは、どの領域がどの状態を所有するかを示します。

| ヘッダー | 領域 |
|---|---|
| `arca_fw_sessions.h` | セッションテーブル、シャード、セッション索引、期限切れ処理 |
| `arca_fw_nat.h` | NAT ルール、ポートの確保、パケットの書き換え |
| `arca_fw_qos.h` | 分類器、転送クラス、トークンバケット |
| `arca_fw_ips.h` | 判定キューとキャッシュ、最初のパケットのバッファ |
| `arca_fw_stats.h` | カウンタと `show` の出力 |
| `arca_fw_api.h`、`arca_fw_snapshot.h` | Binary API ハンドラーと、そこから呼ぶスナップショット関数・書き込み関数 |
| `arca_fw_modules.h` | 上記のヘッダーをまとめて取り込む |

メッセージの定義は `vpp-plugin/arca_fw.api` に、そこから生成した Go バインディングは
`internal/binapi/arca_fw` にあります。

### コンパイル時に決まる上限

| 項目 | 上限 |
|---|---|
| ゾーン | 64 |
| ゾーンを割り当てられる VPP インターフェース番号（`sw_if_index`） | 1024 未満 |
| ポリシールール | 4096 |
| NAT ルール | 256（送信元プールは 1 ルールにつき 16 アドレス） |
| アドレスセット 1 つあたりの CIDR | 128 |
| セッション | 100000 スロットをシャードに均等に割り当て、さらにシャードごとに 256 スロットの予備を持つ。所有シャードが満杯のフローは、合計が `session-limit` 未満でも破棄される |
| 送信元ブロック／フローブロック | 4096／1024 |
| ポリシーベースルーティングのエントリ／CGNAT のエントリ | 256／128 |
| 転送クラス／分類器 | 32／128 |
| ローカル IPsec エンドポイント | 64 |
| 判定待ちの IPS 要求／判定のキャッシュ | 256／1024 |
| スレッドごとに保持する最初のパケット | 64 パケット、合計 256 KiB、1 パケット 2048 バイトまで |
| イベントリング | 1024 件（集約前はスレッドごとに 256 件） |

スループットとスケーリングの測定結果は [performance.ja.md](performance.ja.md) にあります。

### プラグインが実装していないこと

- **フラグメント。** 再構成もフラグメントの追跡もしません。2 番目以降のフラグメントは、
  元のデータグラムのセッションと照合されません。
- **キュー。** キューイングとスケジューリングはありません。`police-rate` と `rate` は
  どちらも超過分を破棄するトークンバケットです。`rate` はパケットを遅延させず、キューの
  優先度と `queue-limit` は効果を持ちません。`police-rate` と `rate` の両方を設定した
  クラスは、最初のバースト分を使い切るとすべての通信を破棄します（既知の不具合）。
  [qos.ja.md](qos.ja.md) を参照してください。
- **スクリーン。** 適用するのは、land の検査と、SYN フラッド、UDP フラッド、IP スイープの
  しきい値だけです。IP スイープのしきい値は、新しいフローを始めるパケットのレートを
  制限するもので、スキャンの検出はしません。スクリーンとゾーン保護のレートしきい値は
  シャード単位で数えるため、ゾーン全体では設定値を超える量が通ることがあります。
  [dos.ja.md](dos.ja.md) を参照してください。
- **IPv6 の NAT。** プラグインが変換するのは IPv4 だけです。
- **ルーティングインスタンス。** プラグインはインターフェースごとに VRF 名を保持しますが、
  VPP の FIB テーブルは作成も割り当てもされません。ポリシーベースルーティングは
  未検証です。どちらも Experimental です。
- **アプリケーション層の検査。** プラグインが照合するのは、ゾーン、アドレス、プロトコル、
  ポートです。アプリケーション層の判断は外部の IPS に任せます。

### プラグインの CLI

デーモンは次の `vppctl` コマンドでプラグインを操作します。VPP 上で直接問題を調べるときにも
使えます。

| コマンド | 用途 |
|---|---|
| `arca-fw load <file>` | 設定を置き換え、カウンタをリセットする |
| `arca-fw update <file>` | 影響を受けないセッションとカウンタを保ったまま設定を置き換える |
| `arca-fw lease off\|<seconds>` | HA リースによる遮断を無効にする、またはリースを更新する（`0` は即時に遮断） |
| `arca-fw export sessions`、`import sessions <file>`、`sync sessions <file>` | セッションテーブルの出力、置き換え、差分更新 |
| `arca-fw block <addr>`、`unblock <addr>`、`clear blocks` | 送信元ブロックリスト |
| `arca-fw block-flow <proto> <src> <sport> <dst> <dport>`、`clear flow-blocks` | フローブロックリスト |
| `arca-fw inspection drop\|pass` | IPS の判定が得られないときの扱い |
| `arca-fw drain events`、`clear sessions`、`ping` | イベントリングの読み出しと消去、全セッションの終了、プラグインの応答確認 |
| `arca-fw show rules\|sessions\|qos\|blocks\|flow-blocks\|inspection\|inline\|datapath\|events\|consistency\|config-digest` | 状態とカウンタ |

`show datapath` は、ワーカー数とシャード数、ノード通過ごとのパケット数、シャードロックの
取得回数と競合回数、インライン判定のカウンタを表示します。`show config-digest` は、
読み込んだ設定の SHA-256 を表示します。デーモンの設定ずれ検査は、これを自分が生成する
ファイルと比較します。運用者向けの診断手順は [diagnostics.ja.md](diagnostics.ja.md) にあります。

## プラグイン以外の VPP 機能

次の機能は、デーモンが `vppctl` で設定します。プラグインから見えるのは、その結果としての
インターフェースとパケットだけです。

| 機能 | VPP の構成要素 | 制限 |
|---|---|---|
| ホストインターフェース | `af_packet` | `vpp-ifaces.sh` が `vpp-ifaces.conf` から作成する |
| ボンド | `lacp` | 常に LACP モードで作成する |
| VLAN サブインターフェース、ブリッジドメイン、経路 | VPP 本体 | [network.ja.md](network.ja.md) を参照 |
| IPsec | `ikev2`、プロファイルごとに 1 本の IPIP トンネル | ライフタイムと PFS の設定は反映されない。プロポーザルは先頭の 1 つだけを使う。リモートアクセスには EAP もアドレスプールもない。[ipsec.ja.md](ipsec.ja.md) を参照 |
| WireGuard | `wireguard` | [wireguard.ja.md](wireguard.ja.md) を参照 |
| NAT64 | `nat64` | `dns64` フラグは表示されるだけ。[nat64.ja.md](nat64.ja.md) を参照 |
| NPTv6 | `npt66` | — |

DHCP サーバー、リレー、クライアント、DHCPv6 プレフィックス委任、ルーター広告は、
デーモン内のモデルとしてだけ存在します。デーモンは DHCP や RA のソケットを開かず、
VPP にも何も設定しません。これらは Experimental です。[dhcp.ja.md](dhcp.ja.md) を
参照してください。

## 管理プレーン

ファイアウォール自身に宛てた通信は、nftables テーブル `inet arca_fw_local` で
フィルタリングします。デーモンは、コミットのたびにこのテーブルを 1 回のトランザクションで
置き換えます。

- `input` チェーンの既定ポリシーは drop です。ループバックの通信と、確立済みの接続のうち
  conntrack マークが許可ポリシーのもの、またはホスト自身が開いた接続のものを許可します
  （後者のマークは `output` チェーンが付けます）。
- `management allowed-source` を設定すると、それ以外の送信元からの新規接続を、ポリシーを
  評価する前に破棄します。
- `from-zone <zone> to-zone local` の各ポリシーは、ゾーンのインターフェース、アドレス、
  サービスに一致するルールになります。許可は、ゾーンの `host-inbound-traffic` に含まれる
  サービスに限られ、接続にそのポリシー固有のマークを付けます。このため、ポリシーを
  削除すると、そのポリシーが通した conntrack エントリだけを消せます。拒否は破棄します。

このテーブルのカウンタと conntrack エントリは、プラグインのものと同じポリシー一覧と
セッション一覧に表示されます。

| 待ち受け | 既定値 | 備考 |
|---|---|---|
| CLI ソケット | `/run/arca-firewall/arcafw.sock` | Unix ソケット、モード 0660 |
| Prometheus メトリクス、ヘルスチェック | `127.0.0.1:9101` | `/metrics`、`/healthz` |
| NETCONF over SSH | `127.0.0.1:830` | [netconf.ja.md](netconf.ja.md) を参照 |
| gNMI | `127.0.0.1:9339` | [gnmi.ja.md](gnmi.ja.md) を参照 |
| gRPC API | `127.0.0.1:9444` | パッケージのユニットには変更用の設定がない |
| REST API | 無効 | `ARCA_REST_ADDR` を設定する。[rest-api.ja.md](rest-api.ja.md) を参照 |
| Web UI | 無効 | `ARCA_WEB_ADDR` を設定する。[web-ui.ja.md](web-ui.ja.md) を参照 |
| SNMP | 設定した場合 `127.0.0.1:1161` | SNMPv3 のみ、13 個の OID、トラップなし |
| HA ピア同期 | HA 有効時 `:9443` | [ha.ja.md](ha.ja.md) を参照 |

ネットワークから待ち受けに到達させるには、ループバック以外のアドレスの指定と、対応する
`to-zone local` ポリシーの両方が必要です。認証、ロール、許可リストは
[management.ja.md](management.ja.md) で説明します。

## 高可用性

HA は、2 台のノードと 1 台以上の witness によるアクティブ／スタンバイ構成です。
アクティブノードは、witness の過半数でリースを更新し、それより短い期限のリースを自分の
プラグイン内でも更新します。プラグインのリースが切れると、6 つの転送ノードすべてが
パケットを破棄します。そのため、witness と通信できなくなったノードは、指示を受けなくても
転送を止めます。HA を無効にすると、この遮断は働きません。

アクティブノードは、設定とセッションを HTTP でスタンバイへ送ります。セッション全体の写しを
定期的に送り、その間の変更は順序付きのバッチで送ります。スタンバイはこのバッチを
Binary API で適用します。切り替え時、スタンバイは `vpp-ifaces.conf` に記載された
インターフェースとアドレスを有効にします。役割、タイマー、切り替えの手順は
[ha.ja.md](ha.ja.md) を参照してください。

## 任意の連携機能

- **FRR。** デーモンは `frr.conf` を生成し、FRR のリロードスクリプトで反映します。経路は
  `vtysh` で読み戻して VPP に設定します。FRR がない場合、ルーティングプロトコルを
  設定したコミットは機能確認で失敗します。[routing.ja.md](routing.ja.md) を参照してください。
- **Suricata。** デーモンは EVE ログを追跡します。`block-alerts` を設定するとアラートの
  送信元アドレスをブロックし、`ips` モードではアラート対象のフローもブロックします。
  どちらのブロックも一定時間で解除されます。`inline` モードでは、検査対象のルールに
  一致したフローの最初のパケットをプラグインが保持し、デーモンに判定を問い合わせます。
  デーモンは、設定された `verdict-command` を実行して判定を得ます。判定は 5 タプルを
  キーにしており、フロー全体に適用されます。[suricata.ja.md](suricata.ja.md) を
  参照してください。
- **脅威フィード。** デーモンは、アドレスとプレフィックスの一覧を一定間隔で取得し、
  送信元ブロックとして設定します。[threat-feeds.ja.md](threat-feeds.ja.md) を参照してください。
- **テレメトリ。** セッションイベントを Syslog で、セッションレコードを IPFIX で送信します。
  カウンタは Prometheus メトリクスと SNMP エージェントで公開します。
  [telemetry.ja.md](telemetry.ja.md) を参照してください。

## ソースの構成

| パス | 内容 |
|---|---|
| `cmd/arca-firewalld`、`cmd/arcafwctl`、`cmd/arcafw-witness` | 3 つのバイナリのエントリポイント |
| `internal/config`、`internal/schema`、`internal/cli` | 設定モデルと検証。構文解析、補完、表示で共有するコマンド階層。CLI のコンテキストと行編集 |
| `internal/daemon` | エンジン。候補設定とコミットの処理、永続化、監視、Unix ソケット API |
| `internal/dataplane` | プラグイン、VPP、nftables、FRR に向けた設定の生成と反映。Binary API クライアント |
| `internal/binapi/arca_fw` | プラグインの Binary API 用に生成した GoVPP バインディング |
| `internal/ha` | HA マネージャー、witness クライアント、ピア同期 |
| `internal/netconf`、`internal/gnmi`、`internal/grpcapi`、`internal/restapi`、`internal/webui`、`internal/yang` | 管理インターフェースと、組み込みの YANG モデル |
| `internal/auth`、`internal/pki` | 認証バックエンドとロールの対応付け。証明書と鍵 |
| `internal/routing`、`internal/qos`、`internal/dhcp` | FRR 設定の生成と経路の同期。QoS モデル。DHCP と RA のモデル |
| `internal/suricata`、`internal/threatfeed`、`internal/telemetry`、`internal/snmp`、`internal/capture` | EVE の追跡と判定サーバー、フィード、Syslog と IPFIX、SNMP エージェント、パケットキャプチャ |
| `vpp-plugin/` | プラグインのソース、Binary API 定義、CMake ビルド |
| `packaging/` | Debian の control ファイル、メンテナースクリプト、systemd ユニット、環境ファイルの例 |
| `scripts/` | パッケージのビルド、リリース検証、ラボ試験用のスクリプト |
| `integrations/` | Ansible コレクションと Terraform プロバイダー |
| `configs/` | 設定例 |
