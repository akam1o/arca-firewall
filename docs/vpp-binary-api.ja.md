# VPP Binary API

[English](vpp-binary-api.md) | 日本語

`arca_fw` VPP プラグインは、VPP Binary API に独自のメッセージを登録します。
デーモン（`arca-firewalld`）はこのメッセージで統計・セッション・QoS カウンタを
読み取り、HA リース・ブロック表・セッション差分を書き込みます。ポリシーや NAT
などのルール設定はこの API を通りません。詳しくは
[デーモンでの使い方](#デーモンでの使い方)を参照してください。

- 定義: `vpp-plugin/arca_fw.api`（`option version = "2.5.0"`）
- ソケット: VPP の API ソケット `/run/vpp/api.sock`。プラグイン専用のソケットは
  ありません。
- Go バインディング: `internal/binapi/arca_fw/arca_fw.ba.go`。GoVPP v0.13.0
  （`go.mod` の `go.fd.io/govpp`）で生成しています。

プラグインは呼び出し元を認証しません。VPP の API ソケットを開けるプロセスは、
転送の停止（`arca_fw_set_lease`）、ブロック表の置き換え、セッションの追加と削除が
できます。ソケットを使えるのは root とデーモンだけにし、他のユーザー、コンテナ、
ネットワークには公開しないでください。

サポート状況は [feature-matrix.ja.md](feature-matrix.ja.md) にまとめています。

## メッセージ

| 要求 | 応答 | 種別 | 用途 |
| --- | --- | --- | --- |
| `arca_fw_stats` | `arca_fw_stats_reply` | 読み取り | 全体のカウンタを 1 件の応答で返します。 |
| `arca_fw_sessions_dump` | `arca_fw_sessions_details`（セッションごとに 1 件） | 読み取り | 有効な通過セッションをすべて返します。 |
| `arca_fw_qos_dump` | `arca_fw_qos_details`（クラスごとに 1 件） | 読み取り | QoS クラスごとのカウンタを返します（最大 32 クラス）。 |
| `arca_fw_set_lease` | `arca_fw_set_lease_reply` | 書き込み | HA の転送リースを設定します。 |
| `arca_fw_replace_blocks` | `arca_fw_replace_blocks_reply` | 書き込み | 送信元ブロック表を置き換えます（最大 4096 プレフィックス）。 |
| `arca_fw_replace_flows` | `arca_fw_replace_flows_reply` | 書き込み | フローブロック表を置き換えます（最大 1024 件）。 |
| `arca_fw_sync_sessions` | `arca_fw_sync_sessions_reply` | 書き込み | 1～128 件のセッション更新・削除を順に適用します。 |

整数は、ほかの VPP API メッセージと同じくネットワークバイトオーダーで送られ、
生成されたバインディングが変換します。アドレスのフィールドはすべて 16 バイトで、
どの型定義にも 4 または 6 を示す `family` フィールドがあります。IPv4 と IPv6 は
バイト列から推測せず、`family` で区別してください。IPv4 アドレスの位置は、
以下のとおり書き込み用の型定義とセッション一覧とで異なります。

### 統計と一覧

`arca_fw_stats_reply` は `workers`（VPP のワーカースレッド数）、`shards`（常に
64）、`packets`、`drops`、`sessions`（有効なセッション数）、`session_limit`、
`session_limit_drops`、`nat_failures` を返します。`drops` は既定拒否による破棄、
セッション上限による破棄、NAT 失敗の合計で、それ以外の理由による破棄は含みません。

`arca_fw_sessions_dump` に引数はなく、使用中で期限切れでないセッションをすべて
返します。ページ分割も件数の上限もありません。プラグインはシャードを 1 つずつ
コピーし、シャードのロックを解放してから詳細を送ります。このため一覧はある一時点の
状態ではなく、取得中に作成または削除されたセッションは含まれる場合と含まれない
場合があります。一覧専用の終了メッセージはありません。要求の後に VPP の
`control_ping` を送り、その応答が届くまで詳細を読み取ってください（GoVPP の
複数応答呼び出しはこの動作をします）。

`arca_fw_session` は `family`、`protocol`、変換前の組（`src`、`dst`、`src_port`、
`dst_port`）、NAT 後の組（`trans_src`、`trans_dst`、`trans_src_port`、
`trans_dst_port`）、`rule_key`（セッションを作成したルールのキー、最大 127 文字）、
`expires`（残りのタイムアウト、秒）、カウンタの `packets` と `bytes` を返します。
IPv4 アドレスは**末尾**の 4 バイト（12～15）に入り、0～11 バイト目は 0 です。
`application` は、セッションが識別されたアプリケーションの番号です
（1 `junos:UNKNOWN`、2 `junos:HTTP`、3 `junos:SSL`、4 `junos:SSH`、5 `junos:DNS`、
6 `junos:QUIC`、7 `junos:NTP`）。アプリケーションのないセッションは 0、識別中の
セッションは 255 です。詳しくは
[アプリケーション識別](application-identification.ja.md)を参照してください。

`arca_fw_qos_details` は `name`（最大 31 文字）、`packets`、`bytes`、`drops` を
返します。

### リース

`arca_fw_set_lease` は `seconds` を符号付き 32 ビット整数で受け取ります。

| `seconds` | 動作 | 応答 |
| --- | --- | --- |
| `-1` | リースの確認を無効にします。プラグインはリースなしで転送します。 | `active` 0、`remaining` 0 |
| `0` | ただちに遮断します。プラグインは通過パケットを破棄します。 | `active` 1、`remaining` 0 |
| 正の値 | 現在からその秒数だけ転送し、その後は次にリースが設定されるまで破棄します。 | `active` 1、`remaining` = `seconds` |

-1 より小さい値は拒否されます。期限はプラグインが要求を処理した時刻からの相対値
なので、同じ要求をもう一度送るとリースが延びます。応答を受け取れなかった場合、
延長しても安全なときを除いて再送しないでください。

### ブロック表

`arca_fw_replace_blocks` と `arca_fw_replace_flows` は表全体を置き換えます。
`count` が 0 の要求は表を空にします。プラグインは要求全体を検証してから変更します。
成功すると `applied` は `count` と等しくなり、失敗すると `applied` は 0 で表は
変わりません。

`arca_fw_block`（送信元プレフィックス、18 バイト）は `family`、`prefix`（IPv4 は
0～32、IPv6 は 0～128）、`addr` で構成されます。IPv4 アドレスは**先頭**の
4 バイトに入ります。ホスト部と、プレフィックスより後ろのバイトはすべて 0 に
してください。エントリはファミリー、プレフィックス長、アドレスの順で厳密な昇順に
並べる必要があり、重複は拒否されます。

`arca_fw_flow_block`（38 バイト）は `family`、`proto`、`sport`、`dport`、`src`、
`dst` で構成されます。IPv4 アドレスは先頭の 4 バイトに入り、残りの 12 バイトは
0 にしてください。`proto` は 0（任意）、1、6、17、50、58 のいずれかで、ポートの
0 は任意のポートに一致します。1 つのエントリは両方向のパケットに一致します。
エントリは送信時のバイト順（ファミリー、プロトコル、送信元ポート、宛先ポート、
送信元、宛先）で厳密な昇順に並べてください。

### セッション差分

`arca_fw_sync_sessions` は `deltas` に `count` 件（1～128）の操作を入れて送ります。
プラグインは順に適用し、最初に失敗した操作で止まります。`applied` は先頭から
連続して成功した操作の数で、後続の操作が失敗しても適用済みの操作は取り消されません。

`arca_fw_delta` のフィールド:

| フィールド | 意味 |
| --- | --- |
| `remove` | 0 はセッションの追加または更新、1 は削除。 |
| `family` | 4 または 6。 |
| `protocol` | 0、1、6、17、50、58 のいずれか。 |
| `seen_reply` | 応答パケットを確認済みなら 1、それ以外は 0。 |
| `src`、`dst`、`src_port`、`dst_port` | 変換前の組。 |
| `trans_src`、`trans_dst`、`trans_src_port`、`trans_dst_port` | NAT 後の組。 |
| `from_vrf`、`to_vrf`、`pbr_table` | 送信元 VRF、宛先 VRF、ポリシールーティングのテーブル。 |
| `expires` | 残りのタイムアウト（秒）。追加・更新では 0 にできません。 |
| `rule_key` | ルールのキー。追加・更新では必須で、空白と制御文字は使えません（最大 127 文字）。 |
| `application` | セッションが識別されたアプリケーションの番号（0～7）。アプリケーションのないセッションは 0。 |

IPv4 アドレスは先頭の 4 バイトに入り、プラグインは残りの 12 バイトを無視します。
削除で使うのは変換前の組と `from_vrf` だけで、存在しないセッションの削除は成功
します。追加・更新は、セッション上限に達している場合、キーが別のセッションのもので
ある場合、変換後のポートがすでに使われている場合に失敗します。既存セッションを
更新しても、パケット数とバイト数のカウンタは変わりません。

### エラーとロック

成功時の `retval` は 0 です。拒否はすべて `VNET_API_ERROR_INVALID_VALUE`（-7）で
返ります。件数が範囲外の場合、フィールドが不正な場合、エントリの順序が誤っている
場合、セッション差分の適用が途中で止まった場合が該当します。セッション差分の
フィールドが不正な場合は、どの操作も実行せずにメッセージ全体を拒否し、`applied` は
0 になります。

`arca_fw_sync_sessions` は、1 回分の差分を適用する間、64 個のシャードのロックを
すべて保持します。ブロック表はロックを取らずに検証し、ブロック表ロックの書き込み側を
取って入れ替えます。`arca_fw_set_lease` はアトミックな書き込み 1 回です。
`arca_fw_stats` と一覧は、シャードのロック（または QoS クラスのロック）を 1 つずつ
取ります。

## デーモンでの使い方

ルール設定に Binary API は使いません。デーモンはゾーン、ポリシー、NAT、QoS、
フロー設定を `/run/arca-firewall/vpp.conf` に書き出し、VPP CLI で適用します。
初回は `vppctl arca-fw load <file>`、2 回目以降は `vppctl arca-fw update <file>`
です。

| 操作 | Binary API メッセージ | 代わりに、または代替として使う VPP CLI |
| --- | --- | --- |
| セッション数、上限、破棄数の合計 | `arca_fw_stats` | `arca-fw show rules` |
| 通過セッションの一覧 | `arca_fw_sessions_dump` | `arca-fw show sessions` |
| QoS クラスのカウンタ | `arca_fw_qos_dump` | `arca-fw show qos` |
| HA リース | `arca_fw_set_lease` | `arca-fw lease <seconds\|off>` |
| IPS の送信元ブロック | `arca_fw_replace_blocks` | `arca-fw clear blocks` の後、エントリごとに `arca-fw block <prefix>` |
| IPS のフローブロック | `arca_fw_replace_flows` | `arca-fw clear flow-blocks` の後、エントリごとに `arca-fw block-flow ...` |
| HA のセッション差分同期 | `arca_fw_sync_sessions` | `arca-fw sync sessions <file>` |
| HA のセッション全件同期 | なし | `arca-fw export sessions`、`arca-fw import sessions <file>` |
| ルールとゾーンのカウンタ、イベント、データパスのカウンタ、検査ポリシー | なし | `arca-fw show rules`、`drain events`、`show datapath`、`inspection` |

読み取りは 1 本の接続を共有します。読み取りに失敗すると、デーモンは 1 回だけ
再接続して 1 回だけ再試行します。それも失敗した場合、その呼び出しは表の CLI
コマンドに切り替わります。タイムアウトは統計が 5 秒、セッション一覧が 15 秒、
QoS が 3 秒です。

書き込みはメッセージごとに専用の接続を使い、タイムアウトは 1 秒です。CLI に
切り替わるのは、要求を送信していない場合だけです。具体的には、ソケットがない場合、
接続に失敗した場合、プラグインがそのメッセージを提供していない場合です。
補足は次のとおりです。

- フローブロックが CLI に切り替わるのは、接続できたプラグインにメッセージがない
  場合だけです。ソケットがない場合と接続に失敗した場合、更新は失敗します。
- 送信元ブロックとフローブロックの CLI 代替は、表を空にしてからエントリを 1 件ずつ
  追加するため、アトミックではありません。
- セッション差分は 128 件ずつ送ります。CLI に切り替えられるのは最初の 1 回分だけで、
  2 回目以降を送信できない場合はエラーになります。

要求を送信した後に正しい応答が届かなかった場合、デーモンは結果不明として報告
します。再試行はせず、CLI で同じ要求をやり直すこともありません。リースを
繰り返すと延長され、差分を繰り返すと期限切れのセッションが復活するおそれがある
ためです。セッション差分が失敗すると、アクティブ側の HA ノードは次の同期で全件を
送ります。

デーモンは接続先のソケットファイルを記憶しています。VPP が再起動して新しい
ソケットファイルを作ると、次の呼び出しで再接続し、メッセージを確認し直します。

## 互換性

API のバージョンはプラグインのビルド時に決まります。プラグインとデーモンは同じ
パッケージに含まれ、同じビルドのものを組み合わせる必要があります。

デーモンはバージョン文字列を比較しません。接続時に各メッセージを名前と CRC で
照合するため、メッセージ定義が少しでも変わると、別の定義でビルドしたデーモンからは
そのメッセージを使えなくなります。

- 読み取り用の 6 メッセージのいずれかがない、または定義が異なる場合、デーモンは
  読み取りに Binary API を使うのをやめ、VPP がソケットを作り直すまで CLI を
  使います。
- 書き込み用メッセージがない、または定義が異なる場合は、メッセージごとに上記の
  CLI 代替で処理します。

外部のクライアントは、接続先プラグインの `arca_fw.api` からバインディングを生成し
直してください。別のバージョンから生成したバインディングは、同じ名前と CRC の
照合で失敗します。

## ビルドとバインディングの再生成

ビルドには、Debian 12 または 13 上の VPP 26.10 の開発パッケージ（`vpp-dev`、
`libvppinfra-dev`）が必要です。

```sh
make vpp-plugin
```

このコマンドは `build/vpp-plugin` をビルドディレクトリとして `vpp-plugin/` に
CMake を実行します。`vpp-plugin/CMakeLists.txt` は `arca_fw.api` を
`add_vpp_plugin` に渡し、C ヘッダーと `arca_fw.api.json` を生成したうえで、
`arca_fw.c` と `arca_fw_api_handlers.c` を `arca_fw_plugin.so` にコンパイルします。

`make vpp-plugin` は `scripts/build-plugin.sh` を実行します。CI
（`.github/workflows/validation.yml`）とパッケージのビルドも同じスクリプトを
使います。ビルドで `arca_fw.api.json` が生成されなかった場合や、プラグインに
生成された Binary API が含まれない場合、スクリプトは失敗します。

`scripts/build-vpp-probe.sh` は、`build/vpp-plugin/arca_fw.api.json` から一時
モジュール内に Go バインディングを生成し、`build/vpp-probe` をビルドします。
これは統計、セッション、QoS カウンタを表示する小さな単体クライアントです。

リポジトリには、コミット済みのバインディングを再生成する make ターゲットが
ありません。`arca_fw.api` を変更したら、新しい JSON に対して GoVPP の
ジェネレーターを実行し、結果をプラグインの変更と一緒にコミットしてください。

```sh
go run go.fd.io/govpp/cmd/binapi-generator --gen= --input build/vpp-plugin \
  --no-source-path-info --no-version-info -o internal/binapi arca_fw
```

## 検証

- **CI のパッケージジョブ。** CI は Debian 12 と 13 のそれぞれでプラグインと
  パッケージをビルドし、コンテナにパッケージをインストールして、インストールされた
  プラグインがビルドしたものと同一であることを確かめてから
  `scripts/vpp-api-smoke.sh` を実行します。スクリプトはそのプラグインで VPP を
  起動し、0、1、64、65、1000 件のセッションを取り込み、そのたびにソケットから得た
  統計、セッション一覧、QoS 一覧が CLI の出力と一致することを確認します。
  パケットは転送しません。
- **リリース判定試験。** ラボ項目の `routed` と `bridged` は、Debian 12 と 13 の VM
  上で `scripts/vpp-api-traffic.sh` を使い、VPP ワーカー 2 個で実行します。
  `TestVPPAPITraffic` と `TestVPPSocketLive` を実行し、IPv4 と IPv6 の UDP
  パケットを 1 個ずつ専用の VPP インスタンスに通しながら、ソケットから統計、
  セッション、QoS カウンタを読み取って CLI と比較します。通信試験では、CLI 代替を
  無効にした状態でソケットからリースと送信元ブロックも設定し、パケットごとに
  配送または破棄が期待どおりであることを確認します。
- **任意の書き込み試験。** `VPP_TEST_WRITES=1` を指定すると、リース、2 種類の
  ブロック表、セッション差分、NAT ルールの専用試験が加わります。
  `VPP_TEST_RESTART=1` を指定すると、1 つのクライアントを接続したまま VPP を
  再起動します。`scripts/release-lab.sh` はどちらも設定しないため、リリース判定試験は
  これらを実行しません。

## 制限事項

- `arca_fw_sync_sessions` と `arca_fw_replace_flows` の専用の実機試験は任意で、
  リリース判定試験には含まれません。
- ルール、NAT、ゾーン、QoS を設定するメッセージはありません。ルールごとのカウンタ、
  イベント、セッション全件同期のメッセージもありません。これらは VPP CLI を
  使います。
- セッション一覧はある一時点の状態ではなく、絞り込みもできません。クライアントは
  常に全セッションを受け取ります。一覧は IPv4 アドレスを末尾の 4 バイトに入れますが、
  書き込み用の型定義は先頭の 4 バイトを使います。
- 応答を受け取れなかった書き込みは結果が不明になります。API には、再試行を安全に
  するための要求識別子がありません。
- 拒否はすべて `VNET_API_ERROR_INVALID_VALUE` で返り、どのフィールドやエントリが
  拒否されたかは応答からわかりません。
- アクセス制御は VPP の API ソケットのファイル権限だけです。
