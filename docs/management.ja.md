# 管理制御、ESP フィルタ、共有ロック

[English](management.md) | 日本語

このガイドでは、管理アクセスの送信元制限、装置宛て通信の host-inbound-traffic 許可、
通過 ESP へのゾーンポリシー適用、`arcafwctl` と NETCONF 間の共有設定ロック、
復旧用設定を説明します。

## 管理アクセスの送信元制限

任意の管理許可リストで、新規の管理接続（SSH、NETCONF、その他の
`to-zone local` サービス）を送信元アドレスで制限できます:

```
arca-fw# set management allowed-source 192.0.2.0/24
arca-fw# set management allowed-source 2001:db8:10::/48
arca-fw# commit
```

`delete management allowed-source <cidr>` で 1 件削除、`delete management` で
許可リスト全体を削除します。許可リスト未設定時は通常の `to-zone local` ポリシー
のみで管理アクセスを制御します。

許可リストは次の 2 か所で適用されます:

1. Linux nftables 管理テーブル `inet arca_fw_local` が、`mgmt_allowed_v4` /
   `mgmt_allowed_v6` に含まれない送信元の新規入力接続を破棄します
   （`arca-mgmt-source-drop` カウンタ）。ループバックおよび確立済み／関連の
   管理セッションは影響を受けません。
2. NETCONF over SSH サーバは SSH ハンドシェイク前に許可外の送信元接続を拒否します。

コミットで既存の確立済み管理セッションは切断されません。許可外送信元からの新規接続が
破棄されます。管理接続自身が許可外になる可能性がある変更は `commit confirmed` を
使用してください。

設定は JSON（`management.allowed_sources`）、NETCONF XML
（`<management><allowed-source>...</allowed-source></management>`）、CLI で利用
できます。

## 装置宛て通信の host-inbound-traffic 許可

ゾーンの `host-inbound-traffic` 許可は、ゾーンから装置自身への通信を制限し、
`to-zone local` ポリシーと組み合わせて評価されます:

```
set security zones security-zone mgmt host-inbound-traffic system-services ssh
set security zones security-zone mgmt host-inbound-traffic system-services ping
set security zones security-zone mgmt host-inbound-traffic protocols tcp
set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22
set security policies from-zone mgmt to-zone local policy allow-ssh then permit
```

- `system-services` は `all`、`ssh`、`telnet`、`ping`、`snmp`、`netconf`、
  `https`、`http`、`dns`、`ntp`、`dhcp`、`traceroute` に対応します。
- `protocols` は `all`、`tcp`、`udp`、`icmp`、`icmpv6`、`esp`、`gre`、`ospf`、
  `bgp` に対応します。
- 装置への新規接続は、送信元ゾーンの host-inbound-traffic が該当サービスまたは
  プロトコルを許可し、かつ有効な `to-zone local` の許可ポリシーに一致する場合だけ
  許可されます。Linux nftables の管理ルールセットがこの積集合を適用し、許可されない
  サービス／プロトコルは許可ルールから除外されて既定の破棄に至ります。
- `host-inbound-traffic` を設定していないゾーンは従来どおり `to-zone local`
  ポリシーのみで評価されます。グローバルの `management allowed-source` 許可リストは
  引き続き独立して適用されます。
- `delete security zones security-zone <zone> host-inbound-traffic [system-services <service>... | protocols <protocol>...]`
  で指定項目または設定全体を削除できます。

## 通過 ESP フィルタとローカル IPsec

ゾーンポリシーで `protocol esp`（IP プロトコル 50）を指定できます:

```
arca-fw# set security policies from-zone trust to-zone untrust policy allow-esp match protocol esp
arca-fw# set security policies from-zone trust to-zone untrust policy allow-esp then permit
arca-fw# commit
```

- ゾーン間を通過する ESP パケットは通常の先頭一致ゾーンポリシーで評価され、
  セッション（プロトコル `esp`）として記録されます。一致しない ESP はデフォルト
  破棄ポリシーで拒否されます。
- ローカル IPsec は維持されます。デーモンは設定された各 IPsec プロファイルの
  `local-address` / `remote-address` の組をプラグインへ渡し（`IPSEC_LOCAL`、IPv4 または
  IPv6）、ローカル組に一致する ESP（プロトコル 50）と ESP-in-UDP（UDP 4500、NAT-T）は
  ローカル終端／カプセル化された IPsec として扱い、内側パケットが既にゾーンポリシーで
  評価済みのため転送ポリシーをバイパスします。
- ESP は NAT ルールでは未対応です（NAT に `protocol esp` を指定すると検証で拒否）。
- 設定された各リモート側トラフィックセレクタのルートは IPsec トンネルインターフェース
  を指します。トンネル／SA 停止時はルートが破棄（`dpo-drop`）になり、平文経路へ
  フォールバックしないため、保護対象通信が平文で外部へ漏れません。

## 共有設定ロック

候補設定は CLI と NETCONF で 1 つのロックを共有します:

- `arcafwctl` の対話 `configure` はその接続のためにロックを取得し、`exit` で解放、
  接続終了／EOF でも自動解放します。
- NETCONF の `<lock><target><candidate/></target></lock>` はその NETCONF セッション
  のためにロックを取得し、`<unlock>` で解放、セッション終了／切断でも自動解放します。
- 他のセッションがロックを保持している間、CLI の `set`/`delete`/`commit`/`rollback`/
  `restore` と NETCONF の `edit-config`/`commit`/confirmed commit/
  `discard-changes`/`cancel-commit`/`lock` はロックエラーで拒否されます
  （NETCONF では `lock-denied`）。
- 読み取り操作（`show`、`get-config`、`get`、`validate`）はロック中も利用できます。
  `backup` は admin 限定で、`rollback rescue` は共有ロックが必要です。
- `arcafwctl show system status` に現在のロック所有者を表示します。

## 検証結果

Debian 13 amd64、VPP 26.10、v0.11.0 パッケージで確認しました。

- 通過 ESP: trust から untrust への生の ESP パケットはデフォルトポリシーで破棄
  （デフォルト転送破棄が増加）。`protocol esp` 許可ポリシー追加後はルールに一致し、
  `esp` セッションとして表示。
- ローカル IPsec: ファイアウォール VM 2 台のサイト間 IKEv2 トンネルで、ESP 許可
  ポリシーがある状態でも HTTPS が継続（ローカル ESP は `IPSEC_LOCAL` に一致し転送
  ポリシーをバイパス）。
- トンネル停止: IKE SA を削除するとトンネルインターフェースがダウンし、リモート
  サブネットのルートが `dpo-drop` に。HTTPS は失敗し、WAN とリモート LAN のキャプチャ
  に平文 HTTPS パケットはなく、IKE 再開始後に通信が復旧。
- 管理制限: `allowed-source 192.0.2.10/32` 設定時、別ホストからの新規 SSH 接続は
  タイムアウトし、許可送信元の接続は維持。許可外送信元（許可リストにないループバック
  を含む）からの NETCONF は SSH バナー前に拒否。制限削除でアクセス復旧。
- 共有ロック: CLI `configure` 中は NETCONF の `lock`/`edit-config` が `lock-denied`。
  CLI 切断後に NETCONF がロック取得。NETCONF ロック中は CLI 編集が拒否され、
  NETCONF セッションを unlock せず閉じるとロックが解放され CLI 編集が成功。

## 復旧用設定と管理アクセスの復旧

管理設定を変更する前に正常な設定を保存します:

```
arca-fw# request system configuration rescue save
rescue configuration saved to /var/lib/arca-firewall/rescue.json
```

- 復旧ファイルは `--rescue`（既定 `/var/lib/arca-firewall/rescue.json`）にモード
  0600 のチェックサム付きバックアップバンドルとして保存されます。保存には admin RBAC
  （`configure` トークンスコープ）が必要で、監査ログに記録されます。
- 変更により管理アクセスやポリシーが壊れた場合は、設定モードから復旧用設定を
  候補へ読み込みます（operator、共有ロックが必要）:

```
arca-fw# configure
arca-fw# rollback rescue
candidate loaded from rescue configuration
arca-fw# show | compare
arca-fw# commit
```

`rollback rescue` は候補へ読み込むだけで、形式・バージョン・SHA-256 チェックサム・
設定検証を確認し、失敗時は候補を変更しません。`commit` は admin 限定で、正常な管理
ポリシー／許可リストを復旧します。
- 秘密情報の伏せ字は CLI／Web／gRPC／REST／gNMI／NETCONF の読み取り出力で適用され
  ます。[history-rbac.ja.md](history-rbac.ja.md) を参照してください。

## 既知の制約

- 管理許可リストはノードローカルの送信元 IP 許可リストであり、ユーザー単位認可や
  レート制限はありません。
- 管理制限は新規接続に適用され、既存の conntrack 管理セッションは期限まで維持されます。
- 設定ロックはデーモンごとのメモリ上のみで、HA ノード間では同期しません。
- ESP フィルタはプロトコル・アドレス・ゾーンのみを対象とし、ESP の深い検査や SPI を
  考慮したポリシーはありません。
