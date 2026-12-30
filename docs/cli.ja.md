# Junos SRX 風 CLI（v0.13）

[English](cli.md) | 日本語

v0.13 では Junos SRX を参考にした階層型の設定操作を追加しました。従来の短縮構文も
互換エイリアスとして利用できます。

## 対話モード

`arcafwctl` は運用モード（`arca-fw>`）で起動します。`configure` で設定モード
（`arca-fw#`）へ入ります。設定階層は次のように移動できます:

```
arca-fw# edit security zones
arca-fw# [edit security zones] edit security-zone trust
arca-fw# [edit security zones security-zone trust] set interface eth1
arca-fw# [edit security zones security-zone trust] up
arca-fw# [edit security zones] top
arca-fw# [edit] exit
```

- `edit <path>` で階層パスへ移動します（相対パスは現在のコンテキストに連結、絶対パスも
  指定可能）。
- `up` はパスの末尾を 1 要素削除し、`top` は設定モードの最上位へ戻ります。
- コンテキスト内の `set`/`delete`/`activate`/`deactivate`/`insert`/`rename` は
  その階層からの相対入力として扱われます。例えば
  `edit security policies from-zone trust to-zone untrust policy allow-web` 内の
  `set match protocol tcp` は最上位からの完全なコマンドと同じ設定になります。
- Tab 補完はコマンド、キーワード、設定済みの値（ゾーン、インターフェース、アドレス帳、
  アプリケーション、アプリケーションセット、ポリシー）を候補表示します。`?` は現在位置の
  候補と説明を一覧表示します。
- 上下キーで履歴を呼び出し、左右キー、Home/End、Backspace/Delete、Ctrl-A/E/K/U/W で
  現在行を編集できます。

## 設定階層

```
set security zones security-zone <name> [interface <iface>]
delete security zones security-zone <name> [interface <iface>]

set security address-book <name> address <ip-or-cidr>
delete security address-book <name> [address <ip-or-cidr>]

set applications application <name> [term <term>] protocol <proto> [destination-port <port>]
delete applications application <name>
set applications application-set <name> application <application-name>
delete applications application-set <name> [application <application-name>]

set security policies from-zone <src> to-zone <dst> policy <name> match <criteria>
set security policies from-zone <src> to-zone <dst> policy <name> then <permit|deny>
delete security policies from-zone <src> to-zone <dst> policy <name> [match [field...] | then]
activate|deactivate security policies from-zone <src> to-zone <dst> policy <name>
insert security policies from-zone <src> to-zone <dst> policy <name> before|after [policy] <other>
rename security policies from-zone <src> to-zone <dst> policy <old> to [policy] <new>

set security nat <snat|dnat|static> <name> ...
set security ipsec profile <name> ...
set security flow session-limit <n>
set security flow timeout <tcp-established|tcp-unreplied|udp|icmp> <seconds>
```

`match` は `protocol`、`destination-port`、`application`、`application-set`、
`source-address`、`source-address-book`、`destination-address`、
`destination-address-book` を受け付けます。`match` と `then` は個別に編集でき、
一方を設定しても他方は置き換わりません。`match` の特定フィールドだけを削除するとその
フィールドだけが消え、`match` 全体を削除すると一致条件がクリアされ、`then` を削除すると
アクションがクリアされます。

ポリシーは from-zone/to-zone の組ごとに設定順で評価されます。`insert` は同じ組の別
ポリシーを基準に順序を移動します。`deactivate` したポリシーは設定に残り、
`show security policies` で `inactive` と表示され、ポリシー判定とデータプレーン適用から
除外されます。

## 表示・差分・読み込み

```
arca-fw# show configuration | display set
arca-fw# show | compare
arca-fw# run show security policies
```

- `show configuration | display set` は設定モードでは候補設定、運用モードでは稼働設定を
  `set`/`deactivate` 行として表示します。
- `show | compare` は候補設定と確定済み設定の差分を表示します。
- 設定モードの `show security policies` は候補設定の表（`STATUS` 列を含む）を表示し、
  `run show security policies` は稼働中の運用表を表示します。

`load` は CLI ホスト上のローカルファイルを読み込み、その set 形式の行をデーモンへ送ります:

- `load set <file>` はファイル内容で候補設定を置き換えます。
- `load override <file>` はファイル内容で候補設定を置き換えます。
- `load merge <file>` は現在の候補設定へファイル内容をマージします（既存ポリシーの順序は
  維持され、新規ポリシーは末尾に追加されます）。

読み込み時は行ごとに構文検査されます。`commit` の前に `commit check` を実行してください。
`show configuration | display set` の出力は空の候補設定へ `load set` で読み戻せ、ポリシー
順序・有効状態・判定結果が保持されます。

## commit・rollback・ロック

候補設定、CLI／NETCONF 共有ロック、`commit check`、`commit`、
`commit confirmed <分>`、`rollback`、切断・デーモン再起動時の自動ロールバックは従来と
同じ動作です。`load` と編集コマンドは、別セッションがロックを保持している場合に共有
設定ロックを必要とします。設定モードの `exit` はロックを解放します。

## 従来の短縮構文

以前のリリースで文書化した短縮コマンド（`set zone`、`set interface ... zone ...`、
`set address-book`、`set application`、`set application-set`、
`set policy ... match ... then ...`、`set nat`、`set ipsec`、`set suricata`、
`set management`、`set flow` と各 `delete` 形式）は引き続き利用でき、SRX 階層と
同じ設定モデルを生成します。

## Junos SRX との差異

- アドレス帳のエントリは名前付き階層を持たないフラットなアドレス／CIDR です。
- ポリシー順序は単一の順序付きリストとして保持し、ゾーンの組ごとに先頭一致で評価します。
- `load set` と `load override` はどちらも候補設定を置き換えます。`load merge` は現在の
  候補設定へ set 行をマージします。ファイルは CLI ホスト側で読み込みます。
- `edit`、`up`、`top`、Tab 補完、`?`、行編集は `arcafwctl` クライアント側で実装し、
  デーモンは完全な設定コマンドを受け取ります。
- `deactivate` したポリシーも commit 時の構文・検証対象ですが、フロー判定と
  VPP／nftables ルール生成では除外されます。
