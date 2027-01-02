# NETCONF over SSH

[English](netconf.md) | 日本語

`arca-firewalld` は NETCONF over SSH サーバ（RFC 6241/6242、SSH サブシステム
`netconf`）を備えています。`arcafwctl` と同じ検証・適用・ロールバックエンジンを
使って候補／確定済み設定のワークフローを提供します。組み込み YANG モデルと、
ゾーン・ポリシー・インターフェース・ホスト名の部分 `edit-config` 更新にも
対応します。

## 導入

サーバは `--netconf-addr`（既定 `127.0.0.1:830`）で待ち受け、次を使用します:

- ホスト鍵: `--netconf-host-key`（既定
  `/var/lib/arca-firewall/ssh_host_ed25519_key`。存在しなければ自動生成）
- 許可鍵: `--netconf-authorized-keys`（既定
  `/etc/arca-firewall/netconf_authorized_keys`、OpenSSH `authorized_keys` 形式）。
  各鍵は、その鍵でログインできるユーザー名に結び付けます。
  [ユーザーと鍵](#ユーザーと鍵) を参照してください。
- 任意のパスワード: `--netconf-password` または `ARCA_NETCONF_PASSWORD`。
  コマンドライン引数はプロセス一覧から見えるため、環境変数を使ってください。

Debian パッケージの `arca-firewalld.service` は
`ARCA_NETCONF_ADDR=127.0.0.1:830` を設定し、存在すれば
`/etc/arca-firewall/netconf.env` を読み込みます（例:
`/usr/share/doc/arca-firewall/netconf.env.example`）。

管理ネットワークへ公開する例:

```sh
# /etc/arca-firewall/netconf.env
ARCA_NETCONF_ADDR=0.0.0.0:830

# /etc/arca-firewall/netconf_authorized_keys
principals="alice" ssh-ed25519 AAAA... alice@workstation

sudo systemctl restart arca-firewalld
```

`to-zone local` は Linux nftables 管理プレーンでフィルタされるため、TCP/830 の
管理許可ルールも必要です:

```
set security policies from-zone mgmt to-zone local policy allow-netconf match protocol tcp destination-port 830
set security policies from-zone mgmt to-zone local policy allow-netconf then permit
commit
```

### ユーザーと鍵

SSH のユーザー名は、すべての NETCONF 操作の実行者になります。監査ログに記録され、
`system rbac` のロールを決めます（`set system rbac user alice role admin`。
[history-rbac.ja.md](history-rbac.ja.md) 参照）。そのためサーバは、ユーザー名に
結び付けられた鍵からのログインだけをそのユーザー名で受け付けます。

```
# /etc/arca-firewall/netconf_authorized_keys
principals="alice" ssh-ed25519 AAAA... alice@workstation
principals="deploy,backup" ssh-ed25519 AAAA... automation
ssh-ed25519 AAAA... shared
```

- 鍵の前に書く `principals="name[,name...]"` は、その鍵でログインできるユーザー名の
  一覧です。その鍵で他のユーザー名を指定したログインは拒否します。
- `principals` のない鍵は、ユーザー `netconf` としてのみログインできます。
- パスワードを設定している場合、パスワードではユーザー `netconf` としてのみログイン
  できます。パスワードを設定していなければ、サーバはパスワード認証を提示しません。
- ユーザー名は `system rbac user` と同じ構文です。英数字で始まり、英数字、`_`、`.`、
  `-` が続く 64 文字以内の名前です。
- `restrict`、`no-pty`、`no-port-forwarding`、`no-agent-forwarding`、
  `no-x11-forwarding`、`no-user-rc` とその肯定形は受け付けますが、効果はありません。
  サーバが提供するのは `netconf` サブシステムだけです。
- それ以外のオプション（`from=`、`command=`、`environment=`、`expiry-time=`、
  `cert-authority` など）を持つ行、`principals` に不正なユーザー名を含む行、鍵を解析
  できない行は無視します。オプションが求める制限をサーバが強制できないため、その鍵
  ではログインできません。
- ファイルはログインのたびに読み込むため、変更は再起動なしで反映されます。デーモンは
  起動時に、無視した行と `principals` のない鍵をログに記録します。例:
  `netconf authorized keys /etc/arca-firewall/netconf_authorized_keys: line 3 has no principals option; the key can log in only as "netconf"`

共有ユーザー `netconf` に既定ロール以外を与えるには
`set system rbac user netconf role <role>` を追加します。RBAC が無効の間は、認証済みの
すべてのユーザーがすべての操作を実行できます。

パスワードの誤りは送信元（IPv4 アドレス 1 個、または IPv6 の /64）ごとに数えます。
5 回目の失敗でその送信元からのパスワードログインを 30 秒間拒否し、以後は失敗のたびに
2 倍になり、上限は 15 分です。同じ送信元からの鍵によるログインには影響しません。
ロックアウトの開始はログに記録し、監査ログに `netconf-login` として残します。

### 上限

| 上限 | 値 | 達したときの動作 |
|------|----|------------------|
| 1 接続あたりの認証試行 | 3 回 | サーバは `too many authentication failures` で切断します。 |
| SSH ハンドシェイク（認証を含む） | 20 秒 | 接続を閉じます。 |
| 要求のない時間 | 30 分 | 接続を閉じ、そのロックを解放します。SSH キープアライブは要求として数えません。 |
| 接続数 | 全体で 64、送信元アドレスあたり 8 | 超過した接続は SSH ハンドシェイクの前に閉じます。 |
| NETCONF セッション数 | 全体で 32、1 接続あたり 4 | `netconf` サブシステムまたはチャネルを拒否します。 |
| メッセージサイズ | 16 MiB | `too-big` の `<rpc-error>` を返し、セッションを閉じます。 |

ログインの失敗、ハンドシェイクのタイムアウト、無操作による切断、拒否した接続は、
相手のアドレスとともにデーモンのログに記録します。接続数またはセッション数の上限に
よる拒否の記録は 10 秒に 1 回までです。

## プロトコル

SSH サブシステム `netconf` 開始後、サーバとクライアントは RFC 6242 のチャンク
フレーミング（`\n#<長さ>\n...`）で NETCONF `<hello>` を交換します。広告する
ケイパビリティ:

- `urn:ietf:params:netconf:base:1.0` と `:base:1.1`
- `urn:ietf:params:netconf:capability:candidate:1.0`
- `urn:ietf:params:netconf:capability:confirmed-commit:1.0`
- `urn:ietf:params:netconf:capability:validate:1.1`
- `urn:arca-firewall:config:1.0`（モジュール `arca-firewall`、リビジョン `2026-12-31`。`urn:arca-firewall:config:1.0?module=arca-firewall&revision=2026-12-31` としても広告）

### 対応 RPC

| RPC | 動作 |
| --- | --- |
| `<get>` | 確定済み（running）設定を返す |
| `<get-config>` | running または candidate 設定を返す |
| `<edit-config>` | `<config>` で候補設定を全体置換（従来の既定）または `default-operation`／`operation` 属性で部分更新。受け入れ前に検証 |
| `<validate>` | candidate（または running）設定を検証 |
| `<commit>` | 通常の適用・コミット経路で候補を確定 |
| `<commit><confirmed/><confirm-timeout>N</confirm-timeout></commit>` | ロールバック期限付き確定コミット（既定 5 分） |
| `<discard-changes/>` | 候補を running に戻す |
| `<cancel-commit/>` | 確定待ちコミットをロールバックして取消 |
| `<lock><target><candidate/></target></lock>` | 共有候補設定ロックを取得 |
| `<unlock><target><candidate/></target></unlock>` | このセッションが保持する共有ロックを解放 |
| `<close-session/>` | `<ok/>` を返してセッションを閉じる |

未対応操作は `operation-not-supported` の `<rpc-error>`、検証失敗は
`invalid-value` または `operation-failed` と検証メッセージを返します。ロック競合は
`lock-denied` を返します。16 MiB を超えるメッセージは、チャンクフレーミングでも
`]]>]]>` フレーミングでも `too-big` を返してセッションを終了します。チャンクヘッダーが
宣言するサイズは、チャンクを読み込む前に検査します。

### 部分 `edit-config`

`default-operation` が `merge`／`none`、またはいずれかの要素に `operation` 属性が
ある場合、`edit-config` は候補全体を置換せず現在の候補へ部分更新を適用します。
対象要素は `hostname`、`zones`、`interfaces`、`policies` で、無関係な設定は保持
されます。操作は `merge`（既定）、`replace`、`create`、`delete`、`remove`（存在
しなくても no-op）、`none` です。コンテナ操作は子要素へ継承され、子要素で上書き
できます。`zones`／`interfaces`／`policies` の `replace` はそのセクションのみを
置換します。CLI と同じ正規化・検証を使うため、同等の NETCONF 部分編集と
`set`／`delete` コマンドは同じ候補を生成します。同じ `merge` の再適用は冪等です。

競合拒否: 既存のゾーン／インターフェース／ポリシーへの `create` は競合メッセージ
付きの `data-exists`、存在しないオブジェクトへの `delete` は `invalid-value` を返し、
検証エラー時は候補を変更しません。ロック競合は `lock-denied` のままです。`operation`
属性がなく `default-operation` が未指定または `replace` の場合、従来の候補全体置換を
維持します。

YANG モデルは `internal/yang/arca-firewall.yang`（モジュール `arca-firewall`、名前
空間 `urn:arca-firewall:config:1.0`、リビジョン `2026-12-31`）から組み込まれ、hello
ケイパビリティで広告されます。`<startup>`、サブツリーフィルタ、`<copy-config>` は
引き続き未対応です。

### 共有設定ロック

- 候補設定は `arcafwctl` と共有する 1 つのロックを持ちます。
- CLI の対話 `configure` はその接続のためにロックを取得し、`exit` または接続終了で
  解放します。
- NETCONF の `<lock>` はセッションのために取得し、`<unlock>`、close-session、
  切断で解放します。
- 他セッションがロック中の変更操作は拒否されます（NETCONF は `lock-denied`）。
  読み取り専用の `get`、`get-config`、`validate` は利用可能です。
- `management.allowed_sources` は NETCONF SSH サーバでも SSH ハンドシェイク
  前に適用されます。[management.ja.md](management.ja.md) を参照してください。

## 設定 XML

設定は名前空間 `urn:arca-firewall:config:1.0` で表現します:

```xml
<config xmlns="urn:arca-firewall:config:1.0">
  <hostname>fw-a</hostname>
  <zones>
    <zone>mgmt</zone>
    <zone>trust</zone>
    <zone>untrust</zone>
  </zones>
  <interfaces>
    <interface name="eth0" zone="mgmt"/>
    <interface name="host-ens19" zone="trust"/>
    <interface name="host-ens20" zone="untrust"/>
  </interfaces>
  <address-books>
    <address-book name="corp">
      <address>192.0.2.0/24</address>
    </address-book>
  </address-books>
  <applications>
    <application name="https" protocol="tcp" destination-port="443"/>
  </applications>
  <application-sets>
    <application-set name="web"><member>https</member></application-set>
  </application-sets>
  <nat-rules>
    <nat-rule name="snat1" kind="snat" from-zone="trust" to-zone="untrust"
              protocol="udp" destination-port="5000"
              translate-source="198.51.100.1"/>
  </nat-rules>
  <ipsec-profiles>
    <ipsec-profile name="site_b" zone="untrust" interface="host-ens20"
                   local-address="192.0.2.1" remote-address="198.51.100.2"
                   local-subnet="192.0.2.0/24" remote-subnet="10.20.0.0/24"
                   pre-shared-key="..." initiator="true"/>
  </ipsec-profiles>
  <policies>
    <policy name="allow-ssh" from-zone="mgmt" to-zone="local"
            protocol="tcp" destination-port="22" action="permit"/>
  </policies>
  <suricata enabled="false" eve-log="/var/log/suricata/eve.json"
            block-alerts="false" block-timeout="300"/>
  <flow session-limit="100000" tcp-established="3600"
        tcp-unreplied="30" udp-timeout="30" icmp-timeout="30"/>
</config>
```

`get`／`get-config` は秘密情報（PSK、秘密鍵、パスワード、トークン）を伏せた設定を
返します。`edit-config` は設定入力として秘密情報を引き続き受け付けます。NETCONF への
アクセスは他の特権管理インターフェースと同様に制限してください。

## 検証結果

Debian 13 amd64、v0.9.0 パッケージ、VPP 26.10、OpenSSH／Paramiko クライアントで
確認しました。

- デーモンが生成したホスト鍵と許可クライアント鍵で `127.0.0.1:830` に NETCONF
  SSH サーバを起動。
- `get-config` が running 設定を返し、`edit-config` + `validate` で候補を更新、
  `discard-changes` で元に戻ることを確認。
- `commit` が実デーモンエンジンを通して running 設定を更新。不正な候補設定は
  `invalid-value` の `<rpc-error>` を返すことを確認。
- `get` が running 設定を返し、`close-session` で正常終了。
- `ARCA_NETCONF_ADDR=0.0.0.0:830` と `mgmt -> local` の TCP/830 許可ポリシーを
  設定し、リモートの OpenSSH NETCONF サブシステムクライアントから管理ネットワーク
  経由で running 設定を取得できることを確認。

## 既知の制約

- NETCONF は `urn:arca-firewall:config:1.0` の XML／YANG モデルを使用します。
  組み込み YANG モジュールはゾーン、インターフェース、ポリシー、アドレス帳、
  アプリケーション、Suricata、フロー設定を記述しますが、標準 YANG データストアの
  完全な意味論や任意のサブツリー編集は未実装です。
- 部分 `edit-config` はホスト名、ゾーン、インターフェース、ポリシーのみ対応します。
  その他のセクションは従来の全体置換で更新する必要があります。
- startup データストア、copy-config、kill-session、サブツリーフィルタは未対応です。
  ロックはデーモンごとのメモリ上のみで HA 同期されません。
- 認証は SSH 公開鍵および／または単一の共有パスワードです。ユーザーは許可鍵の
  `principals` としてのみ存在し、認可は SSH ユーザー名に対する `system rbac` の
  ロールで行います。NETCONF ACL（NACM）はありません。SSH 証明書と、鍵オプション
  `from=`、`command=`、`expiry-time=` は未対応です。
- 接続数、セッション数、メッセージサイズ、時間の上限は固定で、設定では変更できません。
- 既定の待ち受けはループバックのみです。管理ネットワークへ公開するには
  `ARCA_NETCONF_ADDR` を変更し、管理プレーンで TCP/830 を許可する必要があります。
- NETCONF はローカルノードに対して動作します。HA 構成では、設定がスタンバイへ同期
  されるようアクティブノードで変更してください。
