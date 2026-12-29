# NETCONF over SSH（v0.9）

[English](netconf.md) | 日本語

v0.9 では、`arca-firewalld` に NETCONF over SSH サーバ（RFC 6241/6242、SSH
サブシステム `netconf`）を追加しました。`arcafwctl` と同じ検証・適用・ロールバック
エンジンを使って候補／確定済み設定のワークフローを提供します。

## 導入

サーバは `--netconf-addr`（既定 `127.0.0.1:830`）で待ち受け、次を使用します:

- ホスト鍵: `--netconf-host-key`（既定
  `/var/lib/arca-firewall/ssh_host_ed25519_key`。存在しなければ自動生成）
- 許可鍵: `--netconf-authorized-keys`（既定
  `/etc/arca-firewall/netconf_authorized_keys`、OpenSSH `authorized_keys` 形式）
- 任意のパスワード: `--netconf-password` または `ARCA_NETCONF_PASSWORD`

Debian パッケージの `arca-firewalld.service` は
`ARCA_NETCONF_ADDR=127.0.0.1:830` を設定し、存在すれば
`/etc/arca-firewall/netconf.env` を読み込みます（例:
`/usr/share/doc/arca-firewall/netconf.env.example`）。

管理ネットワークへ公開する例:

```sh
# /etc/arca-firewall/netconf.env
ARCA_NETCONF_ADDR=0.0.0.0:830

# /etc/arca-firewall/netconf_authorized_keys
ssh-ed25519 AAAA... netconf-client

sudo systemctl restart arca-firewalld
```

`to-zone local` は Linux nftables 管理プレーンでフィルタされるため、TCP/830 の
管理許可ルールも必要です:

```
set policy mgmt local allow-netconf match protocol tcp destination-port 830 then permit
commit
```

## プロトコル

SSH サブシステム `netconf` 開始後、サーバとクライアントは RFC 6242 のチャンク
フレーミング（`\n#<長さ>\n...`）で NETCONF `<hello>` を交換します。広告する
ケイパビリティ:

- `urn:ietf:params:netconf:base:1.0` と `:base:1.1`
- `urn:ietf:params:netconf:capability:candidate:1.0`
- `urn:ietf:params:netconf:capability:confirmed-commit:1.0`
- `urn:ietf:params:netconf:capability:validate:1.1`
- `urn:arca-firewall:config:1.0`

### 対応 RPC

| RPC | 動作 |
| --- | --- |
| `<get>` | 確定済み（running）設定を返す |
| `<get-config>` | running または candidate 設定を返す |
| `<edit-config>` | `<config>` で候補設定を全体置換（target は `candidate` 必須）。受け入れ前に検証 |
| `<validate>` | candidate（または running）設定を検証 |
| `<commit>` | 通常の適用・コミット経路で候補を確定 |
| `<commit><confirmed/><confirm-timeout>N</confirm-timeout></commit>` | ロールバック期限付き確定コミット（既定 5 分） |
| `<discard-changes/>` | 候補を running に戻す |
| `<cancel-commit/>` | 確定待ちコミットをロールバックして取消 |
| `<lock><target><candidate/></target></lock>` | 共有候補設定ロックを取得（v0.11） |
| `<unlock><target><candidate/></target></unlock>` | このセッションが保持する共有ロックを解放 |
| `<close-session/>` | `<ok/>` を返してセッションを閉じる |

未対応操作は `operation-not-supported` の `<rpc-error>`、検証失敗は
`invalid-value` または `operation-failed` と検証メッセージを返します。ロック競合は
`lock-denied` を返します。

`edit-config` は候補設定全体を置換します。部分的なサブツリーマージは未実装です。
`<startup>`、サブツリーフィルタ、`<copy-config>` は未対応です。

### 共有設定ロック（v0.11）

- 候補設定は `arcafwctl` と共有する 1 つのロックを持ちます。
- CLI の対話 `configure` はその接続のためにロックを取得し、`exit` または接続終了で
  解放します。
- NETCONF の `<lock>` はセッションのために取得し、`<unlock>`、close-session、
  切断で解放します。
- 他セッションがロック中の変更操作は拒否されます（NETCONF は `lock-denied`）。
  読み取り専用の `get`、`get-config`、`validate` は利用可能です。
- `management.allowed_sources`（v0.11）は NETCONF SSH サーバでも SSH ハンドシェイク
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

`get-config` は IPsec の事前共有鍵を含む設定全体を返すため、NETCONF へのアクセスは
他の特権管理インターフェースと同様に制限してください。

## 検証結果（v0.9）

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

- NETCONF は `urn:arca-firewall:config:1.0` の独自 XML スキーマを使用します。
  完全な YANG モジュールや標準 YANG データストアの意味論は提供しません。
- `edit-config` は候補設定全体を置換します。サブツリーのマージ／削除操作は未対応です。
- startup データストア、copy-config、kill-session、サブツリーフィルタは未対応です。
  ロックはデーモンごとのメモリ上のみで HA 同期されません。
- 認証は SSH 公開鍵および／または設定された単一の共有パスワードです。ユーザー単位の
  認可や NETCONF ACL はありません。
- 既定の待ち受けはループバックのみです。管理ネットワークへ公開するには
  `ARCA_NETCONF_ADDR` を変更し、管理プレーンで TCP/830 を許可する必要があります。
- NETCONF はローカルノードに対して動作します。HA 構成では、設定がスタンバイへ同期
  されるようアクティブノードで変更してください。
