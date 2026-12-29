# アクティブ／スタンバイ HA（v0.7）

[English](ha.md) | 日本語

v0.7 では、Witness によるリーダーリース、設定同期、セッション同期を備えた
2 ノードのアクティブ／スタンバイ HA を追加しました。

## 構成要素

- **2 台のファイアウォールノード**: 同一の VPP データインターフェースと
  `/etc/arca-firewall/vpp-ifaces.conf` を持ち、`ARCA_HA_ENABLED=1` で
  `arca-firewalld` を起動します。
- **Witness サービス**（`arcafw-witness`）: 両ノードから到達可能な第三者ホストで
  実行します。Witness は同時に 1 ノードへ更新可能なリースを付与し、分断やフリーズ時の
  スプリットブレインを防ぎます。Witness は必須で、到達不能な場合はどのノードも
  転送しません（フェイルクローズ）。
- **管理プレーンの許可ルール**: `mgmt` ゾーンから HA 同期 TCP 9443 を許可します。

  ```
  set policy mgmt local allow-ha-sync match protocol tcp destination-port 9443 then permit
  ```

  `to-zone local` は Linux nftables 管理プレーンでフィルタするため、両ノードに
  このルールが必要です。

## リースとフェンシング

- HA ノードは起動時に VPP プラグインのリースを期限切れにし、VPP データ
  インターフェースをダウンさせます（スタンバイ、フェイルクローズ）。
- Witness からリースを取得したノードだけがアクティブになります。昇格時に VPP
  インターフェースとアドレスを復元し、短いプラグインリース
  （`ARCA_HA_PLUGIN_LEASE_SECONDS`、既定 3 秒）を設定します。アクティブ中は
  デーモンがリースを更新します。
- Witness リースの更新失敗、デーモン停止、フリーズ時はプラグインリースが失効し、
  VPP prerouting が転送パケットを破棄します。降格したノードはインターフェースも
  ダウンさせます。
- `ARCA_HA_PREFERRED=active` は起動時に先にリース取得を試み、`standby` は
  `ARCA_HA_STANDBY_TIMEOUT_MS`（既定 3 秒）待ってから取得を試みます。プリエンプションは
  行わないため、復旧した優先ノードは相手がリースを保持している間スタンバイのままです。

## 設定とセッションの同期

- アクティブノードはハートビート（既定 1 秒）ごとに、確定済み設定と VPP プラグインの
  アクティブセッションスナップショットを JSON（`/ha/sync`、Bearer トークン）で
  ピアへ送信します。
- スタンバイは同期された設定をコミットと同じ検証・適用・永続化経路で適用し、
  セッションテーブルをアクティブのスナップショットで置き換えます
  （`vppctl arca-fw import sessions <file>`）。
- VPP プラグインは NAT 変換後の両端、残り有効期限、応答状態を含む IPv4/IPv6
  セッションをエクスポート／インポートします
  （`vppctl arca-fw export sessions` / `import sessions <file>`）。
- アクティブ経由で確立したセッションは、スタンバイへのフェイルオーバー後も
  継続利用できます。

## 設定

HA 設定はノード固有の環境変数で指定し、通常は `/etc/arca-firewall/ha.env`
（`arca-firewalld.service` が読み込み）に記述します。例は
`/usr/share/doc/arca-firewall/ha.env.example` を参照してください。

| 変数 | 既定値 | 意味 |
| --- | --- | --- |
| `ARCA_HA_ENABLED` | `0` | `1` で HA 有効 |
| `ARCA_HA_NODE_ID` | `fw` | 一意なノード名（`fw-a`、`fw-b` など） |
| `ARCA_HA_PREFERRED` | `active` | 起動時の優先ロール（`active` / `standby`） |
| `ARCA_HA_LISTEN` | `:9443` | ピア同期サーバの待ち受けアドレス |
| `ARCA_HA_PEER` | 空 | ピアのベース URL（例: `http://192.0.2.2:9443`） |
| `ARCA_HA_WITNESS` | 空 | Witness のベース URL（例: `http://192.0.2.100:9500`） |
| `ARCA_HA_TOKEN` | 空 | 同期・Witness 共通の Bearer トークン |
| `ARCA_HA_IFACES_CONF` | `/etc/arca-firewall/vpp-ifaces.conf` | 昇格・降格で制御するインターフェース定義 |
| `ARCA_HA_HEARTBEAT_MS` | `1000` | ピア同期間隔 |
| `ARCA_HA_STANDBY_TIMEOUT_MS` | `3000` | ピア同期が途絶えてから取得を試みるまでの時間 |
| `ARCA_HA_LEASE_TTL_SECONDS` | `5` | Witness リースの TTL |
| `ARCA_HA_PLUGIN_LEASE_SECONDS` | `3` | VPP プラグインの転送リース |

HA モードでは `arca-firewall-vpp-ifaces.service` は設定済み VPP ホスト
インターフェースをアドレスなし・ダウン状態で作成し、昇格・降格は HA マネージャが
行います。

## Witness サービス

両ファイアウォールノードから到達可能な第三者ホストや管理ネットワーク上で
`arcafw-witness` を実行します。パッケージは `/usr/bin/arcafw-witness` と任意の
`arcafw-witness.service` ユニットを導入します。共通トークンは
`/etc/arca-firewall/witness.env`（`ARCA_WITNESS_TOKEN=...`、例は
`/usr/share/doc/arca-firewall/witness.env.example`）に設定します。

```sh
sudo cp /usr/share/doc/arca-firewall/witness.env.example /etc/arca-firewall/witness.env
sudoedit /etc/arca-firewall/witness.env
sudo systemctl enable --now arcafw-witness
```

Witness のエンドポイント:

- `POST /lease/acquire`（`{"node":"fw-a","ttl_seconds":5}`）
- `POST /lease/renew`
- `POST /lease/release`
- `POST /lease/status`
- `GET /healthz`

トークン設定時は `Authorization: Bearer <ARCA_HA_TOKEN>` が必要です。Witness は
平文 HTTP のため、隔離された管理ネットワークまたは TLS 終端プロキシの背後に
配置してください。

## 運用

- `arcafwctl show system status` に HA ロール、リース期限または最終ピア同期時刻を
  表示します。
- HA 有効時の Prometheus メトリクスに `arca_firewall_ha_active`（1 アクティブ、
  0 スタンバイ）が追加されます。
- 設定変更はアクティブノードで行います。スタンバイは次のハートビートで設定を受信し、
  `/var/lib/arca-firewall/state.json` と `/etc/arca-firewall/config.json` に
  永続化します。
- デーモンのクラッシュは systemd（`Restart=on-failure`）で再起動されます。Witness
  リースの失効前に復旧すればフェイルオーバーせずリーダーを再取得することがあります。
  計画フェイルオーバーの試験には `systemctl stop arca-firewalld` を使用します。

## 検証結果（v0.7）

Debian 13 amd64・VPP 26.10 上で、ファイアウォール VM 2 台、trust/untrust ホスト、
別 VM の Witness を使用して確認しました。

- 優先 active／standby での 2 ノード起動。データインターフェースがアップし IPv4
  HTTPS、UDP SNAT、ICMPv6 を転送したのはアクティブのみ。
- アクティブからスタンバイへのセッション同期: スタンバイで変換前後の両端・有効期限が
  一致するセッションを確認。
- アクティブでの設定コミットがスタンバイへ同期・永続化されることを確認。
- 計画フェイルオーバー（アクティブで `systemctl stop arca-firewalld`）: リース／
  タイムアウトの範囲（約 5 秒）でスタンバイがアクティブになり転送が復旧。旧アクティブ
  経由で確立した既存 TCP セッションもフェイルオーバー後に継続利用可能。
- デーモン強制終了（`kill -9`）: systemd が再起動し、ノードがリーダーを再取得。
- Witness 停止: 両ノードが降格し転送を停止（フェイルクローズ）。Witness 再起動後に
  ノードがリースを取得し転送が復旧。
- アクティブでの VPP 再起動: `arca-firewall-vpp-ifaces` がホストインターフェースを
  再作成し、デーモンがポリシーを再適用、リースを再取得して HTTPS が復旧。

## 既知の制約

- HA は 2 ノードのアクティブ／スタンバイ構成で、プリエンプションや 3 ノード以上の
  クォーラムはありません。
- Witness は転送に必須で、Witness 障害時は設計上両ノードとも通信を停止します。
- 管理プレーンのフィルタはノードローカルのため、両ノードに TCP/9443 の管理許可
  ルール（および同一の管理設定）が必要です。
- HA 昇格時はノード自身のインターフェース MAC で VPP インターフェースをアップさせ
  ます。通信切り替え前に上位ホスト／スイッチで Gratuitous ARP や ARP 更新（または
  共通 MAC 設定）が必要になる場合があります。VRRP は未実装です。
- セッション同期はハートビート間隔でセッションテーブル全体を転送するため、
  セッション数が多い場合は同期負荷が増えます。
- `commit confirmed` の確定待ち中は、確定済み設定のみを同期します。
