# アドレス帳・DNS・スケジュール・ポリシー診断（v0.14）

[English](policies.md) | 日本語

v0.14 では SRX 風ポリシーモデルに、グローバル名前付きアドレス、DNS 名、アドレス
セット、スケジュール、組み込みアプリケーション、ポリシーの説明・ログ指定、シャドウ／
未使用ルール診断を追加しました。

## グローバルアドレス帳

```
set security address-book global address office-a 192.0.2.0/24
set security address-book global address office-b 198.51.100.0/24
set security address-book global address web dns-name app.example.com
set security address-book global address-set office address office-a
set security address-book global address-set office address office-b
delete security address-book global address office-b 198.51.100.0/24
delete security address-book global address-set office address office-b
```

ポリシーから名前付きアドレス、アドレスセット、従来のアドレス帳を直接参照できます:

```
set security policies from-zone trust to-zone untrust policy allow-office match protocol tcp destination-port 443 source-address [ office-a office-b ]
set security policies from-zone trust to-zone untrust policy allow-office then permit
set security policies from-zone trust to-zone untrust policy allow-web match application arca-https source-address web
set security policies from-zone trust to-zone untrust policy allow-web then permit
set security policies from-zone trust to-zone untrust policy allow-any match protocol tcp destination-port 443 source-address any
```

- 単一値には IP/CIDR、名前付きアドレス、アドレスセット、従来のアドレス帳を指定
  できます。`[ name1 name2 ]` のリストは名前付きメンバーの和集合を表します。
- `source-address any` / `destination-address any` はアドレス条件を解除します。
- `address-set` のメンバーは名前付きアドレス、他のアドレスセット、従来のアドレス帳を
  参照できます。再帰的な参照は拒否されます。
- `dns-name` はデーモンホストのリゾルバで IPv4/IPv6 アドレスへ解決されます。デーモンは
  DNS 結果を定期的（サービス監視ループで 5 秒ごと）に更新し、解決結果が変化すると
  データプレーンを再適用します。名前解決失敗時は前回の解決結果を保持します。
- 解決済みアドレスは VPP ルールおよび Linux nftables 管理セットへ具体的な CIDR として
  描画されます。

## 組み込みアプリケーション

次のアプリケーションは定義なしで常に利用できます:

| アプリケーション | プロトコル | ポート |
| --- | --- | --- |
| `arca-https` | tcp | 443 |
| `arca-http` | tcp | 80 |
| `arca-ssh` | tcp | 22 |
| `arca-dns` | udp | 53 |
| `arca-icmp` | icmp | - |

同じ名前のユーザー定義アプリケーションは組み込みより優先されます。組み込み
アプリケーションはアプリケーションセットのメンバーにもできます。

## スケジュールとポリシーフィールド

```
set security schedules work daily start-time 09:00 end-time 17:00 days mon tue wed thu fri
set security policies from-zone trust to-zone untrust policy allow-office description allow office hours
set security policies from-zone trust to-zone untrust policy allow-office scheduler-name work
set security policies from-zone trust to-zone untrust policy allow-office then permit
set security policies from-zone trust to-zone untrust policy allow-office then log session-init
set security policies from-zone trust to-zone untrust policy allow-office then log session-close
```

- スケジュールはローカル時刻の分単位です。`days` は曜日名（`mon`、`tue`、`wed`、
  `thu`、`fri`、`sat`、`sun`）、`weekdays`、`weekend` を受け付け、省略時は毎日です。
  終了時刻が開始時刻より早い日またぎの時間帯も指定できます。
- `scheduler-name` を設定したポリシーはスケジュール時間内だけ有効です。時間帯の境界では
  データプレーンを再適用し（デーモン監視ループで定期確認）、時間外のポリシーは VPP と
  nftables のルールから除外されます。
- `description`、`scheduler-name`、`then log session-init`、`then log session-close`
  は個別に設定・削除できます。該当フラグを持つポリシーのセッションイベントでは、従来の
  セッション開始／終了ログに加えて明示的な `session-init` / `session-close` 行を出力
  します。
- `show configuration | display set` でこれらのフィールドを往復できます。

## ポリシー診断

```
show security policies diagnostics
show security policy-diagnostics
```

各ポリシーを次のように分類します:

- `inactive`: `deactivate` で無効化
- `shadowed`: 同じゾーンペアの先行する有効ポリシーが一致条件をすべて包含している
  （`SHADOWED-BY` 列に先行ポリシーを表示）
- `unused`: シャドウされておらず、一致件数が 0
- `used`: シャドウされておらず、1 件以上の一致あり
- `active`: シャドウされておらず有効（一致カウンタが利用できない場合）

シャドウ判定は保守的で、プロトコル／ポート、解決済み送信元・宛先アドレス条件
（名前付きアドレス、セット、DNS を含む）、スケジュールを比較します。異なるスケジュールを
持つ先行ポリシーは後続ポリシーを包含するとはみなしません。

## 制約

- DNS 名はデーモンホストで解決され、DNS に基づくポリシー更新は監視ループの更新間隔
  単位で反映されます（クエリごとの TTL 精度ではありません）。
- スケジュールは毎日の時間帯と曜日指定のみで、単発の日付指定や 1 スケジュール内の複数
  時間帯には対応しません。
- アドレスセットは名前付きの和集合で、ネストしたセットは循環参照を拒否します。
- シャドウ／未使用診断は現在の設定と一致カウンタに基づくため、DNS の動的変化により
  シャドウ関係が変化する場合があります。
