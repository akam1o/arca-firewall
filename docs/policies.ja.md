# アドレス帳、DNS 名、スケジュール、ポリシー診断

[English](policies.md) | 日本語

このガイドでは、セキュリティポリシーがプレフィックスやポート番号の直接指定のほかに
参照できるオブジェクト、つまり名前付きアドレス、アドレスセット、DNS 名、組み込み
アプリケーション、スケジュールを説明します。ポリシーの説明文とログ指定、ポリシーの
評価結果を調べるコマンドも扱います。

これらのオブジェクトは Experimental（L2）です。単体試験で確認しており、リリース
判定試験には、これらを参照するポリシーに通信を通す試験がありません。
[機能対応表](feature-matrix.ja.md)を参照してください。

## グローバルアドレス帳

```
set security address-book global address office-a 192.0.2.0/24
set security address-book global address office-b 198.51.100.0/24
set security address-book global address web dns-name app.example.com
set security address-book global address-set office address office-a
set security address-book global address-set office address office-b
```

ポリシーでは、`source-address` と `destination-address` に名前を指定します。

```
set security policies from-zone trust to-zone untrust policy allow-office match protocol tcp destination-port 443 source-address [ office-a office-b ]
set security policies from-zone trust to-zone untrust policy allow-office then permit
set security policies from-zone trust to-zone untrust policy allow-web match application arca-https destination-address web
set security policies from-zone trust to-zone untrust policy allow-web then permit
set security policies from-zone trust to-zone untrust policy allow-any match protocol tcp destination-port 443 source-address any
```

- 値を 1 つだけ書く場合は、IP アドレスかプレフィックス、名前付きアドレス、
  アドレスセット、または `set security address-book <name> address <ip-or-cidr>` で
  定義したアドレス帳を指定します。角括弧のリスト `[ name1 name2 ]` は、列挙した
  名前の和集合に一致します。
- `source-address any` と `destination-address any` は、アドレスの条件を外します。
- 名前付きアドレスには、プレフィックスと DNS 名をいくつでも登録できます。アドレス
  セットには、名前付きアドレス、ほかのアドレスセット、アドレス帳を入れられます。
  直接・間接を問わず、自分自身を含むセットは拒否されます。
- 1 つの名前は、名前付きアドレス、アドレスセット、アドレス帳のどれか 1 つにしか
  使えません。未定義の名前を参照するポリシーは commit で拒否されます。

エントリを 1 つだけ削除することも、オブジェクトごと削除することもできます。次の
各行は独立した例です。名前付きアドレスの最後のエントリを削除すると、アドレス自体も
削除されます。削除した名前をポリシーやアドレスセットが参照している間は、commit が
拒否されます。

```
delete security address-book global address-set office address office-b
delete security address-book global address office-b address 198.51.100.0/24
delete security address-book global address web dns-name app.example.com
delete security address-book global address office-a
```

`show security address-book` は、名前付きアドレス、アドレスセット、アドレス帳を一覧
表示します。DNS 名には現在の解決結果のアドレスが並び、解決できていなければ
`(unresolved)` と表示されます。

## DNS 名

- デーモンは、各 `dns-name` をファイアウォールホストのシステムリゾルバーで解決し、
  応答に含まれる IPv4 と IPv6 のアドレスをすべて使います。そのため、ファイアウォール
  ホストでリゾルバーが正しく設定されている必要があります。
- 名前は、デーモンの起動時と設定の commit 時に解決し、その後は 5 秒ごとに解決し
  直します。DNS の TTL は使いません。ルールを適用し直すのは、アドレスの集合が
  変わったときだけです。
- 解決に失敗した場合や応答にアドレスがなかった場合は、以前のアドレスを使い続け、
  `dns lookup <name> failed: <error>` をログに出力します。一度も解決できていない
  名前はアドレスを持ちません。アドレスの条件がそのような名前だけのポリシーは、
  どの通信にも一致しません。
- 解決したアドレスは、VPP の通過トラフィック用ルールと、nftables の `to-zone local`
  用ルールの両方に、具体的なアドレスとして書き込みます。ファイアウォールは
  クライアントが受け取る DNS 応答を見ていないため、クライアントが自身のリゾルバー
  から別のアドレスを得た場合、その通信には一致しません。
- VPP プラグインは、内容が変わったルールのセッションを削除します。そのため、解決
  結果のアドレスが変わると、そのポリシーで確立済みの通過セッションが切れることが
  あります。

## 組み込みアプリケーション

次のアプリケーションは、定義しなくても使えます。

| アプリケーション | プロトコル | ポート |
| --- | --- | --- |
| `arca-https` | tcp | 443 |
| `arca-http` | tcp | 80 |
| `arca-ssh` | tcp | 22 |
| `arca-dns` | udp | 53 |
| `arca-icmp` | icmp | - |

同じ名前のアプリケーションを設定で定義すると、組み込みの定義よりそちらが優先
されます。組み込みアプリケーションはアプリケーションセットのメンバーにもできます。

ポリシーと NAT ルールの `match application any` は、すべてのプロトコルと
ポートに一致します。`any` はアプリケーションの定義ではなく、アプリケーション
セットのメンバーにはできません。`any` という名前のアプリケーションか
アプリケーションセットを設定で定義している場合は、その定義が使われます。
ポリシーか NAT ルールが参照している間、その定義は削除できません。削除すると、
参照がすべてのプロトコルとポートに一致するようになるためです。

`match dynamic-application` は、ファイアウォールがフローの最初のバイトから
識別したアプリケーションで一致させます。Experimental の機能で、リリース 1.2.0 には
含まれていません。これを指定したポリシーでは、`match application junos-defaults` が
指定したアプリケーションの既定のポートを表します。`junos-defaults` は、
アプリケーションとアプリケーションセットの名前に使えません。詳しくは
[アプリケーション識別](application-identification.ja.md)を参照してください。

## スケジュールとポリシーの項目

```
set security schedules work daily start-time 09:00 end-time 17:00 days mon tue wed thu fri
set security schedules night start-time 22:00 end-time 06:00
set security policies from-zone trust to-zone untrust policy allow-office description allow office hours
set security policies from-zone trust to-zone untrust policy allow-office scheduler-name work
set security policies from-zone trust to-zone untrust policy allow-office then log session-init
set security policies from-zone trust to-zone untrust policy allow-office then log session-close
```

- スケジュールは、`start-time` から `end-time` まで（`HH:MM` 形式）の 1 日 1 つの
  時間帯です。曜日は `sun`～`sat`、`weekdays`、`weekend` で絞り込めます。`days` を
  省略すると毎日が対象です。開始時刻は時間帯に含まれ、終了時刻は含まれません。
- 時刻はファイアウォールホストのローカルタイムゾーンで評価し、分単位で判定します。
- `end-time` が `start-time` より早い場合、時間帯は日付をまたぎます。曜日の条件は、
  時間帯が始まった日ではなく現在の曜日に対して評価します。たとえば
  `start-time 22:00 end-time 06:00 days fri` は、金曜日の 00:00～06:00 と
  22:00～24:00 に有効です。
- `scheduler-name` を指定したポリシーは、時間帯の中でだけ有効です。時間帯の外では
  VPP と nftables のルールから除かれるため、次に一致するポリシーか既定の拒否が
  適用されます。デーモンは 5 秒ごとにスケジュールを確認します。時間帯が終わると、
  VPP プラグインはそのポリシーで作られた通過セッションも削除します。未定義の
  スケジュールを参照するポリシーは commit で拒否されます。
- `then log session-init` または `then log session-close` を指定すると、ポリシーに
  一致したセッションの作成時または終了時に、デーモンがルール名を含む
  `session-init` または `session-close` のログを出力します。
- `description`、`scheduler-name`、2 つのログ指定は、それぞれ個別に設定・削除
  できます。

```
delete security policies from-zone trust to-zone untrust policy allow-office description
delete security policies from-zone trust to-zone untrust policy allow-office scheduler-name
delete security policies from-zone trust to-zone untrust policy allow-office then log session-close
delete security schedules night
```

## ポリシー診断

```
arca-fw> show security policies diagnostics
arca-fw> show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 203.0.113.10 destination-port 443
```

`show security policies diagnostics`（別名 `show security policy-diagnostics`）は、
ポリシーごとに 1 行、`POLICY`、`FROM`、`TO`、`STATUS`、`SHADOWED-BY`、`HITS`、
`REASON` の各列を表示します。設定モードでは候補設定を評価します。

| 状態 | 意味 |
| --- | --- |
| `inactive` | `deactivate` で無効化されている |
| `shadowed` | 同じゾーン対の前方にあるポリシーが、一致条件をすべて覆っている。`SHADOWED-BY` にそのポリシーが表示される |
| `unused` | 覆われておらず、ヒットカウンタが 0 |
| `used` | 覆われておらず、ヒットカウンタが 1 以上 |

- 前方にある有効なポリシーが、プロトコルとポート、送信元アドレス、宛先アドレスの
  すべてについて同じ範囲以上に一致する場合、後方のポリシーは `shadowed` になります。
  名前と DNS 名は、現在の解決結果のアドレスで比較します。スケジュール付きの前方
  ポリシーが覆うのは、同じスケジュールを持つポリシーだけです。
- `HITS` は、データプレーンから読み取ったルールカウンタの値です。
- ポリシーのスケジュールが現在時間帯の外にある場合、`REASON` の末尾に
  `schedule <name> currently inactive` が付きます。

`show security policy-match` は、1 つのフローをゾーン対のポリシーに照らして評価し、
アクション、適用されるルール、一致するすべてのルールを表示します。無効化された
ポリシーと時間帯の外にあるポリシーは評価から除きます。評価するのは設定だけで、
パケットは送信しません。`show security match-policies` は、同じ評価を Junos の
引数名（`source-ip`、`destination-ip`、`source-port`、`destination-port`、
`protocol`）で行います。

`dynamic-application` で一致させるポリシーがある場合、前方のポリシーが後方の
ポリシーを覆うのは、そのアプリケーションも含む場合だけです。どちらのコマンドも
`dynamic-application <application>` を受け付け、フローが識別された後の判定を
表示します。詳しくは
[アプリケーション識別](application-identification.ja.md#表示コマンド)を参照して
ください。

## 制約

- DNS 名は、ファイアウォールホストのリゾルバーの結果に 5 秒間隔で追従します。
  レコードごとの TTL にも、クライアントが受け取った応答にも追従しません。
  ワイルドカード名には対応していません。
- DNS の問い合わせは、デーモンの 5 秒周期の定期処理の中で実行します。リゾルバーの
  応答が遅いと、問い合わせが返るまでほかの CLI と API の要求が待たされます。
- スケジュールは、曜日条件付きの 1 日 1 つの時間帯です。日付の指定や、1 つの
  スケジュールに複数の時間帯を持たせることはできません。
- スケジュールの切り替わりがデータプレーンに届くまで、最大 5 秒かかります。
- 重複（shadowed）の判定は、設定と現在の DNS 解決結果から計算します。そのため、
  DNS の応答が変わると結果も変わることがあります。
