# アプリケーション識別

[English](application-identification.md) | 日本語

arca-firewall は、フローの最初の数バイトからアプリケーションを識別します。
セキュリティポリシーは、`match dynamic-application` でその結果に一致させます。
構文は Junos SRX のユニファイドポリシーに合わせています。

アプリケーション識別は Experimental です。リリース 1.3.0 で追加しました。
リリース 1.3.0 の判定試験では、ラボ項目 `application-identification` が
Debian 12 と 13 で合格しましたが、検証には残る項目があります。実行した試験と残る項目は
[検証](#検証)に、対応状況は
[機能対応表](feature-matrix.ja.md)に記載しています。

## アプリケーション

ファイアウォールが識別するアプリケーションは 7 つです。名前は Junos と同じです。

| アプリケーション | 識別の条件 | 既定のポート |
| --- | --- | --- |
| `junos:HTTP` | TCP。クライアントの最初のデータが、メソッド `GET`、`POST`、`HEAD`、`PUT`、`DELETE`、`OPTIONS`、`PATCH`、`CONNECT`、`TRACE` のリクエストです | tcp 80、3128、8000、8080 |
| `junos:SSL` | TCP。クライアントの最初のデータが TLS の ClientHello です | tcp 443 |
| `junos:SSH` | TCP。クライアントまたはサーバーの最初のデータが `SSH-1.` か `SSH-2.` で始まります | tcp 22 |
| `junos:DNS` | UDP では、最初のデータグラムが質問 1 つの標準問い合わせです。TCP では、クライアントの最初のデータが、長さに続く同じ問い合わせです | udp 53、tcp 53 |
| `junos:QUIC` | UDP。最初のデータグラムが 1,200 バイト以上で、QUIC バージョン 1 または 2 のロングヘッダーを持ちます | udp 443 |
| `junos:NTP` | UDP。最初のデータグラムが、バージョン 1 から 4 の NTP パケットで、モードがクライアントまたは対称アクティブです | udp 123 |
| `junos:UNKNOWN` | 上記以外のすべて。TCP と UDP 以外のプロトコルもすべて該当します | なし |

- ポートは識別に使いません。ポート 8081 への HTTP リクエストも `junos:HTTP` です。
  既定のポートは、`application junos-defaults` が一致する範囲です（後述）。
- ファイアウォールは、流れるバイトをそのまま読みます。TLS の中の HTTP は
  `junos:SSL` で、復号はしません。
- アプリケーショングループ、カスタムシグネチャ、ダウンロードする
  シグネチャパッケージはありません。

## ポリシー

```
set security policies from-zone trust to-zone untrust policy web match dynamic-application [ junos:HTTP junos:SSL ]
set security policies from-zone trust to-zone untrust policy web then permit
set security policies from-zone trust to-zone untrust policy nossh match application any
set security policies from-zone trust to-zone untrust policy nossh match dynamic-application junos:SSH
set security policies from-zone trust to-zone untrust policy nossh then deny
set security policies from-zone trust to-zone untrust policy names match dynamic-application [ junos:DNS junos:NTP ]
set security policies from-zone trust to-zone untrust policy names then permit
```

`edit security policies from-zone trust to-zone untrust policy web` に入って
`set match dynamic-application [ junos:HTTP junos:SSL ]` と入力しても、同じ
候補設定になります。`show`、`show | display set`、`load`、`delete`、
`deactivate`、`insert`、`rename` は、ほかのポリシーと同じように使えます。
候補設定、設定ロック、`commit`、`commit confirmed`、`rollback` も同じです。
設定は、入力したとおりに表示されます。

```
policy web {
    match {
        dynamic-application [junos:HTTP junos:SSL];
    }
    then {
        permit;
    }
}
policy nossh {
    match {
        application any dynamic-application junos:SSH;
    }
    then {
        deny;
    }
}
```

```
set security policies from-zone trust to-zone untrust policy web match dynamic-application [junos:HTTP junos:SSL]
set security policies from-zone trust to-zone untrust policy nossh match application any dynamic-application junos:SSH
```

`match dynamic-application` に指定できる値は次のとおりです。もう一度設定すると
値が置き換わり、`delete ... match dynamic-application` で削除できます。

| 値 | ポリシーが一致するもの |
| --- | --- |
| アプリケーション 1 つ、または角括弧で囲んだリスト | そのいずれかに識別されたフロー |
| `any` | 識別結果にかかわらず、すべてのフロー。フローは識別され、セッションにアプリケーションが表示されます |
| `none` | ポリシーはアプリケーションに依存しません。このステートメントを書かない場合と同じです |

アプリケーションを指定したポリシーに `match application` がなければ、Junos と
同じく自動で補われます。補われた値は設定に書き込まれません。

| `dynamic-application` | 補われる `application` |
| --- | --- |
| 1 つ以上のアプリケーション | `junos-defaults`: 指定したアプリケーションの既定のポート（上の表） |
| `any` | `any` |

- 上の `web` は、TCP ポート 80、3128、8000、8080 の HTTP と、ポート 443 の TLS に
  一致します。ポート 8081 の HTTP と、ポート 8443 の TLS には一致しません。
- `match application any` を指定すると、`nossh` のように、どのポートでも
  そのアプリケーションに一致します。`match application <name>` または
  アプリケーションセットを指定すると、そのプロトコルとポートに限られます。
- `match application junos-defaults` は入力でき、入力した場合は表示されます。
  `dynamic-application` が必要です。`junos-defaults` は、アプリケーションと
  アプリケーションセットの名前に使えません。
- 送信元アドレスと宛先アドレスは、ほかのポリシーと同じように一致させます。

次の設定は、`commit check` と `commit` で拒否します。

| 設定 | メッセージ |
| --- | --- |
| ファイアウォールが知らないアプリケーション | `unsupported dynamic-application "junos:FACEBOOK" (want any, none or one of junos:DNS, junos:HTTP, junos:NTP, junos:QUIC, junos:SSH, junos:SSL, junos:UNKNOWN; application groups and custom signatures are not supported)` |
| リストの中の `any` | `dynamic-application any cannot be combined with another application` |
| リストに同じアプリケーションが 2 回ある | `dynamic-application junos:HTTP is listed twice` |
| 同じポリシーの `match protocol` または `match destination-port` | `dynamic-application cannot be combined with protocol/destination-port; use match application` |
| 同じポリシーの `then permit inspect` | `dynamic-application cannot be combined with then permit inspect: the application is known only after the first packets have been forwarded` |
| 同じゾーンペアの後ろのポリシーにある `then permit inspect` | `then permit inspect cannot follow policy "web", which matches on dynamic-application; move the inspecting policy before it` |
| `match application` のない `junos:UNKNOWN` | `junos:UNKNOWN has no default ports, so application junos-defaults matches nothing; add match application any` |
| ゾーン `local` 宛てのポリシー | `dynamic-application is not supported towards local: traffic to the firewall itself is not identified` |
| `dynamic-application` のない `application junos-defaults` | `application junos-defaults requires dynamic-application` |

## フローの識別

識別するのは、`dynamic-application` を持つポリシーが一致しうるフローだけです。
そのようなポリシーがないゾーンペアと、`dynamic-application` のないポリシーが
先に一致するフローは、これまでどおりに処理し、セッションにアプリケーションは
付きません。

フローの最初のパケットに対して、ファイアウォールは候補を集めます。候補は、
そのゾーンペアのポリシーのうち、アドレス、プロトコル、ポートが一致し、その
プロトコルで識別されうるアプリケーションを指定したものです。順に調べ、
アプリケーションを指定しないポリシーが最初に一致したところで終わります。

| 最初のパケット | 処理 |
| --- | --- |
| アプリケーションを指定しないポリシーが、どの候補よりも先に一致する | そのポリシーで決まり、フローは識別しません |
| UDP | そのデータグラムで識別します。アプリケーションを受け入れる最初のポリシーで決まります。なければ、データグラムを既定のポリシーで破棄します |
| TCP と UDP 以外のプロトコル | `junos:UNKNOWN` として、UDP と同じように決まります |
| TCP で、許可する候補が 1 つもない | SYN を破棄し、最初の候補のヒットとして数えます |
| TCP で、許可する候補が 1 つ以上ある | 識別が終わるまで、`pre-id-default-policy` でフローを転送します |

識別中の TCP フローは、ハンドシェイクが完了して最初のデータが届くように、
両方向とも転送します。ファイアウォールは、各方向の最大 16 バイトを TCP の
シーケンス番号に従って並べて読み、答えが 1 つに絞られた時点で決定します。
アプリケーションが決まると、それを受け入れる最初のポリシーで処理が決まります。

- **許可**: 以後、セッションはそのポリシーのものになります。ポリシーのヒットが
  1 増え、セッション開始のログにポリシーとアプリケーションが記録されます。
- **拒否、または一致するポリシーなし**: 識別を確定させたパケットを破棄し、
  セッションを削除します。後続のパケットはセッションがないので破棄されます。
  リセットは送りません。ホストからは、開いた接続が途中で止まったように見えます。
  このセッションは、`show services application-identification counter` に
  数えられます。

TCP フローの識別中は、次のように動作します。

- フローは、ACK、FIN、RST を伴わない SYN で始まっていなければなりません。
  セッションがなく、そのような SYN でもない TCP パケットは破棄します
  （`tcp-packets-without-syn-dropped`）。そのため、ポリシーを commit した時点で
  すでに進行中のフローは引き継ぎません。
- 保持しているバイトに続かないデータは破棄します。欠落の先のデータ、最初と
  内容が異なる再送、データの後の新しい SYN が該当します
  （`out-of-order-data-dropped`）。同じ内容の再送は通します。データをまだ
  運んでいない接続試行は、新しい SYN で置き換えられます。
- IP フラグメントは破棄します（`fragments-dropped`）。UDP フローの最初の
  データグラムでも同じです。
- リセットは通します。
- セッションは、セッション上限の対象で、`security flow timeout` のタイムアウトを
  使います。開いたままデータを送らない接続は、タイムアウトするまで識別中の
  ままです。

commit は、その後に決まる内容を変えます。すでに決まった内容は、決め直しません。

- commit の後に識別されたフローは、その commit のポリシーで決まります。
- 識別が済んだセッションは、そのポリシーが設定に残る限り、同じポリシーの
  ままです。上に拒否のポリシーを挿入しても、セッションは閉じません。
- ポリシーを削除すると、ほかのポリシーと同じく、そのセッションを閉じます。

## 表示コマンド

`show security flow session` は、アプリケーションを持つセッションがあるときに、
`APPLICATION` 列を表示します。識別中のセッションは、`pre-id-default-policy` と
`junos:UNKNOWN` で表示されます。識別しなかったセッションは `-` です。

```
SOURCE               DESTINATION        TRANSLATED SOURCE    TRANSLATED DESTINATION  PROTOCOL  RULE                   APPLICATION    EXPIRES  PACKETS  BYTES  REASON
192.0.1.2:50030      192.0.2.2:80       192.0.1.2:50030      192.0.2.2:80            tcp       trust/untrust/web      junos:HTTP     3600s    9        688    first-match (2 rules matched: trust/untrust/web, trust/untrust/all)
2001:db8:1::2:35462  2001:db8:2::2:443  2001:db8:1::2:35462  2001:db8:2::2:443       tcp       pre-id-default-policy  junos:UNKNOWN  3600s    3        246    application not identified yet
```

`show security flow session dynamic-application <application>` は、1 つの
アプリケーションのセッションを表示します。`junos:UNKNOWN` を指定すると、
識別中のセッションも表示されます。

`show services application-identification statistics applications` は、VPP の
起動以降に各アプリケーションに識別されたセッションの数を表示します。

```
APPLICATION    SESSIONS
junos:UNKNOWN  9
junos:HTTP     26
junos:SSL      11
junos:SSH      6
junos:DNS      9
junos:QUIC     2
junos:NTP      6
```

`show services application-identification counter`:

```
Application identification counters:
  sessions-being-identified: 1
  sessions-closed-by-policy-after-identification: 14
  tcp-packets-without-syn-dropped: 85
  out-of-order-data-dropped: 6
  fragments-dropped: 6
```

| カウンタ | 数えるもの |
| --- | --- |
| `sessions-being-identified` | 現在 `pre-id-default-policy` で転送している TCP セッション |
| `sessions-closed-by-policy-after-identification` | アプリケーションのポリシーが拒否した、または受け入れるポリシーがないために削除したセッション |
| `tcp-packets-without-syn-dropped` | `dynamic-application` を持つポリシーが一致しうる通信で、セッションがなく、単独の SYN でもなかった TCP パケット |
| `out-of-order-data-dropped` | 識別中のセッションで、保持しているバイトに続かないデータを運んだパケット |
| `fragments-dropped` | まだ識別していないフローのフラグメント |

`show security policy-match` と `show security match-policies` は、引数
`dynamic-application <application>` を取ります。指定すると、そのアプリケーションに
識別されたフローについて答えます。

```
arca-fw> show security match-policies from-zone trust to-zone untrust source-ip 192.0.1.2 destination-ip 192.0.2.2 source-port 40000 destination-port 443 protocol tcp dynamic-application junos:SSL
Flow: from-zone trust to-zone untrust protocol tcp source 192.0.1.2 destination 192.0.2.2 destination-port 443 dynamic-application junos:SSL
Action: permit
Applied rule: trust/untrust/web
Reason: first-match: rule #1 in trust->untrust matched first; source any; destination any; application junos-defaults (tcp/443); dynamic-application junos:SSL
Matching rules:
 * 1. trust/untrust/web (permit): source any; destination any; application junos-defaults (tcp/443); dynamic-application junos:SSL
```

指定しない場合は、最初のパケットについて答え、アプリケーションごとの結果を
示します。

```
arca-fw> show security match-policies from-zone trust to-zone untrust source-ip 192.0.1.2 destination-ip 192.0.2.2 source-port 40000 destination-port 443 protocol tcp
Flow: from-zone trust to-zone untrust protocol tcp source 192.0.1.2 destination 192.0.2.2 destination-port 443
Action: permit
Applied rule: pre-id-default-policy
Reason: pre-id-default-policy: forwarded until the application is identified, then junos:UNKNOWN, junos:HTTP, junos:DNS: deny by default; junos:SSL: permit by trust/untrust/web; junos:SSH: deny by trust/untrust/nossh
Note: this is the decision before the application is known. Add dynamic-application <application> for the decision once the flow is identified.
Matching rules:
 * 1. trust/untrust/web (permit): source any; destination any; application junos-defaults (tcp/443); dynamic-application junos:SSL
   2. trust/untrust/nossh (deny): source any; destination any; application any (any); dynamic-application junos:SSH
```

UDP では、引数を指定しないときのアクションは `undecided` です。最初の
データグラムで決まるためで、`Reason` にアプリケーションごとの結果が出ます:
`decided by the application of the first packet: junos:UNKNOWN, junos:QUIC, junos:NTP: deny by default; junos:DNS: permit by trust/untrust/names`。
候補がすべて拒否の TCP フローは `deny` で、理由は
`no policy that may apply permits (trust/untrust/nossh), so the flow is dropped without identifying it`
です。

セッションやポリシーを表示するほかの箇所は、次のとおりです。

- `show system events` は、アプリケーションを持つイベントがあるときに
  `APPLICATION` 列を表示します。
- デーモンのログは、`dynamic-application` を持つポリシーのセッションについて、
  `session start` と `session close` の行の末尾に `application=<name>` を付けます:
  `session close rule=trust/untrust/web proto=tcp source=192.0.1.2:50030 destination=192.0.2.2:80 reason=tcp-close application=junos:HTTP`。
  開始の行は、フローを識別した時点で書き込みます。識別の時点で拒否した
  フローには、開始の行がありません。
- `show security policies detail` は、補われたアプリケーションを含めて
  ステートメントを表示します。例:
  `Match: application junos-defaults dynamic-application [junos:HTTP junos:SSL]`。
  ポリシーのヒット数は、プラグインがそのポリシーのために持つルールの合計です。
  `junos-defaults` のポリシーは、既定のプロトコルとポートごとに 1 つのルールに
  なります。
- `show security policies diagnostics` は、アプリケーションも比較します。前の
  ポリシーが後ろのポリシーを隠すのは、アプリケーションも含めて覆う場合だけです。

`show services application-identification` のカウンタは、ファイアウォール全体の
ものです。[論理システム](logical-systems.ja.md)のポリシーでも
`dynamic-application` を使え、論理システムのユーザーは、そのシステムの
セッションでアプリケーションを確認できます。カウンタはシステムごとに持たない
ので、このユーザーには 2 つの `show services` コマンドを拒否します。

## 回帰試験と管理インターフェース

ポリシーの回帰試験に、アプリケーションを指定できます。

```
set security regression-test web-tls from-zone trust to-zone untrust protocol tcp source 192.0.1.2 destination 192.0.2.2 destination-port 443 dynamic-application junos:SSL expect permit
```

`dynamic-application` を指定した試験は、そのアプリケーションに識別された
フローを表します。指定しない試験は、識別前のフローを表します。そのプロトコルでは
識別されないアプリケーションは拒否します。例:
`a udp flow is not identified as junos:SSH`。commit の影響分析も、同じ評価を
使います。

| インターフェース | フィールド |
| --- | --- |
| 保存した設定、REST | ポリシーの `dynamic_applications`（リスト）、回帰試験の `dynamic_application` |
| NETCONF | ポリシーの `<dynamic-application>` 要素、ポリシー試験の属性 `dynamic-application` |
| Terraform プロバイダー | `arca_firewall_policy` の `dynamic_applications`（リスト） |
| Web UI | セッションにアプリケーションを表示します |
| プラグインの Binary API | セッションのメッセージの `application`。アプリケーションの番号で、なしは 0、識別中は 255 です。API のバージョンは 2.5.0 です |

デーモンとプラグインは、同じビルドのものでなければなりません。

## HA

- リースを持たないノードは、何も転送せず、何も識別しません。
- セッションは、識別が済んだ時点で、アプリケーションとポリシーとともに
  スタンバイへ同期します。識別中のセッションは同期しません。
- 切り替えの後、新しいアクティブノードは、同期済みのセッションをそれぞれの
  ポリシーで転送します。元のアクティブノードで識別中だった接続は、新しい
  ノードにセッションがありません。次のパケットは SYN ではないので破棄され、
  クライアントは接続し直す必要があります。

## 制限事項

- アプリケーションは 7 つで、各方向の最初の 16 バイトから識別します。それ以上の
  データが必要なアプリケーションや、TLS の中で動くアプリケーションは、
  `junos:UNKNOWN` または `junos:SSL` になります。
- TCP フローは識別が終わるまで転送するので、後で拒否される接続でも、
  ハンドシェイクと最初のデータはサーバーに届きます。`dynamic-application` を
  持つポリシーでは、ポートを閉じたままにできません。閉じるには、
  `dynamic-application` のない拒否のポリシーを前に置きます。
- サーバーが先に SSH 以外のデータを送る TCP フローは、`junos:UNKNOWN` です。
  データを送らない TCP 接続は識別されません。
- `dynamic-application` は、`then permit inspect`（Suricata）と組み合わせられません。
  同じポリシーでも、同じゾーンペアの後ろのポリシーでも同じです。
- ファイアウォール自身への通信（ゾーン `local`）は識別しません。
- 識別の後に閉じたセッションには、リセットを送りません。
- 統計とカウンタは、論理システムごとではなくファイアウォール全体のもので、
  VPP の起動時に 0 から始まります。
- リリース 1.2.0 以前は `dynamic-application` を扱えず、保存済みの設定にあっても
  無視します。このため、`match application` のないポリシーは、すべての
  プロトコルとポートに一致します。ダウングレードの前に、`dynamic-application` を
  使うポリシーを削除してください。[1.2.0 からの更新](operations.ja.md#120-からの更新)を
  参照してください。

### Junos SRX との違い

- Junos は、シグネチャパッケージから数千のアプリケーションを識別し、
  アプリケーショングループ、カスタムシグネチャ、入れ子のアプリケーションを
  扱います。arca-firewall にあるのは上記の 7 つのアプリケーションで、
  `services application-identification` の設定はありません。
- Junos は、シグネチャに必要なだけパケットを読み、セッションのアプリケーションを
  後から変えることがあります。arca-firewall は、各方向の 16 バイトから一度だけ
  決定します。
- アプリケーションシステムキャッシュはありません。フローは 1 つずつ識別します。
- `pre-id-default-policy` は設定できません（`set security policies
  pre-id-default-policy` はありません）。出力に現れる名前です。
- 識別の後にポリシーが拒否したフローは、リセットなしで破棄します。
  `then reject` のプロファイルやリダイレクトはありません。
- `dynamic-application` は、`then permit inspect` と組み合わせられません。Junos は
  IDP などのサービスと組み合わせられます。
- TCP フローを識別するには、フローが SYN で始まる必要があります。
- `show services application-identification` にあるのは、上記の 2 つのコマンド
  です。`statistics applications` はセッション数だけを表示し、バイト数は
  ありません。カウンタの名前は arca-firewall 独自のものです。
  `application-system-cache`、`status`、`version` はありません。
- `show security match-policies` に `dynamic-application` を指定しないと、最初の
  パケットについて答え、アプリケーションごとの結果を並べます。

## 検証

| 確認内容 | 区分 | 対象 |
| --- | --- | --- |
| `TestDynamicApplicationTableAgreesWithTheSchema`、`TestDynamicApplicationIsShownAndReadBack`、`TestDynamicApplicationImpliesTheApplication`、`TestDynamicApplicationDecidesOnceTheFlowIsIdentified`、`TestUnidentifiedTCPIsForwardedWhileACandidatePermits`、`TestUnidentifiedTCPIsDroppedWhenNoCandidatePermits`、`TestFirstPacketOfOtherProtocolsIsDecidedByItsApplication`、`TestDynamicApplicationRejections`、`TestDynamicApplicationSetReplacesAndDeleteClears`、`TestDynamicApplicationShadowing`、`TestDynamicApplicationInRegressionTestsAndImpact`、`TestDynamicApplicationInALogicalSystem`（`internal/config`） | L1 | 2 つの表示形式のステートメントとその読み戻し、補われるアプリケーション、設定のモデルでの識別前後の判定、拒否する指定、隠れたポリシーの判定、回帰試験と影響分析 |
| `TestDynamicApplicationCompletion`（`internal/cli`）、`TestConfigXMLDynamicApplicationRoundTrip`（`internal/netconf`）、`TestWebUISessionShowsTheApplication`（`internal/webui`）、スキーマの試験（`internal/schema`）、プロバイダーの試験（`integrations/terraform-provider-arca-firewall`） | L1 | 補完と `?`、NETCONF XML、Web UI のセッション、共通スキーマ、Terraform のフィールド |
| `TestDynamicApplicationRendersTheTenthRuleField`、`TestParseVPPSessionsWithApplication`、`TestParseVPPEventsWithApplication`、`TestSessionDeltaCarriesTheApplication`、`TestBinarySessionApplication`、`TestPolicyHitsAddUpOverItsRules`、`TestParseVPPShowAppID`（`internal/dataplane`） | L2 | プラグイン向けに書き込む行と、デーモンが読み取るプラグインのセッション、イベント、差分、カウンタ |
| `TestDynamicApplicationIsCommittedAndApplied`、`TestDynamicApplicationRelativeInputCommitAndRollback`、`TestMatchPoliciesWithDynamicApplication`、`TestSessionsShowTheApplication`、`TestSessionsWithoutAnApplicationKeepTheirTable`、`TestShowServicesApplicationIdentification`、`TestSessionLogCarriesTheApplication`、`TestLogicalSystemAndApplicationIdentification`、`TestWebSnapshotShowsTheApplication`、`TestPacketTraceBeforeIdentification`、`TestRESTPolicyWithDynamicApplication`（`internal/daemon`） | L2 | デーモン経由のコマンド。候補設定、commit、rollback、表示コマンド、ログ、論理システムのユーザー、REST です。データプレーンは代役です |
| `scripts/application-identification-live.py` のパート A と B。`scripts/vpp-api-traffic.sh` が `VPP_TEST_APPID=1` で実行します。ステップ A8 は `TestVPPApplicationLive`（`internal/dataplane`）を使います。リリース 1.3.0 から、リリース判定試験の `application-identification` に含まれます | L3、L4 | プラグイン、デーモン、CLI、実パケット。下記の[ラボでの実行結果](#ラボでの実行結果)を参照してください |
| `scripts/application-identification-live.py` のパート H と `TestVPPApplicationDeltaLive`（`internal/dataplane`）。`scripts/vpp-api-traffic.sh` が `VPP_TEST_PAIR=1 VPP_TEST_APPID=1` で実行します。リリース 1.3.0 から、リリース判定試験の `application-identification` に含まれます | L3、L4 | 2 つの VPP のプラグイン、HA マネージャー、実パケット。下記の[HA の 2 台構成の実行結果](#ha-の-2-台構成の実行結果)を参照してください |

- デーモンの単体試験は、代役のデータプレーンを使います。識別そのものを
  測定しているのは、ラボでの実行だけです。
- `scripts/release-lab.sh` の判定試験の項目 `application-identification` は、
  ラボでの実行と同じ 3 つのコマンドを実行します。リリース 1.3.0 から、
  リリース判定試験に含まれます。結果は
  [リリース 1.3.0 の判定試験での実行結果](#リリース-130-の判定試験での実行結果)に
  あります。

### ラボでの実行結果

コミット `6991ce6`、2027-01-02 に実行、区分は L3 と L4 です。プラグインと
デーモンはパッケージのものではなくこの実行のためにビルドしたものなので、
この実行はリリース判定試験の実行ではありません。

| 項目 | 値 |
| --- | --- |
| ファイアウォール | VM 1 台、Debian 13.8（trixie）、カーネル 6.12.122+deb13-amd64、4 vCPU |
| VPP | v26.10.0-58~g939f95e2d。`scripts/vpp-api-traffic.sh` が、専用の名前空間で独自のインスタンスを起動します。ルーティングとブリッジのそれぞれを、メインスレッドだけの構成と、ワーカー 1・2 個の構成で実行しました |
| ビルド | コミットのファイル（`git archive`）を使いました。プラグインはファイアウォール上で、VPP 26.10 のヘッダーを使い `scripts/build-plugin.sh` でビルドしました。`arca-firewalld`、`arcafwctl`、`internal/dataplane` の試験バイナリーは Go 1.26.0 でクロスコンパイルしました。`show version` は `arca-firewalld version: dev` を表示しました |
| インターフェース | AF_PACKET のホストインターフェース `host-edge1`（ゾーン `trust`、192.0.1.1/24、2001:db8:1::1/64）と `host-edge2`（ゾーン `untrust`、192.0.2.1/24、2001:db8:2::1/64）。それぞれ veth でネットワーク名前空間につながります。ブリッジでは、2 つのインターフェースを 1 つのブリッジドメインに入れます |
| ドライバー | `scripts/application-identification-live.py`。パート A は、プラグインに指令を読み込ませ、どのホストも持たないアドレスの間で手組みのフレームを送ります。応答も再送もありません。パート B は、デーモンの CLI でポリシーを設定し、2 つの名前空間の TCP スタックでクライアントとサーバーを動かします。Python の HTTP クライアントとサーバー（TLS ありとなし）、`sshd` と `ssh-keyscan`、ネームサーバーに対する C ライブラリーのリゾルバー、SNTP の交換、シグネチャーのないサービスです。パート B はルーティングだけで実行します |
| パケット | パート A は 1 フローずつ送り、ステップごとに、送ったフレーム、反対側のリンクに届いたフレーム、動いたプラグインのカウンタを、IPv4 と IPv6 で照合します。パート B では、ファイアウォールが破棄したパケットをカーネルが再送します。そのためパート B は、各交換に応答があったか、セッションがどのポリシーとアプリケーションを示すか、どのカウンタが動いたかを確認します。破棄したパケットの数は、パート A で測定します |

```bash
sudo env VPP_TEST_APPID=1 VPP_TEST_WORKERS=2 \
  VPP_TEST_FIREWALLD=bin/arca-firewalld VPP_TEST_ARCAFWCTL=bin/arcafwctl \
  bash scripts/vpp-api-traffic.sh build/arca_fw_plugin.so bin/dataplane.test
sudo env VPP_TEST_APPID=1 VPP_TEST_WORKERS=2 VPP_TEST_BRIDGE=1 VPP_TEST_DAEMON=bin/daemon.test \
  bash scripts/vpp-api-traffic.sh build/arca_fw_plugin.so bin/dataplane.test
```

ワーカー 0・1・2 個で、結果は同じでした。パート A は、ルーティングでも
ブリッジでも 290 個のフレームを送り、246 個が配送され、44 個が破棄されました。
どのステップでも、配送されたフレームとカウンタは期待値と一致しました。パート B は、
ルーティングで 53 件の交換を行い、32 件に応答があり、20 件が拒否され、1 件は
データを送らずに開いたままの接続でした。ワーカー 4 個では、4 vCPU の VM で
VPP が起動しませんでした（`vlib_thread_init: no available cpus to be used for
the 'workers' thread #3`）。この構成は `NOT_RUN` です。

A の各ステップの数は IPv4 のものです。IPv6 でも同じでした。「識別」は、
プラグインがセッションをそのアプリケーションで表示し、ポリシーのヒットを
1 数えたことを表します。

| ステップ | 変更 | 期待値 | 実測結果 |
| --- | --- | --- | --- |
| A1 | TCP フロー: HTTP、ポート 443 と別のポートの TLS、クライアントが先に送る SSH とサーバーが先に送る SSH、DNS over TCP。ポリシーが拒否する SSH。シグネチャーもポリシーもないプロトコル | ハンドシェイクは、セッションの識別中に転送します。最初のデータのパケットで決まり、許可されたフローは続き、残りの 2 つは閉じます | 各ハンドシェイク: 3 個送信、3 個配送、セッションは `pending`。許可された 6 フロー: 4 個中 4 個配送、`junos:HTTP`、`junos:SSL`、`junos:SSL`、`junos:SSH`、`junos:SSH`、`junos:DNS` と識別。残りの 2 フロー: 3 個中 0 個配送、識別後に閉じた数がそれぞれ +1、セッションは削除 |
| A2 | 分割した要求。内容が異なる 2 回目のコピー。欠落の先のデータ。データの後の SYN とデータの前の SYN。識別前のリセット | 順序どおりの断片とリセットは通します。保持しているバイトに続かないものは破棄し、結果は変わりません | 分割: 6 個中 6 個、続いて 2 個中 2 個、`junos:HTTP`。異なるコピー: 7 個中 6 個、`junos:HTTP`。欠落の先: 6 個中 5 個、`junos:SSL`。データの後の SYN: 5 個中 4 個。データの前の SYN: 6 個中 6 個、`junos:HTTP`。リセット: 5 個中 5 個。順序外の破棄: 3 |
| A3 | セッションがなく、単独の SYN でもない TCP セグメント 4 個 | 破棄して数えます | 4 個中 0 個配送、SYN なしとして 4 個を計数 |
| A4 | 識別前のフラグメント: SYN、要求、UDP データグラム | 破棄して数えます。全体が届いた要求は識別します | フラグメント 3 個中 0 個配送、3 個を計数。要求: 4 個配送、`junos:HTTP` |
| A5 | UDP: DNS、ポート 123 と別のポートの NTP、QUIC、アプリケーションを指定しないポリシーの下のシグネチャーのないデータグラム。ポリシーのポートの外の QUIC。シグネチャーもポリシーもないデータグラム | 最初のデータグラムを識別して配送します。ポリシーのない 2 つは既定のポリシーで破棄します | 5 フローそれぞれ 3 個中 3 個、`junos:DNS`、`junos:NTP`、`junos:NTP`、`junos:QUIC`、`junos:UNKNOWN` と識別。残りの 2 つ: それぞれ 1 個中 0 個、既定の破棄 2 |
| A6 | 候補がすべて拒否する SYN。アプリケーションを指定しないポリシーが先にある HTTP | SYN はすぐに破棄します。もう一方のフローは識別せずに許可します | SYN: 1 個中 0 個、拒否ポリシーのヒット 1、セッションなし。HTTP: 5 個中 5 個、セッションのアプリケーションは `-` |
| A7 | 識別済みのセッション 1 つと識別中のセッション 2 つ。そのアプリケーションの拒否を上に挿入し、その後ポリシーを削除 | 識別済みのセッションは同じポリシーのままです。変更の後に識別されたフローは拒否されます。ポリシーの削除でセッションは閉じます | 変更前: 10 個中 10 個。挿入後: 2 個中 1 個、識別後に閉じた数 +1、拒否のヒット 1。削除後: 2 個中 0 個、SYN なしとして 2 個を計数 |
| A8 | すべての種類のセッション 5 つ。Binary API でセッションを要求 | Binary API とプラグインの CLI が一致します | 12 個中 12 個配送。`TestVPPApplicationLive`: セッション 5、識別中 1、`junos:DNS` 1、`junos:HTTP` 1、`junos:UNKNOWN` 1、アプリケーションなし 1。イベントには 7 つのアプリケーションがすべて現れました |
| B1 | `edit ... policy web`、`set match dynamic-application [ junos:HTTP junos:SSL ]`、`set then permit`、`up`、`insert policy web before policy nossh`、`commit` | ポリシーは `web`、`nossh`、`names` の順で動作します。設定は読み戻せます。対応しない指定は拒否します | プラグインは、`web` のルール 5 行、`nossh` の 1 行、`names` の 3 行をこの順で保持。`show configuration` と `show configuration \| display set` の出力は、変更なしで読み戻せました。5 つの組み合わせを、上の表のメッセージで `commit check` が拒否。`show security match-policies` は、識別済みのフローと未識別のフローに答えました。データプレーンは同期済み |
| B2 | ポート 80 と 8080 の HTTP、ポート 443 の HTTPS、ポート 53 への名前解決、ポート 123 の SNTP。IPv4 と IPv6 | それぞれ、アプリケーションのポリシーの下で応答があります | 10 件すべてに応答: `web` で `junos:HTTP` と `junos:SSL`、`names` で `junos:DNS` と `junos:NTP`。それぞれ、ヒット 1 とアプリケーションのセッション 1 が増加 |
| B3 | ポート 22 と 8000 への `ssh-keyscan`。ポート 3128 の TLS。ポート 8081 の HTTP。ポート 7000 のシグネチャーのないサービス。ポート 5353 への DNS 問い合わせ。ping。IPv4 と IPv6 | 応答なし | 14 件すべて応答なし。ポート 3128 の TLS は接続が開き、識別後に閉じました（それぞれ +1）。ポート 8081 の HTTP とポート 7000 のサービスは接続が開きませんでした |
| B4 | 別のセッションがロックを持ち、HTTP 接続が開いている状態で、private の候補設定が `shell`（192.0.2.2 への SSH、`nossh` の前に挿入）と `all`（`dynamic-application any`）を追加 | commit はロックを待ちます。その後、`all` は拒否されていたものを許可し、1 つのアドレスへの SSH は許可されます | ロック中: `configuration is locked by cli-5`、動作中のポリシーは変化なし。commit 後: ポート 8081、3128、7000、5353 と ping は、IPv4 と IPv6 で `all` の下で応答。ping は `junos:UNKNOWN`。ポート 22 と 8000 への SSH は、IPv4 では `shell` の下で応答、IPv6 では応答なし。開いていた接続は、commit の後も応答がありました |
| B4 rollback | `rollback 1` と `commit` を 2 回 | 2 つのポリシーが消え、戻ります。開いている接続は残ります | 1 回目の後: ポート 7000 は IPv4 でも IPv6 でも接続が開かず。2 回目の後: `all` の下で応答。開いていた接続は、どちらの後も応答がありました |
| B5 | 識別済みの接続 1 つと、データを送らずに開いた接続 1 つがある状態で、`junos:HTTP` の拒否を `web` の前に挿入して `commit confirmed 1`。確認はしません | 識別済みの接続は続きます。識別中の接続と新しい接続は、要求の時点で閉じます。期限で拒否は消えます | データのない接続は、`pre-id-default-policy` の下で `junos:UNKNOWN` と表示。その要求には応答がなく、識別後に閉じた数 +1。新しい HTTP 接続: 応答なし、+1。識別済みの接続と HTTPS には応答がありました。commit の 60 秒後にロールバック。HTTP は IPv4 と IPv6 で再び応答 |
| B6 | 識別済みの接続 1 つと識別中の接続 1 つがある状態での表示コマンド | CLI は、プラグインが保持する内容を表示します | `show security flow session` は両方を表示し、`dynamic-application junos:HTTP` と `junos:UNKNOWN` はそれぞれ 1 つを表示。表示された統計、カウンタ、ポリシーのヒットは、プラグインの値と同じでした。ログには、32 セッションの開始行がポリシーとアプリケーション付きで記録され、拒否された 6 フローの行はありませんでした |

判定試験の項目 `application-identification` も、同じ VM で、この実行のバイナリを
使って、`scripts/release-lab.sh` と同じ方法で 1 回実行しました。ワーカー 2 個での
ルーティングの実行とブリッジの実行、HA の 2 台構成の実行を、1 つのログに
まとめます。このログは、項目の検査（`scripts/validation_profiles.py`）に合格
しました。検査の内容は、2 回の実行それぞれのプラグインの 15 ステップ、デーモンの
7 ステップ、2 台構成の 5 ステップ、パート A の 2 回の実行で送った 580 個、配送
された 492 個、破棄された 88 個のフレームと送信ごとの配送数と破棄数、パート B の
53 件の交換のポリシーとアプリケーション、Binary API が報告したセッション、
切り替えの時間です。

判定試験のほかのラボ項目も、同じ方法で、この実行のプラグインとこの実行のために
ビルドしたバイナリを使って 1 回実行しました。`routed`、`bridged`、`writes`、
`ips`、`dhcp`、`ipsec`、`alarms`、`junos-cli`、`logical-systems` はワーカー 2 個、
`ha` はワーカーなしです。どのログも判定試験の項目の検査に合格し、`SKIP`、`FAIL`、
`NOT RUN` を含むログはありませんでした。`routed` と `writes` は、生成した
バインディングで API ソケットからプラグインの Binary API を要求し、応答を照合
します（L3）。これらは判定試験の結果ではありません。`plugin-deb-install-api`、
`freeze`、`trex-128000` は、パッケージまたは負荷生成用の VM が必要なため実行して
いません（`NOT_RUN`）。

`NOT_RUN`:

- リリース判定試験。この実行の時点では、項目 `application-identification` は、
  CI がビルドしたパッケージでも、Debian 12 でも実行していません。その後の
  実行は[リリース 1.3.0 の判定試験での実行結果](#リリース-130-の判定試験での実行結果)に
  あります。
- ワーカー 4 個。VM は 4 vCPU で、VPP はワーカー 4 個では起動しません。
- ブリッジの経路でのデーモン。パート B はルーティングで実行します。ブリッジでは、
  プラグインに指令を読み込ませます。
- `dynamic-application` と、NAT、論理システム、スクリーン、スケジュールとの
  組み合わせでの実パケット。`dynamic-application` を使う論理システムは、
  単体試験だけです（L1、L2）。
- `dynamic-application` を使う REST、NETCONF、Web UI、Terraform プロバイダー。
  単体試験だけです（L1、L2）。gNMI は試験していません。
- 設定に `dynamic-application` がある状態でのリリース 1.2.0 へのダウングレードと、
  インストール済みパッケージのアップグレード。
- 複数のワーカーのフローが同時に識別される場合。パート A は 1 フローずつ
  送ります。
- インストールしたパッケージとそのサービス、物理 NIC（L5）、長時間の実行（L6）。

#### 変更前後の測定

プラグインの変更は、`dynamic-application` の有無にかかわらず、すべての新しい
セッションが通る経路にあります。変更の直前のコミット `d3f3fa7` のプラグインと
この実行のプラグインを、同じ VM、ラボ実行と同じインスタンス構成で測定しました。
ルーティング、IPv4 で、設定はプラグインに直接読み込ませ、
`scripts/tcp-baseline.go` を使っています。TCP ストリーム 1 本を 5 秒間送り、
続けて 8 つのループが 5 秒間接続の確立と切断を繰り返します。ワーカー 0・1・2 個
について、各ケースを順に 5 巡したので、値は 5 回の中央値で、括弧内は最小と
最大です。

- **before**: `d3f3fa7` のプラグイン。TCP ポート 5201 を許可するポリシーが
  1 つあります。
- **plain**: このプラグイン。同じポリシーです。
- **above**: このプラグイン。同じポリシーを、`dynamic-application` を持つ
  3 つのポリシーの上に置きます。通信は識別されません。
- **appid**: このプラグイン。`junos:SSH` の拒否を、TCP ポート 5201 の
  `junos:HTTP`、`junos:SSL`、`junos:UNKNOWN` の許可の上に置きます。通信は
  識別されます。

| ワーカー | ケース | ストリーム、Mbps | 毎秒の接続数 | 接続時間の p99、ミリ秒 |
| --- | --- | --- | --- | --- |
| 0 | before | 2,177（2,124～2,250） | 4,217（4,200～4,231） | 10.30（9.86～10.41） |
| 0 | plain | 2,011（1,907～2,313） | 4,216（4,204～4,235） | 10.11（9.52～10.56） |
| 0 | above | 2,146（2,086～2,417） | 4,240（4,209～4,255） | 10.41（9.52～10.61） |
| 0 | appid | 2,180（2,089～2,389） | 4,220（4,209～4,251） | 9.90（9.11～10.25） |
| 1 | before | 2,151（2,038～2,488） | 4,217（4,207～4,274） | 9.66（9.58～9.74） |
| 1 | plain | 2,167（2,116～2,337） | 4,232（4,200～4,257） | 9.92（9.60～10.70） |
| 1 | above | 2,190（2,020～2,390） | 4,239（4,223～4,268） | 10.00（9.77～10.64） |
| 1 | appid | 2,232（2,075～2,388） | 4,246（4,222～4,269） | 9.59（9.29～9.91） |
| 2 | before | 3,032（2,956～3,617） | 4,171（4,145～4,183） | 10.01（9.88～10.27） |
| 2 | plain | 3,648（3,469～3,776） | 4,157（4,134～4,189） | 10.07（9.54～10.69） |
| 2 | above | 3,598（2,994～3,819） | 4,167（4,143～4,193） | 10.14（9.65～10.61） |
| 2 | appid | 3,920（3,524～4,003） | 4,170（4,151～4,184） | 9.84（9.84～10.56） |

60 回すべてが完了し、1 回の実行の接続数は 20,678～21,384 でした。同じ
ワーカー数の `d3f3fa7` のプラグインと比べると、新しいプラグインの毎秒の接続数の
中央値は 0.3% 低い値から 0.7% 高い値の範囲、接続時間の p99 の中央値は 3.9%
低い値から 3.5% 高い値の範囲でした。ストリームの速度は、ケース間の差より
実行ごとのばらつきのほうが大きくなりました。ワーカー 2 個では 2,956～4,003
Mbps、変更前のプラグインでも 2,956～3,617 Mbps です。ワーカーなしでは、plain の
中央値が変更前のプラグインより 7.6% 低くなりましたが、同じプラグインの残りの
2 ケースは 1.4% 低い値と 0.1% 高い値で、範囲も重なっています。この測定では、
毎秒の接続数と接続時間に変更による低下は見られません。ストリームの速度に
ついては、5 回の実行では、このばらつきより小さい差を検出できません。

appid のケースでは、ストリームは最初のデータで `junos:UNKNOWN` と識別され、
許可するポリシーのヒットが 1 増えました。ループの接続はデータを送らないので、
識別中のまま確立され、閉じられます。これらの接続についてこのケースが測って
いるのは `pre-id-default-policy` の下のセッションで、識別後の判定ではありません。
このケースの 1 回の実行では、13～44 個の TCP パケットを SYN のないパケットとして
破棄しました。ほかのケースでは、アプリケーション識別のカウンタは 0 のままでした。

どちらのプラグインでも、既定のポリシーで破棄したパケットを数えた実行が
ありました。1 回の実行あたり、変更前のプラグインで 0～7 個、新しいプラグインで
0～15 個です。ワーカー 2 個の実行で最も多く、1 回の実行の中央値は、変更前の
プラグインが 4、新しいプラグインの 3 ケースが 8、5、5 でした。これらが
どのパケットだったかは調べていません。

値はケースどうしを比べるためのものです。VM とインスタンスの構成が判定試験と
異なるため、判定試験のしきい値とは比較できません。ワーカー 4 個、ワーカー別の
処理件数、ロック待ち時間、負荷時の損失、高い頻度で識別される接続、および
設定反映、セッション一覧の取得、HA 同期、IPS 判定への影響は測定していません
（`NOT_RUN`）。

### HA の 2 台構成の実行結果

コミット `6991ce6`、2027-01-02 に、ラボでの実行と同じ VM、同じプラグインで
実行、区分は L3 と L4 です。この実行はリリース判定試験の実行ではありません。

| 項目 | 値 |
| --- | --- |
| 構成 | `scripts/vpp-api-traffic.sh` が、専用の名前空間で 2 つの VPP インスタンス（ノード a とノード b）をワーカーなしで起動します。どちらも同じ AF_PACKET インターフェース `host-edge1` と `host-edge2` に接続し、同じアドレスを持ちます。リースのないノードは、パケットを転送しません |
| 設定 | 同じ指令を、両方のプラグインに直接読み込ませます。デーモンは使いません |
| ドライバー | `scripts/application-identification-live.py` のパート H。H1 から H4 は、プラグインの CLI でセッションをエクスポート、インポートし、リースを与えます。H3 は、`TestVPPApplicationDeltaLive` でも差分を送ります。この試験は、生成バインディングを使い、API ソケット経由で Binary API を要求します。H5 は、witness と 2 つの HA マネージャー（`TestPairManagerLive`）を起動します |
| パケット | 手組みのフレーム、IPv4、1 フローずつ。送ったフレームと配送されたフレーム、どちらのノードが数えたかを照合します |

```bash
sudo env VPP_TEST_PAIR=1 VPP_TEST_APPID=1 VPP_TEST_WORKERS=0 \
  VPP_TEST_HA=bin/ha.test VPP_TEST_WITNESS=bin/arcafw-witness \
  bash scripts/vpp-api-traffic.sh build/arca_fw_plugin.so bin/dataplane.test
```

この実行は 56 個のフレームを送り、期待どおり 52 個が配送され、4 個が
破棄されました。

| ステップ | 操作 | 期待値 | 実測結果 |
| --- | --- | --- | --- |
| H1 | ノード a がリースを持ちます。5 つのフロー: HTTP、DNS、シグネチャーのないデータグラム、データのない TCP 接続、アプリケーションを指定しないポリシーの下のフロー | ノード a が転送します。ノード b は転送も計数もしません | a 経由で 12 個中 12 個配送: 識別済み 3、識別中 1、アプリケーションなし 1。b のカウンタは変化なし |
| H2 | ノード a がセッションをエクスポートし、ノード b が 2 回インポート | エクスポートには、識別を終えたセッションがアプリケーション付きで入り、b はそれを 1 つずつ保持します | 4 セッションをエクスポート: `junos:HTTP`、`junos:DNS`、`junos:UNKNOWN`、アプリケーションなし 1 つ。識別中のセッションはエクスポートされませんでした。b: 1 回目と 2 回目のインポートの後でセッション 4。Binary API も同じ 4 つを報告 |
| H3 | a でフローを 1 つ追加。b への差分: 追加、同じ追加の繰り返し、削除。テキストと Binary API の両方で送ります。その間に、データのない接続が要求を送ります | b は各差分に従い、その間に識別されたセッションを受け取ります | テキスト: b のセッションは 5、5、4。接続は a で `junos:SSL` と識別。Binary API: 2 セッションの差分で b は 6、同じ追加の繰り返しで 6、削除で 5、追加で 6。b: `junos:SSL` 2、`junos:HTTP` 1、`junos:DNS` 1、`junos:UNKNOWN` 1、アプリケーションなし 1 |
| H4 | a で、同期しないフローを 1 つ追加。両方のリースが切れ、その後ノード b がリースを得ます | リースがない間は何も配送しません。ノード b は、受け取った 6 セッションをそのアプリケーションで転送し、受け取っていない接続のデータを破棄し、新しいフローを識別します | リースなし: 1 個中 0 個。確立済み: b 経由で 8 個中 7 個配送、SYN なしとして 1 個を計数。新しいフロー: 9 個中 8 個。HTTP は `junos:HTTP` と識別、SSH は識別後に閉じました（+1）。a のカウンタは変化なし |
| H5 | witness と 2 つの HA マネージャーを起動。a 経由で 3 つのフロー。その 1 つは、データのない接続で、後から要求を送ります。その後、a のマネージャーを停止 | マネージャーは識別済みのセッションを同期し、3 つ目は識別された後に同期します。ノード a はリースを失い、b が選出されます。ノード b は 3 つのセッションを転送し、新しいフローを識別します | 同期後の b: セッション 2、`junos:HTTP` と `junos:DNS`。要求の後: 3、`junos:SSL` を含みます。停止後: 両方がフェンスされている間は 1 個中 0 個。確立済み: b 経由で 3 個中 3 個。新しいフロー: 4 個中 4 個、`junos:SSL`。停止から選出まで 4,627 ms |

`NOT_RUN`:

- リリース判定試験と、Debian 12。この実行の時点のものです。その後の実行は
  [リリース 1.3.0 の判定試験での実行結果](#リリース-130-の判定試験での実行結果)に
  あります。
- 2 台の VM。2 つの VPP インスタンスは、1 台の VM の中でリンクを共有します。
- 複数のワーカー。2 台構成の試験は、ワーカーなしで実行します。
- 設定とセッションを同期する `arca-firewalld`。指令はプラグインに直接読み込ませ、
  HA マネージャーは試験バイナリーのものです。
- IPv6 のセッション、NAT を伴うセッション、負荷中の切り替え。

### リリース 1.3.0 の判定試験での実行結果

コミット `6441ef7`、2027-01-02 に実行、区分は L3 と L4 です。リリース判定試験の
項目 `application-identification` として、`scripts/release-lab.sh` が上記の
3 つのコマンドを続けて実行しました。デーモン、`arcafwctl`、プラグインは、CI が
このコミットからビルドし、リリース 1.3.0 で公開したパッケージのものです。

| 項目 | Debian 12 | Debian 13 |
| --- | --- | --- |
| ファイアウォール | VM 1 台、カーネル 6.1.0-59-amd64、4 vCPU | VM 1 台、カーネル 6.12.122+deb13-amd64、4 vCPU |
| VPP | v26.10.0-58~g939f95e2d | v26.10.0-58~g939f95e2d |
| パート A、ルーティング、ワーカー 2 個 | IPv4 と IPv6 の A1～A7 と A8 の 15 ステップに合格。送信 290 個、配送 246 個、破棄 44 個 | IPv4 と IPv6 の A1～A7 と A8 の 15 ステップに合格。送信 290 個、配送 246 個、破棄 44 個 |
| パート B、ルーティング、ワーカー 2 個、パッケージのデーモン | B1～B6 と B4 のロールバックの 7 ステップに合格。交換 53 件のうち、応答 32 件、拒否 20 件、識別前のまま 1 件 | B1～B6 と B4 のロールバックの 7 ステップに合格。交換 53 件のうち、応答 32 件、拒否 20 件、識別前のまま 1 件 |
| パート A、ブリッジ、ワーカー 2 個 | 15 ステップに合格。送信 290 個、配送 246 個、破棄 44 個 | 15 ステップに合格。送信 290 個、配送 246 個、破棄 44 個 |
| パート H、HA の 2 台構成、ワーカーなし | H1～H5 の 5 ステップに合格。送信 56 個、配送 52 個、破棄 4 個 | H1～H5 の 5 ステップに合格。送信 56 個、配送 52 個、破棄 4 個 |
| H5 の停止から選出まで | 4,375 ミリ秒 | 4,627 ミリ秒 |

配送と破棄の数は、いずれも期待値と一致しました。どちらのログも、判定試験の
項目の検査（`scripts/validation_profiles.py`）に合格しました。検査する内容は、
上記の 2 つの実行結果に記載したものと同じです。ログは、リリース 1.3.0 に
添付した `lab-logs.tar.gz` にあります。

`NOT_RUN`。この実行で加わったのは、Debian 12 と、導入済みのパッケージです。
上記の 2 つの実行結果に挙げたそのほかの項目は残っています。主なものは次の
とおりです。

- ワーカー 4 個と、複数のワーカーのフローが同時に識別される場合。
- ブリッジの経路でのデーモン。
- `dynamic-application` と、NAT、論理システム、スクリーン、スケジュールとの
  組み合わせでの実パケット。
- `dynamic-application` を使う REST、NETCONF、Web UI、Terraform プロバイダーの
  実プロセスでの実行。gNMI は試験していません。
- `arca-firewalld` が設定とセッションを相手に同期する経路、2 台の VM、HA の
  2 台構成での複数のワーカー、IPv6 のセッション、NAT を伴うセッション、
  負荷中の切り替え。
- `dynamic-application` を含む設定での更新と切り戻し。判定試験の `freeze` の
  設定に `dynamic-application` はありません。
- 物理 NIC（L5）、長時間の実行（L6）。どちらもリリースの条件ではありません。
