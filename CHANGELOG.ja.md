# 変更履歴

[English](CHANGELOG.md) | 日本語

arca-firewall の主な変更をこのファイルに記録します。書式は [Keep a Changelog 1.1.0](https://keepachangelog.com/ja/1.1.0/) に従います。1.0.0 以降は[セマンティックバージョニング](https://semver.org/lang/ja/spec/v2.0.0.html)に従う予定です。0.x の各版では、予告なく互換性のない変更を加えました。0.x のタグの日付には意味がないため、公開日は記載していません。各項目はその版で追加・変更した内容であり、機能の現在の対応状況ではありません。対応状況は [docs/feature-matrix.ja.md](docs/feature-matrix.ja.md) を参照してください。

## [1.3.0]

### 変更

- `junos-defaults` は `match application junos-defaults` のための予約済みの名前です。この名前のアプリケーションやアプリケーションセットを持つ設定は拒否します。
- VPP プラグイン: Binary API のバージョンは 2.5.0 です。`arca_fw_sessions_details` のセッションと `arca_fw_sync_sessions` の差分に、フィールド `application` があります。これまでと同じく、デーモンとプラグインは同じビルドのものを使ってください。
- リリース検証: 判定試験に、Debian のリリースごとのラボ項目 `application-identification` を追加しました。必須チェックは 40 件から 42 件になります。`scripts/release-lab.sh` は `scripts/application-identification-live.py` を 3 回実行します。ルーティングでは、パッケージのデーモン、`arcafwctl`、プラグインをワーカー 2 個で動かします。ブリッジドメインでは、パッケージのプラグインをワーカー 2 個で動かします。最後に、ワーカーなしの 2 つの VPP インスタンスを HA の 2 台構成として動かします。ラボには、ほかのスクリプトと一緒に `scripts/application-identification-live.py` を置いてください。
- リリース検証: `freeze` は、公開済みの 1.2.0 のパッケージから更新し、そのパッケージへ切り戻します（`scripts/release-gate.json` の `upgrade_from`、リビジョン 7）。しきい値は変わりません。

### 追加

- アプリケーション識別（Experimental）。VPP プラグインが、フローの最初のバイトから 7 つのアプリケーションを識別します。`junos:HTTP`、`junos:SSL`、`junos:SSH`、`junos:DNS`、`junos:QUIC`、`junos:NTP` と、それ以外のすべてを表す `junos:UNKNOWN` です。TCP フローでは各方向の最大 16 バイトを、UDP フローでは最初のデータグラムを読みます。アプリケーショングループ、カスタムシグネチャー、シグネチャーパッケージはありません。識別するのは、`dynamic-application` を持つポリシーが一致しうるフローだけです。そのようなポリシーがない設定では、転送はこれまでと変わりません。詳しくは[アプリケーション識別](docs/application-identification.ja.md)を参照してください。
- `set security policies from-zone <src> to-zone <dst> policy <name> match dynamic-application <any|none|application|[application ...]>`。Junos SRX の統合ポリシーと同じ構文です。`match application` がない場合、ポリシーは指定したアプリケーションの既定のポート（`application junos-defaults`）に一致し、`dynamic-application any` ではすべてのプロトコルとポートに一致します。どちらになったかは `show security policies detail` に表示されます。このようなポリシーが許可しうる TCP フローは、最初のデータで識別されるまで `pre-id-default-policy` で転送します。識別の後は、そのアプリケーションを受け入れる最初のポリシーで決まり、拒否されたフローはリセットを送らずに閉じます。許可する候補が 1 つもない TCP フローは、SYN で破棄します。UDP フローは、最初のデータグラムで決まります。`commit` は、存在しないアプリケーション、ほかの値と組み合わせた `any` と `none`、`match protocol`、`destination-port`、`then permit inspect` と組み合わせた `dynamic-application`、`match application any` のない `junos:UNKNOWN` を拒否します。
- `show security flow session` は、各セッションのアプリケーションを `APPLICATION` 列に表示し、`dynamic-application <application>` を絞り込みの条件として受け付けます。識別中のセッションは、`pre-id-default-policy` の下で `junos:UNKNOWN` と表示します。列は、アプリケーションを持つセッションがある場合だけ表示します。セッションイベントとセッションログの行も、同じようにアプリケーションを含みます。
- `show security match-policies` と `show security policy-match` は `dynamic-application <application>` を受け付け、そのアプリケーションと識別されたフローの判定を表示します。省略すると、最初のパケットの判定と、アプリケーションごとの結果を表示します。これまで `show security match-policies` は、この引数を拒否していました。
- `show services application-identification statistics applications` は、VPP の起動から各アプリケーションと識別されたセッションの数を表示します。`show services application-identification counter` は、識別中のセッション、識別後にポリシーで閉じたセッション、識別前に破棄したパケット（SYN のない TCP パケット、順序外のデータ、フラグメント）の数を表示します。
- `set security regression-test` の `dynamic-application <application>`。そのアプリケーションと識別されたフローを表します。commit の影響分析と `show security policies diagnostics` は、ポリシーのアプリケーションを考慮します。
- 保存した設定、REST API、Terraform のリソース `arca_firewall_policy` のポリシーの `dynamic_applications`、NETCONF の `<dynamic-application>`、Web UI のセッションのアプリケーション。
- HA: セッションは、識別された後に、アプリケーションと一緒に待機側へ同期します。識別中のセッションは同期しません。

### 修正

- プラグインで複数のルールになるポリシー（たとえば、複数のメンバーを持つアプリケーションセットを使うポリシー）のヒット数は、各ルールのヒット数の合計になります。これまでは、最後のルールの数でした。

## [1.2.0]

### 変更

- `set system se` は `services` と `security-profile` のどちらとも解釈できるため、エラーになります。これまでは `services` に補完していました。`set system ser` 以上を入力してください。
- VPP プラグイン: commit をまたいで、設定に残るゾーンの状態を保ちます。対象は、ゾーンの制限とスクリーンが破棄したパケットの数、および commit で値が変わらないレート制限とスクリーンしきい値のトークンです。これまでは、commit のたびにこれらの数を 0 に戻し、レート制限を満たし直していました。ゾーンは、プラグイン内の番号も commit をまたいで保ちます。このため、ある論理システムの commit は、ほかのシステムのゾーンに影響しません。論理システムのラボ実行では、論理システムのカウンタが保たれることを確認しました。ゾーンのカウンタとレート制限は、実パケットでは確認していません（`NOT_RUN`）。
- リリース判定: 判定試験に、Debian の各リリースで実行するラボ項目 `logical-systems` を追加しました。必須項目は 38 件から 40 件になります。`scripts/release-lab.sh` は、パッケージのデーモンとプラグインに対し、ワーカー 2 個で `scripts/logical-systems-live.py` を実行します。続けて、ワーカーなしの VPP 2 つを HA の 2 台として `scripts/logical-systems-pair.py` を実行し、論理システムのセッションの同期と切り替えを確認します。ラボには、ほかのスクリプトと一緒に `scripts/logical-systems-live.py` と `scripts/logical-systems-pair.py` を配置してください。
- リリース検証: `freeze` は、公開済みの 1.1.0 のパッケージから更新し、そのパッケージへ切り戻します（`scripts/release-gate.json` の `upgrade_from`、リビジョン 6）。しきい値は変わりません。

### 追加

- 論理システム。Junos SRX の `logical-systems` と同じく、1 台の arca-firewall の中に仮想ファイアウォールを作ります。`set logical-systems <name> ...` で、システムごとのセキュリティゾーン、ポリシー、アドレス帳、アプリケーション、NAT ルール、スクリーン、静的経路を、ルートシステムと同じステートメントで設定します。`edit logical-systems <name>` に入って接頭辞なしで同じコマンドを入力しても、同じ候補設定になります。インターフェースはルートシステムが定義し、`set logical-systems <name> interfaces <interface> unit <unit>` でユニットをシステムに渡します。ユニットはそのシステムのルーティングテーブルに入り、テーブルの ID は `logical-systems <name> table <id>` として表示されます。2 つのシステムで、同じ名前と同じ IP アドレスを使えます。パケットは、到着したシステムのゾーンにだけ転送します。経路やルールが別のシステムへ向かわせるパケットは、プラグインが破棄して数えます。論理システムは 32 個まで作れます。論理システムにないステートメントは、理由を示して拒否します。`host-inbound-traffic`、`inspect`、`scheduler-name`、`dns-name`、`next-table`、ルーティングプロトコル、VPN、QoS、DHCP などです。システム間を接続する機能はありません。この機能は Experimental です。このリリースの判定試験は、ラボ項目 `logical-systems` でこの機能を実行します。HA の 2 台構成は、2 つの VPP のプラグインと HA マネージャーで確認しました。デーモンが論理システムを含む設定を相手に同期する経路は実行していません（`NOT_RUN`）。保存した設定ファイルと管理 API でのフィールド名は `logical_systems`、`security_profiles`、`login` です。リリース 1.1.0 以前は、このファイルをエラーなく読み込み、すべてのオブジェクトをルートシステムのものとして扱います。ダウングレードの前に、論理システム、ログインクラス、セキュリティプロファイルを削除してください。このリリースのプラグインが必要です。更新後に VPP を再起動するまで、論理システムまたは `flow-session` の制限を含む commit は `unknown/invalid directive LSYS` で失敗し、稼働中の設定がそのまま動作し続けます。Junos SRX との差異を含め、[docs/logical-systems.ja.md](docs/logical-systems.ja.md) を参照してください。
- `set system login class <class> logical-system <name>` と `set system login user <user> class <class>`。CLI ユーザーの OS アカウントを論理システムに結び付けます。このユーザーは `logical-systems <name>` の接頭辞なしで操作し、そのシステムだけを表示・変更できます。`configure` は専用の候補設定を開きます。`commit` はそのシステムの変更だけを適用し、ほかの部分を変える場合は拒否されます。ポリシー、ゾーン、スクリーン、NAT、アドレス帳、アプリケーション、セッションの show コマンドは、そのシステムだけを表示します。インターフェース、ルーティングテーブルの ID、`commit confirmed`、`rollback <n>`、`load override`、`configure exclusive`、そのほかのコマンドは `permission denied` で拒否します。ルートシステムのユーザーが設定ロックを持っている間、共有の候補設定に未コミットの変更がある間、ルートシステムの `commit confirmed` が確認待ちの間は、commit は理由を表示して待ちます。REST、gNMI、NETCONF、Web UI はこのユーザーを拒否し、gRPC の `Execute` は show コマンドだけを実行します。権限はこれまでどおり `system rbac` で決まります。`system login` に、パスワード、鍵、権限のステートメントはありません。
- `set system security-profile <name>`。`zone`、`policy`、`nat-source-rule`、`nat-destination-rule`、`nat-static-rule`、`flow-session` のそれぞれに `maximum` と `reserved` を設定し、`logical-system <name>` または `root-logical-system` で結び付けます。設定の資源が上限を超える commit は拒否します。プラグインはシステムごとのセッションを数え、`flow-session maximum` に達したシステムの新しいセッションと、空きがほかのシステムの予約分だけのときの新しいセッションを破棄します。確立済みのセッションを上限で閉じることはありません。ワーカーが複数の場合、システムはワーカー数程度まで上限を超えることがあります。Junos のセキュリティプロファイルのほかの資源は拒否します。
- `show system security-profile [<resource>|all-resource] [logical-system <name>|all]`。各システムの使用量、予約、上限と、上限での破棄、セッションテーブルが満杯か予約済みのための破棄、システム間での破棄の数を表示します。
- `show security policies`、`policy-match`、`match-policies`、`policy-diagnostics`、`zones`、`screen`、`nat`、`address-book`、`applications`、`flow session` の最後の引数 `logical-system <name>` と `logical-system all`。引数を付けない場合、ルートシステムのユーザーには、これまでどおりルートシステムを表示します。
- メトリクス `arca_firewall_logical_system_sessions_active`、`arca_firewall_logical_system_sessions_maximum`、`arca_firewall_logical_system_sessions_reserved`、`arca_firewall_logical_system_drops_total`。ラベルは `logical_system` で、ルートシステムは `root` です。
- 監査ログは、論理システムに結び付いたユーザーのコマンドに `[logical-system <name>]` を付けます。

## [1.1.0]

### 変更

- `show configuration`、設定モードの `show`、`show | compare` は、`set` 文と同じ階層の波括弧形式で表示します。各ステートメントは `| display set` の 1 行に対応し、同じ階層のステートメントは設定スキーマの順に並び、無効化したステートメントには `inactive:` が付きます。2 語以上の description は、全体を 1 つの値として引用符で囲みます。これまでの表示は、`application-sets` や `router-advertisements` のように `set` の階層にない名前でステートメントをまとめており、そのまま入力し直せませんでした。この表示を読み取るスクリプトは、`| display set` か `| display json` を使ってください。どちらも内容は変わっていません。
- `[edit ...]` の中の `show` は、その階層より下だけを表示します。これまでは、囲んでいる階層も繰り返して表示していました。
- `commit confirmed` の確認待ちの間も、候補設定を編集できます。`set`、`delete`、`load`、`rollback 0`、`rollback <n>`、`rollback rescue`、NETCONF の `<edit-config>` と `<discard-changes>`、Web UI での編集を受け付けます。これまでは `confirmed commit pending; confirm or roll back first` で拒否していました。編集は次にコミットするまで稼働中の設定に反映されません。`commit` は候補設定を反映して確定します。これまで拒否していた再度の `commit confirmed` は、候補設定を反映して制限時間を計り直します。期限切れで戻る先は、最後に確定した設定のままです。コミットが失敗した場合、確認待ちの状態と期限は変わりません。期限が切れたとき、または引数なしの `rollback` で取り消したときは、未コミットの編集も破棄します。`restore`、REST の書き込み、gNMI の `Set` は、確認待ちの間は引き続き拒否します。
- `commit confirmed` の確認待ちの間、`show | compare` は候補設定を稼働中の設定と比較します。候補設定を編集するまでは `No changes.` と表示します。これまでは確認待ちの変更を表示していました。確認待ちの変更は `show | compare rollback 1` で確認できます。`rollback <n>`、`show | compare rollback <n>`、`show system commit` では、リビジョン 0 が反映済みの設定になり、確定済みのリビジョンの番号は 1 から始まります。`show system commit` は、確認待ちのコミットをリビジョン 0 として表示します。
- `configure exclusive` は、Junos と同じく、セッションが設定モードを抜けるか切断したときに候補設定の未コミットの変更を破棄します。開始時と破棄のときに、そのことを表示します。これまでは `configure` と同じ動作で、変更は残っていました。`show system status` は、このロックを `Configuration lock: <owner> (exclusive)` と表示します。
- `configure private` は、セッション専用の候補設定を編集します（「追加」を参照）。これまでは `configure` と同じ動作でした。gRPC の `Execute` 要求には候補設定を保持するセッションがないため、拒否するようになりました。
- `configure` に `private` と `exclusive` 以外の語を付けた場合と、2 語以上を付けた場合は、エラーになります。これまでは `configure` の後ろの語を無視していました。
- `arcafwctl -c` は、`configure` が拒否されると後続のコマンドを実行しません。これまでは実行し、ロックのエラーで失敗していました。
- `show configuration | display set` は、名前付きの NAT ルールと NAT ルールセットを評価順に出力します。これまではルールセットを先に出力していたため、この出力から読み込んだ設定は、以前の順序にかかわらず、ルールセットのルールを名前付きルールより先に評価していました。
- リリース検証: `scripts/freeze-lab.py` は、更新と切り戻しの前後で、`show configuration` の表示ではなく `show configuration | display json` を照合します。`previous.conf` はこの形式で保存してください。
- リリース検証: 判定試験に、Debian のリリースごとのラボ試験 `junos-cli` を追加しました。必須の件数は 36 件から 38 件になります。`scripts/release-lab.sh` が、パッケージのデーモンとプラグインをワーカー 2 個で動かし、`scripts/junos-cli-live.py` を実行します。このリリースで追加した Junos 形式のコマンドを CLI ソケット経由で、`source-nat interface` を実パケットで確認します。ラボには、ほかのスクリプトと一緒に `scripts/junos-cli-live.py` を配置してください。
- リリース検証: `freeze` は、公開済みの 1.0.0 のパッケージから更新し、そのパッケージへ切り戻します（`scripts/release-gate.json` の `upgrade_from`、リビジョン 5）。しきい値は変わりません。

### 追加

- Junos と同じ `set system host-name <name>` と `delete system host-name` を追加しました。`set system hostname` も引き続き受け付け、同じ項目を設定します。表示と `| display set` の出力は `host-name` になったので、このリリースで保存した set 形式のファイルは 1.0.0 以前では読み込めません。保存した設定ファイルと管理 API のフィールド名は `hostname` のままです。
- セキュリティポリシーと NAT ルールに、Junos と同じ `match application any` を追加しました。`application`、`protocol`、`destination-port` を指定しないポリシーと同じく、すべてのプロトコルとポートに一致します。アプリケーションの定義は作りません。1 つのコマンドで `protocol` や `destination-port` と一緒に指定するとエラーになります。`any` という名前のアプリケーションかアプリケーションセットを定義している設定では、引き続きその定義が使われ、ポリシーか NAT ルールが参照している間は削除できません。
- `load merge` と `load override` は、`show configuration` が出力する波括弧形式を、ファイルと端末のどちらからも読み込めるようになりました。set コマンドも引き続き読み込めます。どちらの形式かは入力の内容から判定します。ステートメントには入力の順に `set` コマンドと同じ検査を行い、edit の階層の中ではその階層からの相対指定として扱います。エラーには入力の行番号を表示し、候補設定は変更しません。コメント、引用符で囲んだ値、リスト、ポリシーの前の `inactive:` を読み込めます。空白を含む値を引用符で囲めるのは description だけで、ほかの位置ではエラーになります。階層の深さは 32 まで、入力の長さは 8 MiB までです。`load set` が読み込むのは set コマンドだけで、波括弧形式は拒否します。gRPC の `Load` 要求も同じ形式を読み込みます。
- `load ... <file|terminal> relative` を受け付けます。edit の階層の中での読み込みはこれまでも相対指定だったので、指定しても動作は変わりません。
- `show configuration` と `show configuration | display set` の出力を、出力した機器で `load override` を使って読み込み直せます。秘密情報が `********` と表示されているステートメントは、候補設定の同じステートメントの値を引き継ぎます。候補設定にないときは、コミット済みの設定の同じステートメントから引き継ぎます。
- `show configuration` は、階層ごとに 1 つのブロックにまとめると、読み込んだときにパケットが一致するルールが変わる場合、その旨のコメントに続けて NAT ルールを評価順に出力し、1 つの階層を複数のブロックに分けます。同じ通信に一致するルールセットのルールが交互に並ぶ設定は、管理 API からしか書き込めず、テキストではその順序を保てません。この場合、`show configuration` と `show configuration | display set` は `## Warning` のコメントを表示します。
- `show configuration <path>` を追加しました。設定の一部だけを表示します。運用モードではコミット済みの設定を、設定モードでは候補設定を対象とし、設定モードではパスを現在の `[edit ...]` より下として扱います。パスの解釈は `edit` のパスと同じで、短縮形、補完、`?` を使えます。`| display set` を付けると、その部分のコマンドを出力します。運用モードでは完全なコマンド、設定モードでは edit の階層からの相対指定です。続けて `| match`、`| except`、`| count` を指定できます。設定の構文にないパスはエラーになり、構文として正しく設定がないパスは何も表示しません。`| display json` と `| display xml` は設定全体を表示する形式で、パスと一緒に指定するとエラーになります。
- 無効化したポリシーの `[edit ...]` の中で実行する `show` と、そのパスを指定した `show configuration` は、先頭にコメント `## inactive: <path>` を出力します。この印は 1 つ上の階層に付くため、これまでは表示されませんでした。
- Junos の引数名でフローに一致するポリシーを調べる `show security match-policies from-zone <zone> to-zone <zone> source-ip <ip> destination-ip <ip> source-port <port> destination-port <port> protocol <protocol>` を追加しました。判定と表示は `show security policy-match` と同じで、`show security policy-match` は変わりません。プロトコルは `tcp`、`udp`、`icmp`、`icmp6` か、その番号で指定します。`source-port` は省略でき、結果には影響しません。`global`、`result-count`、`source-identity` には対応しておらず、指定するとエラーになります。
- `show version` を追加しました。ホスト名、製品名、`arca-firewalld` のバージョン、コマンドを実行した `arcafwctl` のバージョン、デーモンをビルドしたコミットと Go のバージョン、動作中の VPP のバージョン、ファイアウォールプラグインのバージョンを表示します。VPP が応答しないときは VPP の 2 行が `unavailable` になります。`arcafwctl --version` は変わりません。
- Junos と同じ `configure private` を追加しました。セッションは専用の候補設定を編集します。専用の候補設定は稼働中の設定を出発点とし、ロックを取得せず、ほかのセッションや管理 API からは見えません。`show`、`show | compare`、`commit check`、`load`、`rollback` は専用の候補設定を対象にします。`commit` は、セッションの変更を稼働中の設定に文単位でマージするので、その後のコミットの変更は保持されます。マージ後の設定を検証して反映します。同じ文への変更、もう一方が削除した項目への変更、順序のある 1 つの一覧に対する両者の並べ替えや同じ位置への追加は、競合です。競合した箇所を示してコミットを拒否し、何も反映せず、専用の候補設定は残します。`update` は、専用の候補設定にその後のコミットを取り込み、競合する箇所ではセッションの変更を残して、その箇所を一覧で表示します。専用の候補設定は、`exit`、`commit and-quit`、接続の切断、デーモンの再起動で終わります。共有の候補設定に未コミットの変更がある間は、`configure private` と専用セッションからのコミットを拒否します。ほかのセッションが設定ロックを保持している間は、コミットを拒否します。同じパケットに一致することがない NAT ルール同士は、保存されている順序にかかわらずマージします。同じ通信に一致する NAT ルールセットのルールが交互に並ぶ設定は、管理 API からしか書き込めません。この設定はマージできず、拒否します。`arcafwctl configure private` と `arcafwctl configure exclusive` は、そのモードでシェルを開始します。`show system status` は `Private configuration sessions:` を表示します。
- Junos と同じ `set security nat source rule-set <name> rule <rule> then source-nat interface [port-range <start>-<end>]` を追加しました。パケットが出ていくインターフェースの IPv4 アドレスへ送信元を変換します。これまでは `source-nat interface is not supported; use pool or address` で拒否していました。使うアドレスは、VPP がそのインターフェースに持つ IPv4 アドレスのうち数値が最も小さいもので、Junos の既定のプライマリアドレスと同じです。出力インターフェースにアドレスがないパケットと、出力インターフェースが unnumbered のパケットは破棄し、`nat-translation-failures` に計上します。元の送信元のまま転送することはありません。アドレスを変更すると、新しいセッションはすぐに変更後のアドレスを使います。アドレスを削除すると、この種類のルールでそのアドレスへ変換していたセッションは理由 `nat-address-removed` で終了し、ほかのセッションは継続します。1 つのルールに指定できるのは `interface`、`pool`、`address` のどれか 1 つで、別のものを入力すると置き換わります。`show security nat` は、このルールを `source interface:<ports>` と表示し、出力インターフェースごとの変換先アドレスと、アドレスがないために破棄したパケット数を表示します。この機能は Experimental です。使えるのは送信元ルールセットのルールだけで、IPv4 専用です。HA の 2 台構成では実行していません。保存した設定ファイルと管理 API のフィールド名は `translate_source_interface`、NETCONF の属性名は `translate-source-interface` です。このルールには、このリリースのプラグインが必要です。更新後に VPP を再起動するまでは、このルールを含む commit は `unknown/invalid directive SNAT_IFACE` で失敗し、稼働中の設定がそのまま使われます。[docs/nat.ja.md](docs/nat.ja.md#インターフェースのアドレスへの送信元-nat)を参照してください。
- `show system status` は、最後に確定したコミットの番号を `Configuration revision:` に、未コミットの変更の有無を `Candidate: uncommitted changes` または `Candidate: no uncommitted changes` として表示します。`commit confirmed` の確認待ちの間は、自動で戻す時刻を `Rollback deadline:` に表示します。
- ビルド: `make build` と `scripts/build-deb.sh` は、`scripts/build-commit.sh` が出力するコミットをバイナリに埋め込みます。環境変数 `COMMIT` で上書きできます。git の作業ツリーの外でビルドしたバイナリは、コミットを `unknown` と表示します。

### 修正

- `show configuration` または `show configuration | display set` の出力を読み込み直した後、ゾーンを名前順以外で作成していた場合や、異なるゾーンの組のポリシーを交互に作成していた場合に、`show | compare` が `~ a secret value or metadata changed` を表示し、`show system status` が未コミットの変更があると報告していました。テキストではゾーンは名前順に、ポリシーはゾーンの組ごとに並びます。保存されている順序の違いは、変更として扱わなくなりました。同じパケットに一致することがない NAT ルール同士の保存順も同様です。
- `match application`、`application-set`、`protocol`、`destination-port` は、角括弧のリストを拒否します。これまではリストを受け付けて 2 番目以降の値を捨てていたため、`match application [ a b ]` は `a` だけに一致していました。NAT ルールの `source-address` と `destination-address` も、同じ理由でリストを拒否します。
- `show | display set` と `show configuration | display set` は、`set security pki local` の `private-key` に続くファイル名を `********` にせず、そのまま表示します。この値はパスで、マスクした行は読み込み直せませんでした。

### セキュリティ

- `load`、`set` コマンド、Web UI での編集は、秘密情報の位置にマスク `********` が入ったステートメントがあり、秘密情報以外がすべて一致するステートメントが設定にないときに失敗します。これまでは成功し、`********` を鍵やパスワードとして保存していました。そのため、`save` が書き出したファイルを別の機器で読み込むと、ファイル内の事前共有鍵とパスワードがすべてこの文字列になっていました。秘密情報を持つステートメントを追加または変更するときは、値そのものを指定する必要があります。description のように秘密情報でない値に書いたマスクは、そのまま保存します。
- `load` と Web UI での編集のエラー、およびその監査ログは、秘密情報の値を `********` と表示します。
- `arca-firewalld` のビルドに使う gRPC-Go を 1.79.3 から 1.83.2 に更新しました。`govulncheck` は、1.79.3 の GO-2026-6443、GO-2026-6348、GO-2026-6061 に gRPC と gNMI のサーバーから到達できると報告していました。どちらのサーバーも既定では無効です。更新後は脆弱性を報告しません。1.0.0 のパッケージには gRPC-Go 1.79.3 が入っています。
- Terraform プロバイダー: モジュールが Go 1.27.5 のツールチェーンを選ぶようにし、gRPC-Go を 1.67.1 から 1.83.2 に、`golang.org/x/net` を 0.28.0 から 0.65.0 に、`golang.org/x/text` を 0.19.0 から 0.45.0 に更新しました。`govulncheck` は、この 3 つのモジュールと Go 1.27.0 の標準ライブラリについて、到達できる脆弱性を 21 件報告していました。更新後は報告しません。プロバイダーはソースからビルドして使うので、ビルドし直してください。

## [1.0.0]

### 変更

- **互換性のない変更:** gRPC と gNMI を既定で無効にしました。0.50.0 は `127.0.0.1:9444` と `127.0.0.1:9339` で待ち受けていました。使い続ける場合は、`/etc/arca-firewall/web.env` に `ARCA_GRPC_ADDR` と `ARCA_GNMI_ADDR` を設定してください。ループバック以外のアドレスには `ARCA_GRPC_TLS_CERT` と `ARCA_GRPC_TLS_KEY`、または `ARCA_GNMI_TLS_CERT` と `ARCA_GNMI_TLS_KEY` も必要で、設定しないとデーモンは起動しません。
- **互換性のない変更:** gRPC と gNMI のすべての要求に、`authorization: Bearer <api token>` または `authorization: Basic` の資格情報を必須にしました。要求の `user` フィールドと `x-arca-user` メタデータは無視し、設定の変更にはそれを許可するロールを求め、gRPC と gNMI ではクライアント証明書を利用者の識別に使いません。クライアントごとに API トークンを作成し、クライアントに設定してください。
- **互換性のない変更:** NETCONF は鍵をユーザー名に結び付けるようにしました。`principals` のない鍵と共有パスワードは、ユーザー `netconf` としてだけログインできます。ほかの名前でログインする鍵には、先頭に `principals="alice,bob"` の形式で名前を付けてください。
- **互換性のない変更:** NETCONF は、`from=`、`command=`、`cert-authority`、`expiry-time=`、`environment=` を含む鍵の行を無視し、ログに記録するようにしました。オプションを取り除かないと、その鍵ではログインできません。
- **互換性のない変更:** HA に `ARCA_HA_TOKEN` を必須にしました。空の値と例示の値は拒否します。更新前に、両方のノードに同じトークンを設定し、すべてのウィットネスの `ARCA_WITNESS_TOKEN` にも同じ値を設定してください。
- **互換性のない変更:** HA は、ループバック以外のアドレスでの待ち受けと、ループバック以外を指す URL に TLS を必須にしました。`ARCA_HA_TLS_CERT`、`ARCA_HA_TLS_KEY`、`ARCA_HA_TLS_CA` を設定し、URL を `https://` にします。`ARCA_HA_INSECURE_PLAINTEXT=1` を設定すると HTTP のまま使えます。更新前に両方のノードでどちらかを設定し、スタンバイのノードから更新してください。
- **互換性のない変更:** ウィットネスに `ARCA_WITNESS_TOKEN` を必須にしました。パッケージのユニットは、すべてのアドレスではなく `127.0.0.1:9500` で待ち受けます。`/etc/arca-firewall/witness.env` に `ARCA_WITNESS_LISTEN` を設定し、あわせて `ARCA_WITNESS_TLS_CERT` と `ARCA_WITNESS_TLS_KEY`、または `ARCA_WITNESS_INSECURE_PLAINTEXT=1` を設定してください。
- **互換性のない変更:** HA の設定同期に設定シーケンスを付け、`/var/lib/arca-firewall/ha-sync.json` に保存するようにしました。スタンバイは、古い同期に `409` を返します。前の版に切り戻した後は、両方のノードで `ha-sync.json` を削除してください。
- **互換性のない変更:** `secret` のない RADIUS サーバーと TACACS+ サーバーを拒否するようにしました。`secret` のない保存済みの設定は読み込めますが、そのサーバーを使うログインは失敗し、以降の commit はすべて拒否されます。`secret` を設定するか、サーバーを削除してください。
- **互換性のない変更:** 有効な Message-Authenticator のない RADIUS の応答を破棄するようにしました。RADIUS サーバーがこの属性を送るように設定してください。
- **互換性のない変更:** TACACS+ のパケット本体を、RFC 8907 のとおり共有鍵で難読化するようにしました。難読化なしと示された応答と、ヘッダーがセッションと一致しない応答は拒否します。TACACS+ サーバーに同じ共有鍵を設定してください。
- **互換性のない変更:** OIDC は、`exp` のないトークンを拒否し、すべてのプロバイダーに `client-id` を求め、`issuer` と `jwks-url` にループバックのホストを除いて `https` を求めるようにしました。プロバイダーの設定を補ってください。
- **互換性のない変更:** SNMPv3 の `auth-protocol SHA-256` は、RFC 7860 の 24 オクテットのタグを使うようにしました。マネージャー側で、192 ビットのタグを使う SHA-256 を選択してください（net-snmp 5.8 以降では `-a SHA-256`）。
- **互換性のない変更:** Web UI と REST のユーザーファイルに bcrypt ハッシュを使うようにしました。各行を `htpasswd -nBC 12 <user>` で作成してください。古い形式の行でもログインでき、警告を記録します。コストが 16 を超える行があると、ファイルを拒否します。
- **互換性のない変更:** `read` スコープだけの REST トークンには、`GET` 以外のすべての要求に `403` を返すようにしました。設定を変更する自動化には、必要なスコープを持つトークンを使ってください。
- **互換性のない変更:** CLI ソケットでは、root 以外のローカルアカウントは自身のアカウント名でだけ操作でき、`token:` で始まる実行者名は拒否するようにしました。ほかの実行者名を指定するスクリプトは、root で実行してください。
- **互換性のない変更:** `config.json` と `state.json` のモードを 0600 に、設定と状態のディレクトリのモードを 0750 にしました。デーモンは、これより広いモードを起動時に狭め、変更ごとにログを残します。ファイルは root で読むか、`arcafwctl` を使ってください。
- **互換性のない変更:** `/etc/arca-firewall/config.json` を conffile から外しました。インストールスクリプトは、ファイルがないときに `/usr/share/arca-firewall/config.json` から作成し、デフォルト経路を持つインターフェースをゾーン `mgmt` に入れます。デフォルト経路がない場合は、接続できなくなるおそれを警告します。既存のファイルは保持されるので、更新時の作業はありません。
- **互換性のない変更:** `arca-firewall-vpp-ifaces` は、`vpp-ifaces.conf` に不正な行がある場合と、VPP がコマンドを拒否した場合に失敗するようにしました。bond のモードは `active` と `passive` 以外を拒否します。更新後に `systemctl is-active arca-firewall-vpp-ifaces` で確認してください。
- **互換性のない変更:** Ansible モジュール `arca_firewall_info` は、タスクに `no_log: true` を設定しないかぎり、`include_secrets: true` を拒否するようにしました。
- **互換性のない変更:** リリースには、`lab-evidence.json` に加えて `lab-logs.tar.gz` が必要になりました。タグは、`v` に `VERSION` ファイルの内容を続けたものでなければなりません（`scripts/check-version.sh`）。
- **互換性のない変更:** ポート範囲を指定していない送信元 NAT は、送信元ポートを保持せず、1024-65535 の範囲に変換するようにしました。通信相手が特定の範囲を前提とする場合は、`port-range` を設定してください。
- **互換性のない変更:** `commit` は、プラグインが適用しないスクリーンのオプションをすべて拒否するようにしました。保存済みのオプションは読み込め、`show security screen` が `(not enforced)` と表示します。削除してください。適用されるオプションは、ゾーン全体に対するレート制限です。セッションテーブルのシャードごとに数え、送信元ごとの追跡はしません。`icmp ip-sweep threshold` は、すべてのプロトコルの新規フローを制限します。この点は SRX と異なります。
- **互換性のない変更:** `commit` は、IPsec の `perfect-forward-secrecy`、ポリシーの 2 つ目以降のプロポーザル、28800 秒以外の IKE のライフタイムを拒否するようにしました。これらの設定を削除してください。
- **互換性のない変更:** `commit` は、プラグインのセッションテーブルの大きさである 100000 を超える `security flow session-limit` を拒否するようにしました。保存済みの大きな値は読み込めます。次の commit までに 100000 以下に設定してください。
- **互換性のない変更:** LACP のモードが `on` の bond は、静的な bond（VPP のモード `xor`）になり、`passive` は LACP に応答するだけになりました。0.50.0 は、どのモードでも LACP を能動的にネゴシエートしていました。対向装置の設定を合わせてください。`on` と LACP のモードの間で変更すると、bond を作り直すため、通信が中断します。
- **互換性のない変更:** `routing frr reload-command` と Suricata の `verdict-command` は、root が所有し、グループとその他のユーザーが書き込めない通常ファイルでなければならず、シンボリックリンクは使えなくなりました。所有者とモードを直さないと、`commit` は拒否されます。
- **互換性のない変更:** FRR の設定ファイルは `/etc/frr` の直下、フロートレースのファイルは `/var/log/arca-firewall` の直下でなければならなくなりました。ほかの場所を指す保存済みの設定は読み込めます。次の commit までに修正してください。
- **互換性のない変更:** VPP が拒否した経路を、`show security routing` に `Routing error: ...` と表示し、拒否されている間は `arca_firewall_routing_healthy` を 0 にするようにしました。0.50.0 は、導入済みとして記録していました。
- **互換性のない変更:** ルーティングインスタンス（VRF）とマルチ WAN の回線が、それぞれ VPP のルーティングテーブルを持つようにしました。デーモンは、各インスタンスと各 WAN 回線の IPv4 と IPv6 のテーブルを作成し、インスタンスのインターフェースをそのテーブルに割り当て、設定で使わなくなったテーブルを削除します。0.50.0 はテーブルを作成せず、これらのインターフェースの通信をメインテーブルで転送していました。更新後、インスタンスは自分のインターフェースの間でだけ転送します。テーブルをまたぐ通信には `next-table` の経路を追加してください。Experimental です。リリース判定試験とは別に、ラボで 1 回実行しました（[ルーティング](docs/routing.ja.md#ルーティングインスタンスとポリシーベースルーティングのラボでの実行結果)）。
- **互換性のない変更:** 同じルーティングテーブルの中で 2 つのインターフェースのアドレスが重なる設定を、`commit` が拒否するようにしました。従来は、commit の反映中に VPP が 2 つ目のアドレスを拒否していました。
- **互換性のない変更:** `show route` の `METRIC` の前に `TABLE` 列を追加しました。列の位置で読み取っているスクリプトは直してください。
- インライン IPS の失敗時の動作は、モード `ips` と `inline` で既定を `drop` にしました。保存済みの `pass` は、更新しても維持されます。
- IPsec プロポーザルのライフタイムを ESP SA に適用するようにしました。イニシエーター側が鍵を更新します。
- 外部の認証プロバイダーが解決したロールは、その認証から 5 分で失効するようにしました。
- HA の設定を拒否する場合、デーモンが終了する前にノードをフェンスするようにしました。
- ウィットネスが与えるリースを、`--ttl` の 6 倍までにしました。
- パッケージに `THIRD-PARTY-NOTICES` と `changelog.Debian.gz` を含め、ソースツリーに `LICENSE` がある場合は `copyright` も含めるようにしました。タグからのビルドは、`LICENSE` がないと失敗します。`/etc/arca-firewall` のモードは 0750 です。
- `arca-firewall-vpp-ifaces` は、各インターフェースと bond を設定どおりの名前で作成し、`ha.env` を実行せずに読み取るようにしました。
- `release` 検証プロファイルの必須項目は 36 件（`development` は 11 件、`ci` は 15 件）になりました。Debian のリリースごとの実機項目は、新しい `writes` と `ipsec` を含めて 10 件です。
- リリースゲートは、しきい値を `scripts/release-gate.json` から読むようにしました。ワーカー数 0・1・2 のいずれでも TCP スループット 1,450 Mbps 以上、そのストリームの最後の書き込みから受信側の確認が届くまで 100 ms 以内（再送まで停滞したストリームは不合格）、毎秒 8,000 接続以上、接続時間の p99 が 25 ms 以下、デーモンの再起動が 2,500 ms 以内、VPP の再起動が 3,000 ms 以内、HA のフェイルオーバーが 7,000 ms 以内、更新元の版は 0.50.0 です。`scripts/freeze-lab.py` はその版の公開パッケージから更新し、バージョンが異なるパッケージを拒否します。これらは 4 vCPU のラボ仮想マシンでの性能低下を検出するための値で、ほかのハードウェアでの性能を示すものではありません。
- Go の試験の項目は、`scripts/go-test-report.py` が試験ごとに判定するようにしました。スキップされた試験は、`scripts/expected-skips.json` に挙げたものだけを合格とします。
- CI は、`scripts/ci-install-vpp.sh` で VPP を導入してパッケージを `scripts/vpp-packages.sha256` と照合し、`scripts/build-plugin.sh` でプラグインをビルドし、アクションとコンテナイメージをダイジェストで固定し、SNMPv3 の相互接続試験のために net-snmp を導入するようにしました。
- Terraform プロバイダーと Ansible コレクションの版を、`VERSION` から取るようにしました。

### 追加

- 版番号の唯一の出どころである `VERSION` と、`scripts/check-version.sh` を追加しました。
- `scripts/release-gate.json`、`scripts/go-test-report.py`、`scripts/expected-skips.json`、`scripts/ci-install-vpp.sh`、`scripts/vpp-packages.sha256`、`scripts/build-plugin.sh`、`scripts/test-packaging.sh`、`scripts/test-vpp-ifaces.sh`、`scripts/vpp-ipsec-plaintext.py` を追加しました。
- `lab-evidence.json` の裏付けとなるラボの生ログ `lab-logs.tar.gz` を、リリースの成果物に追加しました。
- 環境変数 `ARCA_HA_TLS_CERT`、`ARCA_HA_TLS_KEY`、`ARCA_HA_TLS_CA`、`ARCA_HA_INSECURE_PLAINTEXT`、`ARCA_WITNESS_LISTEN`、`ARCA_WITNESS_TLS_CERT`、`ARCA_WITNESS_TLS_KEY`、`ARCA_WITNESS_INSECURE_PLAINTEXT` を追加しました。
- `netconf_authorized_keys` に `principals="..."` を追加しました。
- HA の同期と `/ha/status` に `config_seq` を追加しました。
- インストールガイド（`docs/install.ja.md`）、セキュリティポリシー（`SECURITY.ja.md`）、この変更履歴を、英語と日本語で追加しました。
- `set routing-options static route <prefix> next-table <table>` を追加しました。宛先を別のルーティングテーブルで引き直す経路です。テーブル名は Junos と同じ `inet.0`、`inet6.0`、`<instance>.inet.0`、`<instance>.inet6.0` です。
- `set routing-instances <name> routing-options static route ...` を追加しました。ルーティングインスタンスのテーブルに入る静的経路です。
- `show route table <table>` を追加しました。
- `LICENSE` を追加しました。arca-firewall のライセンスは Apache License 2.0 です。Ansible コレクションの宣言を MIT から Apache-2.0 に改め、SBOM にアプリケーションのライセンスを記載しました。

### 削除

- フックファイル `fail-apply` と `fail-restore` を読み込まないようにしました。`--hooks-dir` は受け付けますが、無視します。
- プラグインのソース、スクリプト、文書の文字列を検索するだけの試験を削除しました。

### 修正

- SNMPv3 で、USM の鍵のローカライズを設定ごとに 1 回にし、タイムウィンドウのレポートを認証し、起動のたびに `snmpEngineBoots` が 1 になる問題を修正しました。
- ヘルパーの子プロセスが出力パイプを開いたままでも、Suricata の `verdict-command` の期限を適用するようにしました。
- HA の昇格時に、存在しないボンドを `create bond mode lacp id <n>` で作成して設定どおりの名前を付け、`passive` のボンドにはメンバーを passive で追加するようにしました。従来は、VPP に存在しないモードを指定する `create bond mode active` を送っていました。VPP 上では実行していません（L3 は `NOT_RUN`）。
- パッケージのデーモンユニットが、フロートレースファイルの置き場所である `/var/log/arca-firewall`（モード 0750）を作成するようにしました。
- WireGuard インターフェースの `address` で、ホスト部を保持するようにしました。従来は `10.8.0.1/24` を `10.8.0.0/24` として保存し、VPP にネットワークアドレスをインターフェースのアドレスとして渡していました。保存済みの設定は、アドレスを設定し直すまで値が変わりません。VPP 上では実行していません（L3 は `NOT_RUN`）。
- `url` を変更した脅威フィードで、新しい URL からの最初の取得に失敗したときに、以前の URL のエントリを再び適用しないようにしました。
- `show security flow traceoptions` は、書き込めないトレースファイルを `file-error` として表示するようにしました。`show security pki` の `reload-error` と `vpn-error` は、次に再読み込みまたは再接続に成功すると消えるようにしました。
- `show ... | display json` と `| display xml` で、同じ行の `match`、`except`、`count` のフィルターを無視せずに適用するようにしました。項目のない一覧は、JSON で `null` ではなく `[]` になります。
- `set security policies ... policy <name> match ... then ...` を 1 行で入力できるようにしました。また、エラーになったポリシーの `set` が、`match` の部分だけを持つポリシーを候補設定に残さないようにしました。
- `set security zones security-zone <name> interfaces|screen|protection|host-inbound-traffic ...` で、SRX と同じくゾーンを作成するようにしました。従来は、ゾーンを単独の行で設定するまで `commit` が拒否していました。
- ネクストホップが `interfaces` で設定したどのサブネットにも含まれない静的経路を、`ip route add <prefix> via <next-hop>` として VPP に登録するようにしました。従来は登録されず、エラーも報告されませんでした。インターフェースのアドレスを `vpp-ifaces.conf` だけに書いているファイアウォールは、すべて該当していました。
- ホストインターフェースで、転送中の TCP が数秒間停滞しないようにしました。TX リングを送り出す `sendto()` が途中で止まると、VPP は残りを、そのインターフェース宛ての次のパケットが来るまで送信していませんでした（`vppctl show errors` の `tx sendto temporary failure`）。原因を 2 つ取り除いています。VPP の AF_PACKET ソケットがカーネルの既定の送信バッファ（212992 バイト）を使っていたため、パッケージは `/usr/lib/sysctl.d/80-arca-firewall.conf` で `net.core.wmem_default` を 16 MiB に設定します。また、Linux のキューイング規則（qdisc）を迂回したフレームが混雑した NIC に拒否されていたため、新しく作るホストインターフェースには `qdisc-bypass-disable` を付けます。sysctl の値は TCP を除くホスト上のすべてのソケットの既定値になり、転送する通信には NIC の qdisc が適用されるようになります。`arca-firewall-vpp-ifaces` は、この値未満の状態でホストインターフェースを作成すると警告を出します。更新後に VPP を再起動してください。
- `interfaces` で設定したインターフェースのアドレスが VPP に既にある場合に、commit が失敗しないようにしました。従来は、デーモンが commit のたびにアドレスを設定し直して VPP に拒否され、アドレスを設定した commit の次の commit が失敗していました。
- CLI で `interval`、`timeout`、しきい値、`priority`、`table` を省略して入力した WAN 回線に、commit の前に既定値を補うようにしました。従来は、そのような回線を commit が拒否していました。
- `show configuration` と `show | compare` で、`wan-link` と `policy-based-route` を `routing-options` ブロックの中に表示するようにしました。従来は、その中に 2 つ目の `routing-options` ブロックを開いていました。
- `scripts/build-deb.sh` が umask 022 でビルドするようにしました。パッケージ内のファイルのモードは、実行者の umask に左右されません。
- VPP プラグイン: ポリシーベースルーティングは、テーブルの FIB インデックスで転送先を選び、テーブルが存在しない場合はパケットを破棄するようにしました。
- VPP プラグイン: QoS のトークンバケットごとに、マイクロ秒単位の時計で補充するようにしました。
- VPP プラグイン: prerouting は解析できない IPv6 パケットを破棄し、postrouting は受信インターフェースのインデックスが 1024 以上のパケットを破棄するようにしました。
- VPP プラグイン: 数値でないプレフィックス長を、`/0` として読まずに拒否するようにしました。
- 上記の修正を含むプラグインは、リリース判定試験のラボ試験が VPP に読み込み、コミット `ffcb7d1` の Debian 12 と 13 で、CI がビルドしたパッケージを使って合格しました（[証拠の現状](docs/feature-matrix.ja.md#証拠の現状)）。ポリシーベースルーティングは、判定試験とは別に `6044592` で 1 回、IPv4 の UDP で実行しました。速度制限と新しい 2 つの破棄を通るパケットを送るラボ試験はありません。これらの修正の L4 は `NOT_RUN` です。

### セキュリティ

- Web UI と REST で、ログインの失敗を制限するようにしました。5 回目の失敗で 30 秒のロックアウトが始まり、15 分まで倍になります。その間は `429` と `Retry-After` を返します。
- Web UI のセッションは、要求がないまま 30 分たつと終了し、要求があっても 8 時間で終了するようにしました。セッションはユーザーごとに 16 件、全体で 1024 件までです。要求の本体は 8 MiB までです。
- NETCONF は、認証の試行を 3 回、ハンドシェイクを 20 秒までにし、要求がないまま 30 分たった接続を閉じるようにしました。接続は 64 件（送信元ごとに 8 件）、セッションは 32 件、接続ごとのチャネルは 4 件、メッセージは 16 MiB までです。
- HA とウィットネスのトークンを、定数時間で比較するようにしました。
- メトリクスサーバーに、読み取り、書き込み、アイドルのタイムアウトを設定しました。
- VPP プラグイン: IPsec プロファイルの端点の組の間を流れる IP-in-IP を、どちらの方向でも破棄し、`Default transit drops` に計上するようにしました。v0.50.0 までは、SA のないトンネルに経路で向けられたパケットが、送信元のゾーンから WAN インターフェースのゾーンへの通信を許可するポリシーがあると平文で送信されていました。端点が IPv6 の場合は、ポリシーにかかわらず送信されていました。また、対向のアドレスを名乗って平文の IP-in-IP を送るホストが、SA の確立中であっても、トンネルを通ってきた通信としてトンネルの先のゾーンに到達できました。[IPsec](docs/ipsec.ja.md#プロファイルの反映)を参照してください。
- IKE の事前共有鍵と WireGuard の鍵を、`show configuration | display set`、監査ログ、Web UI、REST、サポートバンドルでマスクするようにしました。`vppctl` プロセスの実行中はその引数に、`unix { log }` を設定している場合は VPP の CLI ログに、引き続き表示されます。
- パケットキャプチャは、モード 0700 の専用の一時ディレクトリに書き込むようにしました。
- 既知で未修正の問題: ノードは、ウィットネスのリースの期限を自身の時計と比較します。そのため、時計のずれがあると、両方のノードがアクティブになる時間が生じることがあります。セッションの同期にはシーケンス番号がありません。HA のトークンには最小の長さがなく、失敗した試行の回数も制限しません。`ARCA_HA_LISTEN` の既定値は `:9443` で、すべてのアドレスで待ち受けます。

## [0.50.0]

### 追加

- `freeze` 実機項目の測定値を作る `scripts/freeze-lab.py` と `scripts/tcp-baseline.go` を追加しました。

### 変更

- 機能を凍結しました。実行時の動作、コマンド、設定スキーマは 0.49.8 と同じです。
- `release` 検証プロファイルは、Debian 12 と Debian 13 のそれぞれで `freeze` 実機項目を必須とします。OS ごとの実機項目は 8 件（`routed`、`bridged`、`ips`、`dhcp`、`ha`、`alarms`、`freeze`、`trex-128000`）になり、プロファイルの必須項目は 30 件から 32 件に増えました。
- `freeze` 項目には、VPP ワーカー数 0・1・2 での TCP スループット、接続レート、接続時間の p99、失敗コマンドのない CLI 負荷、デーモン再起動後と VPP 再起動後の復旧時間、0.48.0 からのアップグレード、0.48.0 のバックアップからの復元、設定を保ったままの 0.48.0 へのダウングレードを実測して記録します。
- `scripts/operational-baseline.sh` はミリ秒単位で測定します。CLI ワーカーが失敗した場合や結果が欠けた場合は失敗とし、アップグレード後とダウングレード後に導入済みの版を確認し、3 つのサービスを個別に確認します。

## [0.49.8]

### 追加

- `show security dataplane consistency` を追加しました。プラグインが有効な設定の世代を保持しているか（`in-sync`、`drift`、`unloaded`）を示し、セッション索引、NAT ポートの所有、IPS キューを監査します。HA 同期の状態（`current`、`never`、`stale`、`full-sync-pending`、`no-peer`、`disabled`）と、セッション数、NAT ポート確保数、IPS のピーク値も表示します。
- `show system alarms` を追加しました。実行時にセッション、NAT ポート、IPS スロット、IPS キューを評価し、容量の 80% で `WARNING`、95% で `CRITICAL` を表示します。該当がなければ `No active resource alarms` と表示します。履歴は残さず、通知も送りません。
- どちらのコマンドも読み取り権限で実行でき、候補設定と共有ロックには触れません。VPP ワーカーを停止させて状態を走査するため、走査中は転送が止まります。短い間隔で繰り返し実行しないでください。詳細は [docs/dataplane-health.ja.md](docs/dataplane-health.ja.md) を参照してください。
- `release` 検証プロファイルに `alarms` 実機項目を追加しました（OS ごとに 7 件、必須項目は 30 件）。

## [0.49.7]

### 追加

- 検証プロファイル `development`（既定）、`ci`、`release` を追加しました。`make release-validation PROFILE=<name>` で選びます。`release_ready: true` を報告できるのは `release` だけです。
- `scripts/validation_profiles.py`、`scripts/release-lab.sh`、`scripts/check-release-assets.py` を追加しました。
- リリースの添付ファイルに `lab-evidence.json` を追加しました。

### 変更

- 公開には `release` プロファイルの合格が必要です。同じコミットの CI 結果、パッケージの SHA-256、Debian 12 と Debian 13 での実機測定（`routed`、`bridged`、`ips`、`dhcp`、`ha`、`trex-128000`）を必須とします。タグのワークフローは、署名と公開の前にこれらを再確認します。
- `trex-128000` は、128,000 pps・5 秒・設定変更 20 回の重ね合わせで損失がなく、受信レートが送信レートの 95% 以上の場合にだけ合格します。256,000 pps の試行は負荷試験の結果として別に報告します。
- QoS の実機項目は、通信の観測とソケットの観測をそれぞれ必須とします。
- 実行時の動作とコマンドは変わりません。詳細は [docs/release-validation.ja.md](docs/release-validation.ja.md) を参照してください。

## [0.49.6]

### 追加

- `show system configuration-drift` を追加しました。確定待ちの commit を含む有効な設定の意図を、`vpp`、`nftables`、`frr-file`、`frr-running` の実際の内容と比べ、対象ごとに `in-sync`、`drift`、`unknown` を表示します。
- `request system reconcile` と `request system reconcile confirm <64-character review digest>` を追加しました。前者は修復内容を事前表示して `Review digest` を出力し、後者は差分のある対象を再適用します。確認には RBAC の有効化と `admin` ロールが必要です。ダイジェストが変わった場合、対象が `unknown` の場合、共有ロックが保持されている場合、候補設定に編集がある場合、確定待ちの commit がある場合、スタンバイ側である場合、フェイルクローズ中の場合は拒否します。対象は順に再適用し、バックエンドをまたぐトランザクションはありません。リビジョンは作らず、操作は監査ログに記録します。
- 最後に読み込んだプラグイン入力の SHA-256 を表示する `vppctl arca-fw show config-digest` を追加しました。
- nftables の比較には `unshare --net` が必要で、`nft -s list table inet arca_fw_local` の出力からカウンタを除いて比べます。FRR の比較には `frr-pythontools` の `/usr/lib/frr/frr-reload.py --test` を使います。修復では、管理対象の FRR ファイル全体を書き直して再読み込みします。詳細は [docs/configuration-drift.ja.md](docs/configuration-drift.ja.md) を参照してください。

## [0.49.5]

### 追加

- `show system capabilities` を追加しました。`| display json` と `| display xml` にも対応します。運用モードでは確定待ちを含む有効な設定を、設定モードでは候補設定を調べます。
- Web UI のダッシュボードに「System capabilities」パネルを追加しました。

### 変更

- `commit check` と `commit` は、必要な機能が `unavailable` と判定された設定を拒否します。たとえば `security nat64: nat64_plugin.so not loaded`、FRR の再読み込みコマンドがない場合、`vtysh -c 'show daemons'` に FRR デーモン（`zebra`、`staticd`、`bgpd`、`ospfd`、`bfdd`）が現れない場合、インライン IPS の判定器がない場合です。VPP のプラグイン一覧を読めない場合は適用しません。設定で使っていない任意機能は commit を妨げません。
- 診断では、インライン IPS の判定器も FRR の再読み込みコマンドも実行しません。詳細は [docs/capabilities.ja.md](docs/capabilities.ja.md) を参照してください。

## [0.49.4]

### 追加

- `GET /api/v1/system` が、共有ロックと確定待ちの状態を返すようになりました。
- `scripts/management-iac.sh` を追加しました。

### 変更

- 共有ロックが保持されている間、候補設定に未 commit の編集がある間、確定待ちの commit がある間は、REST の書き込み（全体・部分）は HTTP 409 を、gNMI `Set` は `Aborted` を返します。内容が変わらない書き込みでも同じです。RBAC で拒否した場合は HTTP 403 または `PermissionDenied` を返します。
- `commit confirmed` の確定待ちの間は、`commit` で確定するか、引数なしの `rollback` で取り消すか、タイマーの満了を待ちます。候補設定の編集、`rollback 0`、リビジョンの読み込み、バックアップの復元、`commit confirmed` の再実行は拒否します。読み取りと `commit check` は引き続き使えます。
- NETCONF の部分編集はアトミックになりました。候補設定の読み取り、マージ、保存を 1 つの操作として実行します。
- すべての管理経路の検証に、インライン IPS の判定器の確認と PKI の確認を含めました。
- `DEBIAN_MAJOR` を指定した `scripts/build-deb.sh` は、`arca-firewall_<version>_amd64.deb` ではなく `arca-firewall_<version>-1.debian<major>_amd64.deb` を生成します。パッケージのバージョンにも `-1.debian<major>` のリビジョンが付きます。
- 詳細は [docs/management-consistency.ja.md](docs/management-consistency.ja.md) を参照してください。

## [0.49.3]

0.49.1（文書のみの変更）と 0.49.2（開発段階）にはタグがありません。両者の変更はこの版に含まれます。

### 追加

- デーモンは GoVPP（`go.fd.io/govpp` v0.13.0）を使い、VPP Binary API でプラグインと通信します。対象は統計、セッション、QoS カウンタ、HA リース、動的な送信元ブロックとフローブロックの置き換え、HA セッション差分の適用で、使えない場合は `vppctl` に切り替えます。プラグイン API はバージョン 2.4.0 で、書き込みメッセージを含みます。フローブロックと送信元ブロックの置き換えはアトミックで、検証に失敗した場合は既存のブロックを保ちます。セッション同期は 1 メッセージあたり最大 128 件を送ります。
- `show class-of-service` と `show security qos` の末尾に、VPP から取得したクラス別カウンタを表示します（`VPP class counters: <class> packets=… bytes=… drops=…`。取得できない場合は `unavailable`、クラスがない場合は `no installed classes`）。設定モードでは `run show security qos` を使います。
- `show security suricata` に `Block sync pending: sources=… flows=…` を表示します。失敗したブロック更新は監視処理が再試行します。
- `vppctl arca-fw show flow-blocks` と、`vppctl arca-fw show datapath` の `flow_block_drops` を追加しました。
- IPS の初回パケットを保持し、元のワーカーで再投入する処理を追加しました（Experimental）。保持時間の上限は `inspection-timeout` に従い、最短 10 ms です。
- `/etc/arca-firewall/vpp.env` の `ARCA_VPP_AF_PACKET` を追加しました。`arca-firewalld.service` と `arca-firewall-vpp-ifaces.service` は `EnvironmentFile=-/etc/arca-firewall/vpp.env` でこのファイルを読み込みます。
- `docs/README.md`（文書の索引）、`docs/feature-matrix.md`（対応状況。実通信の証拠がない機能は `Experimental` と表示）、`docs/cli-comparison.md`、`docs/deployment-examples.md` を追加しました。

### 変更

- 起動時、再調整時、HA の昇格時に新しく作る AF_PACKET ホストインターフェースは、AF_PACKET V2 を使います（`create host-interface v2 name …`）。既存のポートは作り直すまで元の方式のままです。切り替えるには VPP と関連サービスを再起動してください。VPP の既定（VPP 26.10 では V3）に戻すには、`/etc/arca-firewall/vpp.env` に `ARCA_VPP_AF_PACKET=default` を設定します。HA の両ノードで同じ設定にしてください。別 VM の TRex から Debian 12 に対して 128,000 pps と 256,000 pps を設定変更あり・なしで送った 12 回の試行では、V2 は 11,520,000 パケットをすべて届け、V3 は 12 回すべてで損失がありました。
- 設定の再読み込みでは、新しいプラグイン設定を別のバッファに組み立ててから切り替えます。再読み込みとリース更新で全セッションシャードをロックしなくなりました。
- HA の差分同期は、削除を追加・更新より先に適用します。あるセッションが解放した NAT ポートを、同じ差分の別のセッションが再利用できます。
- 0.49.3 から 0.49.6 までの公開では、リリース対象のコミットで開発用の必須試験と CI の全ジョブが合格することを条件としました。
- プラグイン内部: 高速経路のロック競合を減らしました（ロックなしのセッション検索、ワーカー別の統計とイベント、ブロック専用のロック、ルールと NAT の索引）。

### 修正

- プラグインの HA リースが、有効期間を秒単位に切り上げていたために最大 1 秒遅れて失効していました。ミリ秒単位の単調時刻で期限を保持するようにしました。
- `vppctl arca-fw block-flow …` が、アドレス `-flow` を指定した `block` として解釈されることがありました。`block-flow` を先に判定するようにしました。

## [0.49.0]

### 追加

- Debian 12 と Debian 13 の CI ワークフローを追加しました。競合検出付きの Go テスト、生成した API と GoVPP バインディングを使うプラグインのビルド、パッケージのビルドとインストール、稼働中の VPP に対する Binary API の確認を実行します。
- リリースの自動化（`scripts/release-artifacts.sh`）を追加しました。`SHA256SUMS`、`release-manifest.json`、CycloneDX 形式の SBOM、第三者依存物のライセンス確認結果、検証レポートを Sigstore で署名して GitHub Releases に公開します。
- 必須の検証項目 `license-review` と `sbom-generate` を追加しました。

### 変更

- 実行時の動作、コマンド、設定スキーマは変わりません。

## [0.48.26]

### 変更

- 全機能の実装状況と検証状況を見直しました。実行時の動作とコマンドは変わりません。Binary API、IPS の初回パケット配送、診断機能は引き続き Experimental です。

## [0.48.25]

### 追加

- プラグインが、生成した読み取り専用の VPP 26.10 Binary API ハンドラーを登録するようになりました（Experimental）。

### 変更

- インライン IPS は、判定待ちと拒否を区別します。保持するパケットはワーカーごとの上限付きスロットに置き、タイムアウトで回収します（Experimental）。

## [0.48.24]

### 追加

- `show security flow drop-statistics` を追加しました。
- `security flow traceoptions` を追加しました。`file`、`match`、`records`、`duration`、`max-size` で範囲を制限します。出力ファイルのモードは 0600 です。
- ワーカー別のパケットカウンタを追加しました。`vppctl arca-fw show datapath` の `WORKER` 行と、対応する Prometheus メトリクスで確認できます。詳細は [docs/diagnostics.ja.md](docs/diagnostics.ja.md) を参照してください。

## [0.48.23]

### 変更

- プラグイン内部: ルーティングとブリッジの IPv4/IPv6 検査経路が、保持数に上限のある初回パケットゲートを呼び出すようになりました。

## [0.48.22]

### 追加

- QoS クラスカウンタを GoVPP 互換の形式で読み取る `arca_fw_qos_dump` を追加しました。

### 変更

- CMake のビルドで `arca_fw.api` を生成し、そのハンドラーをコンパイルするようになりました。

## [0.48.21]

### 変更

- プラグイン内部: モジュールの担当範囲を示すヘッダー（`vpp-plugin/arca_fw_*.h`、`arca_fw_modules.h`）を追加しました。プラグインは単一の翻訳単位のままで、ABI も変わりません。

## [0.48.20]

### 変更

- キャッシュ済みと判定待ちの IPS 判定をハッシュで索引化し、同じフローへの重複した判定要求を抑止します。
- 判定ワーカーを起動できない場合は、設定した `failure-policy` をそのまま適用します。転送ワーカーが同期ソケット I/O に切り替わることはなくなりました。

## [0.48.19]

### 変更

- `vppctl arca-fw show datapath` と Prometheus メトリクスは、ノード別のパケット観測数と、シャードロックの取得回数・競合回数を分けて報告します（`arca_firewall_vpp_lock_acquisitions_total`）。

## [0.48.18]

### 追加

- 統計、セッション、QoS を読み取るメッセージを定義した `vpp-plugin/arca_fw.api`、ハンドラーの骨組み、デーモン側の GoVPP 互換リーダーを追加しました。

## [0.48.17]

### 追加

- 初回パケット処理の Go モデル（非同期の判定キュー、上限付きの初回パケットバッファ、再読み込み時の古い判定の無効化）を追加しました。転送経路には組み込まれていません。

## [0.48.16]

### 追加

- デーモンに、読み取り専用の VPP Binary API アダプターと監視処理を追加しました。再接続に対応し、Binary API と CLI の結果を比較します。`scripts/vpp-binary-api-validation.sh` も追加しました。

## [0.48.15]

### 追加

- `vppctl arca-fw show datapath` を追加しました。ワーカーとセッションシャード、パケット数、ロック待ち、IPS 判定のカウンタを表示します。
- Prometheus メトリクス `arca_firewall_vpp_*` と、判定の所要時間のメトリクスを追加しました。

### 変更

- `scripts/vpp-performance-baseline.sh` は、通信の生成に失敗した実行や測定値が欠けた実行を不合格とします。

## [0.48.14]

### 変更

- プラグイン内部: QoS の分類はロックを取らず、レート制御はクラス別のロックを使います。クラスのレートを全ワーカーで共有する点は変わりません。

## [0.48.13]

### 変更

- プラグイン内部: ルール候補をゾーンの組ごとに索引化し、セッションの期限切れ処理をシャードごとに少しずつ進めるようにしました。先頭一致と NAT の動作は変わりません。

## [0.48.12]

### 変更

- プラグインは判定スレッドを 4 本起動し、フロー単位で重複要求を抑止し、要求を待たずに投入します。

## [0.48.11]

### 追加

- 上限付きの初回パケットバッファのモデルと、プラグイン側の呼び出し箇所を追加しました。バッファは再読み込み時に空にします。

## [0.48.10]

### 変更

- プラグイン内部: 全体のハッシュロックを 64 本に分割したセッションハッシュロックに置き換えました。NAT ポートの割り当ては、分割したロックと巡回する開始位置を使います。QoS が無効の場合は QoS 処理を省きます。

## [0.48.9]

### 変更

- インライン判定のソケット I/O を転送ワーカーから切り離し、専用スレッドが処理する上限付きの非同期判定キューとキャッシュに移しました。`failure-policy` は、判定の遅延、判定器の停止、キューの飽和に適用します。`vppctl arca-fw show inline` は `INLINE_QUEUE pending` と `queue_drops` を表示します。
- 再読み込み時に、キャッシュ済みの判定とキュー内の判定を破棄します。

## [0.48.8]

### 追加

- `scripts/vpp-performance-baseline.sh` を追加しました。JSON と Markdown のレポートを出力し、VPP が使えない場合は `SKIP` を報告します。実行時の動作は変わりません。

## [0.48.7]

### 追加

- `scripts/release-validation.sh` は、必須と任意の検証項目を集計し、`release_ready` フィールドを含む `validation-report.json`、`validation-report.xml`（JUnit）、`validation-report.md` を出力します。必須項目が `FAIL`、`SKIP`、`NOT RUN`、または欠落の場合は公開不可とし、0 以外の終了コードを返します。
- `make release-validation`、`make release-validation-selftest`、`scripts/release-validation-selftest.sh` を追加しました。

## [0.48.6]

### 変更

- QoS の対応範囲を文書に明記しました。ルーティングする IPv4/IPv6 の DSCP マーキングとトークンバケットによるポリシングは VPP で適用します。キューによるシェーピング、優先度スケジューリング、ブリッジ通信の QoS は VPP に実装していません。
- `scripts/qos-live-validation.sh` で `iperf3` の実行と DSCP 値の取得ができるようになりました。

### 修正

- キューに入ったパケットの QoS 結果メタデータを、パケット単位で保持していませんでした。

## [0.48.5]

### 追加

- Go の DHCPv4 応答 API（`dhcp.UDP4Responder`）と、実際の UDP ソケットを使う試験を追加しました。デーモンはこの API を起動せず、設定も変わりません。クライアントへの DHCP サービスは提供しません（[docs/feature-matrix.ja.md](docs/feature-matrix.ja.md) を参照）。

## [0.48.4]

### 追加

- `rollback <N>` の別名として `rollback load <N>` を追加しました。どちらもリビジョン N を候補設定に読み込むだけで、適用はしません。
- 補完候補に、`commit confirmed` の既定値と `rollback` で指定できるリビジョンを表示します。
- `scripts/cli-consistency-validation.sh` を追加しました。

### 変更

- 分数を省略した `commit confirmed` は 10 分を使います。

## [0.48.3]

### 追加

- 事後ブロックの所要時間（EVE アラートの時刻からブロック適用まで）とインライン判定の所要時間を、`show security suricata` と Prometheus メトリクスに追加しました。
- `scripts/suricata-live-validation.sh` は再生時の所要時間を測定し、判定アダプター（`--adapter` または `ARCA_SURICATA_VERDICT_ADAPTER`）を指定できます。

## [0.48.2]

### 追加

- プラグインが `class-of-service` のポリシーを IPv4 と IPv6 に適用するようになりました。分類、DSCP の書き換え、トークンバケットによるポリシングを実行し、クラス別のパケット数、バイト数、破棄数を `vppctl arca-fw show qos` に表示します。キューはありません。`rate` を超えたパケットは遅延させずに破棄し、優先度とキュー長は受け付けて表示するだけで、動作には反映されません（[docs/feature-matrix.ja.md](docs/feature-matrix.ja.md) を参照）。
- プラグイン設定のディレクティブ `QOS_LINE`、`QOS_DEFAULT`、`QOS_CLASS`、`QOS_CLASSIFIER` を追加しました。
- `scripts/qos-live-validation.sh` を追加しました。

## [0.48.1]

### 追加

- モデルが保持する DHCPv4 リースと DHCPv6-PD の委任プレフィックスをデーモンの状態に保存し、再起動後に復元します。
- `scripts/dhcp-ipv6-live-validation.sh` を追加しました（`ip`、`dnsmasq`、`dhclient` を使います）。

## [0.48.0]

### 追加

- 信頼する CA バンドル、CRL、ローカルの証明書と鍵の組を管理する `security pki`（`set security pki ca …`、`set security pki local …`）を追加しました。
- 有効期限の警告と更新状況を表示する `show security pki` を追加しました。
- `commit check` と `commit` は、存在しない、期限切れ、失効済み、鍵と一致しない、または証明書チェーンが不完全な証明書と CRL を拒否します。
- 管理用の証明書を更新すると、Web UI と REST の TLS は新しい接続から更新後の証明書を使います。VPN の証明書を更新すると、それを使う IPsec プロファイルを再接続します。詳細は [docs/pki.ja.md](docs/pki.ja.md) を参照してください。

### セキュリティ

- mTLS のクライアント認証で、CRL の署名と有効期限を含む CRL 検証を必須にしました。

## [0.40.0] – [0.47.0]

- **[0.47.0]**
  - `class-of-service`（`set class-of-service …`）の設定とモデルを追加しました。分類器、転送クラス、DSCP マーキング、トークンバケットによるポリシング、クラス別のシェーピングを設定できます。この版ではデータプレーンには何も適用しません。マーキングとポリシングの適用は 0.48.2 で追加しました。
  - `show class-of-service`（別名 `show security qos`）を追加しました。
- **[0.46.0]**
  - `system services`（`set system services …`）の設定とモデルを追加しました。対象は DHCPv4 のサーバー・リレー・クライアント、DHCPv6-PD クライアント、IPv6 ルーター広告です。デーモンは DHCP や RA のソケットを開きません（データプレーンでは適用しません。[docs/feature-matrix.ja.md](docs/feature-matrix.ja.md) を参照）。
  - `show system dhcp` と `show system router-advertisement` を追加しました。
- **[0.45.0]**
  - `set security regression-test <name> … expect permit|deny` を追加しました。
  - `commit check detail` は回帰テストを評価し、結果が一致しない場合は、テスト名、期待した結果と実際の結果、一致したルールを表示して失敗します。候補設定も稼働中の設定も変更しません。引数なしの `commit check` と `commit` は回帰テストを実行しません。
- **[0.44.0]**
  - 変更: `commit check`、`commit`、`commit confirmed` は、`verdict-command` が空、存在しない、または実行できない場合に `suricata mode inline` を拒否します。
  - `show security suricata` に `Evaluator: command <path>` を表示します。
  - `scripts/suricata-live-validation.sh` を追加しました。
- **[0.43.0]**
  - `request system configuration rescue save` を追加しました（admin のみ。監査ログに記録）。`--rescue` で指定したパス（既定は `/var/lib/arca-firewall/rescue.json`）に、チェックサム付きのバンドルをモード 0600 で書き込みます。
  - `rollback rescue` を追加しました（operator 以上。共有ロックが必要）。レスキュー設定を候補設定に読み込むだけで、適用はしません。適用するには admin が `commit` を実行します。バンドルがない、壊れている、または不正な場合、候補設定は変わりません。
  - セキュリティ: バックアップは秘密情報を含むため、`backup` を admin 専用（スコープ `restore`）にしました。
  - セキュリティ: `show configuration`、`| display set`、`| display json`、`| display xml`、`show | compare`、gNMI `Get`、NETCONF `get` / `get-config` は秘密のフィールドを伏せて表示します。REST、Web UI、gRPC は以前から伏せています。NETCONF `edit-config` は、入力としての秘密情報を引き続き受け付けます。
- **[0.42.0]**
  - 差分だけを再読み込みする `vppctl arca-fw update <file>` を追加しました。影響のないセッション、NAT の対応付けとポートの確保、変更のないルールのカウンタを保ちます。ルールまたは NAT ルールが変わったセッションだけを削除します。デーモンは初回の適用以降、このコマンドを使います。
  - `vppctl arca-fw show rules`、`show sessions`、`export sessions` は、64 個のシャードロックをすべて保持する代わりに、シャードを 1 つずつ読み取ります。
- **[0.41.0]** – `scripts/release-validation.sh` と、`scripts/operational-baseline.sh` の `candidate` モードを追加しました。スキーマ、コマンド、API、データプレーンは変わりません。
- **[0.40.0]**
  - Web UI に、候補設定の項目別の編集画面を追加しました。ポリシーの順序（上下の移動）、アドレス帳とグローバルの名前付きアドレス、NAT ルール（`snat`、`dnat`、`static`、`twice`、`hairpin`）を編集できます。`expected_hash` を指定すると、古い候補設定に対する編集を拒否します。
  - Web UI は、Commit と Commit Confirmed の前に影響分析を表示します。
  - Web UI に通信の追跡を追加しました（`/trace`、`POST /api/trace`）。
  - Web API の JSON に、フィールド `address_books`、`named_addresses`、`candidate_policies`、`candidate_nat_rules`、`impact` と追跡結果を追加しました。

## [0.30.0] – [0.39.0]

- **[0.39.0]**
  - 組み込みの YANG モジュール `arca-firewall` を追加し、NETCONF の hello で通知します。
  - NETCONF `edit-config` の部分更新を追加しました。対象は `hostname`、`zones`、`interfaces`、`policies` で、`default-operation`（`merge`、`replace`、`none`）と要素の属性 `operation`（`merge`、`replace`、`create`、`delete`、`remove`、`none`）を指定できます。既定は従来どおり全体の置き換えです。
  - gNMI サーバー（`--gnmi-addr`、既定は `127.0.0.1:9339`）を追加しました。`/config`、`/zones`、`/interfaces`、`/policies` に対する `Capabilities`、`Get`、`Set`、ONCE / POLL の `Subscribe` に対応します。
  - REST に、`/api/v1/config/zones/{name}` と `/api/v1/config/policies/{from}/{to}/{name}` への `GET`、`PUT`、`DELETE` を追加しました。`expected_hash` または `If-Match` を指定できます。
  - Terraform のリソース `arca_firewall_zone` と `arca_firewall_policy` を追加しました。
- **[0.38.0]** – 読み取り専用の影響分析 `commit check detail` を追加しました。追加・削除・変更・並べ替えのあったポリシー、試験フローの判定、影響を受ける有効なセッションを一覧にし、`WARNING potential loss of management access` を表示します。commit を妨げることはありません。引数なしの `commit check` は変わりません。
- **[0.37.0]**
  - `set suricata mode inline`（別名 `sync`、`synchronous`、`inline-ips`）を追加しました。あわせて `verdict-socket`（既定は `/run/arca-firewall/suricata-verdict.sock`）、`inspection-timeout`（既定は 1000 ms）、`verdict-command` を設定します。コマンドは標準入力で JSON を受け取り、標準出力に `allow` / `pass` または `drop` / `deny` を返します。判定は 5 タプルを鍵として扱います。
  - ポリシーのアクション `then inspect` と `then permit inspect` を追加しました。
  - `failure-policy pass|drop` は、判定のタイムアウトと、判定器やソケットの障害にも適用します。
  - `show security suricata` にインラインの状態を追加しました。`vppctl arca-fw show inline` と、メトリクス `arca_firewall_suricata_verdict_*`、`arca_firewall_suricata_mode{mode="inline"}` も追加しました。
  - 設定フィールド `inspection_timeout`、`verdict_socket`、`verdict_command` と、ポリシーのフィールド `inspect` を追加しました。プラグインのディレクティブは `INLINE_SOCKET`、`INLINE_TIMEOUT_MS`、`INLINE_FAILURE`、`INSPECT_RULE` です。
  - 変更: `mode inline` は、それまで文書に記載のない `ips` の別名でしたが、同期インライン IPS を選ぶようになりました。EVE アラートによる事後ブロックには `mode ips` を使ってください。
- **[0.36.0]**
  - `security nat64` を追加しました（`prefix`（既定は `64:ff9b::/96`）、`pool`、`inside-interface`、`outside-interface`、静的 BIB エントリ、`dns64`）。`dns64` フラグは表示されるだけです。DNS64 は外部のリゾルバーで用意する必要があります。
  - `security nptv6 binding <name> interface <iface> internal <prefix> external <prefix>` を追加しました。
  - `security cgnat rule <name> inside-prefix <cidr> outside-pool <start>-<end> block-size <n> [from-zone <zone>] [to-zone <zone>]` を追加しました。ポートブロックは 1024–65535 から割り当てます。
  - `show security nat64`、`show security nptv6`、`show security cgnat` と、メトリクス `arca_firewall_nat64_enabled`、`arca_firewall_nptv6_bindings`、`arca_firewall_cgnat_rules` を追加しました。
  - NAT64 と NPTv6 には VPP の `nat64` プラグインと `npt66` プラグインが必要です。`npt66` は VPP の既定では無効です。プラグインのディレクティブは `CGNAT` です。
- **[0.35.0]**
  - `security wireguard interface <name>`（`listen-port`、`private-key`、`source-address`、`address`、`zone`、`mtu`、`disabled`）と `security wireguard peer <iface> <peer>`（`public-key`、`endpoint`、`port`、`allowed-ip`、`preshared-key`、`keepalive`、`revoked`、`disabled`）を追加しました。IPv4 のみです。
  - `security ike remote-access <name>` を追加しました（`gateway`、`ipsec-policy`、`remote-address`、`client-id`、`client-address`、`local-subnet`、`zone`、事前共有鍵、`revoked`、`disabled`）。実際に適用されるプロファイルは `ra_<name>`、トンネルは `ipsec-ra_<name>` です。EAP とアドレスプールには対応していません。
  - `show security wireguard`、`show security ike remote-access` と、メトリクス `arca_firewall_wireguard_interfaces`、`arca_firewall_wireguard_peers`、`arca_firewall_ike_remote_access_clients` を追加しました。鍵は出力で伏せます。
- **[0.34.0]**
  - `routing-options wan-link <name>`（インターフェース、ゲートウェイ、ICMP プローブ、間隔、タイムアウト、しきい値、優先度、テーブル、`disabled`）と `routing-options policy-based-route <name> … then wan-link <name>` を追加しました（Experimental。実通信では未検証です）。
  - `show security wan` と、メトリクス `arca_firewall_wan_link_healthy`、`arca_firewall_wan_probes_total`、`arca_firewall_policy_routes` を追加しました。
  - 確立済みのセッションは、作成時の WAN テーブル（`pbr_table`）を使い続けます。この値は HA 同期でも引き継ぎます。13 トークンまたは 15 トークンの HA セッションスナップショットも引き続き受け付けます。プラグインのディレクティブは `PBR` です。
  - パッケージに `Suggests: iputils-ping` を追加しました。
- **[0.33.0]**
  - 透過型のレイヤー 2 ブリッジを構成する `bridge-domain <name> domain-id <id> interface <iface>...` を追加しました。ブリッジする IPv4 と IPv6 にポリシーを適用します。ARP、その他の非 IP フレーム、ICMPv6 の近隣探索とエラーメッセージは通過させます。
  - メンバーはゾーンに割り当てる必要があり、所属できるブリッジドメインは 1 つまでです。QinQ には対応していません。プラグインのディレクティブは `BRIDGE` です。
- **[0.32.0]**
  - 読み取り専用の SNMPv3（USM）エージェントを追加しました。`system snmp` の `enabled`、`listen`、`engine-id`、`v3 user …`（SHA または SHA-256、AES-128-CFB）で設定します。OID は `1.3.6.1.4.1.32473` の配下です。トラップと SNMPv1/v2c には対応していません。
  - `capture interface|zone …` を追加しました（admin のみ）。フィルター、`max-packets`、`max-bytes`、`snaplen`、`duration` を指定できます。ホストの `tcpdump` を実行し、`/var/lib/arca-firewall/captures/` の配下にファイルを書き込みます。
  - `arcafwctl support-bundle <file>` を追加しました。`include-secrets`（RBAC を有効にした admin のみ）または `include-captures` を指定しない限り、秘密情報とパケットキャプチャは含めません。
  - パッケージに `Suggests: tcpdump` を追加しました。
- **[0.31.0]**
  - `system auth radius|tacacs|oidc|mtls|api-token` を追加しました。REST、Web UI、gRPC は、ローカルの認証情報、RADIUS（PAP）、TACACS+（ASCII ログイン）、API ベアラートークン（ロール、スコープ `read` / `configure` / `commit` / `restore`、有効期限、失効）、OIDC の JWT を受け付けます。HTTPS の REST と Web UI では、CA と CRL による mTLS も使えます。
  - TACACS+ クライアントは、設定した共有シークレットを使いません。通信内容は難読化されません。
  - 外部認証を設定していない場合、ユーザーファイルによる Basic 認証と gRPC の信頼済みユーザーモードは従来どおり動作します。
- **[0.30.0]**
  - `ARCA_HA_WITNESS` にカンマ区切りで複数の Witness を指定できます。過半数（`floor(N/2)+1`）のリースが必要です。URL を 1 つだけ指定する書き方も引き続き有効です。
  - HA のメンテナンスモードを追加しました。ファイル `/var/lib/arca-firewall/ha-maintenance`（`ARCA_HA_MAINTENANCE_FILE`）を置くか、`ARCA_HA_MAINTENANCE=1` を設定すると有効になります。メンテナンス中のアクティブノードは降格してリースを解放し、メンテナンス中のノードは昇格しません。
  - `show system status` に、Witness、クォーラム、保持中のリースの行とメンテナンス状態を表示します。
  - HA 構成を 1 台ずつ更新する手順を文書に記載しました。

## [0.20.0] – [0.29.0]

- **[0.29.0]** – プラグインの状態を、ロックで保護した 64 個のシャードに分割しました。`vppctl arca-fw show rules` の末尾に `SHARDS 64` の行が加わります。
- **[0.28.1]**
  - `security ike proposal|policy|gateway` と `security ipsec proposal|policy|vpn` を追加しました。`security ipsec vpn <name> bind-interface st0.0` と `traffic-selector local <cidr> remote <cidr>` も指定できます。ゲートウェイの端点アドレスを設定していない場合は、トンネルの送信元と宛先で補います。両方を設定した場合は一致している必要があります。使うのは先頭のプロポーザルだけで、ライフタイムと PFS の設定は適用しません。
  - `show security ike [proposals|policies|gateways]` を追加しました。`show security ipsec` はトンネルの割り当てを表示します。事前共有鍵は伏せて表示します。
  - 設定フィールド `ike_proposals`、`ike_policies`、`ike_gateways`、`ipsec_proposals`、`ipsec_policies`、`ipsec_vpns` を追加しました。
  - `security ipsec profile` と `set ipsec profile` は別名として残しています。
- **[0.28.0]**
  - `routing-options`（`autonomous-system`、`router-id`、ECMP 用に複数のネクストホップを指定できる静的ルート、ディスタンス、BFD）、`protocols`（`bgp` のグループ・ネイバー・ネットワーク、`ospf`、`bfd profile`）、`policy-options`（`prefix-list`、`policy-statement`）を追加しました。
  - `routing-instances`（VRF）の設定とモデルを追加しました。VPP のテーブルは作成も割り当てもしません（データプレーンでは適用しません。[docs/feature-matrix.ja.md](docs/feature-matrix.ja.md) を参照）。
  - `show route [terse|<prefix>]` と `show bgp summary` を追加しました。
  - FRR が無効でも静的ルートを登録します。ルート同期では、ネクストホップのアドレス、出力インターフェース、ECMP の経路、テーブル ID を渡します。
  - 設定フィールド `router_id`、`static_routes`、`prefix_lists`、`policy_statements`、`routing_instances` と、BGP の `groups`、OSPF の `priority` を追加しました。
  - `set routing …` の書き方は別名として残しています。
- **[0.27.1]**
  - `security nat source|destination|static rule-set <name>` を追加しました。`from zone`、`to zone` と、順序付きの `rule <name> match … then …`（`source-nat pool|address`、`destination-nat pool|address`、`static-nat prefix`）を指定します。宛先 NAT プールも追加しました。階層を持たない `set nat …` と `security nat <snat|dnat|static>` の書き方は別名として残しています。
  - `security screen ids-option <name>`、`security zones security-zone <zone> screen <profile>`、`show security screen`、スクリーンのメトリクスを追加しました。適用するのは land、SYN フラッド、UDP フラッド、IP スイープの各オプションだけです。その他のオプションは入力できますが、データプレーンでは効果がありません。
  - `security zones security-zone <zone> host-inbound-traffic system-services …` と `protocols …` を追加しました。
  - 変更: `host-inbound-traffic` を設定したゾーンからファイアウォール自身への通信には、`to-zone local` の許可ポリシーと host-inbound の許可の両方が必要です。`host-inbound-traffic` を設定していないゾーンの動作は変わりません。
  - 設定フィールド `nat_rule_sets`、`screen_profiles`、`zone_screens`、`zone_host_inbound`、`rule_set`、`translate_destination_pool` を追加しました。
- **[0.27.0]**
  - `interfaces <name> unit <n> family inet|inet6 address <cidr>`、`unit <n> vlan-id <id>`、`mtu <n>`、`set interfaces <member> ether-options 802.3ad ae0`、`set interfaces ae0 aggregated-ether-options lacp active|passive|on`、`set interfaces st0 tunnel source <ip> destination <ip>`（IPIP）を追加しました。VPP のボンドは、設定したモードにかかわらず LACP モードで作成します。
  - `show interfaces [terse|<name>]` を追加しました。
  - デーモンが VPP のホストインターフェース、ボンド、VLAN サブインターフェース、トンネル、MTU、アドレスを作成し、VPP の再起動後に復元します。設定フィールドは `interface_configs` です。
  - `bond … lacp … members …` と `vlan … unit …` の書き方は別名として残しています。`/etc/arca-firewall/vpp-ifaces.conf` は、MAC アドレス、RX キュー、HA の状態のために引き続き読み込みます。両方に食い違うアドレスを設定しないでください。
- **[0.26.1]** – 1 つの階層スキーマが、すべての階層（`system`、`management`、`telemetry`、`routing`、`interfaces`、`vrf`、`applications`、`suricata`、`security`）で、`edit` / `up` / `top`、相対指定の `set` と `delete`、階層を絞った `show`、補完、`?`、省略形、表示を制御します。変更: `int` のようにあいまいな省略形は拒否します。短縮構文は残しています。
- **[0.26.0]** – `scripts/operational-baseline.sh`（`check`、`load`、`recovery`、`upgrade`、`downgrade`）を追加しました。スキーマと API に互換性のない変更はありません。
- **[0.25.0]**
  - `set routing frr|bgp|ospf|bfd …` を追加しました。FRR の設定はモード 0600 でアトミックに書き込み、内容が変わった場合にだけ `frr-reload.py` 互換のコマンドで再読み込みします。学習したルートは `vtysh` から JSON で読み取り、VPP の FIB に登録します。
  - `show security routing` とルーティングのメトリクスを追加しました。
  - パッケージに `Suggests: frr` を追加しました。
- **[0.24.0]**
  - HTTPS の REST API を追加しました（`--rest-addr`、`--rest-tls-cert`、`--rest-tls-key`、`--rest-users`。既定では無効）。`PUT /api/v1/config`、`/api/v1/validate` と、状態、設定、セッション、ポリシー、NAT、ゾーン、ネットワーク、システム、監査ログを読み取るエンドポイントがあります。書き込みは冪等で（`changed: false`）、RBAC の有効化が必要です（適用は admin、検証は operator）。admin は `include_secrets=true` を指定できます。
  - Terraform プロバイダー（`integrations/terraform-provider-arca-firewall`）を追加しました。`arca_firewall_config` のリソースとデータソースがあります。リソースを破棄しても設定は削除しません。
  - Ansible モジュール `arca_firewall_config` と `arca_firewall_info` を追加しました（`integrations/ansible`）。
- **[0.23.0]** – HTTPS の Web UI を追加しました（`--web-addr`、`--web-tls-cert`、`--web-tls-key`、`--web-users`。既定では無効）。ダッシュボード、セッション一覧、ゾーンの対応表と、共有ロックを使う候補設定の操作（Compare、Commit Check、Commit Confirmed、Commit）があり、RBAC と CSRF 対策を適用します。RBAC が無効の間は変更を拒否します。
- **[0.22.0]**
  - Suricata の `mode ids|ips` を追加しました。`ips` モードでは、アラートを発生させた 5 タプルのフローを `block-timeout` の間ブロックします。`failure-policy pass|drop` も追加しました。
  - `set security threat-feed <name> url <url> [interval <seconds>]`（最大 4096 件。最後に正常に取得した内容をディスクに保存）と `show security threat-feed` を追加しました。
  - 設定フィールド `mode`、`failure_policy`、`threat_feeds` を追加しました。
- **[0.21.0]**
  - IPsec で IPv6 の端点とセレクターを使えるようにしました。1 つのプロファイルに複数の `local-subnet` / `remote-subnet` の組を指定できます。
  - 変更: NAT トラバーサルを既定で有効にしました。無効にするには `nat-traversal false` を指定します。`udp-encap` も追加しました。
  - 証明書認証を追加しました。`set ipsec local-key <file>`、`delete ipsec local-key`、`auth-method rsa-sig certificate <peer-cert>` で設定します。
  - 設定フィールド `traffic_selectors`、`auth_method`、`certificate_file`、`disable_nat_traversal`、`udp_encapsulation`、`ipsec_local_key` を追加しました。
- **[0.20.0]**
  - 送信元 NAT プールを追加しました。`set security nat pool <name> address <ip>`、`port-range`、`translate source-pool <name>` で設定します。
  - `set security nat twice …` と `set security nat hairpin …` を追加しました。
  - 設定フィールド `nat_pools` と `translate_source_pool` を追加しました。プラグインのディレクティブは `SNAT_POOL` と `TWICE` です。

## [0.13.0] – [0.19.0]

- **[0.19.0]**
  - commit の履歴を追加しました。`commit comment <text>`、`show system commit`、`rollback 0`、`rollback <N>`、`show | compare rollback <N>`、`save <file>` を使えます。
  - 監査ログを表示する `show system audit [limit <N>]` を追加しました。
  - ロールによるアクセス制御 `set system rbac …` を追加しました。ロールは `read-only`、`operator`、`admin` で、`arcafwctl --user` でユーザーを指定します。
  - gRPC API を追加しました（`--grpc-addr`、既定は `127.0.0.1:9444`。`arca.firewall.v1.Firewall/Execute`）。
  - 以前の版の状態ファイルも読み込めます。読み込んだ設定が最初のリビジョンになります。
- **[0.18.0]**
  - HA セッションの差分同期を追加しました（`vppctl arca-fw sync sessions <file>`。メッセージのフィールドは `full` と `sessions_delta` で、`config` は省略可能。定期的な全体同期の間隔は `ARCA_HA_FULL_SYNC_SECONDS` で指定）。以前の版で動作するアクティブノードが送る全体スナップショットも引き続き受け付けます。
  - 仮想 MAC アドレスを追加しました。`vpp-ifaces.conf` の `virtual-mac <mac>` または `ARCA_HA_VIRTUAL_MAC` で指定します。
  - 経路監視を追加しました。`ARCA_HA_PATH_TARGETS`、`ARCA_HA_PATH_INTERVAL_MS`、`ARCA_HA_PATH_FAILURES` で設定します。`show system status` に経路監視の状態と直近の中断を表示します。
- **[0.17.0]**
  - `telemetry` を追加しました。`set telemetry ipfix collector <ip> port … protocol … source-id … interval …`、`set telemetry syslog host <ip> port … protocol … facility …` で設定し、`show system telemetry` で確認します。
  - セッション別のパケット数とバイト数のカウンタを追加しました。変更: プラグインの `SESSION` 出力が 12 フィールドから 14 フィールドに増えました。デーモンはどちらも解析できます。
  - `show security flow session` に `summary`、`top-talkers` と、プレフィックス・ポート・プロトコルのフィルターを追加しました。`show security policies detail` とその `from-zone` / `to-zone` フィルター、`show security packet-trace`、`show security flow trace` も追加しました。
  - パイプ `| display json`、`| display xml`、`| no-more` を追加しました。
- **[0.16.0]**
  - `security zones security-zone <zone> protection` を追加しました。`max-sessions`、`session-rate` / `session-burst`、`packet-rate` / `packet-burst`、`anti-spoof`、`allowed-source` を指定できます。
  - `show security zones protection` と、メトリクス `arca_firewall_zone_drops_total{zone,reason}` を追加しました。
  - 設定フィールド `zone_protections` を追加しました。プラグインのディレクティブは `ZONE_PROTECT` で、`vppctl arca-fw show rules` に `ZONE` 行が加わります。
- **[0.15.0]**
  - `set interfaces <parent> vlan <id> [unit <name>] [zone <zone>]` と `set interfaces <bond> lacp mode <active|passive|on> members <iface>...` を追加しました。
  - VRF の設定とモデルを追加しました。`set vrf <name> table <id>` と `set interfaces <iface> vrf <name>` で設定します。テーブル ID はセッションの鍵に含まれますが、VPP のテーブルは作成も割り当てもしません（データプレーンでは適用しません。[docs/feature-matrix.ja.md](docs/feature-matrix.ja.md) を参照）。
  - 設定フィールド `vlans`、`bonds`、`vrfs`、`interface_vrfs` を追加しました。プラグインの `IFACE` 行は `IFACE <iface> <zone> <table>` の形式です。
  - `vpp-ifaces.conf` は、インターフェース行の `vlan <id>` と `bond <bond-if>`、および `bond <name> mode <active|passive|on>` の行を受け付けます。
- **[0.14.0]**
  - `security address-book global` を追加しました。`address <name> <cidr>`、`dns-name`、`address-set` を定義できます。ポリシーからは、`source-address [ office-a office-b ]` や `any` のように名前やリストで参照します。
  - `arca-https` などの組み込みアプリケーションを追加しました。
  - `set security schedules <name> daily start-time … end-time … [days …]` と、ポリシーの `scheduler-name`、`description`、`then log session-init`、`then log session-close` を追加しました。
  - `show security policies diagnostics`（別名 `show security policy-diagnostics`）を追加しました。
  - DNS 名とスケジュールは 5 秒ごとに再評価します。
  - 設定フィールド `description`、`scheduler_name`、`log_session_init`、`log_session_close` を追加しました。
- **[0.13.1]**
  - 変更: `[edit …]` をプロンプトの 1 行上に表示します。`up` は、名前を含む論理的な 1 階層分だけ上に移動します。
  - 変更: 設定モードの `show` と `show | display set` は、現在の階層だけを表示します。
  - 変更: `load set` は、読み込んだ行を既存の候補設定に一括で追加適用します。0.13.0 では候補設定を置き換えていました。候補設定を置き換えるには `load override` を使います。入力に誤りがある場合、候補設定は変わりません。
  - `EOF` または `.` まで入力を読み取る `load set terminal` と `load … terminal` を追加しました。
  - 変更: ゾーン内の正式なキーワードは `interfaces` です。`interface` は別名として残しています。省略形は、一意に決まるものだけを受け付けます。
  - `commit and-quit` と、パイプ `| match`、`| except`、`| count` を追加しました。
- **[0.13.0]**
  - Junos SRX 形式の階層を追加しました。`security zones security-zone <name>`、`match` と `then` を個別に編集できる `security policies from-zone <src> to-zone <dst> policy <name>`、`security address-book`、`applications application|application-set`、`security nat <snat|dnat|static>`、`security ipsec profile`、`security flow session-limit|timeout` があります。
  - `edit`、`up`、`top`、相対指定の `set`、`delete`、`activate`、`deactivate`、`insert`、`rename`、Tab 補完、`?`、履歴と行編集を追加しました。
  - `show configuration | display set` と `load set|merge|override` を追加しました。
  - ポリシーのフィールド `inactive` を追加しました。
  - 短縮構文（`set zone`、`set interface … zone …`、`set address-book`、`set application`、`set application-set`、`set policy … match … then …`、`set nat`、`set ipsec`、`set suricata`、`set management`、`set flow` と、対応する `delete`）は互換エイリアスとして残しています。

## [0.1.0] – [0.12.0]

- **[0.12.0]** – プラグインを VPP のワーカースレッドで安全に動作するようにしました。`vpp-ifaces.conf` で `rx-queues <n>` を指定できます。
- **[0.11.0]**
  - `set management allowed-source <cidr>` を追加しました。nftables と NETCONF over SSH に適用します。
  - 通過する ESP に一致する `protocol esp` を追加しました。トンネルが停止している間、保護対象のプレフィックス宛ての通信は平文で送出せずに破棄します。
  - `arcafwctl configure` と NETCONF の `<lock>` / `<unlock>` は、1 つの候補設定ロックを共有します。ロックはセッションの切断時に解放します。
- **[0.10.0]**
  - Suricata の EVE JSON 連携を追加しました。`set suricata enabled`、`eve-log`（既定は `/var/log/suricata/eve.json`）、`block-alerts`、`block-timeout`（既定は 300 秒）で設定します。アラートの送信元は、プラグインの動的ブロックリストに登録します。
  - `show security suricata` を追加しました。
  - パッケージに `Suggests: suricata` を追加しました。
  - `suricata` セクションがなかった時期に作成したバックアップも、引き続き `arcafwctl restore` で復元できます。
- **[0.9.0]** – NETCONF over SSH（サブシステム `netconf`、既定の待ち受けは `127.0.0.1:830`）を追加しました。モデルは `urn:arca-firewall:config:1.0` で、候補設定と稼働中の設定の取得・編集、validate、commit、confirmed commit、discard、cancel、close-session に対応します。認証には `/etc/arca-firewall/netconf_authorized_keys` と、`/etc/arca-firewall/netconf.env` の `ARCA_NETCONF_PASSWORD` を使います。
- **[0.8.0]**
  - 事前共有鍵を使う IPv4 の拠点間 IKEv2 IPsec を追加しました。`set ipsec profile …` と `delete ipsec profile <name>` で設定します。トンネルインターフェースは `ipsec-<name>` です。
  - `show security ipsec` と `show security ipsec sa` を追加しました。
  - パッケージに `Depends: vpp-crypto-engines` を追加しました。
  - `vpp-ifaces.conf` で `mac <mac>` を指定できます。
- **[0.7.0]**
  - Witness サービス `arcafw-witness`（`arcafw-witness.service`、ポート 9500）を使うアクティブ/スタンバイ HA を追加しました。設定とセッションは TCP ポート 9443 で同期します。ノード間の `tcp/9443` を管理ポリシーで許可する必要があります。
  - `/etc/arca-firewall/ha.env` を追加しました。`ARCA_HA_ENABLED`、`ARCA_HA_NODE_ID`、`ARCA_HA_LISTEN`、`ARCA_HA_PEER`、`ARCA_HA_WITNESS`、`ARCA_HA_TOKEN`、`ARCA_WITNESS_TOKEN`、`ARCA_HA_PREFERRED`、`ARCA_HA_LEASE_TTL_SECONDS`、`ARCA_HA_PLUGIN_LEASE_SECONDS`、`ARCA_HA_HEARTBEAT_MS`、`ARCA_HA_STANDBY_TIMEOUT_MS`、`ARCA_HA_IFACES_CONF` を設定します。
  - `show system status` に HA のロールとリースを表示します。
- **[0.6.0]**
  - Debian パッケージ（`Depends: vpp (>= 26.10), vpp (<< 26.11), vpp-plugin-core, nftables, conntrack, iproute2`）と `arca-firewall-vpp-ifaces.service` を追加しました。`/etc/arca-firewall/config.json` と `/etc/arca-firewall/vpp-ifaces.conf` は conffile です。
  - 設定に `schema_version` を追加しました。省略した場合は 1 とみなし、未知のバージョンは拒否します。
  - 実行時の状態は `/var/lib/arca-firewall/state.json` に保存します。
  - デーモンは起動時に、VPP の準備が整うまで再試行します。
- **[0.5.0]**
  - セッションの開始と終了のイベントを追加しました（`show system events`、journald）。
  - Prometheus メトリクスを `http://127.0.0.1:9101/metrics` で公開します（`--metrics-addr`）。
  - `arcafwctl backup <file>` と `arcafwctl restore <file>` を追加しました（形式 `arca-firewall-backup`、バージョン 1、SHA-256 チェックサム）。
- **[0.4.0]** – IPv6 とデュアルスタックのフィルタリングを追加しました。ICMPv6、近隣探索、経路 MTU 探索に対応します。
- **[0.3.0]**
  - IPv4 の送信元 NAT、宛先 NAT、静的 NAT を追加しました。`set nat snat … translate source <ip> [port-range <a>-<b>]`、`set nat dnat … translate destination <ip> [translate-port <port>]`、`set nat static …` で設定します。
  - `show security nat` を追加しました。セッションには、変換前と変換後の端点を表示します。
- **[0.2.0]**
  - アドレス帳、アプリケーション、アプリケーションセットを追加しました。ポリシーからは `source-address-book` と `destination-address-book` で参照します。`commit check` と `commit` は、未定義のオブジェクトへの参照を拒否します。
  - `show security policy-match`、`show security address-book`、`show security applications` と、`show security flow session` の `REASON` 列を追加しました。
- **[0.1.0]**
  - VPP でのゾーンベースのステートフル IPv4 フィルタリング（TCP、UDP、ICMP Echo）と、nftables と conntrack によるファイアウォール自身への通信向けの `to-zone local` ポリシーを追加しました。
  - デーモン `arca-firewalld` と CLI `arcafwctl` を追加しました。`configure`、`show | compare`、`commit check`、`commit`、`commit confirmed <minutes>`、`rollback` を使えます。確定しなかった commit は自動でロールバックします。CLI の切断やデーモンの再起動があっても同じです。適用に失敗した場合は直前の設定に戻し、それにも失敗した場合は転送を停止します（フェイルクローズ）。
  - `show security policies`、`show security flow session`、`show system status` を追加しました。
  - `set flow timeout …` とセッション数の上限を追加しました。

[1.3.0]: https://github.com/akam1o/arca-firewall/releases/tag/v1.3.0
[1.2.0]: https://github.com/akam1o/arca-firewall/releases/tag/v1.2.0
[1.1.0]: https://github.com/akam1o/arca-firewall/releases/tag/v1.1.0
[1.0.0]: https://github.com/akam1o/arca-firewall/releases/tag/v1.0.0
[0.50.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.50.0
[0.49.8]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.8
[0.49.7]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.7
[0.49.6]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.6
[0.49.5]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.5
[0.49.4]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.4
[0.49.3]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.3
[0.49.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.49.0
[0.48.26]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.26
[0.48.25]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.25
[0.48.24]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.24
[0.48.23]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.23
[0.48.22]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.22
[0.48.21]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.21
[0.48.20]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.20
[0.48.19]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.19
[0.48.18]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.18
[0.48.17]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.17
[0.48.16]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.16
[0.48.15]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.15
[0.48.14]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.14
[0.48.13]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.13
[0.48.12]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.12
[0.48.11]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.11
[0.48.10]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.10
[0.48.9]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.9
[0.48.8]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.8
[0.48.7]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.7
[0.48.6]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.6
[0.48.5]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.5
[0.48.4]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.4
[0.48.3]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.3
[0.48.2]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.2
[0.48.1]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.1
[0.48.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.48.0
[0.47.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.47.0
[0.46.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.46.0
[0.45.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.45.0
[0.44.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.44.0
[0.43.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.43.0
[0.42.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.42.0
[0.41.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.41.0
[0.40.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.40.0
[0.39.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.39.0
[0.38.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.38.0
[0.37.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.37.0
[0.36.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.36.0
[0.35.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.35.0
[0.34.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.34.0
[0.33.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.33.0
[0.32.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.32.0
[0.31.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.31.0
[0.30.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.30.0
[0.29.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.29.0
[0.28.1]: https://github.com/akam1o/arca-firewall/releases/tag/v0.28.1
[0.28.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.28.0
[0.27.1]: https://github.com/akam1o/arca-firewall/releases/tag/v0.27.1
[0.27.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.27.0
[0.26.1]: https://github.com/akam1o/arca-firewall/releases/tag/v0.26.1
[0.26.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.26.0
[0.25.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.25.0
[0.24.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.24.0
[0.23.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.23.0
[0.22.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.22.0
[0.21.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.21.0
[0.20.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.20.0
[0.19.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.19.0
[0.18.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.18.0
[0.17.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.17.0
[0.16.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.16.0
[0.15.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.15.0
[0.14.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.14.0
[0.13.1]: https://github.com/akam1o/arca-firewall/releases/tag/v0.13.1
[0.13.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.13.0
[0.12.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.12.0
[0.11.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.11.0
[0.10.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.10.0
[0.9.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.9.0
[0.8.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.8.0
[0.7.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.7.0
[0.6.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.6.0
[0.5.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.5.0
[0.4.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.4.0
[0.3.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.3.0
[0.2.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.2.0
[0.1.0]: https://github.com/akam1o/arca-firewall/releases/tag/v0.1.0
