# QoS とトラフィック制御（v0.47、v0.48.2・v0.48.6 更新）

[English](qos.md) | 日本語

arca-firewall は class-of-service による分類、DSCP マーキング、ポリシング、
シェーピィングを設定します。Go の QoS エンジンは設定をパケット列に対して評価し、
分類・DSCP 書き換え・トークンバケットによるポリシング・クラス別シェーピング・
優先度スケジューリングを行い、混雑時のクラス別スループット、遅延、破棄、送出 DSCP
値をレポートします。

## 設定

```
set class-of-service line-rate 1000
set class-of-service default-forwarding-class best-effort
set class-of-service forwarding-class best-effort queue 0 priority 0 dscp 10 rate 200 burst 8000 queue-limit 6000
set class-of-service forwarding-class voice queue 1 priority 7 dscp 46
set class-of-service classifier bulk-tcp protocol tcp destination-port 443 forwarding-class best-effort
set class-of-service classifier voice-udp protocol udp destination-port 5060 forwarding-class voice
```

- `line-rate <kbps>` は共有の送出シリアライズ速度です（既定 `1000000` kbps）。
- `default-forwarding-class <name>` は未一致パケットのクラスです（既定は暗黙の
  `best-effort`。queue 0、priority 0、マーキング・制限なし）。
- `forwarding-class <name>`:
  - `queue <0-7>` と `priority <0-7>` はキューとスケジューリング優先度を設定します
    （複数クラスが同時に送信可能な場合は優先度が高い方を先に送信）。
  - `dscp <0-63>` はクラスの送出 DSCP マーキングです。省略時は受信 DSCP を保持します。
  - `rate <kbps> [burst <bytes>]` はクラス別シェーピング、`queue-limit <bytes>` は
    キュー可能バイト数（既定 `65536`）です。
  - `police-rate <kbps> [police-burst <bytes>]` は受信トークンバケットポリシングで、
    トークン不足のパケットは理由 `police` で破棄されます。
- `classifier <name>` は名前順に評価され、任意の `protocol
  <any|tcp|udp|icmp|icmpv6>`、`destination-port <port>`、`source-address <cidr>`、
  `destination-address <cidr>`、`dscp <0-63>` に一致したパケットを
  `forwarding-class <name>` に割り当てます。

`delete class-of-service ...` でクラシファイア、転送クラスを削除し、
line-rate／default クラスを初期化できます。`commit check`／`commit` は名前、範囲、
CIDR、プロトコル／ポートの組み合わせ、転送クラス参照を検証します。
設定は set／human 表示、JSON、NETCONF XML で往復します。

## 動作

- **分類とマーキング**: 最初に一致したクラシファイアを採用し、クラスの DSCP マーキングを
  送出パケットに適用します（未設定なら受信 DSCP を保持）。
- **ポリシング**: クラス別トークンバケット（容量 `police-burst` バイト、`police-rate`
  kbps で補充）。トークン不足のパケットは破棄されます。
- **シェーピング**: クラス別キューを `rate` kbps（line-rate 上限）で送信し、
  `queue-limit` を超えるパケットは理由 `queue` でテール破棄されます。
- **スケジューリング**: 複数クラスが送信可能な場合、優先度の高いクラスを先に送信し、
  低優先度トラフィックは待機して遅延が増加します。
- **レポート**: `qos.Engine.Process` はパケット別結果（クラス、入力／出力 DSCP、破棄理由、
  送出時刻、遅延）とクラス別レポート（入力／出力数、ポリシング／キューの破棄、バイト数、
  平均／最大遅延、スループット、DSCP カウント）を返します。

## 状態表示

```
arca-fw> show class-of-service
arca-fw> show security qos
```

どちらも設定済み line-rate、既定クラス、転送クラス（キュー、優先度、
マーキング、シェーパ、ポリサー、キュー上限）、クラシファイアを表示します。
`Engine.RunQoSSimulation` は稼働設定に対してパケットを実行し、稼働状態を変更しません。

v0.49.2（Experimental）では両コマンドの末尾に VPP のクラス別実測値を表示します。設定モードでは `run show security qos` を使います。

```text
  VPP class counters:
    gold packets=16 bytes=736 drops=0
```

`packets` と `bytes` は VPP の QoS 処理を通過した量、`drops` はクラスの速度制限・ポリシングによる破棄数です。後段のポリシーで拒否されたパケットも通過量に含まれます。SRX のインターフェース別送信キュー統計とは集計範囲が異なります。暗黙の既定クラスも対象です。設定表示とカウンタは別々の時点で取得します。

Binary API が使えない場合は `vppctl arca-fw show qos` を使用します。両方で取得できなければ `unavailable`、VPP が空の一覧を返せば `no installed classes` と表示します。[Debian 12/13 の実通信試験](vpp-binary-api.ja.md)で表示を照合しました。

## VPP と Go の QoS 対応範囲（v0.48.2・v0.48.6）

| 機能 | VPP `arca_fw` プラグイン | Go QoS エンジン |
| --- | --- | --- |
| IPv4/IPv6 ルーティング通信の分類 | 対応（prerouting フック） | 対応 |
| 一致クラスの DSCP マーキング | 対応（IPv4 TOS／IPv6 traffic class、IPv4 チェックサム更新） | 対応 |
| 未一致通信の DSCP 保持 | 対応（既定クラスはマーキングなし） | 対応 |
| ポリシング（`police-rate`／`police-burst`） | 対応（トークンバケット破棄） | 対応 |
| レート制限（`rate`／`burst`） | 対応（トークンバケット破棄。キュー型シェーピィングではない） | 対応（キュー＋シェーパ） |
| キュー型シェーピィング／優先度スケジューリング | **非対応**（レート超過を破棄、VPP キュー処理なし） | 対応（キュー上限テール破棄、優先度、遅延） |
| ブリッジ／L2 QoS | **非対応**（QoS フックはルーティング IPv4/IPv6 prerouting のみ） | N/A |
| クラス別パケット／バイト／破棄 | `vppctl arca-fw show qos` | `qos.Report.Classes` |

- `scripts/qos-live-validation.sh` は任意で `iperf3` スループット、`tcpdump` による
  受信側 DSCP 値、DSCP マーキング ping プローブを実行します（VPP／ラボツールがない
  場合は `SKIP`）。
- テストは未マーキング IPv4／IPv6 通信で、一致クラスが設定 DSCP を受け取り（IPv4／
  IPv6 CIDR クラシファイアを含む）、未一致通信が元の DSCP（0 または既存マーク）を保持
  することを確認します。混雑テストは Go キューモデルのクラス別スループット、破棄、
  遅延を測定します。

## QoS の並列化（v0.48.14）

- VPP `qos_apply` は分類とレート制御を分離し、分類は不変設定をグローバル QoS ロック
  なしで参照します（リロードは全シャードロックを保持）。DSCP 書き換えはローカルで
  行い、各転送クラスはトークンバケットとカウンタを `qos_class_locks[idx]` で保護します。
  クラス別トークンバケット共有によりワーカー間の合計クラスレートを維持し、無関係な
  クラスはグローバルロックで競合しません。
- `vppctl arca-fw show qos` はクラス別ロック下でカウンタをスナップショットします。
- テストは Go エンジンの並行分類／処理と他クラスのシェーピングが無関係クラスの
  スループット／破棄に影響しないことを確認し、プラグインソースフックテストが
  クラス別ロックと `qos_apply` のグローバルロック不使用を確認します。

## テスト範囲と制限

- `internal/qos` のテストは混雑時に、バルクのシェーピングが設定速度付近になること、
  キューのテール破棄、優先度スケジューリングによる音声遅延の低さ、トークンバケット
  ポリシングと時間経過後の補充、クラシファイア一致、送出 DSCP のマーキング／保持を
  確認します。
- `internal/config`、`internal/daemon`、`internal/netconf` のテストは構文解析、検証、
  表示／往復、NETCONF XML、状態コマンド、デーモンでのシミュレーション結果を確認します。
- QoS の分類、DSCP マーキング、クラス別トークンバケットポリシング／レート制限、統計は
  Go コントロールプレーンの QoS エンジンと VPP `arca_fw` プラグインの両方で実装して
  います。`RenderVPPConfig` は `QOS_LINE`、`QOS_DEFAULT`、`QOS_CLASS`、
  `QOS_CLASSIFIER` を出力し、プラグインは IPv4/IPv6 パケットを分類して IPv4 TOS／
  IPv6 traffic-class の DSCP ビットを書き換え（IPv4 チェックサム更新）、トークンバケット
  のレート／ポリシング制限を適用し、`vppctl arca-fw show qos` でクラス別パケット／
  バイト／破棄を表示します。
- `scripts/qos-live-validation.sh` は実機 VPP の QoS 状態を確認し、任意で `iperf3`
  スループット測定、`tcpdump` による受信側 DSCP 値の取得、DSCP マーキング ping プローブ
  を実行します。VPP／ラボの前提条件がない場合は `SKIP` を表示します。
- VPP プラグインの強制はハードウェアキュー処理ではなくレート制限／トークンバケット
  破棄を使用します。Go エンジンのテストは混雑時のキュー処理、優先度スケジューリング、
  遅延、キュー上限のテール破棄もモデル化します。ホスト非依存検証は C プラグインの
  ソースフック検査と Go シミュレーションテストで行い、実通信測定には VPP ラボが
  必要です。
