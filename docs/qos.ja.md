# QoS とトラフィック制御（v0.47）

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

## テスト範囲と制限

- `internal/qos` のテストは混雑時に、バルクのシェーピングが設定速度付近になること、
  キューのテール破棄、優先度スケジューリングによる音声遅延の低さ、トークンバケット
  ポリシングと時間経過後の補充、クラシファイア一致、送出 DSCP のマーキング／保持を
  確認します。
- `internal/config`、`internal/daemon`、`internal/netconf` のテストは構文解析、検証、
  表示／往復、NETCONF XML、状態コマンド、デーモンでのシミュレーション結果を確認します。
- QoS の分類／ポリシング／シェーピィング／スケジューリングは Go コントロールプレーン
  の QoS エンジンで実装しています。VPP データプレーンの QoS オフロード（プラグインでの
  キュー処理・ポリシング）は本リリースでは実装していません。ホスト非依存検証では、
  実機 VPP キュー上のワイヤ値ではなく、エンジンのクラス別スループット、遅延、破棄、
  送出 DSCP 値を確認します。
