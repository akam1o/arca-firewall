- QoS の分類、DSCP マーキング、クラス別トークンバケットポリシング／レート制限、
  統計は Go コントロールプレーンの QoS エンジンと VPP `arca_fw` プラグインの両方で
  実装しています。`RenderVPPConfig` は `QOS_LINE`、`QOS_DEFAULT`、`QOS_CLASS`、
  `QOS_CLASSIFIER` を出力し、プラグインは IPv4/IPv6 パケットを分類して IPv4 TOS／
  IPv6 traffic-class の DSCP ビットを書き換え（IPv4 チェックサム更新）、トークン
  バケットのレート／ポリシング制限を適用し、`vppctl arca-fw show qos` でクラス別
  パケット／バイト／破棄を表示します。
- `scripts/qos-live-validation.sh` は実機 VPP の QoS 状態を確認し、任意で `tcpdump`
  による受信側 DSCP 値の取得と DSCP マーキング ping プローブを実行します。VPP／
  ラボの前提条件がない場合は `SKIP` を表示します。
- VPP プラグインの強制はハードウェアキュー処理ではなくレート制限／トークンバケット
  破棄を使用します。Go エンジンのテストは混雑時のキュー処理、優先度スケジューリング、
  遅延、キュー上限のテール破棄もモデル化します。ホスト非依存検証は C プラグインの
  ソースフック検査と Go シミュレーションテストで行い、実通信測定には VPP ラボが
  必要です。
