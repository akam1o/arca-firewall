# 読み取り専用 VPP Binary API（v0.48.16）

[English](vpp-binary-api.md) | 日本語

v0.48.16 では読み取り専用の VPP Binary API 抽象を追加し、GoVPP ベースの
リーダーで統計とセッションを取得して、arca-firewall が使用する VPP CLI スナップ
ショットと比較できるようにします。

## アダプターとモニター

- `dataplane.VPPBinaryReader` は読み取り専用の `Stats(ctx)`、`Sessions(ctx)`、
  `Close()` を定義します。GoVPP ベースの実装をデータプレーンや設定エンジンを変更せず
  注入できます。
- `dataplane.VPPBinaryMonitor` は `VPPBinaryFactory` が生成するリーダーを保持し、
  一括読み取りを直列化し、読み取りエラーを記録し、失敗時に一度再接続（旧リーダーを
  閉じて新リーダーを生成）して VPP 再起動／ソケット置換をモデル化します。
- `CompareVPPBinaryWithCLI` はバイナリ統計（`Workers`、`Shards`、`Packets`、`Drops`、
  `Sessions`）と正規化セッション一覧を CLI 結果と比較します。セッション比較は件数だけで
  なく内容を確認します。
- `CLIStatsFromVPPOutput` は `arca-fw show datapath`、`show rules`、`show sessions` の
  出力から比較用の統計／セッションを導出します。

## 検証と制限

- テストはバイナリ／CLI の同等性（件数が同じでもセッション内容が異なる場合の不一致検出を
  含む）、シミュレートした転送ループと並行する一括読み取り、VPP 再起動シミュレーション
  後の再接続（旧リーダーを閉じ、新リーダーを生成し、再接続／エラーカウンタを更新）を
  確認します。
- `scripts/vpp-binary-api-validation.sh` は GoVPP モジュールと VPP API ソケットを確認し、
  GoVPP／VPP がないホストでは `SKIP` を表示します。GoVPP モジュールは本リポジトリに
  同梱していないため、実 GoVPP アダプターはラボ／結合ビルドで用意する必要があります。
  ローカルの v0.48.16 検証ホストには GoVPP も稼働中 VPP もありません。
