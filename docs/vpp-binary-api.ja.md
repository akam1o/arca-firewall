# 読み取り専用 VPP Binary API（v0.48.16、v0.48.18・v0.48.22・v0.48.25 更新）

[English](vpp-binary-api.md) | 日本語

## v0.49.0 準備中（Experimental）

以下の旧版の記録と区別する。`8622620` からの作業差分で VPP 26.10-release の `vppapigen` を使い C と JSON を生成し、macOS 上の Zig CC 0.14.1 で Linux amd64 向けにビルドした。`ARCA_VPP_API_JSON=build/arca_fw.api.json GOOS=linux GOARCH=amd64 bash scripts/build-vpp-probe.sh` で GoVPP v0.13.0 のバインディングと検証クライアントを生成した。

使い捨て Debian 12 コンテナ内で `bash scripts/vpp-api-smoke.sh` を実行（L3）。実ソケット経由の統計（ワーカー 0、シャード 64、パケット 0）、QoS 1 クラス、UDP セッションの件数・アドレス・ポート・変換・ルールが CLI と一致した。期待値と実測値はともに 0、1、64、65、1,000 件。64 件は内部の一括取得単位。試験は専用 VPP の設定・セッションを変更するため運用機では実行しない。

セッションはインポートした。実転送・再起動後の再接続・負荷時の整合性は `NOT_RUN`。比較は静止状態で行う。先頭 12 バイトがゼロの IPv6 アドレスは現行 API で IPv4 と区別できない。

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

## VPP API 定義・ハンドラ・GoVPP 互換リーダー（v0.48.18）

- 読み取り専用の `arca_fw_stats`／`arca_fw_stats_reply`、
  `arca_fw_sessions_dump`／`arca_fw_sessions_details`（`arca_fw_session`）、
  `arca_fw_qos_dump`／`arca_fw_qos_details` を定義する `vpp-plugin/arca_fw.api` を
  追加しました。
- 生成 API を使うラボビルド向け（`ARCA_FW_HAVE_GENERATED_API`）の読み取り専用統計
  応答ハンドラ骨格を `vpp-plugin/arca_fw_api_handlers.c` に追加しました。ハンドラは
  転送状態を変更せずカウンタ／セッションをスナップショットします。
- 注入した RPC トランスポートで `arca_fw_stats`／`arca_fw_sessions_dump` を呼び出し、
  共通 `Session` モデルへ変換する GoVPP 互換の読み取り専用リーダー
  `dataplane.VPPBinaryRPC`／`VPPRPCReader` を追加しました。テストは API 定義、
  ハンドラソース、RPC 呼び出し名、統計／セッション変換を確認します。
- 実 VPP 26.10 の GoVPP 結合（生成バインディング、VPP API ソケット、大量取得時の
  転送影響）は Debian／VPP ラボホストが必要です。ローカルホストには GoVPP も稼働中
  VPP もないため、`scripts/vpp-binary-api-validation.sh` は `SKIP` を表示します。

## 実 API ビルド統合と QoS 比較（v0.48.22）

- `vpp-plugin/CMakeLists.txt` は `API_FILES` で `arca_fw.api` を渡し、
  `arca_fw_api_handlers.c` をコンパイルして VPP 生成 API ヘッダ用に
  `ARCA_FW_HAVE_GENERATED_API` を定義します。
- `arca_fw_api_handlers.c` は生成 API ビルドで読み取り専用の統計、セッションダンプ、
  QoS ダンプハンドラ（`VL_API_ARCA_FW_STATS_REPLY`、
  `VL_API_ARCA_FW_SESSIONS_DETAILS`、`VL_API_ARCA_FW_QOS_DETAILS`）を使用します。
- GoVPP 互換リーダーは `VPPBinaryQoSReader.QoS`（`arca_fw_qos_dump`）と
  QoS スナップショット比較用の `ParseVPPShowQoS` を追加し、テストは CMake 統合、
  ハンドラマーカー、RPC 呼び出し名、バイナリ／CLI QoS 同等性を確認します。
- 実 VPP 26.10 の GoVPP バインディング生成、API ソケット比較、VPP 再起動後の再接続
  （L3 証拠）は Debian／VPP ラボホストが必要です。ローカル検証は生成ファイル／
  ハンドラマーカー、偽 RPC モニター再接続テストを確認し、ライブ VPP 検証は `SKIP` を
  報告します。

## 実ハンドラ登録と GoVPP 検証（v0.48.25）

- `vpp-plugin/arca_fw_api_handlers.c` は VPP 26.10 プラグイン API の方式に合わせ、
  生成される `arca_fw.api_enum.h`／`arca_fw.api_types.h` と生成 `arca_fw.api.c` の
  メッセージ表を取り込み、`setup_message_id_table()` でプラグインのメッセージ ID
  ブロックを割り当て、読み取り専用ハンドラ
  `vl_api_arca_fw_stats_t_handler`、`vl_api_arca_fw_sessions_dump_t_handler`、
  `vl_api_arca_fw_qos_dump_t_handler` を `VL_API_... + arca_fw_base_msg_id` で登録します。
- 応答は所有ロック下で統計、シャードセッション、QoS カウンタをスナップショットした後、
  `vl_api_send_msg_end` で要求元登録へ送信し、転送状態を変更しません。
- `VPPBinaryMonitor.QoS` は再接続／再試行付きの QoS スナップショット取得を追加し、
  `CompareVPPBinaryQoSWithCLI` は `arca-fw show qos` 出力とクラス件数だけでなく内容を
  照合します。
- `scripts/vpp-binary-api-validation.sh` はロード済み `arca_fw` プラグイン、登録 API
  メッセージ（`show api message-table`）、GoVPP モジュールを確認してからバイナリ／CLI
  比較テストを実行し、VPP／GoVPP がない場合は `SKIP` を表示します。
- **サポート区分: Experimental。** 実 VPP 26.10 の L3 検証（生成プラグインのロード、
  生成 GoVPP バインディングによる実 API ソケット接続、既知通信の統計／セッション／
  QoS と CLI の照合、VPP 再起動後の再接続）はローカルホストでは **NOT_RUN** です
  （VPP ヘッダ、vppctl、GoVPP モジュール、ラボなし）。ローカル証拠は L0 ソースフックと
  L1/L2 Go テストです。ラボスクリプトが合格するまで実通信確認済みとして扱わないでください。

## CI バインディング生成と実 API スモーク（v0.49.0）

- `.github/workflows/validation.yml` と `release.yml` は Debian 12/13 コンテナで
  `vppapigen` により `arca_fw.api` ヘッダ／JSON を生成し、プラグインをコンパイル、
  プローブ用 GoVPP バインディングを生成して `scripts/vpp-api-smoke.sh`（プラグイン
  ロード、API 登録、実統計／セッション／QoS と CLI の照合）を実行します。
- VPP／GoVPP のないローカルホストでは実チェックは `SKIP` のままです。CI 実行結果は
  実際のワークフロー実行から記録する必要があります。

## 検証と制限

- テストはバイナリ／CLI の同等性（件数が同じでもセッション内容が異なる場合の不一致検出を
  含む）、シミュレートした転送ループと並行する一括読み取り、VPP 再起動シミュレーション
  後の再接続（旧リーダーを閉じ、新リーダーを生成し、再接続／エラーカウンタを更新）を
  確認します。
- `scripts/vpp-binary-api-validation.sh` は GoVPP モジュールと VPP API ソケットを確認し、
  GoVPP／VPP がないホストでは `SKIP` を表示します。GoVPP モジュールは本リポジトリに
  同梱していないため、実 GoVPP アダプターはラボ／結合ビルドで用意する必要があります。
  ローカルの v0.48.16 検証ホストには GoVPP も稼働中 VPP もありません。
