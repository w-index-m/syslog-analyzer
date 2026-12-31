# 📦 パケットキャプチャと 📜 syslog 受信でできること（図解）

🌐 [English version](pcap-syslog-capabilities.en.md) / 日本語（このページ）
📊 スライド版: [日本語](slides/pcap-syslog-capabilities.ja.pptx) / [English](slides/pcap-syslog-capabilities.en.pptx)
🎬 解説動画: [pcap 解析のしくみ（仮想パケットで見る検知の流れ、2 分 42 秒）](videos/pcap-analysis-explainer.mp4)（[説明](videos/README.md)）

> 🎄 この記事は、2026 年のクリスマス・アドベントカレンダー向けに書きました。パケットと syslog から何が見えるのかを 1 枚の地図にしたので、年末の調べものや CTF のお供にどうぞ。

このページは、このリポジトリのコード（主に `pcap_analyzer.py`・`syslog_server.py`・`parsers/`・`analyzer.py`・`app.py`）を読んで、
**pcap を渡すと何が分かるか** と **syslog を受信すると何ができるか** を図にまとめたものです。
コードに実装があるものだけを書いています（2026-12 時点の `main`）。
2026-12-14 の更新で、**Suricata / Snort との連携**（3章の⑦）と、**テスト用 pcap による検知の確認**（[6章](#6-検知をテスト-pcap-で確かめる)）を追加しました。

---

## 1. 全体像

```mermaid
flowchart LR
  subgraph IN["入力"]
    P1["pcap / pcapng ファイル<br/>（zip・gz も自動解凍）"]
    P2["機器の flash から<br/>SSH/SCP で取得"]
    P3["ライブキャプチャ<br/>realtime_ids.py"]
    S1["syslog（UDP 514 / 5140）"]
    S2["SNMP Trap（UDP 162 / 16200）"]
    S3["show logging 貼り付け<br/>REST API POST /api/logs"]
  end

  subgraph ENG["解析エンジン"]
    PA["pcap_analyzer.py<br/>（dpkt で約20種のプロトコルを解析）"]
    PR["parsers/<br/>（11ベンダー自動判別）"]
    EX["external_ids.py<br/>（Suricata / Snort を呼ぶ・結果を取り込む）"]
    AI["analyzer.py<br/>（Claude / Gemini / Groq / Ollama）"]
    DB[("SQLite<br/>syslog.db")]
  end

  subgraph OUT["見られるもの"]
    O1["📦 パケット解析タブ<br/>障害切り分け・IPS/IDS・CTF"]
    O2["📋 ログビューア<br/>攻撃サマリー・不正アクセス検知"]
    O3["🤖 AI 診断・💬 AI チャット"]
    O4["ATT&CK Navigator JSON<br/>CSV・抽出ファイル"]
  end

  P1 --> PA
  P1 --> EX
  EX -- "組み込み検知と並べる" --> O1
  P2 --> PA
  P3 --> PA
  PA -- "検知を syslog で送る" --> S1
  S1 --> PR
  S2 --> PR
  S3 --> PR
  PR --> DB
  PR -.-> AI
  PA --> O1
  PA --> O4
  PA -.-> AI
  DB --> O2
  AI --> O3
```

- pcap 側と syslog 側は別々にも使えますが、**つながっている所が3か所**あります（[5章](#5-pcap-と-syslog-の連携)）。
- AI（LLM）は任意です。API キーや Ollama が無くても、検知そのものはルールで動きます。

---

## 2. pcap の取り込み方

```mermaid
flowchart TB
  U1["📁 アップロード<br/>.pcap / .pcapng / .cap<br/>.zip / .gz は自動で中身を取り出す"] --> A
  U2["📡 デバイスから直接取得<br/>flash 上の pcap を一覧 → SSH/SCP でダウンロード"] --> A
  U3["🎬 デモシミュレーター<br/>CTF 練習問題などのシナリオ pcap"] --> A
  U4["🧩 MCP サーバー（pcap_mcp_server.py）<br/>Claude Desktop 等からローカルの pcap を指定"] --> A
  U5["🛰️ realtime_ids.py<br/>tcpdump / dumpcap で N 秒ごとにキャプチャ"] --> A
  A["analyze_pcap()<br/>＋ analyze_wireless() / get_tcp_streams()<br/>scan_email_attachments() など"]
  A --> R1["Streamlit の 📦 パケット解析タブ"]
  A --> R2["MCP ツールの JSON 応答"]
  A --> R3["新しい検知だけ syslog 送信<br/>（既定 30 秒ごと・同じ検知は再送しない）"]
```

> どの経路でも同じ `pcap_analyzer.py` を使うため、検知内容は一致します。

---

## 3. pcap からできること

```mermaid
flowchart LR
  PCAP(["pcap"]) --> V["① 通信の全体像"]
  PCAP --> N["② ネットワーク障害の切り分け"]
  PCAP --> S["③ セキュリティ検知（IPS/IDS 的）"]
  PCAP --> M["④ 暗号化通信のメタデータ・特殊な通信"]
  PCAP --> F["⑤ CTF / フォレンジック"]
  PCAP --> X["⑥ AI 診断・外部ツール連携"]
  PCAP --> E["⑦ Suricata / Snort と並べて見る"]
```

### ① 通信の全体像

| 見るもの | 内容 |
|---|---|
| キャプチャ概要 | パケット数・開始/終了時刻・期間 |
| 時系列分布 | 一定間隔ごとのパケット数（`get_packet_timeline`） |
| フロー分析 | プロトコル分布・トップ通信フロー・送信元→宛先マトリックス |
| 分布ダッシュボード | アプリケーション分布・脅威タイプ分布・セッション状態分布 |
| 会話・トップトーカー | 通信ペアごとの量（`get_conversations` / `get_top_talkers`） |
| フィルター / grep | IP・ポート・プロトコルで絞り込み、パケットの中身を文字列/正規表現/hex で検索 |
| ICMP タイプ別分布 | ICMP の種類ごとの件数 |

### ② ネットワーク障害の切り分け

```mermaid
flowchart TB
  subgraph L2L3["L2 / L3"]
    a1["ARP 異常<br/>（同じ IP の MAC が変わる＝なりすましの疑い）"]
    a2["ICMP Redirect<br/>件/分・ルーター別・ペア別"]
    a3["IP フラグメント"]
    a4["RIP パケット"]
    a5["OSPF Hello の不一致<br/>エリア ID / タイマー / 認証"]
  end
  subgraph L4["TCP"]
    b1["RST 多発・再送多発"]
    b2["SYN に応答なし（接続失敗）"]
    b3["ゼロウィンドウ"]
    b4["原因の切り分け<br/>受信側の逼迫（rwnd 縮小）<br/>vs 経路の輻輳（重複 ACK）"]
  end
  subgraph L7["サービス"]
    c1["DNS：NXDOMAIN / SERVFAIL / REFUSED / 遅延"]
    c2["DHCP：NAK / DECLINE / 無応答"]
    c3["HTTP：4xx / 5xx"]
    c4["TLS：Alert・ハンドシェイク成否・古い TLS"]
    c5["SSH：鍵交換の成否"]
    c6["IPsec：IKE の成否・弱い暗号<br/>既知の類似不具合パターン"]
    c7["VoIP/RTP：MOS・ジッター・ロス率"]
  end
```

- OSPF・IPsec の不一致には、**解決方法と確認コマンド**（Cisco / Junos の show コマンド例）が付きます。

### ③ セキュリティ検知（IPS/IDS 的）

```mermaid
flowchart LR
  subgraph SIG["シグネチャ型"]
    s1["既知攻撃パターン照合<br/>SQLi / XSS / Log4Shell / ワーム<br/>F5・FortiOS・PAN-OS 等の機器の脆弱性<br/>組み込み 47 件（ips_signatures.json）<br/>＋ Snort/Suricata/ET Open を取り込み可<br/>（ポート・向き・content の位置・pcre をルールどおりに照合）"]
    s2["YARA ルール<br/>メール添付・抽出ファイル"]
  end
  subgraph ANO["アノマリ型"]
    n1["ポートスキャン / SYN フラッド<br/>FIN・NULL・Xmas / UDP スキャン<br/>ping・ARP スイープ"]
    n2["DNS トンネリング<br/>（件数が少なくても、ランダムな名前なら検知）"]
    n3["ICMP での持ち出し"]
    n4["脆弱性スキャン<br/>（多数のパスへ機械的アクセス）"]
  end
  subgraph BEH["振る舞い型"]
    h1["横展開 8 手口<br/>PsExec / WinRM / RDP / VNC / DCOM<br/>SSH / Pass-the-Hash / Lateral Tool Transfer"]
    h2["C2 ビーコニング<br/>（間隔の揺らぎ・抜けがあっても検知、UDP も）"]
    h3["ワーム的拡散"]
    h4["大容量の持ち出し"]
    h5["怪しい外部アクセス<br/>（コード共有サイト・DGA らしいドメイン<br/>OAST・トンネル・Webhook サービス）"]
    h6["TLS の外形の異常<br/>SNI なし・SNI が IP・既知の悪性 JA3"]
  end
  subgraph CTX["照合・判定"]
    t1["脅威インテリジェンス<br/>abuse.ch / CINS<br/>SSLBL の JA3 一覧"]
    t2["GeoIP（監視対象国）<br/>ASN・クラウド判定"]
  end
  SIG --> RISK
  ANO --> RISK
  BEH --> RISK
  CTX --> RISK
  RISK["⚠️ ホスト別リスクスコア（0–100）<br/>単体では弱い兆候も、重なると高くなる"]
  RISK --> NAV["MITRE ATT&CK Navigator<br/>レイヤー JSON 出力"]
```

このほか、Web 診断・ペネトレーション試験らしい動き（**Web 攻撃シグネチャ**・**401/403 の多発＝認証ブルートフォース**・**珍しい HTTP メソッド**）と、
**メールのフィッシング/ランサムウェア配布**も検査します。

| メールの検査対象 | 見ること |
|---|---|
| 添付ファイル | 実行ファイル（PE/ELF）・危険な拡張子・Office マクロ・EICAR・ランサムノートらしいファイル名、YARA 一致 |
| ヘッダー / 件名 | 緊急性をあおる件名、From と Reply-To のドメイン不一致、表示名のなりすまし、不審な TLD |
| 本文のリンク | IP 直リンク・URL 短縮・punycode・`@` トリック・ブランドなりすまし・DGA らしいドメイン |

### ④ 暗号化通信のメタデータ・特殊な通信

TLS は**復号しません**。SNI・宛先・量・タイミングなどの外形から見ます。

| 見るもの | 内容 |
|---|---|
| TLS | SNI 付きセッション一覧、ポート 443 以外（3128/8080 など）での TLS も検出 |
| TLS フィンガープリント | JA3 / JA3S / JA4 / JA4S、同じ JA3 で多数の宛先へ接続（スクリプト化クライアントの可能性）、既知の悪性 JA3 との照合（SSLBL の一覧を取り込んだとき、または `tls_indicators.json` に書いたとき） |
| TLS の外形の異常 | 外部宛てなのに SNI が無い接続、SNI が IP アドレスの接続。分割された大きな ClientHello は誤検知しないよう判定しない |
| 接続先の名前 | OAST（interact.sh・Burp Collaborator など）・トンネル（ngrok・Cloudflare Tunnel など）・Webhook・Telegram Bot API への接続（`tls_indicators.json`。自分で増やせる） |
| QUIC / HTTP3 | Initial パケットを RFC 9001 の手順で鍵導出して SNI を取り出す |
| VPN / トンネル | WireGuard / OpenVPN（未承認 VPN の把握）、IPsec の ESP フロー |
| 生成 AI サービス宛 | AI サービスのホスト名を識別。Whisper Leak 型（応答チャンクの大きさから内容が推測されうる）の露出を検知 |
| 産業用プロトコル | Modbus TCP の読み書き集計と書込コマンドの警告 |
| 無線 LAN（802.11） | SSID 一覧・deauth 攻撃・WPA ハンドシェイク（EAPOL）・PMKID |
| pcap 内の syslog | パケットに含まれる syslog を取り出し、ベンダーパーサーで解析 |

### ⑤ CTF / フォレンジック

```mermaid
flowchart LR
  A["パケット"] --> B["TCP ストリーム再構成<br/>（Follow TCP Stream 相当）"]
  B --> C["ファイルカービング<br/>PNG / JPEG / ZIP / PDF など"]
  C --> D["アーカイブ展開"]
  C --> E["画像フォレンジック<br/>末尾追記・ポリグロット<br/>EXIF・LSB ステガノ・JPEG セグメント"]
  A --> G["flag{...} / Base64 の検出"]
  A --> H["多段エンコードの自動デコード<br/>Base64 / Hex / URL / gzip / zlib / ROT13"]
  A --> I["プロトコル不明の通信<br/>id / session の語を検出"]
  I --> J["同じ ID 値が複数フロー・複数 IP に<br/>出ていないか（乗っ取りの手掛かり）"]
```

### ⑥ AI 診断・外部ツール連携

| 機能 | 内容 | 条件 |
|---|---|---|
| 🤖 AI 診断 | 全検知を横断した総合レポート（評価・優先順・原因推定・推奨対応） | LLM の設定が必要 |
| 🕵️ エージェント診断 | LLM が ID/session の突き合わせ詳細を自分で取りに行って深掘り | Claude 設定時 |
| 🔬 複数 Ollama モデル比較 | ローカルの複数モデルで診断を並べる | Ollama にモデル 2 つ以上 |
| 💬 AI チャット | 解析結果について自然言語で質問 | LLM の設定が必要 |
| 🦈 tshark 深掘り | Wireshark Expert Info・プロトコル階層 | tshark が入っている環境のみ |
| 🦈 llmshark | 平文の LLM ストリーミングの TTFT / トークン間遅延 | `pip install llmshark` した環境のみ |
| 🧪 Suricata / Snort | 同じ pcap を外部 IDS にかけ、組み込みの検知と並べる（3章の⑦） | Suricata か Snort が入っている環境 |
| 🧩 MCP サーバー | `analyze_pcap` / メールのフィッシング検査 / ATT&CK レイヤー / grep / 会話 / トップトーカーをツールとして公開 | `pip install "mcp<2"` |

### ⑦ Suricata / Snort と並べて見る

パケット解析タブの **🧪 外部IDSエンジン（Suricata / Snort）** で、読み込んだ pcap を Suricata や Snort にかけて、組み込みの検知と並べて比べられます（`external_ids.py`）。

```mermaid
flowchart LR
  P(["読み込んだ pcap"]) --> B["組み込みの検知<br/>（pcap_analyzer.py）"]
  P --> R{"外部 IDS"}
  R -->|"その場で実行"| SU["Suricata / Snort<br/>（5 分で打ち切り）"]
  R -->|"結果ファイルを取り込む"| F["eve.json / alert_json / fast.log<br/>（行ごとに形式を自動判別）"]
  RU["ルール<br/>ET Open / Snort 3 Community<br/>初回に取得・24 時間キャッシュ"] --> SU
  SU --> C["⚖️ 通信（フロー）ごとに比べる"]
  F --> C
  B --> C
  C --> O1["両方で検知"]
  C --> O2["外部のみ"]
  C --> O3["組み込みのみ"]
```

| 見られるもの | 内容 |
|---|---|
| アラート一覧 | 外部 IDS の検知を時刻・送信元・宛先・ルール名で一覧。ルールごとの件数も出る |
| 重大度 | ルールの priority から決める（1=高、2=中、3 以上=低）。管理者権限の奪取・トロイの木馬・コード実行の分類は「重大」 |
| 突き合わせ | 同じ通信を「両方で検知」「外部のみ」「組み込みのみ」に分けて、見逃しや誤検知の候補を探す |

| 動かす場所 | Suricata | Snort |
|---|---|---|
| クラウド版（Streamlit Cloud） | ✅（`packages.txt` で導入、メモリを抑えた設定で動く） | ✗（結果ファイルの取り込みだけ） |
| Docker | ✅ | ✅ Snort 3 をソースからビルドしてイメージに入れる（`--target app-base` で Snort なしも可） |
| ローカル | 自分で入れれば使える | 自分で入れれば使える |

- ルール（ET Open・Snort 3 Community Rules）は**リポジトリに入れず**、最初に使うときに取得します。取得に失敗したら前回の分を使います。画面の 📥 取得 / 🔄 取得し直す ボタンでも取得できます。
- 組み込みのルールエンジンも強化しました。取り込んだルールはポート・IP・向き・content の位置・pcre・`http.uri` / `dns.query` / `tls.sni` を条件どおりに照合し、読めない条件（`byte_test`・`flowbits:isset` など）は無視して「一部の条件を無視」と表示します。

---

## 4. syslog を受信してできること

### 受信から保存まで

```mermaid
sequenceDiagram
  participant Dev as 機器（Cisco / FortiGate / Palo Alto / Si-R など）
  participant Srv as syslog_server.py（UDP）
  participant Prs as parsers/（ベンダー自動判別）
  participant Q as キュー（最大1000件）
  participant App as app.py
  participant LLM as analyzer.py（LLM）
  participant DB as SQLite

  Dev->>Srv: syslog（UDP 514 または 5140）
  Srv->>Prs: parse_syslog(raw, 送信元IP)
  Prs-->>Srv: vendor / severity / hostname / message / tags
  Srv->>Q: put_nowait（満杯なら破棄して件数を数える）
  App->>Q: 取り出し（1回の更新で最大20件）
  opt 自動 AI 解析がオン
    App->>LLM: analyze()（送信前に DLP でマスク）
    LLM-->>App: summary / detail / impact / action
    opt LLM-as-a-Judge がオン
      App->>LLM: judge_quality()（解析結果を採点）
    end
  end
  App->>DB: insert_log()
```

- LLM は **Claude → Gemini → Groq → Ollama** の順に自動で切り替え、全部だめならルールベースの説明を付けます。
- 機器コンフィグを登録しておくと、AI 解析時に「正常な構成」として参照されます（例：冗長があれば影響は限定的と判断）。
- SNMP Trap も同じ流れで同じ DB に入ります。

### 対応ベンダー（自動判別の順）

```mermaid
flowchart LR
  R["受信した1行"] --> N1["Cisco NX-OS"] --> N2["Cisco IOS/IOS-XE"] --> N3["富士通 IPCOM"] --> N4["富士通 SR-S"] --> N5["富士通 Si-R"]
  N5 --> N6["FortiGate"] --> N7["Palo Alto"] --> N8["F5 BIG-IP LTM"] --> N9["APRESIA"] --> N10["Windows"] --> N11["RHEL/Linux"] --> G["汎用（PRI ヘッダから重要度）"]
```

### 受信後に見られるもの

```mermaid
flowchart TB
  DB[("受信した syslog")] --> V1["📋 ログ一覧・検索・フィルター<br/>5 秒ごとの自動更新"]
  DB --> V2["🚨 不正アクセス検知（直近1時間）<br/>同じ攻撃元 IP から同じ機器への認証失敗の集中<br/>大量失敗の直後の成功＝突破の疑い"]
  DB --> V3["🎯 検知した攻撃サマリー<br/>FortiGate / Palo Alto の UTM・IPS ログを<br/>カテゴリ別に集計、未遮断の件数も"]
  DB --> V4["📊 ログ一括 AI 分析（Splunk 風）<br/>フィルター中のログ最大200件をまとめて診断"]
  DB --> V5["🔍 1件ずつの AI 解析<br/>何が起きたか・影響・推奨対応"]
  DB --> V6["🩺 機器ヘルス診断に添える<br/>その機器の直近 syslog を SNMP 値と一緒に LLM へ"]
  DB --> V7["🔀 ICMP Redirect の照合<br/>pcap の検出数・syslog・SNMP を並べる"]
```

### syslog 以外の取り込み口

| 取り込み口 | 内容 |
|---|---|
| 📥 show log 解析 | `show logging` の出力を貼り付け／ファイル（zip・gz も可）で取り込み。各行を **🐛 バグ疑い / ⚙️ 運用・設定 / ✅ 情報** に分類し、健全性スコアも出す |
| REST API（`api.py`） | `POST /api/logs` で HTTP から投入、`POST /api/analyze` で投入と同時に AI 解析 |
| SNMP Trap | `snmp_trap_server.py` が v1/v2c/v3 を受信し、syslog と同じ表示・解析へ |

---

## 5. pcap と syslog の連携

```mermaid
flowchart LR
  subgraph A["① ライブ IDS → syslog"]
    a1["realtime_ids.py<br/>N 秒ごとにキャプチャ"] --> a2["analyze_pcap()"] --> a3["新しい検知だけ<br/>IDS-LATERAL / IDS-C2BEACON<br/>IDS-SIGNATURE / IDS-SCAN など"] --> a4["syslog で送信"] --> a5["このアプリの<br/>ログビューアで受信"]
  end
  subgraph B["② pcap の中の syslog"]
    b1["pcap に含まれる<br/>syslog パケット"] --> b2["parsers/ で<br/>ベンダー別に解析"]
  end
  subgraph C["③ ICMP Redirect の統合診断"]
    c1["pcap の Redirect 件数"] --> c4["pcap + syslog + SNMP<br/>統合 AI 診断"]
    c2["syslog の ICMP Redirect タグ"] --> c4
    c3["SNMP の Redirect カウンタ"] --> c4
  end
```

---

## 6. 検知をテスト pcap で確かめる

`test_pcaps/` に、攻撃 35 本・普通の通信 6 本の**テスト用 pcap 41 本**があります（`scenarios.py` で作り直せる）。
攻撃は検知されること、普通の通信は検知されないことを、4 つの方法で確かめます。

```mermaid
flowchart LR
  T[("テスト pcap 41 本<br/>攻撃 35・普通の通信 6")] --> A["syslog-analyzer<br/>（組み込みの検知すべて）"]
  T --> B["組み込みのルールエンジン<br/>（test.rules を取り込み）"]
  T --> C["Suricata 7"]
  T --> D["Snort 2"]
  A --> R["check_test_pcaps.py<br/>結果を表にする（RESULTS.md）"]
  B --> R
  C --> R
  D --> R
  GH["GitHub Actions<br/>test-pcaps.yml"] -.->|"PR ごとに実行<br/>ET Open・SSLBL JA3 も取得"| R
```

| 確かめ方 | 結果（2026-12-14） |
|---|---|
| syslog-analyzer（組み込みの検知） | **41 / 41**（直す前は 39 / 41） |
| 組み込みのルールエンジン | テスト用ルールのある 24 本のうち 17 本が一致。7 本は IP ヘッダーだけのルールで対象外。普通の通信 6 本は誤検知なし |
| Suricata 7.0.3 | テスト用ルールのある攻撃 24 本はすべて検知、普通の通信 6 本は誤検知なし |
| Snort 2.9.20 | 同上 |

- ビーコン・UDP スキャン・ICMP での持ち出し・大容量の持ち出し・TLS の外形の異常など 11 本は、ルールでは書けない**振る舞いの検知**なので、syslog-analyzer だけで確かめています。
- このテストで見つかった 2 つの誤り（Windows の ping の埋め草を ICMP での持ち出しと判定していた、TLS 用ポートの平文を見ていなかった）は直しました。
- `check_all.py` の 6 番目の手順としても動きます（`--no-external` で Suricata / Snort を使わない）。
- GitHub Actions（`test-pcaps.yml`）は PR ごとと手動で動き、Suricata と Snort を入れ、ET Open と SSLBL の JA3 一覧を取得して全 pcap を確かめ、結果の表を出します。

---

## 7. 注意点・制約

- **TLS/SSL は復号しません。** HTTPS の URL や本文は見られず、SNI・宛先・量・タイミングからの検知です。
- 検知は**ヒューリスティック**です。誤検知・見逃しがあるので、内容は目で確認してください。
- 組み込みの IPS シグネチャは `ips_signatures.json` の **47 件**です。Snort / Suricata / ET Open ルールを `ips_rule_import.py` で取り込むと増やせます（手順は [IPS シグネチャの中身と増やし方](ips-signatures.ja.md)）。取り込んだルールは条件どおりに照合しますが、つないだ TCP のデータは接続の先頭の約 4KB までで、`flowbits` などの状態は扱いません。
- 既知の悪性 JA3 の一覧は**リポジトリに入っていません**。脅威インテリジェンスの取得（`threat_intel.py`）で SSLBL の JA3 一覧を取り込んだときに使われます。同じ JA3 の正規ツールもあるので、接続先と合わせて確認してください。
- 産業用プロトコルの警告は **Modbus TCP のみ**です（DNP3 はポート定義だけで、検知はありません）。
- syslog の受信は **UDP のみ**です。ポート 514 は管理者権限が必要なので、試すときは 5140 がおすすめです。
- syslog の受信キューは **最大 1000 件**で、満杯の間は破棄して件数だけ数えます。
- **Slack 通知は SNMP の閾値アラートから送られます。** syslog を受信しただけでは Slack に送りません。
- Suricata / Snort を使うルール（ET Open・Snort 3 Community）と SSLBL の JA3 一覧は**リポジトリに入っていません**。使うときに取得します。
- 組み込みのルールエンジンは ET Open の `flowbits` を読めません。そのため ET Open を取り込むと、2 つのルールが条件の一部だけで普通の Web 通信にも一致します（「一部の条件を無視」と表示され、テストでは失敗に数えません）。Suricata ではこの問題は起きません。
- **Docker イメージの Snort 3 のビルドは、まだ一度も実行して確かめていません。** 動かないときは `--target app-base` で Snort なしのイメージを作れます。
- tshark・llmshark・MCP は、それぞれ別途インストールした環境でだけ動きます。クラウド版（Streamlit Cloud）では syslog / SNMP の受信はできず、ローカル起動が必要です。

> このページはコードを読んで作成しました。図に書いた機能をこのページのために実行して確かめたわけではありません。

🎄 メリークリスマス！ 良い年末をお過ごしください。
