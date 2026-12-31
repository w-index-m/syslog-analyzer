# 🛰️ Syslog AI アナライザー（NetScore AI）

🌐 [English README is here](README.en.md) / 日本語（このページ）

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-Live%20Demo-FF4B4B?logo=streamlit&logoColor=white)](https://netscore-ai.streamlit.app/)
[![IPS Signatures](https://img.shields.io/badge/IPS%20Signatures-47%20built--in-informational)](ips_signatures.json)

ネットワークの **監視・ログ解析・パケット解析** を、AI（LLM）による日本語診断つきで行えるオールインワンツールです。
FortiGate/Palo Alto/CiscoなどのUTM/IPSログから侵入検知・マルウェア・DoSを自動サマリー、pcapからは横展開(Lateral Movement)8手口・C2ビーコニング・フィッシングメール・非標準ポートTLSまで検知します。
実機がなくても「デモシミュレーター」で全機能を試せます。

### 🌐 今すぐブラウザで試す

**👉 https://netscore-ai.streamlit.app/**（インストール不要・登録不要）

> クラウド版はデモシミュレーター・pcap/ログのアップロード解析が中心です（実機からのsyslog/SNMP受信はローカル起動が必要）。ローカルで動かして自分のネットワークを監視したい場合は、下記の[インストール手順](#インストール手順)へ。

> 📘 **使い方の詳細は [docs/使い方ガイド.md](docs/使い方ガイド.md) を参照してください。**
> 各タブの操作、パケット解析・CTF機能、Slack通知、AIエンジンの選び方などをまとめています。
>
> 🖼️ **起動してデモを試すまでの流れと、2026年12月の作業のまとめをスライドにしたもの: [docs/slides/usage-guide.ja.pptx](docs/slides/usage-guide.ja.pptx)**（20枚。生成スクリプト: [build_usage_guide_deck.js](docs/slides/build_usage_guide_deck.js)）
>
> 🧪 **Suricata・Snort に pcap を読ませた結果を取り込んで表示する手順は [docs/external-ids.ja.md](docs/external-ids.ja.md)**
>
> 🗺️ **パケットキャプチャと syslog 受信でできることの図解は [docs/pcap-syslog-capabilities.ja.md](docs/pcap-syslog-capabilities.ja.md)**（スライド版: [日本語](docs/slides/pcap-syslog-capabilities.ja.pptx) / [English](docs/slides/pcap-syslog-capabilities.en.pptx)、解説動画: [pcap 解析のしくみ](docs/videos/pcap-analysis-explainer.mp4)）

> 💼 **パケット解析に LLM を使う経営的メリットと、効果の測り方: [docs/slides/packet-llm-business-value.ja.pptx](docs/slides/packet-llm-business-value.ja.pptx)**（2枚。効果はまだ測っておらず、期待として書いています）

> 🎬 **pcap解析のしくみを2分42秒で解説した動画: [docs/videos/pcap-analysis-explainer.mp4](docs/videos/pcap-analysis-explainer.mp4)**（日本語ナレーション、詳細は[docs/videos/README.md](docs/videos/README.md)）

役に立ったら ⭐ **Star** をいただけると嬉しいです。

## できること（概要）

| 系統 | 機能 |
|------|------|
| 🩺 状態監視 | SNMPで機器のCPU/メモリ/回線を収集し、信号機表示・グラフ化・閾値アラート（品質ルーブリック / MRTG風 / SNMPモニター） |
| 📜 ログ解析 | syslog受信・show log貼り付けをAIが日本語診断し、バグ/運用/情報に自動仕分け。FortiGate/Palo Alto等のUTM/IPSログは攻撃カテゴリ別（侵入検知・マルウェア・DoS等）の検知サマリーも自動集計 |
| 📦 パケット解析 | pcapからTCP問題・スキャン・VoIP品質・ICMPリダイレクト等を検出＋AI診断。IPS/IDS的検査（シグネチャ・アノマリ・振る舞い型）、横展開(PsExec/WinRM/RDP/VNC/DCOM/SSH/Pass-the-Hash/Lateral Tool Transfer)検知、**脆弱性スキャン検知**（多数パスへの機械的アクセス・Nikto/Nuclei等共通の挙動）、メールのフィッシング検知（添付・ヘッダー・本文リンク先）、非標準ポートでのTLS通信検知、QUIC/HTTP3のSNI抽出、WireGuard/OpenVPN検知、YARAルールスキャン、GeoIP/ASN判定、MITRE ATT&CK Navigator出力、**HTTP応答時間計測**（`get_http_transactions()`：リクエストからレスポンスまでの時間を算出。キャプチャした場所からサーバーまでの往復時間も含むので、サーバーの処理時間に近いのはサーバー側で取ったときだけ。TLSは対象外）＋**複数キャプチャ地点をまたいだE2E相関**（`correlate_e2e_transactions()`：X-Request-Id/traceparent等の相関IDヘッダーが伝播している場合のみ、クライアント→LB→APサーバー等のホップをつなぎ合わせ、隣どうしの応答時間の差から遅い場所を特定。機器の時計のずれには影響されない。地点が1列に並ぶ構成が前提）。HTTP応答時間は📦パケット解析タブ内でダッシュボード表示（トランザクション一覧・遅延フラグ・パス別応答時間グラフ）。CTF/フォレンジック機能（flag検出・TCPストリーム再構成・ファイル抽出）も対応 |
| 🌊 フロー/経路 | NetFlow集計・トポロジー自動検出。能動型の合成監視（HTTP/ping/**traceroute**）にも対応：ターゲットを登録すると定期的にHTTP応答時間・ping RTTを計測しトレンド表示、tracerouteはホップごとの遅延を可視化し**前回計測からの経路変更を自動検知** |
| 🗂️ 機器コンフィグ | インターフェース/ルーティング設定の登録に加え、FortiGateはAIによるコンフィグレビュー（セキュリティ懸念点・SSLインスペクション設定等）にも対応 |
| 📊 アクセス解析 | 公開アプリの訪問者数・国別内訳を自前で記録（Google Sheets連携オプション付き） |
| 🔔 通知 | 危険水準アラートをSlackへ自動通知 |

AI解析は **Gemini / Groq（無料枠あり）/ Claude / Ollama（完全ローカル）** から選べます。

## 対応機器

| ベンダー | 機器例 |
|----------|--------|
| Cisco IOS/IOS-XE | Catalyst 9300, 9500 など |
| Cisco NX-OS | Nexus 9000, 7000 など |
| FortiGate | FortiOS全般（syslog解析・攻撃サマリー・AIコンフィグレビュー対応） |
| Palo Alto Networks | PAN-OS全般（TRAFFIC/THREAT/SYSTEM等のCSVログ） |
| F5 BIG-IP | LTM（tmm/mcpdログ） |
| 富士通 Si-R / IPCOM / SR-S | Si-R G100/G120/G200、IPCOM、SR-Sシリーズ |
| APRESIA | ApresiaLight シリーズ |
| RHEL/Linux | RHEL 8/9, CentOS, Rocky Linux など |
| Windows | Windows Server (NXLog/Winlogbeat経由) |

## 主な機能

- **🩺 健全性ダッシュボード**：ネットワーク全体・機器ごとのヘルススコア（100点満点）を信号機表示。スループット・破棄・ブロードキャスト率・CPU・メモリを総合評価し、Cisco系の輻輳連鎖（ブロードキャスト→CPU→破棄→ルーティング不安定）をLLMが根本原因推定
- syslog受信・AI日本語解析（Catalyst/Nexus/FortiGate/Palo Alto/F5/Si-R/APRESIA/RHEL/Windows対応）
- **🎯 検知した攻撃サマリー**：FortiGate/Palo Alto等のUTM/IPSログのタグを横断集計し、攻撃カテゴリ別の検知件数・遮断済み/未遮断・攻撃元IPをまとめて表示
- **🧱 ファイアウォールの判定**：転送されたFortiGate/Palo Altoの通信・脅威ログをまとめて見て、対応が要るものだけを重要な順に表示（攻撃の検知後に内部から攻撃元へ接続、内部端末による探索、遮断できていない攻撃、外部から通っている管理用ポート、大量送信など）。AIは使わない
- **🚨 不正アクセス検知**：認証失敗を攻撃元別・機器別・ユーザー別に集計し、ブルートフォース、攻撃元を分散させた攻撃、多くの機器を順に試す攻撃と、その後の突破の疑いを検知（IPv6対応）
- **🆕 初めて出たログの型**：似たログを自動で1つの型にまとめ、その機器で初めて出た型を知らせる（24時間かつ100件の学習後）。AIは使わない
- SNMP Trap受信・SNMPポーリング（スループット差分計算・64bitカウンタ対応・閾値監視）
- AI解析結果の品質チェック（LLM-as-a-Judge）
- **🛡️ IPS/IDS的検査**：シグネチャ型（組み込み47件。Aho-Corasickで候補を絞ってから照合。[Snort/Suricataのルールを追加で取り込む](docs/ips-signatures.ja.md)こともでき、ポート・向き・content位置どおりに照合）・アノマリ型（ポートスキャン〈SYN・FIN/NULL/Xmas・UDP〉/ping・ARPスイープ/DDoS/DNSトンネリング/**脆弱性スキャン**）・振る舞い型（横展開8手口＝PsExec/WinRM/RDP/VNC/DCOM/SSH/Pass-the-Hash/Lateral Tool Transfer、C2ビーコニング、データ持ち出し、TLSの外形の異常＝SNIなし・既知の悪性JA3）・脅威インテリジェンス照合をホスト別リスクスコアに集約。各検知を種別・深刻度に応じた重み（例: IPS検知critical=40点/high=25点、ポートスキャン=20点、C2ビーコニング=25点等）で送信元ホストごとに加算（上限100点）し、単体では見逃しがちな「複数の怪しい挙動の重なり」を重大/高/中/低の4段階で可視化
- **📧 メールのフィッシング/ランサムウェア配布検知**：添付ファイル（EICAR/実行ファイル/マクロ/ランサムノート典型ファイル名/暗号化済みファイル名パターン）、ヘッダー（件名の緊急性訴求・From/Reply-To不一致・表示名なりすまし）、本文中のリンク先（ブランドなりすまし・URL短縮・punycode・IP直リンク）を検査
- **🌐 通信の可視化**：GeoIP（監視対象国）・ASN/クラウド判定・非標準ポートでのTLS通信（プロキシ経由/ポート偽装）検知・JA3/JA3S・[JA4/JA4S](https://github.com/FoxIO-LLC/ja4)（JA3後継のTLSフィンガープリンティング）算出・QUIC/HTTP3のSNI抽出（RFC 9001準拠のInitial鍵導出）・WireGuard/OpenVPN検知
- **🧬 YARAルールスキャン**：メール添付・pcapから抽出したファイルをYARAルールと照合（コミュニティ公開ルールの取り込みにも対応）
- **🗺️ MITRE ATT&CK Navigator出力**：検知結果をATT&CK Enterprise Matrixの技術IDにマッピングし、Navigator用レイヤーJSONとして出力
- **🚨 脅威インテリジェンス**：abuse.ch（Feodo Tracker/URLhaus/ThreatFox）・CINS Army Listの既知不正IP/ドメインと通信先を照合
- **⚠️ 考えられるリスクのまとめ**：パケット解析の先頭に、検知を端末・サーバーごとに束ねて「根拠・放置するとどうなるか・次にすること」を重要な順に表示（AI不要）。狙われた側も載せ、攻撃を受けたサーバーがその後に攻撃元へ接続した場合は「至急」にする。読めなかったパケットや暗号化された通信など、解析では分からないことも明記（`risk_summary.py`）
- **🧹 記録の自動削除**：期間を過ぎた記録を1時間ごとに削除（初期値：ファイアウォールの通信ログとNetFlowは7日、その他のログと測定値は90日。サイドバーの「記録の保存期間」で変更でき、0で無効）。帯域トレンド用にNetFlowの1時間ごとの合計は残す。機器コンフィグとクラウド監査ログは対象外（`retention.py`）
- **🍯 デセプション（おとりホスト）検知**：`decoy_hosts.json`（環境ごとにローカル設定、サンプルは`decoy_hosts.example.json`）に登録した未使用IPへの/からの通信を検知。正規利用では発生し得ない通信のため、1件の検知でもホスト別リスクスコアを即座に重大域へ引き上げる
- **📡 サイト統計・継続監視（ラズベリーパイ等向け）**：`realtime_ids.py`でライブキャプチャしたトラフィックから、接続先ドメイン/IPごとの通信回数・GeoIP国・ASN/クラウド事業者・脅威インテリジェンス一致を`site_stats.py`がSQLiteに蓄積し、一定間隔でCSV/JSONへ書き出す。脅威インテリジェンス一致・監視対象国への通信・IPS検知のいずれかに該当すれば「問題あり」フラグを立てる
- **🧱 読み取りの土台**：IPv4/IPv6、VLAN、PPPoE、`tcpdump -i any`（Linux cooked）、raw IPのpcapに対応。TCPをつないでから照合するので、パケットをまたいで分割された攻撃も検知します。Web攻撃のシグネチャはサーバー宛ての通信だけを見て、ポートスキャンは60秒の時間枠と「データのやり取りがない・拒否された」割合で判定します。読めなかったパケットは件数と理由を表示し、「検知なし」と区別できます（ICMPv6・OSPFv3の中身、IPフラグメントの再構成は未対応）
- **🪶 軽量解析モード**：`analyze_pcap_lite()`（`realtime_ids.py --lite`）は、IPS/IDSシグネチャ照合（SQLi等）と横断スキャン検知（zgrab2等の大規模スキャン・ポートスキャン）だけに絞った軽量版。TLS/DNS解析等を省くことで通常の解析より大幅に高速・省メモリになり、Cisco IR1101等アプリホスティング環境のような非力な機器での実行を想定
- 機器コンフィグ登録（インターフェース・ルーティング設定を正常構成として参照）。**FortiGateはAIコンフィグレビュー**（セキュリティ懸念点・SSLインスペクション設定確認等）にも対応
- **📊 アクセス解析**：公開アプリの訪問者数・国別内訳を自前記録（IPアドレスは保存しない設計、Google Sheets連携オプション）
- ベンダー別推奨設定集

## 動作環境

- Python **3.10** 以上
- Windows / macOS / Linux
- ブラウザ（Chrome / Edge / Firefox）

---

## インストール手順

### Step 1: Python の確認

```bash
python --version
# Python 3.10.x 以上であること
```

### Step 2: ファイルをダウンロード

```
syslog-analyzer/
├── app.py
├── syslog_server.py
├── analyzer.py
├── db.py
├── requirements.txt
└── parsers/
    ├── __init__.py
    ├── cisco_ios.py
    ├── cisco_nxos.py
    ├── fujitsu_sir.py
    ├── apresia.py
    ├── rhel.py
    └── windows.py
```

### Step 3: pip インストール

```bash
cd syslog-analyzer

pip install -r requirements.txt
```

#### requirements.txt の内容（個別インストールする場合）

```bash
pip install streamlit      # WebUI フレームワーク
pip install pandas         # データ集計・テーブル表示
pip install requests       # Claude API / Ollama への HTTP通信
```

> **仮想環境を使う場合（推奨）**
> ```bash
> python -m venv venv
> venv\Scripts\activate    # Windows
> source venv/bin/activate # Linux/Mac
> pip install -r requirements.txt
> ```

---

## 起動方法

```bash
streamlit run app.py
```

ブラウザで **http://localhost:8501** を開く。

### Docker で起動する

```bash
docker compose up -d --build    # 起動（初回は Snort 3 のビルドに時間がかかります）
docker compose logs -f syslog   # 受信サービスの様子を見る
docker compose down             # 停止（記録は syslog-data ボリュームに残ります）
```

| サービス | 接続先 |
|---|---|
| 画面 | http://localhost:8501 |
| REST API | http://localhost:8000/docs |
| syslog 受信 | UDP 514（機器の転送先に、Docker を動かしているホストの IP を指定） |

- syslog は受信専用のサービスが保存します。画面のサイドバーに「停止中」と出ていても受信しているので、「▶ 起動」は不要です。
- 受信したログに AI の解説は自動では付きません。ログの一覧やファイアウォールの判定は使えます。
- NetFlow・sFlow・SNMP Trap の受信ポートは公開していません。
- 画面と API に認証はありません。信頼できるネットワークの中だけで使ってください。
- 時刻は日本時間です。変えるときは `TZ=UTC docker compose up -d` のように指定します。

---

## AI解析エンジンの設定

### A. Claude API（有償・高品質）

Anthropic の API キーが必要です（claude.ai Pro とは別契約）。

```bash
# 環境変数に設定
export ANTHROPIC_API_KEY="sk-ant-..."    # Linux/Mac
set ANTHROPIC_API_KEY=sk-ant-...         # Windows コマンドプロンプト
$env:ANTHROPIC_API_KEY="sk-ant-..."      # Windows PowerShell
```

取得先: https://console.anthropic.com

### B. Ollama（無料・完全ローカル・オフライン対応）

```bash
# 1. Ollama のインストール
#    Linux/Mac:
curl -fsSL https://ollama.com/install.sh | sh
#    Windows: https://ollama.com からインストーラーをダウンロード

# 2. モデルのダウンロード（日本語対応モデル推奨）
ollama pull gemma3          # Google製 日本語対応良好 (推奨)
ollama pull llama3          # Meta製 汎用
ollama pull elyza/llama3-jp # 日本語特化

# 3. Ollama サーバー起動（別ターミナルで）
ollama serve
```

Ollama が起動していれば、インターネットなしで完全ローカル動作します。

---

## syslog 受信ポートについて

| ポート | 必要権限 | 推奨 |
|--------|----------|------|
| 514 | root/管理者権限が必要 | 本番環境 |
| 5140 | 一般ユーザーで可 | ✅ 開発・テスト推奨 |

アプリのサイドバーでポート番号を変更できます。
機器側の転送先ポートも合わせて設定してください。

---

## 機器側 syslog 設定例

### Cisco IOS/IOS-XE (Catalyst)
```
(config)# logging host 192.168.x.x transport udp port 5140
(config)# logging trap informational
(config)# logging on
```

### Cisco NX-OS (Nexus)
```
(config)# logging server 192.168.x.x 6 use-vrf management
```

### FortiGate
```
config log syslogd setting
    set status enable
    set server "192.168.x.x"
    set port 5140
end
```

### Palo Alto Networks (PAN-OS)
```
Device > Server Profiles > Syslog で 192.168.x.x:5140 (UDP) を追加し、
Log Settings で System/Threat/Traffic 等のログをそのプロファイルに転送するよう設定
```

### 富士通 Si-R
```
syslog host 192.168.x.x
syslog facility local0
```

### APRESIA ApresiaLight
```
syslog-server 192.168.x.x
```

### RHEL/Linux (rsyslog)
```bash
# /etc/rsyslog.conf に追記
*.* @192.168.x.x:5140       # UDP転送
# systemctl restart rsyslog
```

### Windows: NXLog Community Edition（無料）

1. https://nxlog.co/downloads からダウンロード・インストール
2. `C:\Program Files\nxlog\conf\nxlog.conf` を編集:

```xml
<Output syslog_out>
  Module  om_udp
  Host    192.168.x.x
  Port    5140
  Exec    to_syslog_bsd();
</Output>

<Route eventlog_to_syslog>
  Path    eventlog => syslog_out
</Route>
```

3. NXLog サービスを再起動

### Windows: Winlogbeat（Elastic製・無料）

1. https://www.elastic.co/beats/winlogbeat からダウンロード
2. `winlogbeat.yml` を設定してサービス登録

---

## ファイル構成

```
syslog-analyzer/
├── app.py                  # Streamlit メインUI
├── syslog_server.py        # UDP syslog 受信サーバー
├── analyzer.py             # LLM 解析エンジン（Claude/Gemini/Groq/Ollama）
├── db.py                   # SQLite データベース管理
├── pcap_analyzer.py        # パケット解析・IPS検査・メールフィッシング検知等
├── demo_simulator.py       # デモデータ生成（syslog/NetFlow/pcap）
├── threat_log_summary.py   # UTM/IPSログの攻撃カテゴリ別サマリー集計
├── threat_intel.py         # 脅威インテリジェンス（abuse.ch等）照合
├── deception.py            # デセプション（おとりホスト）検知
├── site_stats.py           # 接続先サイト統計の蓄積・CSV/JSON出力（realtime_ids.py連携）
├── realtime_ids.py         # ライブキャプチャ常駐IDS（Windows/Linux/macOS対応、ラズパイ等で定点観測）
├── decoy_hosts.example.json # おとりホスト定義のサンプル（実設定はdecoy_hosts.jsonにローカル配置）
├── geoip.py                # GeoIP（監視対象国）判定
├── asn.py                  # ASN/クラウド・ISP判定
├── ai_service_domains.py   # 生成AIサービスのSNI/ホスト名判定
├── access_analytics.py     # 公開アプリの訪問者アクセス解析
├── access_security.py      # ブルートフォース/不正アクセス検知
├── firewall_judge.py       # FortiGate/Palo Altoの通信・脅威ログの判定
├── log_templates.py        # ログの型の自動抽出と、初めて出た型の検知
├── netflow_collector.py    # NetFlow集計
├── health_engine.py        # ヘルススコア算出
├── notifier.py             # Slack通知
├── check_all.py            # 構文/テスト/シグネチャの一括チェックスクリプト
├── requirements.txt        # pip インストールリスト
├── syslog.db               # ← 自動生成されるDBファイル
└── parsers/
    ├── __init__.py         # パーサーディスパッチャー
    ├── cisco_ios.py        # Cisco IOS/IOS-XE
    ├── cisco_nxos.py       # Cisco NX-OS
    ├── fortigate.py        # FortiGate
    ├── paloalto.py         # Palo Alto Networks (PAN-OS)
    ├── f5_bigip.py         # F5 BIG-IP LTM
    ├── fujitsu_sir.py      # 富士通 Si-R
    ├── fujitsu_ipcom.py    # 富士通 IPCOM
    ├── fujitsu_srs.py      # 富士通 SR-S
    ├── apresia.py          # APRESIA ApresiaLight
    ├── rhel.py             # RHEL/Linux
    └── windows.py          # Windows (NXLog/Winlogbeat)
```

---

## トラブルシューティング

| 症状 | 原因 | 対処 |
|------|------|------|
| `streamlit: command not found` | インストール未完了 | `pip install streamlit` |
| ポート514でエラー | 権限不足 | ポートを5140に変更 |
| Ollamaに繋がらない | サービス未起動 | `ollama serve` を実行 |
| ログが受信されない | FW/機器設定 | PC側のWindowsファイアウォールでUDP5140を許可 |
| 日本語が文字化け | エンコード問題 | ターミナルをUTF-8に設定 |
