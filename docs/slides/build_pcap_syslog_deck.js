// pcap / syslog でできることの図解スライド（日本語・英語）を生成する。
//   npm i pptxgenjs react react-dom react-icons sharp   （jszip は pptxgenjs と一緒に入る）
// 見た目は deck_style.js（使い方スライド build_usage_guide_deck.js と同じ作法）。
//   node docs/slides/build_pcap_syslog_deck.js ja docs/slides/pcap-syslog-capabilities.ja.pptx
//   node docs/slides/build_pcap_syslog_deck.js en docs/slides/pcap-syslog-capabilities.en.pptx
// 内容は docs/pcap-syslog-capabilities.{ja,en}.md と同じ（コードを読んで作成）。
const pptxgen = require("pptxgenjs");
const React = require("react");
const ReactDOMServer = require("react-dom/server");
const sharp = require("sharp");
const fa = require("react-icons/fa");
const { makeStyle, C: STYLE } = require("./deck_style.js");

const LANG = process.argv[2] === "en" ? "en" : "ja";
const OUT = process.argv[3] || `pcap-syslog-capabilities.${LANG}.pptx`;

// 色は使い方スライドと同じ（deck_style.js）
const COL = {
  ink: STYLE.ink, deep: STYLE.deep, paper: STYLE.paper, mist: STYLE.mist,
  amber: STYLE.amber, teal: STYLE.teal, red: STYLE.red, blue: STYLE.blue,
  gray: STYLE.gray, mint: STYLE.mint, line: STYLE.line, sand: STYLE.sand, rose: STYLE.rose, sky: STYLE.sky,
};
const THEME = {
  name: "Packets and Syslog",
  headFontFace: LANG === "ja" ? "メイリオ" : "Calibri",
  bodyFontFace: LANG === "ja" ? "メイリオ" : "Calibri",
  colors: {
    dk1: COL.ink, lt1: COL.paper, dk2: COL.deep, lt2: COL.mist,
    accent1: COL.amber, accent2: COL.teal, accent3: COL.red,
    accent4: COL.blue, accent5: COL.gray, accent6: COL.mint,
    hlink: COL.teal, folHlink: COL.gray,
  },
};

const T = {
  ja: {
    deckTitle: "パケットキャプチャと syslog 受信でできること",
    coverTitle: "パケットキャプチャと\nsyslog 受信でできること",
    sub: "syslog-analyzer（NetScore AI）の機能を図解",
    date: "2026年12月 ・ コードを読んで作成",
    advent: "🎄 クリスマス・アドベントカレンダー 2026 向け",
    xmas: "🎄 メリークリスマス！",
    foot: "syslog-analyzer ・ pcap と syslog でできること",
    s2: "全体像：pcap と syslog、2つの入り口",
    in: "入力", eng: "解析エンジン", out: "見られるもの",
    inputs: ["pcap / pcapng（zip・gz も可）", "機器 flash から SSH/SCP", "ライブキャプチャ（realtime_ids.py）", "syslog（UDP 514 / 5140）", "SNMP Trap ・ REST API ・ show log"],
    engines: ["pcap_analyzer.py\n約20種のプロトコルを解析", "parsers/\n11ベンダーを自動判別", "analyzer.py（LLM・任意）\nClaude / Gemini / Groq / Ollama"],
    outputs: ["📦 パケット解析タブ", "📋 ログビューア", "🤖 AI 診断・💬 AI チャット", "ATT&CK Navigator ・ CSV"],
    s2note: "pcap 側と syslog 側は単独でも使え、3か所でつながる（ライブ IDS → syslog、pcap 内の syslog、ICMP Redirect の統合診断）",
    s3: "pcap の取り込み方は5通り、解析エンジンは1つ",
    ways: [["FaFileUpload", "アップロード", ".pcap/.pcapng/.cap、zip・gz は自動解凍"], ["FaServer", "機器から直接取得", "flash の pcap を一覧 → SSH/SCP"], ["FaPlayCircle", "デモシミュレーター", "CTF 練習問題などのシナリオ"], ["FaPlug", "MCP サーバー", "Claude Desktop からローカル pcap"], ["FaSatelliteDish", "realtime_ids.py", "N 秒ごとにライブキャプチャ"]],
    engineBox: "analyze_pcap()\n＋ 無線\n＋ TCP ストリーム\n＋ メール添付検査",
    outsTitle: "結果の行き先",
    outs3: ["Streamlit の 📦 パケット解析タブ", "MCP ツールの JSON 応答", "新しい検知だけ syslog 送信（既定30秒・重複なし）"],
    s3note: "どの経路でも同じ pcap_analyzer.py を使うので、検知内容は一致する",
    s4: "pcap からできることは7分類",
    cats: [["FaChartBar", "① 通信の全体像", "時系列・フロー・会話・トップトーカー・フィルター・grep"], ["FaTools", "② 障害の切り分け", "TCP・ICMP Redirect・ARP・OSPF・DNS・DHCP・TLS・IPsec・VoIP"], ["FaShieldAlt", "③ セキュリティ検知", "シグネチャ・アノマリ・振る舞い・脅威インテリジェンス・リスクスコア"], ["FaLock", "④ 暗号化通信の外形", "SNI・JA3/JA4・QUIC・VPN・生成AI宛・無線・Modbus"], ["FaFlag", "⑤ フォレンジック", "CTF にも。ストリーム再構成・ファイル抽出・画像・多段デコード"], ["FaRobot", "⑥ AI 診断・外部連携", "AI 診断・チャット・tshark・llmshark・MCP"], ["FaBalanceScale", "⑦ Suricata / Snort", "同じ pcap を外部 IDS にかけ、組み込みの検知と通信ごとに比べる"]],
    s5: "② ネットワーク障害の切り分け",
    layers: [["L2 / L3", ["ARP：同じ IP の MAC が変わる", "ICMP Redirect：件/分・ルーター別", "IP フラグメント・RIP", "OSPF Hello 不一致（エリア/タイマー/認証）"]], ["TCP", ["RST 多発・再送多発", "SYN に応答なし（接続失敗）", "ゼロウィンドウ", "原因の切り分け：受信側の逼迫 vs 経路の輻輳"]], ["サービス", ["DNS：NXDOMAIN・SERVFAIL・遅延", "DHCP：NAK・DECLINE・無応答", "HTTP 4xx/5xx ・ TLS Alert・古い TLS", "SSH・IPsec の鍵交換 ・ VoIP の MOS"]]],
    s5note: "OSPF・IPsec の不一致には、解決方法と確認コマンド（Cisco / Junos）が付く",
    s6: "③ セキュリティ検知は「重なり」でリスクを数値化",
    sec: [["シグネチャ型", "既知攻撃パターン（組み込み46件、機器の脆弱性含む＋Snort/ET をルールどおりに照合）・YARA"], ["アノマリ型", "各種スキャン（SYN・FIN/NULL/Xmas・UDP・ping/ARP）・SYN フラッド・DNS トンネリング・ICMP 持ち出し・脆弱性スキャン"], ["振る舞い型", "横展開8手口・C2 ビーコニング（揺らぎ・UDP も）・ワーム的拡散・大容量持ち出し・TLS の外形の異常"], ["照合", "脅威インテリジェンス（abuse.ch / CINS）・GeoIP・ASN/クラウド判定"]],
    risk: "ホスト別リスクスコア 0–100",
    nav: "MITRE ATT&CK Navigator\nレイヤー JSON",
    s6note: "ほかに Web 診断らしい動き（401/403 多発・珍しい HTTP メソッド）と、メールのフィッシング（添付・ヘッダー・リンク）も検査",
    s7: "④ 暗号化通信は復号せず、外形から見る",
    meta: [["FaKey", "TLS", "SNI 付きセッション。443 以外のポートの TLS も検出"], ["FaFingerprint", "フィンガープリント", "JA3 / JA4、同じ JA3 で多数の宛先、既知の悪性 JA3・SNI なし"], ["FaBolt", "QUIC / HTTP3", "RFC 9001 の手順で Initial 鍵を導出し SNI を取得"], ["FaRoute", "VPN / トンネル", "WireGuard・OpenVPN・IPsec の ESP フロー"], ["FaRobot", "生成 AI サービス宛", "AI サービス識別と Whisper Leak 型の露出検知"], ["FaWifi", "無線・産業用", "802.11 の SSID・deauth・EAPOL・PMKID、Modbus 書込"]],
    s8: "⑤ CTF・フォレンジック：パケットからフラグへ",
    ctf: ["パケット", "TCP ストリーム\n再構成", "ファイル\nカービング", "画像フォレンジック\n末尾追記・ポリグロット\nEXIF・LSB"],
    ctf2: [["flag{...} / Base64 の検出", "全パケットから候補を拾い、Base64 は自動デコード"], ["多段エンコードの自動デコード", "Base64・Hex・URL・gzip・zlib・ROT13 を数段"], ["プロトコル不明の通信", "id / session の語を検出し、同じ ID 値の使い回しを突き合わせ"]],
    s9: "⑥ AI 診断と外部ツール連携",
    aiHead: ["機能", "内容", "条件"],
    ai: [["🤖 AI 診断", "全検知を横断した総合レポート", "LLM の設定"], ["🕵️ エージェント診断", "LLM が ID 突き合わせを自分で深掘り", "Claude 設定時"], ["🔬 複数モデル比較", "ローカルの複数モデルで診断を並べる", "Ollama に2モデル以上"], ["💬 AI チャット", "解析結果に自然言語で質問", "LLM の設定"], ["🦈 tshark / llmshark", "Expert Info・プロトコル階層 / TTFT・トークン間遅延", "別途インストール"], ["🧪 Suricata / Snort", "外部 IDS にかけて組み込みの検知と比べる（⑦）", "どちらかが入っている環境"], ["🧩 MCP サーバー", "解析・フィッシング検査・grep などをツール化", "pip install mcp"]],
    s9b: "⑦ Suricata / Snort と並べて見る",
    exPcap: "pcap",
    exBuilt: "組み込みの検知\npcap_analyzer.py",
    exExt: "Suricata / Snort をその場で実行\nまたは結果ファイルを取り込む\n（eve.json・alert_json・fast.log）",
    exCmp: "⚖️ 通信ごとに\n比べる",
    exRes: ["両方で検知", "外部のみ（見逃し候補）", "組み込みのみ（誤検知候補）"],
    exHead: ["動かす場所", "Suricata", "Snort"],
    exRows: [["クラウド版（Streamlit Cloud）", "✅ メモリを抑えた設定", "✗ 結果ファイルの取り込みのみ"], ["Docker", "✅", "✅ Snort 3 を同梱（ビルド未確認）"], ["ローカル", "自分で入れれば使える", "自分で入れれば使える"]],
    s9bnote: "ルール（ET Open・Snort 3 Community）はリポジトリに入れず、初回に取得して24時間キャッシュ",
    secTest: "検証",
    s9c: "テスト用 pcap 41本で検知を確かめた",
    stats: [["41/41", "syslog-analyzer", "組み込みの検知すべて"], ["24/24", "Suricata 7", "テスト用ルールのある攻撃"], ["24/24", "Snort 2", "テスト用ルールのある攻撃"], ["17/24", "内蔵ルールエンジン", "7本は IP ヘッダーだけのルールで対象外"]],
    benign: "普通の通信 6本は、どのエンジンでも誤検知なし",
    gh: ["PR ごとに\nGitHub Actions", "Suricata・Snort\nを入れる", "ET Open・SSLBL\nJA3 を取得", "41本すべて確認\n結果を表に"],
    s9cnote: "ビーコン・TLS の外形などルールで書けない 11本は syslog-analyzer だけで確認。見つかった 2つの誤りは修正済み",
    s10: "syslog 受信：受けて、判別して、保存する",
    pipe: [["FaNetworkWired", "機器", "Cisco・FortiGate\nPalo Alto・Si-R など"], ["FaInbox", "UDP で受信", "514 / 5140\nsyslog_server.py"], ["FaTags", "ベンダー判別", "11種のパーサー\n重要度・タグ付け"], ["FaLayerGroup", "キュー", "最大1000件\n満杯時は破棄して計数"], ["FaBrain", "AI 解析", "任意・DLP でマスク\nLLM-as-a-Judge"], ["FaDatabase", "SQLite", "ログビューアへ"]],
    s10note: "LLM は Claude → Gemini → Groq → Ollama の順に自動で切り替え、全部だめならルールベースの説明。SNMP Trap も同じ流れ",
    vendorsLbl: "自動判別の順：",
    vendors: "NX-OS → IOS/IOS-XE → IPCOM → SR-S → Si-R → FortiGate → Palo Alto → F5 → APRESIA → Windows → RHEL → 汎用",
    s11: "syslog 受信後に見られるもの",
    views: [["FaList", "ログ一覧・検索", "フィルター、5秒ごとの自動更新"], ["FaUserSecret", "不正アクセス検知", "同じ攻撃元からの認証失敗の集中、失敗直後の成功＝突破の疑い（直近1時間）"], ["FaCrosshairs", "攻撃サマリー", "FortiGate / Palo Alto の UTM・IPS ログをカテゴリ別に集計、未遮断も"], ["FaLayerGroup", "一括 AI 分析", "フィルター中の最大200件をまとめて診断（Splunk 風）"], ["FaSearch", "1件ずつの AI 解析", "何が起きたか・影響・推奨対応"], ["FaHeartbeat", "ヘルス診断・照合", "直近 syslog を SNMP 値と一緒に LLM へ、ICMP Redirect の照合"]],
    s11note: "show log の貼り付けは各行を「バグ疑い / 運用・設定 / 情報」に分類。REST API（POST /api/logs）からも投入できる",
    s12: "pcap と syslog がつながる3か所",
    lanes: [["① ライブ IDS → syslog", ["realtime_ids.py\nN 秒ごとに取得", "analyze_pcap()", "新しい検知だけ\nIDS-LATERAL など", "syslog で送信\nログビューアで受信"]], ["② pcap の中の syslog", ["pcap 内の\nsyslog パケット", "parsers/ で\nベンダー別に解析"]], ["③ ICMP Redirect 統合診断", ["pcap の件数", "syslog のタグ", "SNMP カウンタ", "統合 AI 診断"]]],
    s13: "注意点と制約",
    cav: ["TLS/SSL は復号しない（SNI・宛先・量・タイミングから検知）", "検知はヒューリスティック。誤検知・見逃しがあるので目で確認する", "組み込み IPS シグネチャは46件。ルールセットと JA3 一覧はリポジトリに入れず、使うときに取得", "組み込みエンジンは ET の flowbits を読めず、2ルールが普通の Web 通信に一部一致（Suricata は問題なし）", "Docker イメージの Snort 3 のビルドは、まだ実行して確かめていない", "産業用は Modbus TCP のみ。syslog は UDP のみ（試すなら5140）", "Slack 通知は SNMP の閾値アラートから。syslog 受信だけでは送らない", "クラウド版では syslog / SNMP を受信できない。ローカル起動が必要"],
    note: "コードを読んで作成。図の機能はこの資料のために実行して確かめていない",
  },
  en: {
    deckTitle: "What packet captures and received syslog can do",
    coverTitle: "What packet captures and\nreceived syslog can do",
    sub: "syslog-analyzer (NetScore AI), illustrated",
    date: "December 2026 · written from the code",
    advent: "🎄 For a 2026 Christmas Advent Calendar",
    xmas: "🎄 Merry Christmas!",
    foot: "syslog-analyzer · pcap and syslog capabilities",
    s2: "Big picture: two ways in, pcap and syslog",
    in: "Inputs", eng: "Engines", out: "What you see",
    inputs: ["pcap / pcapng (zip, gz too)", "From device flash over SSH/SCP", "Live capture (realtime_ids.py)", "syslog (UDP 514 / 5140)", "SNMP Trap · REST API · show log"],
    engines: ["pcap_analyzer.py\nabout 20 protocols", "parsers/\n11 vendors auto-detected", "analyzer.py (LLM, optional)\nClaude / Gemini / Groq / Ollama"],
    outputs: ["📦 Packet analysis tab", "📋 Log viewer", "🤖 AI diagnosis · 💬 AI chat", "ATT&CK Navigator · CSV"],
    s2note: "Each side works alone, and they meet in three places: live IDS → syslog, syslog inside a pcap, combined ICMP Redirect diagnosis",
    s3: "Five ways to load a pcap, one engine",
    ways: [["FaFileUpload", "Upload", ".pcap/.pcapng/.cap; zip and gz unpacked"], ["FaServer", "Pull from a device", "List pcaps on flash → SSH/SCP"], ["FaPlayCircle", "Demo simulator", "Scenarios such as the CTF set"], ["FaPlug", "MCP server", "Local pcap from Claude Desktop"], ["FaSatelliteDish", "realtime_ids.py", "Live capture every N seconds"]],
    engineBox: "analyze_pcap()\n+ wireless, TCP streams\n+ mail attachment scan",
    outsTitle: "Where results go",
    outs3: ["📦 Packet analysis tab in Streamlit", "JSON replies from MCP tools", "Only new detections as syslog (30 s default, no repeats)"],
    s3note: "Every path uses the same pcap_analyzer.py, so the detections match",
    s4: "Seven things a pcap can tell you",
    cats: [["FaChartBar", "① Traffic overview", "Timeline, flows, conversations, top talkers, filter, grep"], ["FaTools", "② Troubleshooting", "TCP, ICMP Redirect, ARP, OSPF, DNS, DHCP, TLS, IPsec, VoIP"], ["FaShieldAlt", "③ Security detection", "Signature, anomaly, behavior, threat intel, risk score"], ["FaLock", "④ Encrypted-traffic metadata", "SNI, JA3/JA4, QUIC, VPN, AI services, wireless, Modbus"], ["FaFlag", "⑤ CTF / forensics", "Stream reassembly, file carving, images, multi-layer decoding"], ["FaRobot", "⑥ AI and external tools", "AI diagnosis, chat, tshark, llmshark, MCP"], ["FaBalanceScale", "⑦ Suricata / Snort", "Run the same pcap through an external IDS and compare per flow"]],
    s5: "② Network troubleshooting",
    layers: [["L2 / L3", ["ARP: MAC for an IP changes", "ICMP Redirect: per minute, per router", "IP fragments, RIP", "OSPF Hello mismatch (area/timers/auth)"]], ["TCP", ["RST storms, heavy retransmission", "SYN with no SYN-ACK", "Zero window", "Cause: receiver pressure vs path congestion"]], ["Services", ["DNS: NXDOMAIN, SERVFAIL, slow", "DHCP: NAK, DECLINE, no reply", "HTTP 4xx/5xx · TLS alerts, old TLS", "SSH and IPsec key exchange · VoIP MOS"]]],
    s5note: "OSPF and IPsec mismatches come with a fix and the commands to check it (Cisco / Junos)",
    s6: "③ Security: overlapping signs become a risk score",
    sec: [["Signature", "Known attack patterns (46 built in, device CVEs too, + Snort/ET rules evaluated as written), YARA"], ["Anomaly", "Scans (SYN, FIN/NULL/Xmas, UDP, ping/ARP), SYN flood, DNS tunneling, ICMP exfiltration, vulnerability scanning"], ["Behavior", "8 lateral-movement techniques, C2 beaconing (jitter, UDP), worm-like spread, large exfiltration, TLS metadata anomalies"], ["Lookups", "Threat intel (abuse.ch / CINS), GeoIP, ASN and cloud provider"]],
    risk: "Per-host risk score 0–100",
    nav: "MITRE ATT&CK Navigator\nlayer JSON",
    s6note: "It also flags web-assessment activity (401/403 bursts, unusual HTTP methods) and mail phishing (attachments, headers, links)",
    s7: "④ Encrypted traffic is read from the outside, not decrypted",
    meta: [["FaKey", "TLS", "Sessions with SNI, including TLS on ports other than 443"], ["FaFingerprint", "Fingerprints", "JA3 / JA4; one JA3 reaching many hosts; known-bad JA3, no SNI"], ["FaBolt", "QUIC / HTTP3", "Derives Initial keys as in RFC 9001 and reads the SNI"], ["FaRoute", "VPN / tunnels", "WireGuard, OpenVPN, IPsec ESP flows"], ["FaRobot", "Generative-AI services", "Recognizes AI services; flags Whisper Leak-style exposure"], ["FaWifi", "Wireless, industrial", "802.11 SSIDs, deauth, EAPOL, PMKID; Modbus writes"]],
    s8: "⑤ CTF / forensics: from packets to files and flags",
    ctf: ["Packets", "TCP stream\nreassembly", "File\ncarving", "Image forensics\ntrailing data, polyglots\nEXIF, LSB"],
    ctf2: [["flag{...} / Base64 detection", "Finds candidates in every packet and decodes Base64"], ["Automatic multi-layer decoding", "Several rounds of Base64, Hex, URL, gzip, zlib, ROT13"], ["Unknown protocols", "Spots id / session words and matches reused ID values"]],
    s9: "⑥ AI diagnosis and external tools",
    aiHead: ["Feature", "What it does", "Needs"],
    ai: [["🤖 AI diagnosis", "One report across all detections", "An LLM configured"], ["🕵️ Agentic diagnosis", "The LLM digs into ID correlation itself", "Claude configured"], ["🔬 Multi-model", "Compare several local models", "2+ Ollama models"], ["💬 AI chat", "Ask about the results in plain language", "An LLM configured"], ["🦈 tshark / llmshark", "Expert Info, protocol hierarchy / TTFT, inter-token latency", "Installed separately"], ["🧪 Suricata / Snort", "Compare an external IDS with the built-in detection (⑦)", "Either installed"], ["🧩 MCP server", "Analysis, phishing scan, grep and more as tools", "pip install mcp"]],
    s9b: "⑦ Run Suricata / Snort side by side",
    exPcap: "pcap",
    exBuilt: "Built-in detection\npcap_analyzer.py",
    exExt: "Run Suricata / Snort here\nor import a result file\n(eve.json, alert_json, fast.log)",
    exCmp: "⚖️ Compare\nper flow",
    exRes: ["Both detected", "External only (possible miss)", "Built-in only (possible false positive)"],
    exHead: ["Where it runs", "Suricata", "Snort"],
    exRows: [["Cloud (Streamlit Cloud)", "✅ Low-memory profile", "✗ Import result files only"], ["Docker", "✅", "✅ Snort 3 in the image (build unverified)"], ["Local", "If you install it", "If you install it"]],
    s9bnote: "Rules (ET Open, Snort 3 Community) aren't in the repo: fetched on first use and cached for 24 hours",
    secTest: "Testing",
    s9c: "41 test pcaps confirm the detection",
    stats: [["41/41", "syslog-analyzer", "All built-in detection"], ["24/24", "Suricata 7", "Attacks with a test rule"], ["24/24", "Snort 2", "Attacks with a test rule"], ["17/24", "Built-in rule engine", "7 are IP-header-only rules it doesn't cover"]],
    benign: "No engine flags any of the 6 normal-traffic captures",
    gh: ["GitHub Actions\non every PR", "Install\nSuricata, Snort", "Fetch ET Open,\nSSLBL JA3", "Check all 41,\nwrite the table"],
    s9cnote: "11 behaviour cases (beacons, TLS shape and more) can't be written as rules, so only syslog-analyzer is checked; 2 bugs found were fixed",
    s10: "Receiving syslog: receive, identify, store",
    pipe: [["FaNetworkWired", "Device", "Cisco, FortiGate\nPalo Alto, Si-R, etc."], ["FaInbox", "UDP receive", "514 / 5140\nsyslog_server.py"], ["FaTags", "Vendor detect", "11 parsers\nseverity and tags"], ["FaLayerGroup", "Queue", "Max 1000\ndrops counted"], ["FaBrain", "AI (optional)", "DLP masking\nLLM-as-a-Judge"], ["FaDatabase", "SQLite", "To the log viewer"]],
    s10note: "The LLM falls back Claude → Gemini → Groq → Ollama; if all fail, a rule-based explanation is used. SNMP Traps take the same path",
    vendorsLbl: "Detection order: ",
    vendors: "NX-OS → IOS/IOS-XE → IPCOM → SR-S → Si-R → FortiGate → Palo Alto → F5 → APRESIA → Windows → RHEL → generic",
    s11: "What you see after receiving syslog",
    views: [["FaList", "Log list and search", "Filters, auto refresh every 5 seconds"], ["FaUserSecret", "Intrusion alerts", "Auth failures piling up from one attacker; a success right after = possible breach (last hour)"], ["FaCrosshairs", "Attack summary", "FortiGate / Palo Alto UTM and IPS logs by category, including unblocked"], ["FaLayerGroup", "Bulk AI analysis", "Up to 200 filtered logs diagnosed together (Splunk-style)"], ["FaSearch", "Per-log AI analysis", "What happened, impact, recommended action"], ["FaHeartbeat", "Health and cross-checks", "Recent syslog goes to the LLM with SNMP values; ICMP Redirect cross-check"]],
    s11note: "Pasted show log lines are sorted into likely bug / operations / info. Logs can also come in over the REST API (POST /api/logs)",
    s12: "Three places where pcap and syslog meet",
    lanes: [["① Live IDS → syslog", ["realtime_ids.py\ncaptures every N s", "analyze_pcap()", "Only new detections\nIDS-LATERAL etc.", "Sent as syslog\nreceived by log viewer"]], ["② syslog inside a pcap", ["syslog packets\nin the capture", "Parsed per vendor\nby parsers/"]], ["③ Combined ICMP Redirect", ["pcap count", "syslog tag", "SNMP counter", "Combined AI diagnosis"]]],
    s13: "Limits and caveats",
    cav: ["TLS/SSL is not decrypted (SNI, destination, volume, timing only)", "Detections are heuristics; expect false positives and misses", "46 built-in IPS signatures; rulesets and the JA3 list aren't in the repo, they're fetched when used", "The built-in engine can't read ET flowbits, so 2 rules partly match normal web traffic (Suricata is fine)", "The Snort 3 build in the Docker image hasn't been run and checked yet", "Industrial warnings: Modbus TCP only. syslog is UDP only (try port 5140)", "Slack alerts come from SNMP thresholds, not from received syslog", "The cloud version cannot receive syslog or SNMP; run it locally"],
    note: "Written by reading the code. The features shown were not run for this deck",
  },
}[LANG];

async function icon(name, color, size = 256) {
  const svg = ReactDOMServer.renderToStaticMarkup(React.createElement(fa[name], { color: "#" + color, size: String(size) }));
  const buf = await sharp(Buffer.from(svg)).png().toBuffer();
  return "image/png;base64," + buf.toString("base64");
}

(async () => {
  const pres = new pptxgen();
  pres.title = T.deckTitle;
  pres.author = "Claude Code";
  // 見た目は deck_style.js（使い方スライド build_usage_guide_deck.js と同じ作法、13.33 x 7.5 in）
  const st = makeStyle(pres, { font: THEME.headFontFace, footer: T.foot });
  const C = st.C;

  // 各スライドの中身は 10 x 5.625 のときの座標で書いてあるので、本文の領域へ写して置く
  const kx = 12.1 / 9.0, ky = 1.24, kf = 1.22;
  const X = (x) => 0.6 + (x - 0.5) * kx, Y = (y) => 1.6 + (y - 0.95) * ky;
  const mapOpts = (o = {}) => {
    o = Object.assign({ fontFace: THEME.bodyFontFace }, o);
    if ("x" in o) o.x = X(o.x); if ("y" in o) o.y = Y(o.y);
    if ("w" in o) o.w *= kx; if ("h" in o) o.h *= ky;
    if (o.fontSize) o.fontSize = Math.round(o.fontSize * kf * 10) / 10;
    if (o.colW) o.colW = o.colW.map((v) => v * kx);
    if (o.rowH) o.rowH *= ky;
    return o;
  };
  const mapRuns = (t) => Array.isArray(t) ? t.map((r) => (r.options && r.options.fontSize ? Object.assign({}, r, { options: Object.assign({}, r.options, { fontSize: Math.round(r.options.fontSize * kf * 10) / 10 }) }) : r)) : t;
  const wrap = (s) => ({
    raw: s,
    addText: (t, o) => s.addText(mapRuns(t), mapOpts(o)),
    addShape: (n, o) => s.addShape(n, mapOpts(o)),
    addImage: (o) => s.addImage(mapOpts(o)),
    addTable: (rows, o) => s.addTable(rows, mapOpts(o)),
  });

  const sec = (title) => pres.addSection({ title });
  const content = (title, section) => wrap(st.base(title, { section }));
  const light = [COL.mist, COL.paper];
  const box = (s, x, y, w, h, text, o = {}) => s.addText(text, {
    shape: o.round === false ? pres.shapes.RECTANGLE : pres.shapes.ROUNDED_RECTANGLE, rectRadius: 0.12,
    x, y, w, h, fill: { color: o.fill || COL.mist }, line: { color: o.line || (light.includes(o.fill || COL.mist) ? C.line : o.fill), width: 1 },
    color: o.color || COL.ink, fontSize: o.size || 11, bold: !!o.bold, align: o.align || "center", valign: "middle",
    margin: o.margin ?? 4, isTextBox: true, objectName: o.name,
  });
  // 太いアンバーの矢印。幅・高さが負の図形は PowerPoint が読み込めないので、上向き・左向きは反転で表す
  const arrow = (s, x1, y1, x2, y2) => s.addShape(pres.shapes.LINE, {
    x: Math.min(x1, x2), y: Math.min(y1, y2), w: Math.max(Math.abs(x2 - x1), 0.001), h: Math.max(Math.abs(y2 - y1), 0.001),
    flipH: x2 < x1, flipV: y2 < y1, line: { color: COL.amber, width: 3, endArrowType: "triangle" },
  });
  // 補足は下の薄い帯に（足元のフッターと重ならない高さで止める）
  const note = (s, text, y = 4.8) => {
    const yy = Math.min(Y(y), 6.35);
    st.box(s.raw, 0.6, yy, 12.1, 0.52, C.mist, C.line);
    st.txt(s.raw, text, 0.75, yy, 11.8, 0.52, { fontSize: 12.5, color: C.sub, valign: "middle", fit: "shrink", italic: LANG !== "ja" });
  };
  const iconCircle = async (s, name, x, y, d, bg, fg = COL.paper) => {
    s.addShape(pres.shapes.OVAL, { x, y, w: d, h: d, fill: { color: bg }, line: { color: bg } });
    s.addImage({ data: await icon(name, fg), x: x + d * 0.22, y: y + d * 0.22, w: d * 0.56, h: d * 0.56 });
  };

  // 1. Title
  sec(LANG === "ja" ? "はじめに" : "Intro");
  {
    const s = st.base(null, { dark: true, section: LANG === "ja" ? "はじめに" : "Intro" });
    s.addImage({ data: await icon("FaProjectDiagram", COL.amber), x: 0.7, y: 0.75, w: 0.7, h: 0.7 });
    st.txt(s, T.coverTitle || T.deckTitle, 0.7, 1.6, 6.8, 2.0, { fontSize: 38, bold: true, color: C.paper });
    st.txt(s, T.sub, 0.7, 3.7, 6.5, 0.8, { fontSize: 18, color: C.pale });
    st.txt(s, T.advent, 0.7, 4.75, 6.5, 0.5, { fontSize: 15, bold: true, color: C.amber });
    st.txt(s, T.date, 0.7, 5.25, 6.5, 0.5, { fontSize: 13, color: "8FB3B6" });
    // 右の絵: pcap と syslog の入り口 → 解析 → 見られるもの
    const ins = [[".pcap", T.inputs[0]], ["syslog", T.inputs[3]]];
    ins.forEach((t, i) => {
      const y = 1.5 + i * 2.2;
      st.box(s, 7.6, y, 1.9, 1.2, "D6E3E4");
      st.txt(s, t[0], 7.6, y + 0.12, 1.9, 0.45, { fontSize: 17, bold: true, color: C.deep, align: "center" });
      st.txt(s, t[1], 7.65, y + 0.55, 1.8, 0.6, { fontSize: 10.5, color: C.sub, align: "center", fit: "shrink" });
      st.arrow(s, 9.55, y + 0.6, 10.05, 2.95 + i * 0.5);
    });
    st.windowPic(s, 10.1, 2.2, 2.6, 2.2, "0B3036");
    [C.green, C.amber, C.red].forEach((c, i) => s.addShape(pres.shapes.OVAL, { x: 10.3 + i * 0.45, y: 2.6, w: 0.32, h: 0.32, fill: { color: c }, line: { color: c } }));
    [3.2, 3.45, 3.7, 3.95].forEach((y, i) => s.addShape(pres.shapes.RECTANGLE, { x: 10.3, y, w: [2.0, 1.5, 1.8, 1.2][i], h: 0.12, fill: { color: i === 1 ? C.red : "7FC9BD" }, line: { color: C.paper, width: 0 } }));
    st.box(s, 10.1, 4.85, 2.6, 0.9, C.amber);
    st.txt(s, T.outputs[2], 10.1, 4.85, 2.6, 0.9, { fontSize: 13, bold: true, align: "center", valign: "middle", fit: "shrink" });
    st.arrow(s, 11.4, 4.45, 11.4, 4.8);
  }

  // 2. Big picture
  {
    const s = content(T.s2, LANG === "ja" ? "はじめに" : "Intro");
    const cx = [0.5, 3.75, 7.0], cw = [2.75, 2.75, 2.5];
    [T.in, T.eng, T.out].forEach((h, i) => s.addText(h, { x: cx[i], y: 0.95, w: cw[i], h: 0.3, fontSize: 12, bold: true, color: COL.teal, margin: 0, isTextBox: true }));
    T.inputs.forEach((t, i) => box(s, cx[0], 1.3 + i * 0.66, cw[0], 0.54, t, { fill: i < 3 ? COL.sky : COL.sand, size: 11, align: "left", margin: 6 }));
    T.engines.forEach((t, i) => box(s, cx[1], 1.4 + i * 1.08, cw[1], 0.92, t, { fill: i === 2 ? COL.mist : COL.deep, color: i === 2 ? COL.ink : COL.paper, size: 11, bold: i !== 2 }));
    T.outputs.forEach((t, i) => box(s, cx[2], 1.4 + i * 0.82, cw[2], 0.66, t, { fill: COL.mint, size: 11 }));
    arrow(s, 3.3, 1.9, 3.7, 1.86); arrow(s, 3.3, 3.2, 3.7, 2.95);
    arrow(s, 6.55, 1.86, 6.95, 1.73); arrow(s, 6.55, 2.95, 6.95, 2.55); arrow(s, 6.55, 4.0, 6.95, 3.4);
    note(s, T.s2note, 4.72);
  }

  // 3. Ways to load a pcap
  sec("pcap");
  {
    const s = content(T.s3, "pcap");
    for (const [i, [ic, h, d]] of T.ways.entries()) {
      const y = 1.0 + i * 0.75;
      await iconCircle(s, ic, 0.5, y + 0.06, 0.5, COL.teal);
      s.addText([{ text: h, options: { bold: true, fontSize: 12, color: COL.ink, breakLine: true } }, { text: d, options: { fontSize: 10, color: COL.gray } }], { x: 1.1, y, w: 2.9, h: 0.62, margin: 0, valign: "middle", isTextBox: true });
      arrow(s, 4.05, y + 0.31, 4.55, 2.85);
    }
    box(s, 4.6, 2.2, 2.1, 1.3, T.engineBox, { fill: COL.deep, color: COL.paper, size: 12, bold: true });
    s.addText(T.outsTitle, { x: 7.1, y: 1.15, w: 2.4, h: 0.3, fontSize: 12, bold: true, color: COL.teal, margin: 0, isTextBox: true });
    T.outs3.forEach((t, i) => { box(s, 7.1, 1.55 + i * 0.95, 2.4, 0.8, t, { fill: i === 2 ? COL.sand : COL.mint, size: 11 }); arrow(s, 6.75, 2.85, 7.05, 1.95 + i * 0.95); });
    note(s, T.s3note, 4.78);
  }

  // 4. Seven categories (4 + 3 cards)
  {
    const s = content(T.s4, "pcap");
    const tints = [COL.sky, COL.sand, COL.rose, COL.mint, COL.mist, COL.sky, COL.sand];
    const icol = [COL.blue, COL.amber, COL.red, COL.teal, COL.gray, COL.blue, COL.amber];
    for (const [i, [ic, h, d]] of T.cats.entries()) {
      const x = 0.5 + (i % 4) * 2.3, y = 0.95 + Math.floor(i / 4) * 2.07;
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w: 2.1, h: 1.95, rectRadius: 0.1, fill: { color: tints[i] }, line: { color: tints[i] } });
      s.addShape(pres.shapes.RECTANGLE, { x: x + 0.02, y: y + 0.02, w: 2.06, h: 0.07, fill: { color: icol[i] }, line: { color: icol[i] } });
      await iconCircle(s, ic, x + 0.15, y + 0.15, 0.45, icol[i]);
      s.addText(h, { x: x + 0.15, y: y + 0.65, w: 1.85, h: 0.5, fontSize: LANG === "ja" ? 11.5 : 12, bold: true, color: COL.ink, margin: 0, valign: "middle", isTextBox: true });
      s.addText(d, { x: x + 0.15, y: y + 1.2, w: 1.85, h: 0.7, fontSize: 10, color: COL.ink, margin: 0, valign: "top", isTextBox: true });
    }
  }

  // 5. Troubleshooting
  {
    const s = content(T.s5, "pcap");
    const fills = [COL.sky, COL.sand, COL.mint];
    T.layers.forEach(([h, items], i) => {
      const x = 0.5 + i * 3.05;
      box(s, x, 1.0, 2.85, 0.45, h, { fill: COL.deep, color: COL.paper, bold: true, size: 13 });
      items.forEach((t, j) => box(s, x, 1.6 + j * 0.75, 2.85, 0.62, t, { fill: fills[i], size: 11, align: "left", margin: 8 }));
    });
    note(s, T.s5note, 4.65);
  }

  // 6. Security
  {
    const s = content(T.s6, "pcap");
    const fills = [COL.rose, COL.sand, COL.sky, COL.mint];
    T.sec.forEach(([h, d], i) => {
      const y = 1.0 + i * 0.85;
      box(s, 0.5, y, 1.5, 0.72, h, { fill: COL.deep, color: COL.paper, bold: true, size: 12 });
      box(s, 2.05, y, 3.95, 0.72, d, { fill: fills[i], size: 11, align: "left", margin: 8 });
      arrow(s, 6.05, y + 0.36, 6.5, 2.55);
    });
    box(s, 6.55, 2.05, 2.95, 1.0, T.risk, { fill: COL.red, color: COL.paper, bold: true, size: 14 });
    arrow(s, 8.0, 3.1, 8.0, 3.5);
    box(s, 6.55, 3.55, 2.95, 0.8, T.nav, { fill: COL.mist, size: 11 });
    note(s, T.s6note, 4.5);
  }

  // 7. Encrypted metadata
  {
    const s = content(T.s7, "pcap");
    for (const [i, [ic, h, d]] of T.meta.entries()) {
      const x = 0.5 + (i % 2) * 4.6, y = 1.05 + Math.floor(i / 2) * 1.2;
      await iconCircle(s, ic, x, y + 0.1, 0.6, i % 2 ? COL.teal : COL.blue);
      s.addText([{ text: h, options: { bold: true, fontSize: 13, color: COL.ink, breakLine: true } }, { text: d, options: { fontSize: 11, color: COL.gray } }], { x: x + 0.75, y, w: 3.6, h: 0.85, margin: 0, valign: "middle", isTextBox: true });
    }
  }

  // 8. CTF
  {
    const s = content(T.s8, "pcap");
    const xs = [0.5, 2.6, 4.7, 6.8], ws = [1.6, 1.6, 1.6, 2.7];
    T.ctf.forEach((t, i) => { box(s, xs[i], 1.05, ws[i], 1.15, t, { fill: i === 0 ? COL.deep : COL.mint, color: i === 0 ? COL.paper : COL.ink, bold: i === 0, size: 11 }); if (i) arrow(s, xs[i - 1] + ws[i - 1] + 0.05, 1.62, xs[i] - 0.05, 1.62); });
    for (const [i, [h, d]] of T.ctf2.entries()) {
      const y = 2.55 + i * 0.72;
      await iconCircle(s, ["FaFlag", "FaUnlockAlt", "FaLink"][i], 0.5, y + 0.05, 0.5, COL.amber);
      s.addText([{ text: h + "  ", options: { bold: true, fontSize: 13, color: COL.ink } }, { text: d, options: { fontSize: 11, color: COL.gray } }], { x: 1.15, y, w: 8.35, h: 0.6, margin: 0, valign: "middle", isTextBox: true });
    }
  }

  // 9. AI & tools
  {
    const s = content(T.s9, "pcap");
    const hdr = T.aiHead.map((t) => ({ text: t, options: { bold: true, color: COL.paper, fill: { color: COL.deep } } }));
    const rows = T.ai.map((r, i) => r.map((t, j) => ({ text: t, options: { bold: j === 0, fill: { color: i % 2 ? COL.paper : COL.mist } } })));
    s.addTable([hdr, ...rows], { x: 0.5, y: 1.0, w: 9.0, colW: [2.3, 4.6, 2.1], fontSize: 11, color: COL.ink, border: { type: "solid", pt: 0.5, color: "D5DEDF" }, rowH: 0.48, valign: "middle", margin: 0.06 });
  }

  // 9b. External IDS
  {
    const s = content(T.s9b, "pcap");
    box(s, 0.5, 1.45, 1.1, 0.8, T.exPcap, { fill: COL.deep, color: COL.paper, bold: true, size: 13 });
    box(s, 2.0, 0.95, 2.9, 0.7, T.exBuilt, { fill: COL.mint, size: 11 });
    box(s, 2.0, 1.85, 2.9, 1.0, T.exExt, { fill: COL.sand, size: 11 });
    arrow(s, 1.65, 1.75, 1.95, 1.3); arrow(s, 1.65, 1.95, 1.95, 2.35);
    box(s, 5.3, 1.4, 1.5, 0.9, T.exCmp, { fill: COL.deep, color: COL.paper, bold: true, size: 12 });
    arrow(s, 4.95, 1.3, 5.25, 1.7); arrow(s, 4.95, 2.35, 5.25, 2.0);
    T.exRes.forEach((t, i) => { box(s, 7.2, 0.95 + i * 0.68, 2.3, 0.56, t, { fill: [COL.mint, COL.sand, COL.sky][i], size: 10.5, bold: i === 0 }); arrow(s, 6.85, 1.85, 7.15, 1.23 + i * 0.68); });
    const hdr = T.exHead.map((t) => ({ text: t, options: { bold: true, color: COL.paper, fill: { color: COL.deep } } }));
    const rows = T.exRows.map((r, i) => r.map((t, j) => ({ text: t, options: { bold: j === 0, fill: { color: i % 2 ? COL.paper : COL.mist } } })));
    s.addTable([hdr, ...rows], { x: 0.5, y: 3.1, w: 9.0, colW: [2.8, 2.8, 3.4], fontSize: 11, color: COL.ink, border: { type: "solid", pt: 0.5, color: "D5DEDF" }, rowH: 0.36, valign: "middle", margin: 0.06 });
    note(s, T.s9bnote, 4.75);
  }

  // 9c. Test pcaps
  sec(T.secTest);
  {
    const s = content(T.s9c, T.secTest);
    T.stats.forEach(([n, h, d], i) => {
      const x = 0.5 + i * 2.3;
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y: 1.0, w: 2.1, h: 1.75, rectRadius: 0.1, fill: { color: i === 0 ? COL.deep : COL.mist }, line: { color: i === 0 ? COL.deep : COL.mist } });
      s.addText(n, { x: x + 0.1, y: 1.05, w: 1.9, h: 0.7, fontSize: 32, bold: true, color: i === 0 ? COL.amber : COL.teal, align: "center", margin: 0, valign: "middle", isTextBox: true });
      s.addText(h, { x: x + 0.1, y: 1.78, w: 1.9, h: 0.35, fontSize: 12, bold: true, color: i === 0 ? COL.paper : COL.ink, align: "center", margin: 0, valign: "middle", isTextBox: true });
      s.addText(d, { x: x + 0.1, y: 2.13, w: 1.9, h: 0.55, fontSize: 10, color: i === 0 ? COL.mint : COL.gray, align: "center", margin: 0, valign: "top", isTextBox: true });
    });
    await iconCircle(s, "FaCheckCircle", 0.5, 2.92, 0.4, COL.teal);
    s.addText(T.benign, { x: 1.05, y: 2.92, w: 8.45, h: 0.4, fontSize: 13, bold: true, color: COL.ink, margin: 0, valign: "middle", isTextBox: true });
    await iconCircle(s, "FaGithub", 0.5, 3.6, 0.5, COL.deep);
    T.gh.forEach((t, i) => { const x = 1.2 + i * 2.1; box(s, x, 3.5, 1.8, 0.7, t, { fill: i === 3 ? COL.amber : COL.sky, size: 10.5, bold: i === 3 }); if (i) arrow(s, x - 0.27, 3.85, x - 0.03, 3.85); });
    note(s, T.s9cnote, 4.45);
  }

  // 10. syslog pipeline
  sec("syslog");
  {
    const s = content(T.s10, "syslog");
    for (const [i, [ic, h, d]] of T.pipe.entries()) {
      const x = 0.5 + i * 1.53;
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y: 1.05, w: 1.33, h: 2.1, rectRadius: 0.1, fill: { color: i === 4 ? COL.sand : i === 5 ? COL.mint : COL.mist }, line: { color: COL.mist } });
      await iconCircle(s, ic, x + 0.37, 1.2, 0.6, i === 4 ? COL.amber : COL.teal);
      s.addText(h, { x: x + 0.05, y: 1.9, w: 1.23, h: 0.4, fontSize: 12, bold: true, color: COL.ink, align: "center", margin: 0, isTextBox: true });
      s.addText(d, { x: x + 0.05, y: 2.3, w: 1.23, h: 0.75, fontSize: 10, color: COL.gray, align: "center", valign: "top", margin: 0, isTextBox: true });
      if (i) arrow(s, x - 0.18, 2.1, x - 0.02, 2.1);
    }
    s.addText([{ text: T.vendorsLbl, options: { bold: true, color: COL.teal } }, { text: T.vendors, options: { color: COL.ink } }], { x: 0.5, y: 3.4, w: 9.0, h: 0.6, fontSize: 11, margin: 6, fill: { color: COL.sky }, valign: "middle", isTextBox: true });
    note(s, T.s10note, 4.2);
  }

  // 11. syslog views
  {
    const s = content(T.s11, "syslog");
    for (const [i, [ic, h, d]] of T.views.entries()) {
      const x = 0.5 + (i % 3) * 3.05, y = 1.0 + Math.floor(i / 3) * 1.65;
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w: 2.85, h: 1.5, rectRadius: 0.1, fill: { color: COL.mist }, line: { color: COL.mist } });
      await iconCircle(s, ic, x + 0.15, y + 0.15, 0.45, [COL.blue, COL.red, COL.red, COL.amber, COL.teal, COL.teal][i]);
      s.addText(h, { x: x + 0.7, y: y + 0.15, w: 2.05, h: 0.45, fontSize: 13, bold: true, color: COL.ink, margin: 0, valign: "middle", isTextBox: true });
      s.addText(d, { x: x + 0.15, y: y + 0.65, w: 2.6, h: 0.8, fontSize: 10.5, color: COL.ink, margin: 0, valign: "top", isTextBox: true });
    }
    note(s, T.s11note, 4.4);
  }

  // 12. Links
  sec(LANG === "ja" ? "連携と注意点" : "Links and limits");
  {
    const s = content(T.s12, LANG === "ja" ? "連携と注意点" : "Links and limits");
    T.lanes.forEach(([h, steps], i) => {
      const y = 1.0 + i * 1.3;
      box(s, 0.5, y, 2.0, 1.05, h, { fill: COL.deep, color: COL.paper, bold: true, size: 12 });
      const n = steps.length, gap = 0.3, w = (9.5 - 2.75 - gap * (n - 1)) / n;
      steps.forEach((t, j) => {
        const x = 2.75 + j * (w + gap);
        const last = i === 2 && j === n - 1;
        box(s, x, y + 0.1, w, 0.85, t, { fill: last ? COL.amber : [COL.sky, COL.mint, COL.sand][i], size: 10.5, bold: last });
        if (j && !(i === 2 && j < n - 1)) arrow(s, x - gap + 0.03, y + 0.52, x - 0.03, y + 0.52);
        if (j && i === 2 && j < n - 1) s.addText("+", { x: x - gap, y: y + 0.32, w: gap, h: 0.4, fontSize: 16, bold: true, color: COL.teal, align: "center", margin: 0, isTextBox: true });
      });
    });
  }

  // 13. Caveats
  {
    const sc = LANG === "ja" ? "連携と注意点" : "Links and limits";
    const s = st.base(T.s13, { section: sc });
    st.dots(s, T.cav, 0.65, 1.55, 12.0, 0.6, { fs: 15 });
    st.box(s, 0.6, 6.4, 12.1, 0.55, C.deep);
    st.txt(s, T.note, 0.8, 6.4, 8.5, 0.55, { fontSize: 12, color: C.pale, valign: "middle", italic: LANG !== "ja" });
    st.txt(s, T.xmas, 9.3, 6.4, 3.2, 0.55, { fontSize: 14, bold: true, color: C.amber, align: "right", valign: "middle" });
  }

  await st.save(OUT);
})();
