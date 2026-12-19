// syslog-analyzer の使い方（起動デモ）と 2026年12月の作業まとめのスライドを作る。
//   npm i pptxgenjs   （jszip は pptxgenjs と一緒に入る）
//   node docs/slides/build_usage_guide_deck.js docs/slides/usage-guide.ja.pptx
// 内容は README.md・docs/使い方ガイド.md・app.py・demo_simulator.py・test_pcaps/RESULTS.md と
// コミット履歴（PR #7〜#17）から。画面の絵はイメージで、実際の画面の写しではない。
const pptxgen = require("pptxgenjs");
const OUT = process.argv[2] || "usage-guide.ja.pptx";

const C = {
  ink: "16202A", deep: "0E3B43", deep2: "12505A", paper: "FFFFFF", mist: "EEF4F4",
  amber: "F2A541", teal: "1F8A7E", red: "C8433F", blue: "2F6690", gray: "5F6B7A",
  line: "CFDCDC", mint: "D9F0EC", sand: "FCEBD2", rose: "F6DEDD", sky: "DBE8F3",
  brown: "8A5A12", slate: "3D5560", wine: "7A3330", sub: "4D5B66", pale: "C9DCDC", green: "3ECF8E",
};
const F = "メイリオ";
const pptx = new pptxgen();
pptx.layout = "LAYOUT_WIDE"; // 13.33 x 7.5 in
pptx.title = "syslog-analyzer の使い方と12月のまとめ";
pptx.theme = { headFontFace: F, bodyFontFace: F };
const W = 13.333;
let page = 0;

function base(title, opt = {}) {
  const s = pptx.addSlide();
  page++;
  s.background = { color: opt.dark ? C.deep : C.paper };
  if (title) {
    s.addShape(pptx.ShapeType.rect, { x: 0, y: 0, w: W, h: 0.12, fill: { color: C.amber }, line: { color: C.amber } });
    s.addText(title, { x: 0.6, y: 0.32, w: W - 1.2, h: 0.75, fontFace: F, fontSize: 28, bold: true, color: opt.dark ? C.paper : C.deep, margin: 0 });
  }
  if (opt.lead) s.addText(opt.lead, { x: 0.6, y: 1.05, w: W - 1.2, h: 0.5, fontFace: F, fontSize: 15, color: opt.dark ? C.pale : C.sub, margin: 0 });
  s.addText(`syslog-analyzer ・ 使い方と12月のまとめ`, { x: 0.6, y: 7.05, w: 8, h: 0.3, fontFace: F, fontSize: 10, color: opt.dark ? "8FB3B6" : C.gray, margin: 0 });
  s.addText(String(page), { x: W - 1.1, y: 7.05, w: 0.5, h: 0.3, fontFace: F, fontSize: 10, color: opt.dark ? "8FB3B6" : C.gray, align: "right", margin: 0 });
  return s;
}
function box(s, x, y, w, h, fill, line) {
  s.addShape(pptx.ShapeType.roundRect, { x, y, w, h, rectRadius: 0.12, fill: { color: fill }, line: { color: line || fill, width: 1 } });
}
function txt(s, t, x, y, w, h, o = {}) {
  s.addText(t, Object.assign({ x, y, w, h, fontFace: F, fontSize: 14, color: C.ink, margin: 0.06, valign: "top" }, o));
}
function arrow(s, x1, y1, x2, y2, color) {
  // 幅・高さが負の図形は PowerPoint が読み込めないので、上向き・左向きは反転で表す
  s.addShape(pptx.ShapeType.line, {
    x: Math.min(x1, x2), y: Math.min(y1, y2), w: Math.abs(x2 - x1), h: Math.abs(y2 - y1),
    flipH: x2 < x1, flipV: y2 < y1,
    line: { color: color || C.amber, width: 3, endArrowType: "triangle" },
  });
}
function card(s, x, y, w, h, head, body, color, o = {}) {
  box(s, x, y, w, h, o.fill || C.paper, o.line || C.line);
  if (color) s.addShape(pptx.ShapeType.rect, { x: x + 0.02, y: y + 0.02, w: w - 0.04, h: 0.1, fill: { color }, line: { color } });
  txt(s, head, x + 0.15, y + 0.2, w - 0.3, 0.45, { fontSize: o.hs || 16, bold: true, color: o.hc || C.ink });
  txt(s, body, x + 0.15, y + 0.62, w - 0.3, h - 0.72, { fontSize: o.bs || 12.5, color: o.bc || C.sub });
}
function circleNum(s, n, x, y) {
  s.addShape(pptx.ShapeType.ellipse, { x, y, w: 0.42, h: 0.42, fill: { color: C.amber }, line: { color: C.amber } });
  txt(s, String(n), x, y, 0.42, 0.42, { fontSize: 15, bold: true, align: "center", valign: "middle", margin: 0 });
}
// 小さな画面の絵（ブラウザの窓）
function windowPic(s, x, y, w, h, color) {
  box(s, x, y, w, h, C.paper, "9AAFB2");
  s.addShape(pptx.ShapeType.rect, { x: x + 0.02, y: y + 0.02, w: w - 0.04, h: 0.22, fill: { color: color || C.deep2 }, line: { color: color || C.deep2 } });
}
function terminalPic(s, x, y, w, h, lines) {
  box(s, x, y, w, h, "0F1F23", "0F1F23");
  [C.red, C.amber, C.green].forEach((c, i) => s.addShape(pptx.ShapeType.ellipse, { x: x + 0.15 + i * 0.16, y: y + 0.12, w: 0.1, h: 0.1, fill: { color: c }, line: { color: c } }));
  txt(s, lines, x + 0.12, y + 0.32, w - 0.24, h - 0.4, { fontFace: "Consolas", fontSize: 12, color: "7FC9BD" });
}

// 1. 表紙
{
  const s = base(null, { dark: true });
  txt(s, "syslog-analyzer\nの使い方", 0.7, 1.3, 6.6, 2.2, { fontSize: 44, bold: true, color: C.paper });
  txt(s, "起動してデモを試すまでと、2026年12月にやったことのまとめ", 0.7, 3.6, 6.2, 0.9, { fontSize: 18, color: C.pale });
  txt(s, "Syslog AI アナライザー（NetScore AI） ・ 2026年12月\nREADME の順にそって、絵を先にまとめました", 0.7, 4.8, 6.4, 0.9, { fontSize: 13, color: "8FB3B6" });
  // 右の絵: 3つの入り口 → アプリ → AI
  const ins = [["ルーター・スイッチ", "SNMP"], ["syslog", "ログ"], [".pcap", "パケット"]];
  ins.forEach((t, i) => {
    const y = 1.3 + i * 1.6;
    box(s, 7.5, y, 1.8, 1.0, "D6E3E4", "D6E3E4");
    txt(s, t[0], 7.5, y + 0.15, 1.8, 0.4, { fontSize: 13, bold: true, color: C.deep, align: "center" });
    txt(s, t[1], 7.5, y + 0.52, 1.8, 0.35, { fontSize: 11, color: C.sub, align: "center" });
    arrow(s, 9.35, y + 0.5, 9.9, 3.3 + (i - 1) * 0.3);
  });
  windowPic(s, 9.95, 2.3, 1.9, 2.1, "0B3036");
  s.addShape(pptx.ShapeType.ellipse, { x: 10.2, y: 2.8, w: 0.36, h: 0.36, fill: { color: C.green }, line: { color: C.green } });
  s.addShape(pptx.ShapeType.ellipse, { x: 10.7, y: 2.8, w: 0.36, h: 0.36, fill: { color: C.amber }, line: { color: C.amber } });
  [3.4, 3.65, 3.9].forEach((y, i) => s.addShape(pptx.ShapeType.rect, { x: 10.15, y, w: [1.4, 1.1, 1.3][i], h: 0.12, fill: { color: ["7FC9BD", C.red, "7FC9BD"][i] }, line: { color: "FFFFFF", width: 0 } }));
  box(s, 10.6, 4.65, 2.3, 1.2, C.amber);
  txt(s, "AI が日本語で\n「何が起きているか」", 10.6, 4.75, 2.3, 1.0, { fontSize: 13, bold: true, align: "center", valign: "middle" });
  arrow(s, 11.0, 4.45, 11.3, 4.6);
}

// 2. できること
{
  const s = base("できることは7系統", { lead: "README の「できること（概要）」より。全部を使う必要はなく、ログだけ・pcap だけでも使えます。" });
  const sys = [
    [C.blue, "🩺 状態監視", "SNMP で機器の CPU・メモリ・回線を集め、信号機とグラフで表示。しきい値でアラート。"],
    [C.teal, "📜 ログ解析", "syslog・show logging を AI が日本語で診断し、バグ / 運用 / 情報に仕分け。UTM・IPS のログは攻撃の種類ごとに集計。"],
    [C.red, "📦 パケット解析", "pcap から障害・スキャン・横展開・C2・フィッシングなどを検知し、AI が診断。CTF 向けの機能も。"],
    [C.deep, "🌊 フロー・経路", "NetFlow の集計、トポロジーの自動検出、応答時間の監視。"],
    [C.brown, "🗂️ 機器コンフィグ", "正常な設定として登録し、AI 診断の手がかりに。FortiGate は AI が設定をレビュー。"],
    [C.slate, "📊 アクセス解析", "公開アプリの訪問者数と国別の内訳を自前で記録（IP アドレスは保存しない）。"],
    [C.wine, "🔔 通知", "危険な水準で Slack に自動通知（同じ項目は最短30分おき）。"],
  ];
  sys.forEach((v, i) => {
    const col = i % 4, row = Math.floor(i / 4);
    card(s, 0.6 + col * 3.07, 1.75 + row * 2.55, 2.9, 2.35, v[1], v[2], v[0], { bs: 13.5 });
  });
  box(s, 0.6 + 3 * 3.07, 1.75 + 2.55, 2.9, 2.35, C.deep);
  txt(s, "AI は 4 種類から選べる\nGemini / Groq（無料枠）\nClaude / Ollama（完全ローカル）", 0.75 + 3 * 3.07, 1.95 + 2.55, 2.6, 2.0, { fontSize: 14, bold: true, color: C.paper });
}

// 3. 使い方は2つ
{
  const s = base("使い方は2つ：ブラウザで試すか、自分の PC で動かすか", { lead: "まず触るならブラウザ版。自分の機器からログや SNMP を受け取るなら、自分の PC で動かします。" });
  const cols = [
    [C.blue, "🌐 ブラウザで試す（クラウド版）", "netscore-ai.streamlit.app を開くだけ。インストールも登録もいらない。",
      [["○", "デモシミュレーター"], ["○", "pcap・ログのアップロード解析"], ["○", "AI 解析（Gemini / Groq / Claude）"], ["○", "主要クラウド・キャリアへの疎通"], ["×", "機器からの syslog / SNMP / NetFlow 受信"], ["×", "Ollama（自分の PC の AI）"]]],
    [C.teal, "💻 自分の PC で動かす（ローカル版）", "Python 3.10 以上で streamlit run app.py。全部の機能が使える。",
      [["○", "クラウド版でできることすべて"], ["○", "機器からの syslog（UDP 5140 / 514）"], ["○", "SNMP Trap・ポーリング、NetFlow"], ["○", "Ollama でネットなしの AI 解析"], ["○", "機器の flash から SSH/SCP で pcap"]]],
  ];
  cols.forEach((c, i) => {
    const x = 0.6 + i * 6.15;
    box(s, x, 1.75, 5.95, 4.9, C.mist, C.line);
    s.addShape(pptx.ShapeType.rect, { x, y: 1.75, w: 5.95, h: 0.62, fill: { color: c[0] }, line: { color: c[0] } });
    txt(s, c[1], x + 0.2, 1.83, 5.6, 0.5, { fontSize: 18, bold: true, color: C.paper });
    txt(s, c[2], x + 0.2, 2.5, 5.6, 0.7, { fontSize: 13, color: C.sub });
    c[3].forEach((r, j) => {
      const ok = r[0] === "○";
      s.addShape(pptx.ShapeType.ellipse, { x: x + 0.3, y: 3.3 + j * 0.52, w: 0.34, h: 0.34, fill: { color: ok ? C.teal : C.red }, line: { color: ok ? C.teal : C.red } });
      txt(s, ok ? "✓" : "×", x + 0.3, 3.3 + j * 0.52, 0.34, 0.34, { fontSize: 12, bold: true, color: C.paper, align: "center", valign: "middle", margin: 0 });
      txt(s, r[1], x + 0.8, 3.27 + j * 0.52, 5, 0.42, { fontSize: 14 });
    });
  });
  txt(s, "どちらで動いているかは自動で判定（決めたいときは環境変数 DEPLOY_MODE=cloud / local）", 0.6, 6.7, 12, 0.3, { fontSize: 11, color: C.gray });
}

// 4. 起動デモ 4ステップ
{
  const s = base("起動デモ：4ステップで「動いた」まで", { lead: "実機がなくても、デモシミュレーターがログ・NetFlow・pcap を作るので、すぐに全部の画面を試せます。" });
  const xs = [0.6, 3.75, 6.9, 10.05], w = 2.95;
  // 絵
  terminalPic(s, xs[0], 1.8, w, 1.8, "$ pip install -r\n  requirements.txt");
  terminalPic(s, xs[1], 1.8, 1.55, 1.8, "$ streamlit\n  run app.py");
  arrow(s, xs[1] + 1.6, 2.7, xs[1] + 1.85, 2.7);
  windowPic(s, xs[1] + 1.9, 1.8, 1.05, 1.8);
  txt(s, "localhost\n:8501", xs[1] + 1.9, 2.4, 1.05, 0.7, { fontSize: 11, bold: true, color: C.deep2, align: "center" });
  windowPic(s, xs[2], 1.8, w, 1.8);
  box(s, xs[2] + 0.1, 2.1, 1.2, 1.4, "E3EEEE", "E3EEEE");
  txt(s, "🎮 デモ", xs[2] + 0.15, 2.12, 1.1, 0.3, { fontSize: 10, bold: true, color: C.deep });
  box(s, xs[2] + 0.18, 2.45, 1.04, 0.3, C.paper, "9AAFB2");
  txt(s, "DDoS 攻撃 ▾", xs[2] + 0.2, 2.46, 1.0, 0.28, { fontSize: 9 });
  box(s, xs[2] + 0.18, 2.88, 1.04, 0.38, C.amber);
  txt(s, "▶ データ生成", xs[2] + 0.18, 2.9, 1.04, 0.34, { fontSize: 9.5, bold: true, align: "center", valign: "middle", margin: 0 });
  windowPic(s, xs[3], 1.8, w, 1.8);
  box(s, xs[3] + 0.12, 2.12, w - 0.24, 0.32, C.mint);
  txt(s, "✅ デモの pcap を解析済みです", xs[3] + 0.15, 2.13, w - 0.3, 0.3, { fontSize: 10, bold: true, color: C.deep });
  box(s, xs[3] + 0.12, 2.52, w - 0.24, 0.24, C.rose);
  txt(s, "ポートスキャン  high", xs[3] + 0.15, 2.52, 2.4, 0.24, { fontSize: 9, color: "8A2B28" });
  box(s, xs[3] + 0.12, 2.82, w - 0.24, 0.24, C.sand);
  txt(s, "SYN フラッド", xs[3] + 0.15, 2.82, 2.4, 0.24, { fontSize: 9, color: "7A5214" });
  box(s, xs[3] + 0.12, 3.15, 1.3, 0.32, C.deep2);
  txt(s, "🤖 AI診断実行", xs[3] + 0.12, 3.16, 1.3, 0.3, { fontSize: 9, bold: true, color: C.paper, align: "center", valign: "middle", margin: 0 });
  const st = [
    ["部品を入れる", "リポジトリのフォルダで pip install -r requirements.txt。仮想環境（venv）がおすすめ。"],
    ["起動して開く", "streamlit run app.py → ブラウザで http://localhost:8501。Windows は start_analyzer.bat をダブルクリックでも（Ollama も起動）。"],
    ["シナリオを選んで生成", "サイドバー「🎮 デモシミュレーター」でシナリオを選び「▶ データ生成」。syslog・NetFlow・pcap がまとめてできる。"],
    ["各タブで結果を見る", "「📦 パケット解析」はダウンロード不要で解析済み。「📋 ログビューア」にログ。AI を設定していれば「🤖 AI診断実行」。"],
  ];
  st.forEach((t, i) => {
    circleNum(s, i + 1, xs[i], 3.8);
    txt(s, t[0], xs[i] + 0.5, 3.8, w - 0.5, 0.45, { fontSize: 16, bold: true });
    txt(s, t[1], xs[i], 4.35, w, 1.9, { fontSize: 12.5, color: C.sub });
  });
  box(s, 0.6, 6.25, 12.1, 0.62, C.mist, C.line);
  txt(s, "生成が終わると「生成完了 — syslog: ○件 | NetFlow: ○件 | pcap: ○ KB」と表示。デモの pcap は「💾 demo.pcap をダウンロード」で保存も可（任意）。", 0.75, 6.3, 11.8, 0.52, { fontSize: 12, color: C.sub, valign: "middle" });
}

// 5. 起動のしかた3通り
{
  const s = base("起動のしかたは3通り", { lead: "いちばん手軽なのはコマンド2つ。Docker なら画面・API・syslog 受信が別々のコンテナで立ちます。" });
  terminalPic(s, 0.6, 1.8, 5.9, 2.6, "cd syslog-analyzer\npython -m venv venv\nsource venv/bin/activate\n  # Windows は venv\\Scripts\\activate\npip install -r requirements.txt\nstreamlit run app.py");
  txt(s, "① コマンドで（Windows / macOS / Linux）", 0.6, 4.5, 5.9, 0.4, { fontSize: 16, bold: true });
  txt(s, "ブラウザで http://localhost:8501。サイドバーで syslog の受信ポートを変えられる。", 0.6, 4.95, 5.9, 0.8, { fontSize: 13, color: C.sub });
  card(s, 6.8, 1.8, 5.9, 1.9, "② start_analyzer.bat（Windows）", "ダブルクリックするだけ。Ollama が動いていなければ先に起動してから、アプリを立ち上げる。", C.teal);
  card(s, 6.8, 3.9, 5.9, 2.8, "③ docker compose up", "", C.blue);
  [["画面", "streamlit", "8501"], ["REST API", "FastAPI", "8000"], ["syslog 受信", "UDP", "514"]].forEach((r, i) => {
    box(s, 7.0 + i * 1.85, 4.55, 1.7, 1.5, C.sky, C.sky);
    txt(s, r[0], 7.0 + i * 1.85, 4.62, 1.7, 0.4, { fontSize: 13, bold: true, align: "center", color: C.deep });
    txt(s, r[1], 7.0 + i * 1.85, 5.0, 1.7, 0.35, { fontSize: 11, align: "center", color: C.sub });
    txt(s, r[2], 7.0 + i * 1.85, 5.35, 1.7, 0.55, { fontSize: 22, bold: true, align: "center", color: C.blue });
  });
  txt(s, "データは syslog-data ボリュームの DB を3つで共有", 7.0, 6.15, 5.5, 0.4, { fontSize: 11, color: C.gray });
}

// 6. デモシナリオ
{
  const s = base("デモシナリオは17本。目的で選ぶ", { lead: "demo_simulator.py の17本を4つに分けました。迷ったら「📦 パケットキャプチャー総合サンプル」がおすすめ。" });
  const g = [
    [C.amber, "まずは全体を見る", ["🟢 通常運用", "📦 パケットキャプチャー総合サンプル ★おすすめ"]],
    [C.blue, "ネットワーク障害の切り分け", ["🟠 BGPネイバーダウン → 自動復旧", "🟡 ICMPリダイレクト多発", "📞 VoIP品質劣化", "🔴 DDoS攻撃（スキャン + SYNフラッド）"]],
    [C.teal, "機器ごとのログを見る", ["🔀 Cisco Catalyst", "🖥️ Cisco IOS", "🅵 F5 BIG-IP", "🛡️ Palo Alto", "🧱 FortiGate", "📡 富士通 Si-R"]],
    [C.red, "セキュリティと練習", ["🛡️ Web攻撃/侵入試行", "🦠 マルウェア挙動", "🕵️ 横展開手口カタログ（8手口）", "🔑 セッションID使い回し", "🚩 CTF練習問題"]],
  ];
  g.forEach((v, i) => {
    const x = 0.6 + i * 3.07;
    box(s, x, 1.75, 2.9, 5.1, C.mist, C.line);
    s.addShape(pptx.ShapeType.rect, { x, y: 1.75, w: 2.9, h: 0.55, fill: { color: v[0] }, line: { color: v[0] } });
    txt(s, v[1], x + 0.1, 1.8, 2.7, 0.45, { fontSize: 13.5, bold: true, color: i === 0 ? C.ink : C.paper, valign: "middle" });
    v[2].forEach((c, j) => {
      box(s, x + 0.15, 2.5 + j * 0.68, 2.6, 0.56, C.paper, C.line);
      txt(s, c, x + 0.22, 2.52 + j * 0.68, 2.5, 0.52, { fontSize: 12, valign: "middle" });
    });
  });
}

// 7. AI の選び方
{
  const s = base("AI エンジンは「お金・速さ・ネット」で選ぶ", { lead: "サイドバー「🤖 AI解析エンジン」の「解析モード」で選ぶ。AI なしでも検知は動き、AI は結果を日本語で説明する役。" });
  const q = [
    ["迷っている／いくつかキーを入れた", "🔄 自動", "Claude → Gemini → Groq → Ollama の順に試し、失敗したら次へ", C.deep],
    ["無料で、品質も欲しい", "✨ Gemini", "無料枠あり。キーは Google AI Studio", C.blue],
    ["無料で、とにかく速く", "⚡ Groq", "無料枠あり・高速。キーは console.groq.com", C.teal],
    ["品質を最優先／エージェント診断を使いたい", "☁️ Claude", "有償。キーは console.anthropic.com", C.brown],
    ["ネットに出したくない（ローカル版だけ）", "🏠 Ollama", "無料・完全ローカル。例: ollama pull gemma3", C.slate],
    ["AI はいらない、速く検知だけ", "⛔ AI解析なし", "検知と集計だけを表示", C.wine],
  ];
  q.forEach((r, i) => {
    const y = 1.72 + i * 0.78;
    box(s, 0.6, y, 4.9, 0.66, C.mist, C.line);
    txt(s, r[0], 0.75, y, 4.7, 0.66, { fontSize: 14, valign: "middle" });
    arrow(s, 5.6, y + 0.33, 6.2, y + 0.33);
    box(s, 6.3, y, 6.4, 0.66, r[3]);
    txt(s, r[1], 6.45, y, 1.9, 0.66, { fontSize: 15, bold: true, color: C.paper, valign: "middle" });
    txt(s, r[2], 8.3, y, 4.3, 0.66, { fontSize: 12, color: C.paper, valign: "middle" });
  });
  txt(s, "キーはローカル版なら「🔑 APIキー設定」から（~/.syslog_analyzer/settings.json に保存）。クラウドに公開しているときは画面に入れず、Streamlit Cloud の Settings → Secrets へ。AI に送る前にパスワードや鍵は自動で伏せる（送信前 DLP）。", 0.6, 6.45, 12.1, 0.55, { fontSize: 11.5, color: C.sub });
}

// 8. pcap を読むまで
{
  const s = base("pcap を入れて、結果を読むまで", { lead: "入れ方は3通り。どこから入れても同じ解析エンジンを通るので、結果の見方は同じ。" });
  const ins = [["① アップロード", ".pcap / .pcapng をドラッグ"], ["② 機器から取得", "flash の pcap を SSH/SCP"], ["③ デモで作る", "ダウンロード不要で解析済み"]];
  ins.forEach((t, i) => {
    const y = 1.85 + i * 1.5;
    card(s, 0.6, y, 3.0, 1.2, t[0], t[1], null, { hs: 15, bs: 12 });
    arrow(s, 3.65, y + 0.6, 4.25, 3.65);
  });
  box(s, 4.3, 3.0, 2.4, 1.3, C.deep);
  txt(s, "解析エンジン\npcap_analyzer.py", 4.3, 3.0, 2.4, 1.3, { fontSize: 14, bold: true, color: C.paper, align: "center", valign: "middle" });
  arrow(s, 6.75, 3.65, 7.25, 3.65);
  const rd = [
    [C.mint, "1 上のバナー", "「✅ ○○を解析済みです」で何を見ているか確認"],
    [C.sky, "2 全体像", "時系列・プロトコル分布・トップトーカー"],
    [C.sand, "3 障害", "TCP の RST・再送・SYN 無応答、DNS など"],
    [C.rose, "4 🛡️ IPS 検査", "シグネチャ・アノマリ・振る舞い → ホスト別リスク"],
    [C.amber, "5 🤖 AI診断実行", "全部をまとめて日本語のレポートに"],
  ];
  rd.forEach((r, i) => {
    const y = 1.75 + i * 0.98;
    box(s, 7.35, y, 5.35, 0.84, r[0]);
    txt(s, r[1], 7.5, y, 1.95, 0.84, { fontSize: 14, bold: true, valign: "middle" });
    txt(s, r[2], 9.4, y, 3.25, 0.84, { fontSize: 12, valign: "middle" });
  });
  txt(s, "上から順に読むと、何が起きたか → どこが危ないか → どうするか、の順になります。", 0.6, 6.55, 12, 0.35, { fontSize: 12, color: C.gray });
}

// 9. 読み方のコツ
{
  const s = base("結果を読むときのコツ", { lead: "パケット解析タブで知っておくと迷わない4つ。" });
  // リスクスコアのゲージ
  box(s, 0.6, 1.75, 6.0, 4.9, C.mist, C.line);
  txt(s, "ホスト別リスクスコア（0〜100 点）", 0.8, 1.9, 5.6, 0.45, { fontSize: 17, bold: true });
  txt(s, "検知を相手ごとに足し算。1つでは弱い兆候も、重なると高くなる。", 0.8, 2.4, 5.6, 0.6, { fontSize: 12.5, color: C.sub });
  const seg = [[0, 20, "D9E3E4", "低"], [20, 40, C.sand, "中 20〜"], [40, 70, "F7C98A", "高 40〜"], [70, 100, C.red, "重大 70〜"]];
  seg.forEach(g => {
    const x = 0.8 + g[0] / 100 * 5.6, w = (g[1] - g[0]) / 100 * 5.6;
    s.addShape(pptx.ShapeType.rect, { x, y: 3.15, w, h: 0.5, fill: { color: g[2] }, line: { color: C.paper, width: 1 } });
    txt(s, g[3], x, 3.68, w, 0.35, { fontSize: 11, align: "center", color: C.sub });
  });
  txt(s, "例（解説動画の仮想パケット）: ポートスキャン 20 ＋ C2 ビーコン 25 ＋ DNS トンネル 25 ＋ SNI なし 10 ＝ 80 点「重大」", 0.8, 4.25, 5.6, 0.9, { fontSize: 12.5 });
  s.addShape(pptx.ShapeType.line, { x: 0.8 + 0.8 * 5.6, y: 3.0, w: 0, h: 0.68, line: { color: C.ink, width: 2.5 } });
  txt(s, "80", 0.8 + 0.8 * 5.6 - 0.3, 2.68, 0.6, 0.3, { fontSize: 12, bold: true, align: "center" });
  txt(s, "スコアの計算は pcap_analyzer.py の重み付け。数字は docs/videos/story_pcap.py で再現できる。", 0.8, 5.35, 5.6, 0.8, { fontSize: 11, color: C.gray });
  card(s, 6.9, 1.75, 5.8, 1.5, "🧪 外部 IDS（Suricata / Snort）", "同じ pcap を本物の IDS にかけた結果を下に並べ、内蔵の検知と通信ごとに比べる。入っていなければ結果ファイルの取り込みだけ使える。", C.blue, { bs: 12 });
  card(s, 6.9, 3.45, 5.8, 1.5, "🚩 CTF / フォレンジック", "flag・Base64 の検出、TCP ストリームの再構成、ファイルの取り出し。デモの「🚩 CTF練習問題」に6種類の仕掛け。", C.red, { bs: 12 });
  card(s, 6.9, 5.15, 5.8, 1.5, "🔒 TLS は中身を見ない", "鍵がないので復号しない。宛先の名前（SNI）・指紋（JA3/JA4）・量・タイミングなど外形から判定する。", C.slate, { bs: 12 });
}

// 10. 画面の地図
{
  const s = base("画面の地図：14 のタブを5つに分けると", { lead: "上に並ぶタブ（app.py）を役割で色分け。最初は「📦 パケット解析」と「📋 ログビューア」だけで十分。" });
  const g = [
    [C.blue, "状態を見る", [["📊 品質ルーブリック", "ヘルス点数を信号機で"], ["📟 MRTG風", "速度計とグラフ"], ["📊 テレメトリ", "ログとメトリクスの推移"], ["📡 SNMPモニター", "Trap とポーリング"]]],
    [C.teal, "ログを読む", [["📋 ログビューア", "受信ログと一括 AI 分析"], ["📥 show log解析", "show logging を貼る"], ["☁️ クラウド監査ログ", "IAM・ストレージの異常"]]],
    [C.red, "通信を調べる", [["📦 パケット解析", "いちばん大事なタブ"], ["🌊 NetFlow", "トップトーカー・スキャン元"], ["🗺️ トポロジー", "LLDP / CDP から図に"], ["⏱️ 応答時間", "HTTP / Ping・IP SLA"]]],
    [C.brown, "準備する", [["🗂️ 機器コンフィグ", "正常な設定を登録"], ["📖 セットアップガイド", "機器側の設定例"]]],
    [C.slate, "AI に聞く", [["💬 AIチャット", "pcap・NetFlow の結果に質問"]]],
  ];
  g.forEach((v, i) => {
    const x = 0.6 + i * 2.46, w = 2.32;
    box(s, x, 1.75, w, 5.1, C.mist, C.line);
    s.addShape(pptx.ShapeType.rect, { x, y: 1.75, w, h: 0.55, fill: { color: v[0] }, line: { color: v[0] } });
    txt(s, v[1], x + 0.1, 1.78, w - 0.2, 0.5, { fontSize: 15, bold: true, color: C.paper, valign: "middle" });
    v[2].forEach((t, j) => {
      box(s, x + 0.12, 2.45 + j * 1.05, w - 0.24, 0.92, C.paper, C.line);
      txt(s, t[0], x + 0.17, 2.48 + j * 1.05, w - 0.34, 0.4, { fontSize: 12.5, bold: true });
      txt(s, t[1], x + 0.17, 2.86 + j * 1.05, w - 0.34, 0.45, { fontSize: 11, color: C.sub });
    });
  });
}

// 11. 実機をつなぐ
{
  const s = base("実機をつなぐ：機器の syslog を PC の 5140 番へ", { lead: "機器のログ送信先をこの PC に。514 番は管理者権限がいるので、試すときは 5140 番（サイドバーで変更可）。" });
  box(s, 0.6, 2.0, 2.4, 0.75, "D6E3E4");
  s.addShape(pptx.ShapeType.rect, { x: 0.6, y: 2.6, w: 2.4, h: 0.15, fill: { color: "8AA7AB" }, line: { color: "8AA7AB" } });
  txt(s, "Cisco・FortiGate・Si-R など", 0.4, 1.6, 2.8, 0.35, { fontSize: 12, bold: true, align: "center" });
  arrow(s, 3.1, 2.4, 7.4, 2.4);
  box(s, 4.2, 2.1, 2.3, 0.55, C.deep);
  txt(s, "UDP 5140（または 514）", 4.2, 2.1, 2.3, 0.55, { fontSize: 12, bold: true, color: C.paper, align: "center", valign: "middle" });
  windowPic(s, 7.5, 1.7, 2.6, 1.5);
  txt(s, "この PC の syslog-analyzer", 7.5, 1.72, 2.6, 0.22, { fontSize: 9, color: C.paper, align: "center", margin: 0 });
  [["7FC9BD", 2.0], [C.amber, 1.5], [C.red, 1.2]].forEach((r, i) => s.addShape(pptx.ShapeType.rect, { x: 7.7, y: 2.1 + i * 0.3, w: r[1], h: 0.14, fill: { color: r[0] }, line: { color: r[0] } }));
  arrow(s, 10.2, 2.45, 10.7, 2.45);
  txt(s, "📋 ログビューア\nバグ / 運用 / 情報に仕分け", 10.75, 2.05, 2.2, 0.8, { fontSize: 12, bold: true });
  terminalPic(s, 0.6, 3.6, 5.95, 2.1, "! Cisco IOS / IOS-XE\nlogging host 192.168.x.x transport udp port 5140\nlogging trap informational\nlogging on");
  terminalPic(s, 6.75, 3.6, 5.95, 2.1, "# FortiGate\nconfig log syslogd setting\n    set status enable\n    set server \"192.168.x.x\"\n    set port 5140\nend");
  txt(s, "ほかの機器（NX-OS・Palo Alto・Si-R・APRESIA・Linux・Windows）の例は README とアプリの「📖 セットアップガイド」タブ。届かないときは PC のファイアウォールで UDP 5140 を許可。", 0.6, 5.9, 12.1, 0.7, { fontSize: 12, color: C.sub });
}

// 12. 困ったとき
{
  const s = base("困ったとき", { lead: "README と使い方ガイドのトラブル表をまとめたもの。" });
  const H = { bold: true, color: C.paper, fill: { color: C.deep } };
  const rows = [
    [{ text: "こうなった", options: H }, { text: "原因", options: H }, { text: "こうする", options: H }],
    ["streamlit: command not found", "部品を入れていない", "pip install -r requirements.txt"],
    ["514 番でエラー", "管理者権限が足りない", "サイドバーでポートを 5140 に"],
    ["Ollama につながらない", "Ollama が起動していない", "ollama serve（サイドバーの起動ボタンでも）"],
    ["ログが届かない", "PC のファイアウォールか機器の設定", "UDP 5140 を許可し、機器の送信先を確認"],
    ["AI診断ボタンが押せない", "AI を設定していない", "「🔑 APIキー設定」で Gemini / Groq などを設定"],
    ["クラウドで SNMP などが出ない", "クラウド版は受信できない仕様", "ローカル版で動かす"],
    ["日本語が文字化け", "文字コード", "ターミナルを UTF-8 に"],
  ];
  s.addTable(rows, { x: 0.6, y: 1.75, w: 12.1, colW: [3.9, 3.7, 4.5], fontFace: F, fontSize: 13, color: C.ink, border: { type: "solid", color: C.line, pt: 1 }, rowH: 0.6, valign: "middle", fill: { color: C.paper } });
}

// 13. 区切り: 12月
{
  const s = base("2026年12月にやったこと", { dark: true, lead: "12月14日の昼から15日の深夜1時半（JST）までに PR を11本マージ（#7〜#17）。テーマは「検知を増やす → 本物の IDS と比べる → テストで確かめる → 伝える」。" });
  const k = [["34→46", "内蔵 IPS シグネチャ", "機器とサーバーの CVE 向けに12本追加。検知テスト 26/26。"], ["2つ", "外部 IDS とつながった", "Suricata と Snort の結果を pcap タブで表示・比較。"], ["41/41", "テスト用 pcap", "攻撃35本・普通の通信6本。修正前は 39/41。"], ["3件", "見つけて直したバグ", "誤検知1・見逃し1・ルールの回数条件の無視1。"]];
  k.forEach((v, i) => {
    const x = 0.6 + i * 3.07;
    box(s, x, 2.3, 2.9, 3.4, "13434C", "285F68");
    txt(s, v[0], x + 0.15, 2.5, 2.6, 1.0, { fontSize: 40, bold: true, color: C.amber });
    txt(s, v[1], x + 0.15, 3.6, 2.6, 0.5, { fontSize: 17, bold: true, color: C.paper });
    txt(s, v[2], x + 0.15, 4.15, 2.6, 1.4, { fontSize: 14, color: C.pale });
  });
}

// 14. 年表
{
  const s = base("年表：12月14日〜19日", { lead: "時刻はマージした時刻（JST）。PR 番号はリポジトリの番号。" });
  const tl = [
    ["12/14 12:27", "#8・#7", "IPS シグネチャを増やす・図解", "機器とサーバーの CVE 向けシグネチャ12本（34→46）と取り込み手順書。「pcap と syslog でできること」の図解（日英）。"],
    ["12/14 12:37", "#9〜#11", "Suricata / Snort とつなぐ", "pcap タブに外部IDSエンジン。結果ファイルの取り込み、Cloud・Docker に Suricata、ET Open の自動取得、Docker に Snort 3。"],
    ["12/14 12:59", "#12", "内蔵の検知エンジンを強くする", "ルールを条件どおりに照合。各種スキャン・揺らぐビーコン・TLS の外形。テスト44件。"],
    ["12/14 13:18", "#13・#14", "テスト用 pcap 41本で確かめる", "本体・内蔵ルール・Suricata・Snort で確認、バグ3件を修正。Actions で ET Open と SSLBL の JA3。"],
    ["12/14 20:05", "#15", "図解を最新に", "Suricata / Snort とテスト用 pcap を図解に追加。"],
    ["12/15 01:27", "#16・#17", "解説動画", "pcap 解析のしくみを仮想パケットで。ナレーション VOICEVOX:冥鳴ひまり。"],
    ["12/19", "記事", "英語記事2本目の下書き", "テスト用 pcap とバグ3件の話（dev.to 向け、未公開）。"],
  ];
  s.addShape(pptx.ShapeType.line, { x: 2.45, y: 1.75, w: 0, h: 5.15, line: { color: C.line, width: 3 } });
  tl.forEach((e, i) => {
    const y = 1.7 + i * 0.74;
    txt(s, e[0], 0.5, y + 0.06, 1.75, 0.4, { fontSize: 12.5, bold: true, color: C.brown, align: "right" });
    s.addShape(pptx.ShapeType.ellipse, { x: 2.32, y: y + 0.12, w: 0.26, h: 0.26, fill: { color: C.amber }, line: { color: C.paper, width: 2 } });
    box(s, 2.8, y + 0.07, 1.05, 0.34, C.deep2);
    txt(s, e[1], 2.8, y + 0.07, 1.05, 0.34, { fontSize: 11, bold: true, color: C.paper, align: "center", valign: "middle", margin: 0 });
    txt(s, e[2], 4.0, y + 0.02, 3.3, 0.45, { fontSize: 14, bold: true });
    txt(s, e[3], 7.3, y + 0.02, 5.5, 0.7, { fontSize: 11.5, color: C.sub });
  });
}

// 15. シグネチャと外部 IDS
{
  const s = base("検知を増やし、本物の IDS とつないだ", { lead: "PR #7〜#11。内蔵のシグネチャを足し、同じ pcap を Suricata・Snort にもかけて比べられるように。" });
  box(s, 0.6, 1.75, 5.2, 4.9, C.mist, C.line);
  txt(s, "内蔵 IPS シグネチャ（ips_signatures.json）", 0.8, 1.9, 4.9, 0.45, { fontSize: 15, bold: true });
  [["前", 34, "D9E3E4"], ["後", 46, C.amber]].forEach((b, i) => {
    const h = b[1] / 46 * 2.6;
    s.addShape(pptx.ShapeType.rect, { x: 1.3 + i * 1.9, y: 5.4 - h, w: 1.2, h, fill: { color: b[2] }, line: { color: b[2] } });
    txt(s, String(b[1]), 1.3 + i * 1.9, 5.4 - h - 0.5, 1.2, 0.45, { fontSize: 22, bold: true, align: "center" });
    txt(s, b[0], 1.3 + i * 1.9, 5.45, 1.2, 0.35, { fontSize: 13, align: "center", color: C.sub });
  });
  txt(s, "＋12本：F5・FortiOS・PAN-OS・IOS XE・Citrix・Ivanti・Exchange などの CVE。検知テスト test_ips_signatures.py は 26/26、合計 46 件。", 0.8, 5.85, 4.9, 0.75, { fontSize: 11.5, color: C.sub });
  // 外部 IDS の図
  txt(s, "pcap タブの「🧪 外部IDSエンジン」", 6.1, 1.85, 6.5, 0.45, { fontSize: 15, bold: true });
  box(s, 6.1, 3.35, 1.4, 0.9, C.paper, C.line);
  txt(s, ".pcap", 6.1, 3.35, 1.4, 0.9, { fontSize: 16, bold: true, align: "center", valign: "middle", color: C.deep });
  [["内蔵の検知", C.deep, 2.35], ["Suricata 7", C.blue, 3.4], ["Snort 2 / 3", C.teal, 4.45]].forEach(r => {
    arrow(s, 7.55, 3.8, 8.05, r[2] + 0.3);
    box(s, 8.1, r[2], 1.9, 0.6, r[1]);
    txt(s, r[0], 8.1, r[2], 1.9, 0.6, { fontSize: 13, bold: true, color: C.paper, align: "center", valign: "middle" });
    arrow(s, 10.05, r[2] + 0.3, 10.55, 3.8);
  });
  box(s, 10.6, 3.35, 2.1, 0.9, C.amber);
  txt(s, "通信ごとに\n並べて比べる", 10.6, 3.35, 2.1, 0.9, { fontSize: 13, bold: true, align: "center", valign: "middle" });
  txt(s, "・その場で実行（suricata -r / snort -r）か、別の場所で出した eve.json・alert_json・fast.log を取り込み\n・Streamlit Cloud と Docker に Suricata、ET Open ルールは初回に自動取得（24時間キャッシュ）\n・Docker には Snort 3 をソースからビルド（ビルドは未確認）", 6.1, 5.25, 6.6, 1.45, { fontSize: 11.5, color: C.sub });
}

// 16. 内蔵エンジン強化 + テスト結果
{
  const s = base("内蔵エンジンを強くして、41本の pcap で確かめた", { lead: "PR #12〜#14。答えが分かっている通信を流して、当たるべきものが当たり、普通の通信で何も出ないかを見た。" });
  card(s, 0.6, 1.75, 5.5, 4.95, "内蔵の検知エンジンで増えたこと（#12）",
    "・取り込んだ Snort / Suricata ルールを、条件（ポート・向き・content の位置など）どおりに照合する snort_rule_engine.py\n・FIN / NULL / Xmas スキャン、UDP スキャン、ping・ARP スイープ\n・少数でもランダムな名前の DNS トンネル\n・間隔が揺らぐ・抜けるビーコン、UDP のビーコン\n・TLS の外形：外部宛てで SNI なし、SNI が IP、既知の悪性 JA3\n・検知テスト test_detection_engine.py 44件", C.teal, { bs: 13.5 });
  txt(s, "テスト用 pcap 41本（攻撃35・普通の通信6）の結果", 6.4, 1.8, 6.3, 0.45, { fontSize: 15, bold: true });
  const bars = [["本体（修正前）", 39, "D9A441"], ["本体（修正後）", 41, C.amber], ["Suricata 7.0.3", 41, C.teal], ["Snort 2.9.20", 41, C.teal], ["内蔵ルール 17本", 41, C.teal]];
  bars.forEach((b, i) => {
    const y = 2.45 + i * 0.68;
    txt(s, b[0], 6.4, y, 1.9, 0.5, { fontSize: 12, valign: "middle" });
    s.addShape(pptx.ShapeType.rect, { x: 8.35, y: y + 0.1, w: 3.5, h: 0.32, fill: { color: "E5ECEC" }, line: { color: "E5ECEC" } });
    s.addShape(pptx.ShapeType.rect, { x: 8.35, y: y + 0.1, w: 3.5 * b[1] / 41, h: 0.32, fill: { color: b[2] }, line: { color: b[2] } });
    txt(s, `${b[1]}/41`, 11.9, y, 0.85, 0.5, { fontSize: 13, bold: true, valign: "middle" });
  });
  txt(s, "・pcap は dpkt でファイルとして作るだけで、ネットワークには送らない。アドレスは私用と文書用だけ\n・内蔵ルールエンジンはヘッダーだけのルール7本を取り込めないため、残り17本で比較\n・GitHub Actions で ET Open（Suricata 7.0.3）と SSLBL の JA3 も当てる（test-pcaps.yml）", 6.4, 5.95, 6.3, 0.9, { fontSize: 10.5, color: C.sub });
}

// 17. 直したバグ3件
{
  const s = base("テストで見つけて直したバグ3件", { lead: "コミット 289c1f6。テストを作ったからこそ見つかったもの。" });
  const b = [
    [C.amber, "誤検知", "Windows の ping を\n「データ持ち出し」と判定", "Windows の ping の詰め物（abc…w）が Base64 らしく見えていた。", "OS の ping の決まった詰め物は除外。"],
    [C.red, "見逃し", "443 番を流れる\n平文を見ていなかった", "TLS のポートを IPS で一切見ず、FortiOS のトラバーサルを見逃した。", "TLS のレコードでなければ照合する（復号したミラーなどに対応）。"],
    [C.blue, "条件の無視", "「5回」のルールが\n1回で出た", "取り込んだルールの threshold / detection_filter を無視していた。", "相手ごとに、何秒に何回かを数える。"],
  ];
  b.forEach((v, i) => {
    const x = 0.6 + i * 4.1;
    box(s, x, 1.75, 3.9, 4.95, C.mist, C.line);
    box(s, x + 0.2, 1.95, 1.4, 0.45, v[0]);
    txt(s, v[1], x + 0.2, 1.95, 1.4, 0.45, { fontSize: 13, bold: true, align: "center", valign: "middle", color: i === 0 ? C.ink : C.paper });
    txt(s, v[2], x + 0.2, 2.55, 3.5, 1.0, { fontSize: 17, bold: true });
    txt(s, "何が起きた", x + 0.2, 3.7, 3.5, 0.35, { fontSize: 12, bold: true, color: C.gray });
    txt(s, v[3], x + 0.2, 4.05, 3.5, 1.0, { fontSize: 13 });
    txt(s, "どう直した", x + 0.2, 5.15, 3.5, 0.35, { fontSize: 12, bold: true, color: C.teal });
    txt(s, v[4], x + 0.2, 5.5, 3.5, 1.0, { fontSize: 13 });
  });
}

// 18. 伝えるためにつくったもの
{
  const s = base("伝えるためにつくったもの", { lead: "機能だけでなく、何ができるかを人に見せる材料も作った。" });
  card(s, 0.6, 1.75, 3.9, 4.9, "📊 図解（#7・#15）", "「パケットキャプチャと syslog 受信でできること」。日本語・英語の Markdown とスライド（docs/pcap-syslog-capabilities.*、docs/slides/）。Suricata / Snort とテスト用 pcap の章を後から追加。", C.blue, { bs: 15 });
  card(s, 4.7, 1.75, 3.9, 4.9, "🎬 解説動画（#16・#17）", "「pcap 解析のしくみ」2分42秒・1920×1080。仮想パケットで、読み込み → シグネチャ → スキャン → ビーコン → DNS トンネル → TLS → リスクスコアまで。ナレーション VOICEVOX:冥鳴ひまり（docs/videos/）。", C.red, { bs: 15 });
  card(s, 8.8, 1.75, 3.9, 4.9, "✍️ 英語記事2本目（下書き）", "“I Tested My Own IDS With 41 Synthetic Pcaps and Found Three Bugs”。テスト用 pcap・4つのエンジンの比較・バグ3件・テストデータ側の間違い。dev.to 向け、12/19 時点で未公開。", C.teal, { bs: 15 });
}

// 19. まだ確かめていないこと
{
  const s = base("まだ確かめていないこと", { lead: "作業メモとコミットに「確かめていない」と書かれていたもの。" });
  const t = [
    "README のバッジは「IPS Signatures 1600+」だが、リポジトリの内蔵シグネチャは46本（1600本超は ET Open などを取り込んだときの数と思われるが未確認）",
    "ET Open をまるごと取り込んだときのメモリ量、Streamlit Cloud と Docker での起動",
    "Docker 版の Snort 3 のソースビルド（コミットにも「まだ実際に通していない」）",
    "内蔵ルールエンジンは flowbits を読めず、ET Open の一部で Suricata より緩く当たる（2本で確認）",
    "テスト用 pcap は合成したものだけ。実際のネットワークでの誤検知の多さは分かっていない",
    "このスライドの画面の絵はイメージで、実際の画面を開いて撮ったものではない",
  ];
  t.forEach((v, i) => {
    const y = 1.8 + i * 0.83;
    s.addShape(pptx.ShapeType.ellipse, { x: 0.65, y: y + 0.12, w: 0.3, h: 0.3, fill: { color: C.amber }, line: { color: C.amber } });
    txt(s, v, 1.15, y, 11.5, 0.75, { fontSize: 14.5, valign: "middle" });
  });
}

// 20. 参考
{
  const s = base("参考資料（リポジトリ内）", {});
  const r = [
    ["README.md / README.en.md", "全体の紹介・インストール・機器側の設定例"],
    ["docs/使い方ガイド.md", "各タブの操作、パケット解析・CTF、Slack 通知、AI の選び方"],
    ["docs/pcap-syslog-capabilities.ja.md", "pcap と syslog でできることの図解（スライドあり）"],
    ["docs/external-ids.ja.md", "Suricata・Snort の結果を取り込んで表示する手順"],
    ["docs/ips-signatures.ja.md", "IPS シグネチャの中身と増やし方"],
    ["test_pcaps/README.md・RESULTS.md", "テスト用 pcap の作り方と最新の結果表"],
    ["docs/videos/README.md", "解説動画と、同じ pcap を作り直すスクリプト"],
    ["https://netscore-ai.streamlit.app/", "ブラウザで試せるクラウド版"],
  ];
  r.forEach((v, i) => {
    const y = 1.35 + i * 0.68;
    txt(s, v[0], 0.6, y, 5.6, 0.55, { fontSize: 14, bold: true, color: C.deep, valign: "middle" });
    txt(s, v[1], 6.3, y, 6.4, 0.55, { fontSize: 13, color: C.sub, valign: "middle" });
  });
}

// pptxgenjs 3.12 の素の出力は無圧縮でフォルダの項目を含み、[Content_Types].xml が先頭にない。
// PowerPoint が読み込めなかったため、[Content_Types].xml を先頭に、フォルダの項目なし・deflate で詰め直す。
const JSZip = require("jszip");
const fs = require("fs");
pptx.write({ outputType: "nodebuffer" }).then(async buf => {
  const src = await JSZip.loadAsync(buf);
  const names = Object.keys(src.files).filter(n => !src.files[n].dir);
  names.sort((a, b) => (a === "[Content_Types].xml" ? -1 : b === "[Content_Types].xml" ? 1 : 0));
  const out = new JSZip();
  for (const n of names) out.file(n, await src.file(n).async("nodebuffer"), { createFolders: false });
  const data = await out.generateAsync({ type: "nodebuffer", compression: "DEFLATE", compressionOptions: { level: 6 } });
  fs.writeFileSync(OUT, data);
  console.log("wrote", OUT);
});
