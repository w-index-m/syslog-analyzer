// サムネイル（1280×720）を作る:  node thumbs.js [名前の先頭]
const { chromium } = require(process.env.PLAYWRIGHT || '/opt/node-tools/node_modules/playwright');
const row = (cells) => `<div class="row">${cells.map(([t, c]) => `<span class="${c || ''}">${t}</span>`).join('')}</div>`;
const scan = ['21', '22', '23', '25', '53', '80', '443', '3389'].map(p => [p, 'hit']);
const T = {
  'pcap-analysis-explainer.ja': ['ja', 'パケットの<br><b>どこを見る？</b>', row([['スキャン', 'hit'], ['C2', 'hit'], ['DNS', 'hit'], ['TLS', 'hit'], ['80点', 'crit']]), 'pcap解析のしくみ'],
  'pcap-analysis-deep-dive.ja': ['ja', '攻撃は<br><b>動きで見つける</b>', row(scan), 'パケット解析の判定を1つずつ解説'],
  'pcap-analysis-explainer.en': ['en', 'What does a<br><b>pcap reveal?</b>', row([['Scan', 'hit'], ['C2', 'hit'], ['DNS', 'hit'], ['TLS', 'hit'], ['80 pts', 'crit']]), 'Packet analysis in 2 minutes'],
  'pcap-analysis-deep-dive.en': ['en', 'Attacks show<br><b>in behavior</b>', row(scan), 'How each detection decides'],
  'syslog-detection.ja': ['ja', 'ログイン失敗<br><b>1回ずつ×60</b>', row([['失敗1回', 'hit'], ['失敗1回', 'hit'], ['失敗1回', 'hit'], ['気づける？', 'crit']]), 'syslogから攻撃を見つける'],
  'syslog-detection.en': ['en', '60 failed logins<br><b>60 different IPs</b>', row([['1 failure', 'hit'], ['1 failure', 'hit'], ['1 failure', 'hit'], ['No alert?', 'crit']]), 'Finding attacks in syslog'],
};
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1280, height: 720 } });
  for (const [name, [lang, head, art, sub]] of Object.entries(T)) {
    if (process.argv[2] && !name.startsWith(process.argv[2])) continue;
    const html = `<!doctype html><html lang="${lang}"><meta charset="utf-8">
<link rel="stylesheet" href="../deep-dive-build/fonts/noto-sans-jp/index.css"><style>
body{margin:0;width:1280px;height:720px;box-sizing:border-box;padding:60px 70px 0;background:radial-gradient(circle at 80% 15%,#143238,#0b1114 60%);color:#fff;font-family:'Noto Sans JP Variable';font-feature-settings:'palt'}
h1{font-size:${lang === 'ja' ? 132 : 138}px;line-height:1.16;margin:0 0 44px;font-weight:800;letter-spacing:-.01em}b{color:#3fd0c9;font-weight:900}
.row{display:flex;gap:16px;margin-bottom:40px}.row span{font:700 42px 'Noto Sans JP Variable';padding:12px 24px;border-radius:12px;background:#1a262b}
.row .hit{border:3px solid #e8a33d;color:#ffc56b}.row .crit{background:#e8604f;border:3px solid #e8604f;color:#fff}
p{font-size:44px;margin:0;color:#c9d6d9;font-weight:600}</style><h1>${head}</h1>${art}<p>${sub}</p></html>`;
    const f = require('path').join(__dirname, '_t.html');
    require('fs').writeFileSync(f, html);
    await p.goto('file://' + f); await p.evaluate(() => document.fonts.ready);
    if (await p.evaluate(() => document.documentElement.scrollWidth > 1280 || document.documentElement.scrollHeight > 720)) throw new Error('はみ出し: ' + name);
    await p.screenshot({ path: require('path').join(__dirname, name + '.thumbnail.png') });
    require('fs').unlinkSync(f);
  }
  await b.close();
})().catch(e => { console.error(e); process.exit(1); });
