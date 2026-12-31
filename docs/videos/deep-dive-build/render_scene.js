// node render_scene.js <scene.html> <秒> <fps> <out.mp4> [幅 高さ]
// CSS アニメーションの時刻を 1 フレームずつ進めて撮り、ffmpeg に渡す。
// 何も動いていない間は前のフレームを使い回す。
const path = require('path');
const { spawn } = require('child_process');
const { chromium } = require(process.env.PLAYWRIGHT || '/opt/node-tools/node_modules/playwright');

(async () => {
  const [, , html, seconds, fpsArg, out, w = 1920, h = 1080] = process.argv;
  const fps = Number(fpsArg), frames = Math.round(Number(seconds) * fps);
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: Number(w), height: Number(h) } });
  await page.goto('file://' + path.resolve(html));
  await page.evaluate(async () => {
    await document.fonts.ready;
    window.anims = document.getAnimations({ subtree: true });
    window.anims.forEach(a => a.pause());
  });
  const spans = await page.evaluate(() => window.anims.map(a => {
    const t = a.effect.getComputedTiming(), end = t.delay + t.duration;
    // 焼き込み字幕は出るときと消えるときだけ変わる
    return a.animationName === 'cap' ? [[t.delay - 34, t.delay + 34], [end - 34, end + 34]] : [[t.delay, end]];
  }).flat());
  const overflow = await page.evaluate(([w, h]) => {
    const s = document.getElementById('stage'), pad = parseFloat(getComputedStyle(s).paddingBottom);
    const low = Math.max(...[...s.children].filter(e => !e.classList.contains('cap')).map(e => e.getBoundingClientRect().bottom));
    return s.scrollHeight > h || s.scrollWidth > w || low > h - pad + 1;
  }, [Number(w), Number(h)]);
  if (overflow) throw new Error('画面からはみ出しています: ' + html);

  const ff = spawn('ffmpeg', ['-v', 'error', '-y', '-f', 'image2pipe', '-c:v', 'mjpeg', '-framerate', String(fps),
    '-i', '-', '-c:v', 'libx264', '-preset', 'veryfast', '-crf', '18', '-pix_fmt', 'yuv420p', '-threads', '1',
    '-video_track_timescale', '15360', out], { stdio: ['pipe', 'inherit', 'inherit'] });
  const done = new Promise((ok, ng) => ff.on('close', c => (c ? ng(new Error('ffmpeg ' + c)) : ok())));
  let shot = null;
  for (let f = 0; f < frames; f++) {
    const ms = f * 1000 / fps;
    if (!shot || spans.some(([a, b]) => ms > a && ms <= b + 1000 / fps)) {
      await page.evaluate(t => window.anims.forEach(a => { a.currentTime = t; }), ms);
      shot = await page.screenshot({ type: 'jpeg', quality: 95 });
    }
    if (!ff.stdin.write(shot)) await new Promise(r => ff.stdin.once('drain', r));
  }
  ff.stdin.end();
  await done;
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
