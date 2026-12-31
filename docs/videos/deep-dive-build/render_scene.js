// node render_scene.js <scene.html> <秒> <fps> <out.mp4>
// CSS アニメーションの時刻を 1 フレームずつ進めて撮り、ffmpeg に渡す。
// 何も動いていない間は前のフレームを使い回す。
const path = require('path');
const { spawn } = require('child_process');
const { chromium } = require(process.env.PLAYWRIGHT || '/opt/node-tools/node_modules/playwright');

(async () => {
  const [, , html, seconds, fpsArg, out] = process.argv;
  const fps = Number(fpsArg), frames = Math.round(Number(seconds) * fps);
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
  await page.goto('file://' + path.resolve(html));
  await page.evaluate(async () => {
    await document.fonts.ready;
    window.anims = document.getAnimations({ subtree: true });
    window.anims.forEach(a => a.pause());
  });
  const spans = await page.evaluate(() => window.anims.map(a => {
    const t = a.effect.getComputedTiming(); return [t.delay, t.delay + t.duration];
  }));
  const overflow = await page.evaluate(() => {
    const s = document.getElementById('stage');
    return s.scrollHeight > 1080 || s.scrollWidth > 1920;
  });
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
