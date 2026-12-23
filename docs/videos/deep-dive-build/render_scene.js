// Usage: node render_scene.js <scene.html> <durationMs> <outDir>
// Records a 1920x1080 video of the page for durationMs using Playwright's
// built-in video recording, then prints the path of the produced file.
const path = require('path');
const fs = require('fs');

(async () => {
  const { chromium } = require('/opt/node-tools/node_modules/playwright');
  const [, , htmlPath, durationMsStr, outDir] = process.argv;
  const durationMs = parseInt(durationMsStr, 10);
  fs.mkdirSync(outDir, { recursive: true });

  const browser = await chromium.launch();
  const context = await browser.newContext({
    viewport: { width: 1920, height: 1080 },
    recordVideo: { dir: outDir, size: { width: 1920, height: 1080 } },
  });
  const page = await context.newPage();
  await page.goto('file://' + path.resolve(htmlPath));
  await page.waitForTimeout(durationMs);
  const videoPromise = page.video().path();
  await context.close();
  await browser.close();
  const videoPath = await videoPromise;
  console.log(videoPath);
})();
