# English video build pipeline

Reproducible, fully offline pipeline used to render
`docs/videos/pcap-analysis-explainer.en.mp4` from
`docs/videos/pcap-analysis-explainer.en-script.md`.

## Requirements

- `espeak-ng` (narration, offline TTS — no network calls; quality is
  noticeably more robotic than the Japanese video's VOICEVOX narration)
- Node.js with `playwright` installed (Chromium) — renders each scene as a
  1920×1080 video by loading an HTML/CSS page and recording it, so the
  animations are genuine, not a static-image slideshow
- `ffmpeg` / `ffprobe`

## How it works

1. `scenes_data.py` holds the narration text and the HTML body for each of
   the 10 scenes (kept in sync with `pcap-analysis-explainer.en-script.md`).
2. `build.py` orchestrates, per scene:
   - synthesizes narration with `espeak-ng` and measures its duration
   - injects the scene's HTML into `scene_template.html`
   - calls `render_scene.js` to record that page with Playwright for
     `lead-in + narration + tail` seconds
   - muxes the recorded video with the narration audio (delayed by the
     lead-in) into an h264/aac segment
3. All segments are concatenated into the final `.mp4`.

## Regenerating

```bash
apt-get install -y espeak-ng ffmpeg
npm install playwright   # or point render_scene.js at an existing install
python3 build.py
```

## Known limitations (see the script's own notes for more)

- Narration is `espeak-ng`, not a natural-sounding voice — there was no
  network-reachable TTS service available when this was built (gTTS, which
  needs `translate.google.com`, was blocked by this environment's network
  policy).
- No background music — none was available to use, and nothing has been
  synthesized or sourced to stand in for it.
- Visuals are original CSS/HTML motion graphics built for this video, not a
  recreation of the Japanese video's actual footage (no source project for
  that one was ever committed to this repo — see
  `docs/videos/pcap-analysis-explainer.en-script.md`).
