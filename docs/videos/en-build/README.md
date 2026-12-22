# English video build pipeline

Reproducible, fully offline pipeline used to render
`docs/videos/pcap-analysis-explainer.en.mp4` from
`docs/videos/pcap-analysis-explainer.en-script.md`.

## Requirements

- [`piper`](https://github.com/OHF-Voice/piper1-gpl) (`pip install piper-tts`) — neural
  TTS, runs fully offline once its voice model is downloaded. This repo uses
  `en_US-lessac-medium`; the `.onnx` + `.onnx.json` pair is not committed here
  (~63 MB) — download it once into `piper_voices/` (see below).
- Node.js with `playwright` installed (Chromium) — renders each scene as a
  1920×1080 video by loading an HTML/CSS page and recording it, so the
  animations are genuine, not a static-image slideshow
- `ffmpeg` / `ffprobe`

## How it works

1. `scenes_data.py` holds the narration text and the HTML body for each of
   the 10 scenes (kept in sync with `pcap-analysis-explainer.en-script.md`).
2. `build.py` orchestrates, per scene:
   - synthesizes narration with `piper` and measures its duration
   - injects the scene's HTML into `scene_template.html`
   - calls `render_scene.js` to record that page with Playwright for
     `lead-in + narration + tail` seconds
   - muxes the recorded video with the narration audio (delayed by the
     lead-in) into an h264/aac segment
3. All segments are concatenated into `pcap-analysis-explainer.en.narrated.mp4`
   (narration only, no BGM).
4. `build_bgm()` synthesizes an ambient pad track with `ffmpeg`'s `lavfi`
   sine-wave generators (a soft low chord, slow tremolo, a lowpass filter, and
   a long echo for an ambient-reverb feel) — no external audio file is used,
   so there's no licensing question. It's mixed in under the narration at low
   volume (narration's mean/max volume is unaffected — verified with
   `ffmpeg -af volumedetect`) to produce the final `pcap-analysis-explainer.en.mp4`.

## Regenerating

```bash
pip install piper-tts
mkdir -p piper_voices
curl -sL -o piper_voices/en_US-lessac-medium.onnx \
  "https://huggingface.co/rhasspy/piper-voices/resolve/main/en/en_US/lessac/medium/en_US-lessac-medium.onnx"
curl -sL -o piper_voices/en_US-lessac-medium.onnx.json \
  "https://huggingface.co/rhasspy/piper-voices/resolve/main/en/en_US/lessac/medium/en_US-lessac-medium.onnx.json"

apt-get install -y ffmpeg
npm install playwright   # or point render_scene.js at an existing install
python3 build.py
```

## Known limitations (see the script's own notes for more)

- An earlier version of this pipeline used `espeak-ng` for narration, which
  sounded noticeably choppy/robotic. It has been replaced with `piper`
  (neural TTS), which is much smoother, but it is still a synthesized voice,
  not the Japanese video's VOICEVOX quality.
- Visuals are original CSS/HTML motion graphics built for this video, not a
  recreation of the Japanese video's actual footage (no source project for
  that one was ever committed to this repo — see
  `docs/videos/pcap-analysis-explainer.en-script.md`).
