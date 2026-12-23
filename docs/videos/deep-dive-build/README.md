# Packet-capture deep-dive video build pipeline

Reproducible, fully offline pipeline used to render
`docs/videos/pcap-analysis-deep-dive.ja.mp4` and
`docs/videos/pcap-analysis-deep-dive.en.mp4` — an 11-scene video focused
specifically on the packet-capture analysis engine (`pcap_analyzer.py`),
covering everything implemented as of this build: signature detection at
scale (daffainfo/suricata-rules + Aho-Corasick pre-filter), behavior-based
detection that catches AI autonomous pentest tools (Strix/Cairn) and mass
scanners (zgrab2) the same way it catches classic scanners, lateral
movement / C2 beaconing / DNS tunneling, deception (decoy host) detection,
HTTP application response-time measurement, E2E correlation across
multiple capture points, risk-score aggregation, MITRE ATT&CK Navigator
export, and CTF/forensics features. See
`docs/videos/pcap-analysis-deep-dive.ja-script.md` and
`...en-script.md` for the full outline.

This reuses the same approach as `docs/videos/en-build/` (see that
directory's own README for more background), extended to build *both*
languages from one script, driven by a CLI arg.

## Requirements

- [`piper`](https://github.com/OHF-Voice/piper1-gpl) (`pip install piper-tts`) — neural
  TTS, fully offline once voice models are downloaded. Models are **not**
  committed here (~60 MB each) — download them into `piper_voices/` (see
  below).
  - English: `en_US-lessac-medium` (same voice as `en-build/`)
  - Japanese: `ja_JP-kokoro-medium` — also requires `pip install pyopenjtalk`
    for Japanese phonemization (downloads its own dictionary on first use)
- Node.js with `playwright` installed (Chromium) — records each scene as a
  1920×1080 video by loading an HTML/CSS page, so the animations are
  genuine, not a static-image slideshow
- `ffmpeg` / `ffprobe`

## How it works

1. `scenes_data_ja.py` / `scenes_data_en.py` each hold the narration text
   and HTML body for the 11 scenes, kept in sync with the matching
   `pcap-analysis-deep-dive.*-script.md`.
2. `build.py ja` or `build.py en` orchestrates, per scene:
   - synthesizes narration with `piper` and measures its duration
   - injects the scene's HTML into `scene_template.html`
   - calls `render_scene.js` to record that page with Playwright for
     `lead-in + narration + tail` seconds
   - muxes the recorded video with the narration audio (delayed by the
     lead-in) into an h264/aac segment
3. All segments are concatenated into `deep-dive.<lang>.narrated.mp4`
   (narration only, no BGM).
4. `build_bgm()` synthesizes an ambient pad track with `ffmpeg`'s `lavfi`
   sine-wave generators (same technique as `en-build/`) — no external
   audio file is used, so there's no licensing question — and mixes it in
   under the narration at low volume (verified with `ffmpeg -af
   volumedetect` that narration's mean/max volume is unaffected) to
   produce `pcap-analysis-deep-dive.<lang>.mp4`.

## Regenerating

```bash
pip install piper-tts pyopenjtalk
mkdir -p piper_voices
curl -sL -o piper_voices/en_US-lessac-medium.onnx \
  "https://huggingface.co/rhasspy/piper-voices/resolve/main/en/en_US/lessac/medium/en_US-lessac-medium.onnx"
curl -sL -o piper_voices/en_US-lessac-medium.onnx.json \
  "https://huggingface.co/rhasspy/piper-voices/resolve/main/en/en_US/lessac/medium/en_US-lessac-medium.onnx.json"
curl -sL -o piper_voices/ja_JP-kokoro-medium.onnx \
  "https://huggingface.co/rhasspy/piper-voices/resolve/main/ja/ja_JP/kokoro/medium/ja_JP-kokoro-medium.onnx"
curl -sL -o piper_voices/ja_JP-kokoro-medium.onnx.json \
  "https://huggingface.co/rhasspy/piper-voices/resolve/main/ja/ja_JP/kokoro/medium/ja_JP-kokoro-medium.onnx.json"

apt-get install -y ffmpeg
npm install playwright   # or point render_scene.js at an existing install
python3 build.py ja
python3 build.py en
```

Intermediate artifacts (`scenes_<lang>/`, `audio_<lang>/`, `clips_<lang>/`,
`segments_<lang>/`, `deep-dive.<lang>.narrated.mp4`, `bgm_<lang>.wav`,
`concat_list_<lang>.txt`) and `piper_voices/` are not committed — only the
final `pcap-analysis-deep-dive.*.mp4` files (moved up into `docs/videos/`)
and this build pipeline's source files are kept in the repo.

## Known limitations

- Both narrations are synthesized voices (Piper neural TTS), not a human
  voiceover and not VOICEVOX quality (the Japanese overview video,
  `pcap-analysis-explainer.mp4`, used VOICEVOX:冥鳴ひまり, which this
  sandbox has no access to).
- Visuals are original CSS/HTML motion graphics built for this video, not
  real Wireshark/UI screenshots.
- This video is a companion to, not a replacement for,
  `pcap-analysis-explainer.mp4` / `.en.mp4`, which cover the tool as a
  whole; this one is scoped to packet-capture analysis only and assumes
  some networking/security background.
