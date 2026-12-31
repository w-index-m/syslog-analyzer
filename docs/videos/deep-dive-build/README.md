# 解説動画の作り方 / Video build pipeline

次の5本と、縦型のショート8本を作ります。どれもオフラインで動きます（音声モデルとフォントは最初に1回だけ取得）。

| 対象 | 台本 | 出力 |
|---|---|---|
| `ja` | `scenes_data_ja.py` | `pcap-analysis-deep-dive.ja` |
| `en` | `scenes_data_en.py` | `pcap-analysis-deep-dive.en` |
| `explainer-en` | `../en-build/scenes_data.py` | `pcap-analysis-explainer.en` |
| `syslog-ja` / `syslog-en` | `scenes_syslog_ja.py` / `scenes_syslog_en.py` | `syslog-detection.ja` / `syslog-detection.en` |
| `short-<名前>.<ja か en>` | `../shorts/scenes.py` | `short-<名前>.<ja か en>`（名前は scan / split / timing / llm） |

日本語の紹介動画 `pcap-analysis-explainer.mp4` は制作元が残っていないため、ここでは作り直せません。

## 準備

```bash
cd docs/videos/deep-dive-build
pip install piper-tts pyopenjtalk
mkdir -p piper_voices fonts
H=https://huggingface.co/rhasspy/piper-voices/resolve/main
for f in ja/ja_JP/kokoro/medium/ja_JP-kokoro-medium en/en_US/ljspeech/high/en_US-ljspeech-high; do
  for e in onnx onnx.json; do curl -sL -o "piper_voices/$(basename $f).$e" "$H/$f.$e"; done
done
npm pack @fontsource-variable/noto-sans-jp && tar xzf fontsource-variable-noto-sans-jp-*.tgz && mv package fonts/noto-sans-jp
```

ほかに `ffmpeg` と、Playwright（Chromium）が必要です。Playwright の場所は環境変数 `PLAYWRIGHT` で変えられます。

## 作る

```bash
python3 build.py ja             # en / explainer-en / syslog-ja / syslog-en も同じ
cp out/*.mp4 .. && cp out/*.srt ../youtube/
python3 ../youtube/make_text.py # 投稿文と原稿を作り直す
node ../youtube/thumbs.js       # サムネイル
```

ショートは、できた `out/short-*.mp4` を `../shorts/` にコピーします。

- ナレーションは1文ずつ合成し、その時刻を字幕に使います。
- 読み方がおかしい語は、台本の `SPEAK` に読みを足します。字幕の表記は変わりません。
- 図は1フレームずつ撮影します。画面からはみ出すとエラーで止まります。

## 使っている素材と利用条件

| 素材 | 条件 |
|---|---|
| 英語の声 `en_US-ljspeech-high` | 元データの LJ Speech はパブリックドメイン |
| 日本語の声 `ja_JP-kokoro-medium` | 元データの Kokoro Speech Dataset は CC0 |
| Noto Sans JP | SIL Open Font License 1.1 |
| BGM | ffmpeg の正弦波で合成（外部の音源なし） |

以前の英語版で使っていた `en_US-lessac-medium` は、元データに独自の利用条件があるため、公開用には使いません。
