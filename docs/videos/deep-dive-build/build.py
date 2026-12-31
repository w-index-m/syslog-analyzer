"""
解説動画を作る（オフライン）。  python3 build.py ja | en | explainer-en | syslog-ja | syslog-en | short-<名前>.<ja か en>

  1. ナレーションを 1 文ずつ Piper で合成し、文の開始・終了時刻を記録する
  2. シーンの HTML を Playwright で 1 フレームずつ撮る（録画ではないので画質が崩れない）
  3. ffmpeg で映像・音声・BGM を合わせ、字幕（.srt）とチャプターも書き出す

ショート（縦型）は ../shorts/scenes.py から作り、字幕を画面にも焼き込む。
出力は out/ に置く。中間ファイルは work_<対象>/ に置く。
"""
import importlib.util
import json
import re
import subprocess
import sys
import wave
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASE = Path(__file__).resolve().parent
TARGETS = {
    # 対象: (シーン定義, 声, 出力名, 文の間の無音, 読む速さ)
    "ja": (BASE / "scenes_data_ja.py", "ja_JP-kokoro-medium", "pcap-analysis-deep-dive.ja", 0.35, 1.0),
    "en": (BASE / "scenes_data_en.py", "en_US-ljspeech-high", "pcap-analysis-deep-dive.en", 0.35, 1.0),
    "explainer-en": (BASE.parent / "en-build" / "scenes_data.py", "en_US-ljspeech-high",
                     "pcap-analysis-explainer.en", 0.35, 1.0),
    "syslog-ja": (BASE / "scenes_syslog_ja.py", "ja_JP-kokoro-medium", "syslog-detection.ja", 0.35, 1.0),
    "syslog-en": (BASE / "scenes_syslog_en.py", "en_US-ljspeech-high", "syslog-detection.en", 0.35, 1.0),
}
LEAD_IN, TAIL, FPS, JOBS = 0.5, 0.9, 30, 3
SHORTS = BASE.parent / "shorts"


def run(*cmd, **kw):
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **kw)
    if p.returncode:
        raise RuntimeError(f"{cmd[0]} が失敗しました: {p.stderr[-1500:]}")
    return p.stdout


def load(path):
    spec = importlib.util.spec_from_file_location("scenes", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_short(target):
    """short-scan.ja のような対象から、横型と同じ形のデータを作る。"""
    name, lang = target.removeprefix("short-").rsplit(".", 1)
    mod = load(SHORTS / "scenes.py")
    base = load(TARGETS[lang][0])
    mod.SCENES = [(f"{name}{i}", html) for i, (html, _) in enumerate(mod.SHORTS[name][lang])]
    mod.NARRATIONS = [lines for _, lines in mod.SHORTS[name][lang]]
    mod.SPEAK = list(base.SPEAK) + mod.SPEAK[lang]
    return mod, TARGETS[lang][1], f"short-{name}.{lang}", lang


def burn_in(cues, limit):
    """画面に焼き込む字幕。表示する時刻は CSS アニメーションで決める。"""
    return "".join(f'<div class="cap" style="animation: cap {b - a:.3f}s linear {a:.3f}s"><span>{part}</span></div>'
                   for x, y, text in cues for a, b, part in split_caption(x, y, text, limit))


def spoken(text, table):
    """字幕の表記を読み上げ用に直す。長い語から順に、置き換えた所は二度触らない。"""
    table = dict(table)
    if not table:
        return text
    words = sorted(table, key=len, reverse=True)
    pat = "|".join((r"(?<![A-Za-z0-9])" + re.escape(w) + r"(?![A-Za-z0-9])") if w.isascii() else re.escape(w)
                   for w in words)
    return re.sub(pat, lambda m: table[m.group()], text)


def scene_audio(i, sentences, table, voice, gap, scale, work, lead, tail):
    """文ごとの音声をつなぎ、(wav, 長さ, [(開始, 終了, 文)]) を返す。"""
    chunks, cues, t, params = [], [], lead, None
    for k, s in enumerate(sentences):
        p = work / f"s{i:02d}_{k}.wav"
        run("piper", "--model", BASE / "piper_voices" / f"{voice}.onnx", "--length-scale", scale,
            "--output_file", p, input=spoken(s, table))
        with wave.open(str(p)) as w:
            params, data = w.getparams(), w.readframes(w.getnframes())
        rate, width = params.framerate, params.sampwidth * params.nchannels
        dur = len(data) / width / rate
        cues.append((t, t + dur, s))
        chunks += [data, b"\0" * (int(rate * gap) * width)]
        t += dur + gap
    total = t - gap + tail
    out = work / f"scene{i:02d}.wav"
    with wave.open(str(out), "wb") as w:
        w.setparams(params)
        w.writeframes(b"\0" * (int(rate * lead) * width) + b"".join(chunks[:-1])
                      + b"\0" * (int(rate * tail) * width))
    return out, total, cues


def split_text(text, limit):
    """長い文を、中央に近い句読点（英語は空白でも可）で分ける。"""
    if len(text) <= limit:
        return [text]
    for pat in (r"[、。,:.](?=\s|[^\x00-\x7f])\s*", r"\s+"):
        cuts = [m.end() for m in re.finditer(pat, text) if len(text) * 0.25 <= m.end() <= len(text) * 0.75]
        if cuts:
            c = min(cuts, key=lambda x: abs(x - len(text) / 2))
            return split_text(text[:c].strip(), limit) + split_text(text[c:].strip(), limit)
    return [text]


def split_caption(start, end, text, limit):
    """分けた字幕に、文字数に比例した時間を割り当てる。"""
    parts = split_text(text, limit)
    n, t = sum(map(len, parts)), start
    for p in parts:
        d = (end - start) * len(p) / n
        yield t, t + d, p
        t += d


def srt_time(t):
    ms = round(t * 1000)
    return f"{ms // 3600000:02d}:{ms // 60000 % 60:02d}:{ms // 1000 % 60:02d},{ms % 1000:03d}"


def bgm_filter(dur):
    """正弦波だけで作る静かな BGM（外部の音源は使わない）。"""
    return ("[1:a]volume=0.11[a0];[2:a]volume=0.08[a1];[3:a]volume=0.05[a2];[4:a]volume=0.025[a3];"
            "[a0][a1][a2][a3]amix=inputs=4:normalize=0,tremolo=f=0.15:d=0.3,lowpass=f=1200,"
            f"aecho=0.6:0.4:60|90:0.25|0.18,afade=t=in:d=3,afade=t=out:st={dur - 4:.2f}:d=4[bgm];"
            "[0:a]loudnorm=I=-16:TP=-1.5:LRA=11,aresample=48000[voice];"
            "[voice][bgm]amix=inputs=2:duration=first:normalize=0[out]")


def main(target):
    short = target.startswith("short-")
    if short:
        data, voice, name, lang = load_short(target)
        gap, scale, lead, tail, size = 0.25, 1.0, 0.25, 0.45, (1080, 1920)
    else:
        scenes_py, voice, name, gap, scale = TARGETS[target]
        data, lang = load(scenes_py), "ja" if target.endswith("ja") else "en"
        lead, tail, size = LEAD_IN, TAIL, (1920, 1080)
    work, out = BASE / f"work_{target}", BASE / "out"
    work.mkdir(exist_ok=True); out.mkdir(exist_ok=True)
    template = (BASE / "scene_template.html").read_text(encoding="utf-8")
    if short:
        template = template.replace("</style>", (SHORTS / "short.css").read_text(encoding="utf-8") + "</style>")
    table = getattr(data, "SPEAK", [])

    def one(i):
        (title, body), sentences = data.SCENES[i], data.NARRATIONS[i]
        wav, dur, cues = scene_audio(i, sentences, table, voice, gap, scale, work, lead, tail)
        if short:
            body += burn_in(cues, 26 if lang == "ja" else 60)
        html = work / f"scene{i:02d}.html"
        step = max(0.5, (dur - lead - tail) * 0.75 / 7)      # 図の出る間隔を話の長さに合わせる
        html.write_text(template.replace("__LANG__", lang).replace("__STEP__", f"{step:.3f}s")
                        .replace("__SCENE_BODY__", body), encoding="utf-8")
        seg = work / f"seg{i:02d}.mp4"
        run("node", BASE / "render_scene.js", html, f"{dur:.3f}", FPS, seg, *size)
        return title, wav, seg, dur, cues

    with ThreadPoolExecutor(JOBS) as ex:
        scenes = list(ex.map(one, range(len(data.SCENES))))

    for kind, idx in (("v", 2), ("a", 1)):
        (work / f"{kind}.txt").write_text("".join(f"file '{s[idx]}'\n" for s in scenes))
    run("ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", work / "v.txt", "-c", "copy", work / "v.mp4")
    run("ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", work / "a.txt", "-c", "copy", work / "a.wav")
    total = sum(s[3] for s in scenes)
    tones = [a for f in (130.81, 196.00, 329.63, 493.88)
             for a in ("-f", "lavfi", "-i", f"sine=frequency={f}:sample_rate=48000:duration={total:.2f}")]
    run("ffmpeg", "-y", "-i", work / "a.wav", *tones, "-filter_complex", bgm_filter(total),
        "-map", "[out]", "-ar", "48000", "-ac", "2", work / "mix.wav")
    video = out / f"{name}.mp4"
    run("ffmpeg", "-y", "-i", work / "v.mp4", "-i", work / "mix.wav", "-map", "0:v", "-map", "1:a",
        "-c:v", "copy", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", video)

    srt, chapters, base, n = [], [], 0.0, 0
    for title, _w, _s, dur, cues in scenes:
        chapters.append({"start": round(base, 2), "title": title})
        for a, b, text in cues:
            for x, y, part in split_caption(base + a, base + b, text, 34 if lang == "ja" else 84):
                n += 1
                srt.append(f"{n}\n{srt_time(x)} --> {srt_time(y)}\n{part}\n")
        base += dur
    (out / f"{name}.srt").write_text("\n".join(srt), encoding="utf-8")
    (work / "chapters.json").write_text(json.dumps(chapters, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{video}  {total:.1f}s")
    if short:
        return
    for c in chapters:
        print(f"{int(c['start']) // 60}:{int(c['start']) % 60:02d} {c['title']}")


if __name__ == "__main__":
    if len(sys.argv) != 2 or not (sys.argv[1] in TARGETS or sys.argv[1].startswith("short-")):
        sys.exit(f"使い方: python3 build.py {' | '.join(TARGETS)} | short-<名前>.<ja か en>")
    main(sys.argv[1])
