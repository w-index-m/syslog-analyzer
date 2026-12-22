import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(__file__))
from scenes_data import NARRATIONS, SCENES

BASE = os.path.dirname(os.path.abspath(__file__))
SCENES_DIR = os.path.join(BASE, "scenes")
AUDIO_DIR = os.path.join(BASE, "audio")
CLIPS_DIR = os.path.join(BASE, "clips")
SEGMENTS_DIR = os.path.join(BASE, "segments")
for d in (SCENES_DIR, AUDIO_DIR, CLIPS_DIR, SEGMENTS_DIR):
    os.makedirs(d, exist_ok=True)

with open(os.path.join(BASE, "scene_template.html"), encoding="utf-8") as f:
    TEMPLATE = f.read()

PIPER_MODEL = os.path.join(BASE, "piper_voices", "en_US-lessac-medium.onnx")


def ffprobe_duration(path):
    out = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration",
         "-of", "default=noprint_wrappers=1:nokey=1", path],
        capture_output=True, text=True, check=True,
    )
    return float(out.stdout.strip())


def main():
    segment_paths = []
    for i, ((title, body), narration) in enumerate(zip(SCENES, NARRATIONS), start=1):
        print(f"=== scene {i}: {title} ===")
        audio_path = os.path.join(AUDIO_DIR, f"scene{i:02d}.wav")
        subprocess.run(
            ["piper", "--model", PIPER_MODEL, "--output_file", audio_path],
            input=narration, text=True, check=True, capture_output=True,
        )
        audio_dur = ffprobe_duration(audio_path)
        print(f"  narration duration: {audio_dur:.2f}s")

        lead_in = 0.4
        tail = 0.8
        video_dur_ms = int((lead_in + audio_dur + tail) * 1000)

        scene_html = TEMPLATE.replace("__SCENE_BODY__", body)
        scene_path = os.path.join(SCENES_DIR, f"scene{i:02d}.html")
        with open(scene_path, "w", encoding="utf-8") as f:
            f.write(scene_html)

        clip_out_dir = os.path.join(CLIPS_DIR, f"scene{i:02d}")
        result = subprocess.run(
            ["node", os.path.join(BASE, "render_scene.js"), scene_path,
             str(video_dur_ms), clip_out_dir],
            capture_output=True, text=True, check=True,
        )
        webm_path = result.stdout.strip()
        print(f"  recorded: {webm_path}")

        segment_path = os.path.join(SEGMENTS_DIR, f"segment{i:02d}.mp4")
        # Re-encode to h264/aac, delay the narration by lead_in seconds, pad/trim
        # video to match.
        subprocess.run(
            ["ffmpeg", "-y", "-i", webm_path, "-i", audio_path,
             "-filter_complex", f"[1:a]adelay={int(lead_in*1000)}|{int(lead_in*1000)}[a]",
             "-map", "0:v", "-map", "[a]",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", "-r", "30",
             "-c:a", "aac", "-b:a", "192k",
             "-t", str(lead_in + audio_dur + tail),
             segment_path],
            check=True, capture_output=True, text=True,
        )
        print(f"  segment: {segment_path}")
        segment_paths.append(segment_path)

    concat_list = os.path.join(BASE, "concat_list.txt")
    with open(concat_list, "w", encoding="utf-8") as f:
        for p in segment_paths:
            f.write(f"file '{p}'\n")

    narrated_path = os.path.join(BASE, "pcap-analysis-explainer.en.narrated.mp4")
    subprocess.run(
        ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", concat_list,
         "-c", "copy", narrated_path],
        check=True, capture_output=True, text=True,
    )
    total_dur = ffprobe_duration(narrated_path)
    print(f"\nnarrated video (no BGM): {narrated_path}  ({total_dur:.1f}s)")

    bgm_path = os.path.join(BASE, "bgm.wav")
    build_bgm(bgm_path, total_dur)

    final_path = os.path.join(BASE, "pcap-analysis-explainer.en.mp4")
    subprocess.run(
        ["ffmpeg", "-y", "-i", narrated_path, "-i", bgm_path,
         "-filter_complex",
         f"[1:a]volume=0.5,atrim=0:{total_dur}[bgm];"
         "[0:a][bgm]amix=inputs=2:duration=first:dropout_transition=2:normalize=0[aout]",
         "-map", "0:v", "-map", "[aout]",
         "-c:v", "copy", "-c:a", "aac", "-b:a", "192k",
         final_path],
        check=True, capture_output=True, text=True,
    )
    print(f"FINAL VIDEO (with BGM): {final_path}")
    dur = ffprobe_duration(final_path)
    print(f"total duration: {dur:.1f}s")


def build_bgm(out_path, duration_s):
    """Synthesize a royalty-free ambient pad track entirely offline (no
    external audio source — just sine tones, a slow tremolo, a lowpass
    filter, and a long echo for an ambient-reverb feel)."""
    dur = int(duration_s) + 2
    subprocess.run(
        ["ffmpeg", "-y",
         "-f", "lavfi", "-i", f"sine=frequency=130.81:duration={dur}",
         "-f", "lavfi", "-i", f"sine=frequency=196.00:duration={dur}",
         "-f", "lavfi", "-i", f"sine=frequency=329.63:duration={dur}",
         "-f", "lavfi", "-i", f"sine=frequency=493.88:duration={dur}",
         "-filter_complex",
         "[0:a]volume=0.22[a0];"
         "[1:a]volume=0.16[a1];"
         "[2:a]volume=0.10[a2];"
         "[3:a]volume=0.05[a3];"
         "[a0][a1][a2][a3]amix=inputs=4:duration=longest:normalize=0[mix];"
         "[mix]tremolo=f=0.15:d=0.3[trem];"
         "[trem]lowpass=f=1200[lp];"
         "[lp]aecho=0.6:0.4:60|90:0.25|0.18[echo];"
         f"[echo]afade=t=in:st=0:d=4,afade=t=out:st={dur-4}:d=4[out]",
         "-map", "[out]", "-ar", "44100", out_path],
        check=True, capture_output=True, text=True,
    )


if __name__ == "__main__":
    main()
