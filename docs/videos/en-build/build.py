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

    final_path = os.path.join(BASE, "pcap-analysis-explainer.en.mp4")
    subprocess.run(
        ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", concat_list,
         "-c", "copy", final_path],
        check=True, capture_output=True, text=True,
    )
    print(f"\nFINAL VIDEO: {final_path}")
    dur = ffprobe_duration(final_path)
    print(f"total duration: {dur:.1f}s")


if __name__ == "__main__":
    main()
