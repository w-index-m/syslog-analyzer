"""YouTube の投稿文（upload-text.md）と、動画の原稿（*-script.md）を作る。  python3 make_text.py

章の時刻は build.py が書き出した work_*/chapters.json から取る。
"""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
VIDEOS = HERE.parent
BUILD = VIDEOS / "deep-dive-build"
REPO = "https://github.com/w-index-m/syslog-analyzer"


def chapters(target):
    return [(c["start"], c["title"]) for c in json.loads((BUILD / f"work_{target}/chapters.json").read_text("utf-8"))]


def clock(t):
    return f"{int(t) // 60}:{int(t) % 60:02d}"


# 日本語の紹介動画は制作元が無いので、音声から読み取った時刻を直接書く
JA_EXPLAINER = [(0, "はじめに"), (12, "pcapを読む"), (24, "2種類の判定"), (39, "SQLインジェクション"), (54, "ポートスキャン"),
                (70, "C2ビーコン"), (87, "DNSトンネリング"), (99, "TLSは復号しない"), (113, "ホスト別リスクスコア"),
                (134, "結果の見え方"), (147, "まとめ")]

ITEMS = [
    dict(file="pcap-analysis-explainer.mp4", base="pcap-analysis-explainer.ja", lang="日本語", chapters=JA_EXPLAINER,
         title="pcap解析のしくみ｜SQLi・ポートスキャン・C2ビーコンをどう見つける？",
         body=f"""パケットキャプチャ（pcap）から、攻撃の兆候をどうやって見つけるのか。
説明用に作った154個の仮想パケットを使って、読み込みから検知、リスクの点数化までを順番に見ていきます。

{{chapters}}

▼ 動画で使ったツール（Syslog AIアナライザー / NetScore AI）
{REPO}

▼ 補足
・動画の内容は2026年12月14日時点のものです。組み込みのシグネチャは、動画では46件、今は47件です。
・今のポートスキャンの判定では、ポートの数に加えて、時間の近さと、データのやり取りがあったかも見ます。
・検知は経験則です。誤検知や見逃しがあるので、最後は元のパケットで確認してください。
・画面の通信は説明用の合成データです。本物の攻撃の記録ではありません。

ナレーション: VOICEVOX:冥鳴ひまり

#パケット解析 #Wireshark #ネットワークセキュリティ""",
         tags="パケット解析,pcap,Wireshark,パケットキャプチャ,ネットワークセキュリティ,IDS,IPS,ポートスキャン,SQLインジェクション,C2,DNSトンネリング,ブルーチーム"),
    dict(file="pcap-analysis-deep-dive.ja.mp4", base="pcap-analysis-deep-dive.ja", lang="日本語", target="ja",
         title="パケット解析の判定ロジックを解説｜スキャン・横展開・おとりホスト・応答時間",
         body=f"""パケット解析ツールは、何を見て「怪しい」と判定しているのか。
シグネチャ、ポートスキャン、横展開、おとりホスト、HTTPの応答時間などを、1つずつ解説します。
ネットワークやセキュリティの基礎を知っている方向けです。

{{chapters}}

▼ 動画で使ったツール（Syslog AIアナライザー / NetScore AI）
{REPO}

▼ 補足
・組み込みのシグネチャは47件です。SnortやSuricataのルールは、自分で追加して使います。
・HTTPの応答時間には、キャプチャした場所からサーバーまでの往復時間も含まれます。
・複数地点の突き合わせは、画面ではなくMCPツールとして使います。
・検知は経験則です。誤検知や見逃しがあるので、最後は元のパケットで確認してください。
・画面の通信と数値は、説明用に作ったものです。

ナレーション: Piper（音声合成）/ 音声モデル ja_JP-kokoro-medium

#パケット解析 #ネットワークセキュリティ #ブルーチーム""",
         tags="パケット解析,pcap,ネットワークセキュリティ,ポートスキャン,横展開,ラテラルムーブメント,ハニーポット,デセプション,Suricata,Snort,MITRE ATT&CK,CTF,Nmap"),
    dict(file="pcap-analysis-explainer.en.mp4", base="pcap-analysis-explainer.en", lang="英語", target="explainer-en",
         title="How PCAP Analysis Works: SQL Injection, Port Scans, C2 Beacons and DNS Tunneling",
         body=f"""How do you find signs of an attack in a packet capture?
This short video follows a small synthetic capture from the first bytes of the file to a risk score for each host.

{{chapters}}

The tool in this video (Syslog AI Analyzer / NetScore AI, public repository, Japanese user interface):
{REPO}

Notes
- All traffic on screen is synthetic. It is not a recording of a real attack.
- Detection uses rules of thumb. Expect some false alarms and misses, and check the original packets.

Narration: Piper text-to-speech, voice en_US-ljspeech-high

#PacketAnalysis #NetworkSecurity #Wireshark""",
         tags="pcap analysis,packet analysis,wireshark,network security,port scan detection,sql injection,c2 beacon,dns tunneling,blue team,intrusion detection,network forensics"),
    dict(file="pcap-analysis-deep-dive.en.mp4", base="pcap-analysis-deep-dive.en", lang="英語", target="en",
         title="Inside Packet Capture Analysis: How Scans, Lateral Movement and Decoys Are Detected",
         body=f"""What does a packet analysis tool look at before it calls something suspicious?
We go through signatures, port scans, lateral movement, decoy hosts, HTTP response time and more, one at a time.
Some networking or security background will help.

{{chapters}}

The tool in this video (Syslog AI Analyzer / NetScore AI, public repository, Japanese user interface):
{REPO}

Notes
- The tool ships with 47 signatures. Snort and Suricata rules are optional, and you import them yourself.
- HTTP response time includes the round trip between the capture point and the server.
- Following one request across capture points is available as an MCP tool, not in the web interface.
- Detection uses rules of thumb. Expect some false alarms and misses, and check the original packets.
- All traffic and numbers on screen were made up for this explanation.

Narration: Piper text-to-speech, voice en_US-ljspeech-high

#PacketAnalysis #NetworkSecurity #BlueTeam""",
         tags="packet analysis,pcap,network security,port scan,lateral movement,honeypot,deception technology,suricata,snort,mitre att&ck,ctf,network forensics,blue team"),
]

HEAD = """# YouTube 投稿用の文章

`make_text.py` で作ったファイルです。直すときは `make_text.py` を直してください。

## 4本に共通の設定

| 項目 | 設定 |
|---|---|
| カテゴリ | 科学と技術 |
| 視聴者 | いいえ、子ども向けではありません |
| 字幕 | 各動画の `.srt` を「タイミングあり」でアップロード |
| 改変されたコンテンツ | 図解アニメーションと合成音声の動画です。投稿画面の説明を読んで答えてください |
| 公開設定 | まず「非公開」で上げて確認し、そのあと公開日時を予約 |

"""


def main():
    out = [HEAD]
    for n, it in enumerate(ITEMS, 1):
        ch = it.get("chapters") or chapters(it["target"])
        assert ch[0][0] == 0 and len(ch) >= 3
        assert all(b[0] - a[0] >= 10 for a, b in zip(ch, ch[1:])), f"10 秒より短い章: {it['file']}"
        body = it["body"].replace("{chapters}", "\n".join(f"{clock(t)} {name}" for t, name in ch))
        assert len(it["title"]) <= 100 and len(body.encode()) <= 5000 and len(it["tags"]) <= 500
        assert "<" not in it["title"] + body and ">" not in it["title"] + body      # YouTube で使えない文字
        out.append(f"""## {n}. {it['file']}（{it['lang']}）

| ファイル | 場所 |
|---|---|
| 動画 | `docs/videos/{it['file']}` |
| サムネイル | `docs/videos/youtube/{it['base']}.thumbnail.png` |
| 字幕 | `docs/videos/youtube/{it['base']}.srt` |

**タイトル**

```text
{it['title']}
```

**説明文**

```text
{body}
```

**タグ**

```text
{it['tags']}
```

""")
    (HERE / "upload-text.md").write_text("".join(out).rstrip() + "\n", encoding="utf-8")

    for target, py, name, head in (
            ("ja", BUILD / "scenes_data_ja.py", "pcap-analysis-deep-dive.ja", "# パケットキャプチャ解析 深掘り動画 — ナレーション原稿"),
            ("en", BUILD / "scenes_data_en.py", "pcap-analysis-deep-dive.en", "# Packet capture deep dive — narration script"),
            ("explainer-en", VIDEOS / "en-build/scenes_data.py", "pcap-analysis-explainer.en", "# How pcap analysis works — narration script (English)")):
        spec = importlib.util.spec_from_file_location("scenes", py)
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        gen = f"`youtube/make_text.py` が `{py.relative_to(VIDEOS)}` から作ったファイルです。" if target == "ja" \
            else f"Generated from `{py.relative_to(VIDEOS)}` by `youtube/make_text.py`."
        text = f"{head}\n\n{gen}\n"
        for (t, title), lines in zip(chapters(target), mod.NARRATIONS):
            text += f"\n## {clock(t)} {title}\n\n" + "\n".join(f"> {s}\n>" for s in lines).rstrip(">").rstrip() + "\n"
        (VIDEOS / f"{name}-script.md").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
