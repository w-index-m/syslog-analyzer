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
    dict(file="syslog-detection.ja.mp4", base="syslog-detection.ja", lang="日本語", target="syslog-ja",
         title="syslogから攻撃を見つける｜60個のIPから1回ずつ失敗、気づけますか？",
         body=f"""60個のIPアドレスから、1回ずつのログイン失敗。攻撃元ごとに数えると、警告は出ません。
ログを「数えて、並べて、つなげる」と何が見えるのかを、短い例で順番に見ていきます。
サーバーやファイアウォールのログを見る機会がある方向けです。

{{chapters}}

▼ 動画で使ったツール（Syslog AIアナライザー / NetScore AI）
{REPO}

▼ 補足
・画面のログは、説明用に作ったものです。FortiGateとPalo Altoも形式をまねた合成ログで、実機のログではまだ確かめていません。
・動画の警告は、総当たりが1時間に5回以上、分散した攻撃が1時間に10個以上の攻撃元、多くの機器を試す攻撃が1時間に5台以上で出ます。
・検知は経験則です。誤検知や見逃しがあるので、最後は元のログで確認してください。
・FortiGateはFortinet、Palo AltoはPalo Alto Networksの製品です。この動画は両社とは関係ありません。

ナレーション: Piper（音声合成）/ 音声モデル ja_JP-kokoro-medium

#syslog #ログ分析 #ネットワークセキュリティ""",
         tags="syslog,ログ分析,ログ監視,ブルートフォース,パスワードスプレー,不正アクセス,FortiGate,Palo Alto,ファイアウォール,SIEM,SOC,ネットワークセキュリティ,ブルーチーム"),
    dict(file="syslog-detection.en.mp4", base="syslog-detection.en", lang="英語", target="syslog-en",
         title="Finding Attacks in Syslog: 60 IPs, One Failed Login Each. Would You Notice?",
         body=f"""Sixty addresses each fail to log in once. Count by attacker, and there is no alert.
This video shows what appears when you count log lines differently, put them in order and connect them.
It is for anyone who looks at server or firewall logs.

{{chapters}}

The tool in this video (Syslog AI Analyzer / NetScore AI, public repository, Japanese user interface):
{REPO}

Notes
- All logs on screen are synthetic. The FortiGate and Palo Alto examples imitate those formats. We have not tested with logs from real devices yet.
- Alert levels in the video, within one hour: 5 failures from one address on one machine, 10 sources on one machine, or 5 machines tried by one source.
- Detection uses rules of thumb. Expect some false alarms and misses, and check the original logs.
- FortiGate is a product of Fortinet, and Palo Alto firewalls are products of Palo Alto Networks. This video is not affiliated with either company.

Narration: Piper text-to-speech, voice en_US-ljspeech-high

#Syslog #LogAnalysis #NetworkSecurity""",
         tags="syslog,log analysis,log monitoring,brute force,password spraying,fortigate,palo alto,firewall logs,siem,soc,intrusion detection,network security,blue team"),
]

# ショート: (名前, 言語, タイトル, 説明文, タグ, 関連動画)
DEEP = {"ja": "pcap-analysis-deep-dive.ja.mp4", "en": "pcap-analysis-deep-dive.en.mp4"}
NOTE = {"ja": "画面の通信は、説明用に作ったものです。\nナレーション: Piper（音声合成）/ 音声モデル ja_JP-kokoro-medium",
        "en": "The traffic on screen is synthetic.\nNarration: Piper text-to-speech, voice en_US-ljspeech-high"}
SHORTS = [
    ("scan", "ja", "ポートスキャンは「名前」では見つけない #Shorts",
     "ツールの名前ではなく、動きで見つけます。このツールの判定は「60秒以内に8個以上のポート」と「半分以上でデータのやり取りなし」。",
     "ポートスキャン,Nmap,パケット解析,ネットワークセキュリティ"),
    ("split", "ja", "攻撃を2つのパケットに分けたら見逃す？ #Shorts",
     "1つずつ見ると決め手がない攻撃も、TCPのデータをつないでから照合すれば気づけます。",
     "SQLインジェクション,TCP,パケット解析,IDS,ネットワークセキュリティ"),
    ("timing", "ja", "50msと250ms、どちらも正しい？ #Shorts",
     "同じ通信でも、パケットを取る場所で応答時間は変わります。サーバーを疑う前に確認したいことです。",
     "パケットキャプチャ,Wireshark,応答時間,レイテンシ,ネットワーク"),
    ("llm", "ja", "AIにパケット145行をそのまま渡した結果 #Shorts",
     "6つの質問を5回ずつ。一覧をそのまま渡すと正解は30回中11回、先に数えた要約を渡すと30回でした。\n"
     "Qwen2.5 7B Instruct と、合成したpcap 1つでの結果です。要約には、答えになる数字が入っています。",
     "AI,LLM,パケット解析,Wireshark,生成AI,ネットワーク"),
    ("scan", "en", "You don't find port scans by name #Shorts",
     "Look at behavior, not tool names. This tool's rule: 8 or more ports within 60 seconds, with no data on at least half of them.",
     "port scan,nmap,packet analysis,network security"),
    ("split", "en", "Split an attack across two packets. Is it missed? #Shorts",
     "One packet at a time, the key word isn't there. Join the TCP data first, and it is.",
     "sql injection,tcp,packet analysis,ids,network security"),
    ("timing", "en", "50 ms or 250 ms? Both are right #Shorts",
     "Response time depends on where you capture. Check this before you blame the server.",
     "packet capture,wireshark,latency,response time,networking"),
    ("llm", "en", "We gave an AI 145 packets. It miscounted. #Shorts",
     "Six questions, five runs each. Raw packet list: 11 of 30 correct. A summary counted by a program: 30 of 30.\n"
     "One small model (Qwen2.5 7B Instruct) and one synthetic capture. The summary contained the numbers it needed.",
     "ai,llm,packet analysis,wireshark,networking"),
]

HEAD = """# YouTube 投稿用の文章

`make_text.py` で作ったファイルです。直すときは `make_text.py` を直してください。

## 横型の動画（6本）に共通の設定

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
    out.append("""# ショート（縦型・8本）

動画は `docs/videos/shorts/` にあります。字幕は画面に入っているので、`.srt` は不要です。共通の設定は横型と同じです。

- **関連動画**：YouTube Studio の「コンテンツ」でショートを選び、「関連動画」に下の横型の動画を設定します。先に横型を公開しておきます。
- **リンク**：ショートの説明欄の URL は押せないので、案内には関連動画を使います。
- **順番**：まとめて出さず、1本ずつ日を空けて出すと、どれが見られたかを比べやすくなります。

""")
    for n, (name, lang, title, body, tags) in enumerate(SHORTS, 1):
        assert len(title) <= 100 and (VIDEOS / f"shorts/short-{name}.{lang}.mp4").exists()
        out.append(f"""## S{n}. short-{name}.{lang}.mp4（{'日本語' if lang == 'ja' else '英語'}）

関連動画: `{DEEP[lang]}`

```text
{title}
```

```text
{body}

{NOTE[lang]}
```

```text
{tags}
```

""")
    (HERE / "upload-text.md").write_text("".join(out).rstrip() + "\n", encoding="utf-8")

    for target, py, name, head in (
            ("syslog-ja", BUILD / "scenes_syslog_ja.py", "syslog-detection.ja", "# syslogから攻撃を見つける — ナレーション原稿"),
            ("syslog-en", BUILD / "scenes_syslog_en.py", "syslog-detection.en", "# Finding attacks in syslog — narration script"),
            ("ja", BUILD / "scenes_data_ja.py", "pcap-analysis-deep-dive.ja", "# パケットキャプチャ解析 深掘り動画 — ナレーション原稿"),
            ("en", BUILD / "scenes_data_en.py", "pcap-analysis-deep-dive.en", "# Packet capture deep dive — narration script"),
            ("explainer-en", VIDEOS / "en-build/scenes_data.py", "pcap-analysis-explainer.en", "# How pcap analysis works — narration script (English)")):
        spec = importlib.util.spec_from_file_location("scenes", py)
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        gen = f"`youtube/make_text.py` が `{py.relative_to(VIDEOS)}` から作ったファイルです。" if target.endswith("ja") \
            else f"Generated from `{py.relative_to(VIDEOS)}` by `youtube/make_text.py`."
        text = f"{head}\n\n{gen}\n"
        for (t, title), lines in zip(chapters(target), mod.NARRATIONS):
            text += f"\n## {clock(t)} {title}\n\n" + "\n".join(f"> {s}\n>" for s in lines).rstrip(">").rstrip() + "\n"
        (VIDEOS / f"{name}-script.md").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
