# YouTube 投稿用の文章

`make_text.py` で作ったファイルです。直すときは `make_text.py` を直してください。

## 横型の動画（6本）に共通の設定

| 項目 | 設定 |
|---|---|
| カテゴリ | 科学と技術 |
| 視聴者 | いいえ、子ども向けではありません |
| 字幕 | 各動画の `.srt` を「タイミングあり」でアップロード |
| 改変されたコンテンツ | 図解アニメーションと合成音声の動画です。投稿画面の説明を読んで答えてください |
| 公開設定 | まず「非公開」で上げて確認し、そのあと公開日時を予約 |

## 1. pcap-analysis-explainer.mp4（日本語）

| ファイル | 場所 |
|---|---|
| 動画 | `docs/videos/pcap-analysis-explainer.mp4` |
| サムネイル | `docs/videos/youtube/pcap-analysis-explainer.ja.thumbnail.png` |
| 字幕 | `docs/videos/youtube/pcap-analysis-explainer.ja.srt` |

**タイトル**

```text
pcap解析のしくみ｜SQLi・ポートスキャン・C2ビーコンをどう見つける？
```

**説明文**

```text
パケットキャプチャ（pcap）から、攻撃の兆候をどうやって見つけるのか。
説明用に作った154個の仮想パケットを使って、読み込みから検知、リスクの点数化までを順番に見ていきます。

0:00 はじめに
0:12 pcapを読む
0:24 2種類の判定
0:39 SQLインジェクション
0:54 ポートスキャン
1:10 C2ビーコン
1:27 DNSトンネリング
1:39 TLSは復号しない
1:53 ホスト別リスクスコア
2:14 結果の見え方
2:27 まとめ

▼ 動画で使ったツール（Syslog AIアナライザー / NetScore AI）
https://github.com/w-index-m/syslog-analyzer

▼ 補足
・動画の内容は2026年12月14日時点のものです。組み込みのシグネチャは、動画では46件、今は47件です。
・今のポートスキャンの判定では、ポートの数に加えて、時間の近さと、データのやり取りがあったかも見ます。
・検知は経験則です。誤検知や見逃しがあるので、最後は元のパケットで確認してください。
・画面の通信は説明用の合成データです。本物の攻撃の記録ではありません。

ナレーション: VOICEVOX:冥鳴ひまり

#パケット解析 #Wireshark #ネットワークセキュリティ
```

**タグ**

```text
パケット解析,pcap,Wireshark,パケットキャプチャ,ネットワークセキュリティ,IDS,IPS,ポートスキャン,SQLインジェクション,C2,DNSトンネリング,ブルーチーム
```

## 2. pcap-analysis-deep-dive.ja.mp4（日本語）

| ファイル | 場所 |
|---|---|
| 動画 | `docs/videos/pcap-analysis-deep-dive.ja.mp4` |
| サムネイル | `docs/videos/youtube/pcap-analysis-deep-dive.ja.thumbnail.png` |
| 字幕 | `docs/videos/youtube/pcap-analysis-deep-dive.ja.srt` |

**タイトル**

```text
パケット解析の判定ロジックを解説｜スキャン・横展開・おとりホスト・応答時間
```

**説明文**

```text
パケット解析ツールは、何を見て「怪しい」と判定しているのか。
シグネチャ、ポートスキャン、横展開、おとりホスト、HTTPの応答時間などを、1つずつ解説します。
ネットワークやセキュリティの基礎を知っている方向けです。

0:00 はじめに
0:13 シグネチャ検知
0:34 ポートスキャン
1:03 複数パケットのパターン
1:27 おとりホスト
1:47 HTTP応答時間
2:16 複数地点の突き合わせ
2:43 リスクスコア
3:04 結果の見え方
3:21 CTFでの利用
3:33 まとめ

▼ 動画で使ったツール（Syslog AIアナライザー / NetScore AI）
https://github.com/w-index-m/syslog-analyzer

▼ 補足
・組み込みのシグネチャは47件です。SnortやSuricataのルールは、自分で追加して使います。
・HTTPの応答時間には、キャプチャした場所からサーバーまでの往復時間も含まれます。
・複数地点の突き合わせは、画面ではなくMCPツールとして使います。
・検知は経験則です。誤検知や見逃しがあるので、最後は元のパケットで確認してください。
・画面の通信と数値は、説明用に作ったものです。

ナレーション: Piper（音声合成）/ 音声モデル ja_JP-kokoro-medium

#パケット解析 #ネットワークセキュリティ #ブルーチーム
```

**タグ**

```text
パケット解析,pcap,ネットワークセキュリティ,ポートスキャン,横展開,ラテラルムーブメント,ハニーポット,デセプション,Suricata,Snort,MITRE ATT&CK,CTF,Nmap
```

## 3. pcap-analysis-explainer.en.mp4（英語）

| ファイル | 場所 |
|---|---|
| 動画 | `docs/videos/pcap-analysis-explainer.en.mp4` |
| サムネイル | `docs/videos/youtube/pcap-analysis-explainer.en.thumbnail.png` |
| 字幕 | `docs/videos/youtube/pcap-analysis-explainer.en.srt` |

**タイトル**

```text
How PCAP Analysis Works: SQL Injection, Port Scans, C2 Beacons and DNS Tunneling
```

**説明文**

```text
How do you find signs of an attack in a packet capture?
This short video follows a small synthetic capture from the first bytes of the file to a risk score for each host.

0:00 How pcap analysis works
0:11 Reading the pcap
0:22 Two detection styles
0:34 Signature match: SQL injection
0:46 Port scan
1:00 C2 beaconing
1:14 DNS tunneling
1:25 TLS, without decrypting
1:38 Per-host risk score
1:54 Where results show up

The tool in this video (Syslog AI Analyzer / NetScore AI, public repository, Japanese user interface):
https://github.com/w-index-m/syslog-analyzer

Notes
- All traffic on screen is synthetic. It is not a recording of a real attack.
- Detection uses rules of thumb. Expect some false alarms and misses, and check the original packets.

Narration: Piper text-to-speech, voice en_US-ljspeech-high

#PacketAnalysis #NetworkSecurity #Wireshark
```

**タグ**

```text
pcap analysis,packet analysis,wireshark,network security,port scan detection,sql injection,c2 beacon,dns tunneling,blue team,intrusion detection,network forensics
```

## 4. pcap-analysis-deep-dive.en.mp4（英語）

| ファイル | 場所 |
|---|---|
| 動画 | `docs/videos/pcap-analysis-deep-dive.en.mp4` |
| サムネイル | `docs/videos/youtube/pcap-analysis-deep-dive.en.thumbnail.png` |
| 字幕 | `docs/videos/youtube/pcap-analysis-deep-dive.en.srt` |

**タイトル**

```text
Inside Packet Capture Analysis: How Scans, Lateral Movement and Decoys Are Detected
```

**説明文**

```text
What does a packet analysis tool look at before it calls something suspicious?
We go through signatures, port scans, lateral movement, decoy hosts, HTTP response time and more, one at a time.
Some networking or security background will help.

0:00 Introduction
0:11 Signature detection
0:32 Port scans
1:01 Patterns across packets
1:26 Decoy hosts
1:44 HTTP response time
2:13 Following one request
2:39 Risk score
2:57 Reading the results
3:14 CTF challenges
3:26 Summary

The tool in this video (Syslog AI Analyzer / NetScore AI, public repository, Japanese user interface):
https://github.com/w-index-m/syslog-analyzer

Notes
- The tool ships with 47 signatures. Snort and Suricata rules are optional, and you import them yourself.
- HTTP response time includes the round trip between the capture point and the server.
- Following one request across capture points is available as an MCP tool, not in the web interface.
- Detection uses rules of thumb. Expect some false alarms and misses, and check the original packets.
- All traffic and numbers on screen were made up for this explanation.

Narration: Piper text-to-speech, voice en_US-ljspeech-high

#PacketAnalysis #NetworkSecurity #BlueTeam
```

**タグ**

```text
packet analysis,pcap,network security,port scan,lateral movement,honeypot,deception technology,suricata,snort,mitre att&ck,ctf,network forensics,blue team
```

## 5. syslog-detection.ja.mp4（日本語）

| ファイル | 場所 |
|---|---|
| 動画 | `docs/videos/syslog-detection.ja.mp4` |
| サムネイル | `docs/videos/youtube/syslog-detection.ja.thumbnail.png` |
| 字幕 | `docs/videos/youtube/syslog-detection.ja.srt` |

**タイトル**

```text
syslogから攻撃を見つける｜60個のIPから1回ずつ失敗、気づけますか？
```

**説明文**

```text
60個のIPアドレスから、1回ずつのログイン失敗。攻撃元ごとに数えると、警告は出ません。
ログを「数えて、並べて、つなげる」と何が見えるのかを、短い例で順番に見ていきます。
サーバーやファイアウォールのログを見る機会がある方向けです。

0:00 はじめに
0:16 続けて失敗
0:35 数え方を変える
1:06 失敗のあとの成功
1:25 ファイアウォールのログ
1:55 初めて出た型
2:19 分からないこと
2:37 まとめ

▼ 動画で使ったツール（Syslog AIアナライザー / NetScore AI）
https://github.com/w-index-m/syslog-analyzer

▼ 補足
・画面のログは、説明用に作ったものです。FortiGateとPalo Altoも形式をまねた合成ログで、実機のログではまだ確かめていません。
・動画の警告は、総当たりが1時間に5回以上、分散した攻撃が1時間に10個以上の攻撃元、多くの機器を試す攻撃が1時間に5台以上で出ます。
・検知は経験則です。誤検知や見逃しがあるので、最後は元のログで確認してください。
・FortiGateはFortinet、Palo AltoはPalo Alto Networksの製品です。この動画は両社とは関係ありません。

ナレーション: Piper（音声合成）/ 音声モデル ja_JP-kokoro-medium

#syslog #ログ分析 #ネットワークセキュリティ
```

**タグ**

```text
syslog,ログ分析,ログ監視,ブルートフォース,パスワードスプレー,不正アクセス,FortiGate,Palo Alto,ファイアウォール,SIEM,SOC,ネットワークセキュリティ,ブルーチーム
```

## 6. syslog-detection.en.mp4（英語）

| ファイル | 場所 |
|---|---|
| 動画 | `docs/videos/syslog-detection.en.mp4` |
| サムネイル | `docs/videos/youtube/syslog-detection.en.thumbnail.png` |
| 字幕 | `docs/videos/youtube/syslog-detection.en.srt` |

**タイトル**

```text
Finding Attacks in Syslog: 60 IPs, One Failed Login Each. Would You Notice?
```

**説明文**

```text
Sixty addresses each fail to log in once. Count by attacker, and there is no alert.
This video shows what appears when you count log lines differently, put them in order and connect them.
It is for anyone who looks at server or firewall logs.

0:00 Introduction
0:15 Repeated failures
0:32 Count it differently
1:00 Success after failure
1:17 Firewall logs
1:45 New log patterns
2:11 What syslog can't show
2:26 Summary

The tool in this video (Syslog AI Analyzer / NetScore AI, public repository, Japanese user interface):
https://github.com/w-index-m/syslog-analyzer

Notes
- All logs on screen are synthetic. The FortiGate and Palo Alto examples imitate those formats. We have not tested with logs from real devices yet.
- Alert levels in the video, within one hour: 5 failures from one address on one machine, 10 sources on one machine, or 5 machines tried by one source.
- Detection uses rules of thumb. Expect some false alarms and misses, and check the original logs.
- FortiGate is a product of Fortinet, and Palo Alto firewalls are products of Palo Alto Networks. This video is not affiliated with either company.

Narration: Piper text-to-speech, voice en_US-ljspeech-high

#Syslog #LogAnalysis #NetworkSecurity
```

**タグ**

```text
syslog,log analysis,log monitoring,brute force,password spraying,fortigate,palo alto,firewall logs,siem,soc,intrusion detection,network security,blue team
```

# ショート（縦型・8本）

動画は `docs/videos/shorts/` にあります。字幕は画面に入っているので、`.srt` は不要です。共通の設定は横型と同じです。

- **関連動画**：YouTube Studio の「コンテンツ」でショートを選び、「関連動画」に下の横型の動画を設定します。先に横型を公開しておきます。
- **リンク**：ショートの説明欄の URL は押せないので、案内には関連動画を使います。
- **順番**：まとめて出さず、1本ずつ日を空けて出すと、どれが見られたかを比べやすくなります。

## S1. short-scan.ja.mp4（日本語）

関連動画: `pcap-analysis-deep-dive.ja.mp4`

```text
ポートスキャンは「名前」では見つけない #Shorts
```

```text
ツールの名前ではなく、動きで見つけます。このツールの判定は「60秒以内に8個以上のポート」と「半分以上でデータのやり取りなし」。

画面の通信は、説明用に作ったものです。
ナレーション: Piper（音声合成）/ 音声モデル ja_JP-kokoro-medium
```

```text
ポートスキャン,Nmap,パケット解析,ネットワークセキュリティ
```

## S2. short-split.ja.mp4（日本語）

関連動画: `pcap-analysis-deep-dive.ja.mp4`

```text
攻撃を2つのパケットに分けたら見逃す？ #Shorts
```

```text
1つずつ見ると決め手がない攻撃も、TCPのデータをつないでから照合すれば気づけます。

画面の通信は、説明用に作ったものです。
ナレーション: Piper（音声合成）/ 音声モデル ja_JP-kokoro-medium
```

```text
SQLインジェクション,TCP,パケット解析,IDS,ネットワークセキュリティ
```

## S3. short-timing.ja.mp4（日本語）

関連動画: `pcap-analysis-deep-dive.ja.mp4`

```text
50msと250ms、どちらも正しい？ #Shorts
```

```text
同じ通信でも、パケットを取る場所で応答時間は変わります。サーバーを疑う前に確認したいことです。

画面の通信は、説明用に作ったものです。
ナレーション: Piper（音声合成）/ 音声モデル ja_JP-kokoro-medium
```

```text
パケットキャプチャ,Wireshark,応答時間,レイテンシ,ネットワーク
```

## S4. short-llm.ja.mp4（日本語）

関連動画: `pcap-analysis-deep-dive.ja.mp4`

```text
AIにパケット145行をそのまま渡した結果 #Shorts
```

```text
6つの質問を5回ずつ。一覧をそのまま渡すと正解は30回中11回、先に数えた要約を渡すと30回でした。
Qwen2.5 7B Instruct と、合成したpcap 1つでの結果です。要約には、答えになる数字が入っています。

画面の通信は、説明用に作ったものです。
ナレーション: Piper（音声合成）/ 音声モデル ja_JP-kokoro-medium
```

```text
AI,LLM,パケット解析,Wireshark,生成AI,ネットワーク
```

## S5. short-scan.en.mp4（英語）

関連動画: `pcap-analysis-deep-dive.en.mp4`

```text
You don't find port scans by name #Shorts
```

```text
Look at behavior, not tool names. This tool's rule: 8 or more ports within 60 seconds, with no data on at least half of them.

The traffic on screen is synthetic.
Narration: Piper text-to-speech, voice en_US-ljspeech-high
```

```text
port scan,nmap,packet analysis,network security
```

## S6. short-split.en.mp4（英語）

関連動画: `pcap-analysis-deep-dive.en.mp4`

```text
Split an attack across two packets. Is it missed? #Shorts
```

```text
One packet at a time, the key word isn't there. Join the TCP data first, and it is.

The traffic on screen is synthetic.
Narration: Piper text-to-speech, voice en_US-ljspeech-high
```

```text
sql injection,tcp,packet analysis,ids,network security
```

## S7. short-timing.en.mp4（英語）

関連動画: `pcap-analysis-deep-dive.en.mp4`

```text
50 ms or 250 ms? Both are right #Shorts
```

```text
Response time depends on where you capture. Check this before you blame the server.

The traffic on screen is synthetic.
Narration: Piper text-to-speech, voice en_US-ljspeech-high
```

```text
packet capture,wireshark,latency,response time,networking
```

## S8. short-llm.en.mp4（英語）

関連動画: `pcap-analysis-deep-dive.en.mp4`

```text
We gave an AI 145 packets. It miscounted. #Shorts
```

```text
Six questions, five runs each. Raw packet list: 11 of 30 correct. A summary counted by a program: 30 of 30.
One small model (Qwen2.5 7B Instruct) and one synthetic capture. The summary contained the numbers it needed.

The traffic on screen is synthetic.
Narration: Piper text-to-speech, voice en_US-ljspeech-high
```

```text
ai,llm,packet analysis,wireshark,networking
```
