# YouTube 投稿用の文章

`make_text.py` で作ったファイルです。直すときは `make_text.py` を直してください。

## 4本に共通の設定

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
