# 🎬 解説動画 / Explainer videos

## pcap 解析のしくみ（仮想パケットで見る検知の流れ）

[pcap-analysis-explainer.mp4](pcap-analysis-explainer.mp4) … 2 分 42 秒・1920×1080・日本語ナレーションと BGM つき（ナレーション: VOICEVOX:冥鳴ひまり）

`analyze_pcap()` が pcap を読んでから、検知とホスト別リスクスコアを出すまでの流れを、説明用の仮想パケットで見せます。

1. pcap を読む（先頭 4 バイトで pcap / pcapng を判別し、dpkt で 1 パケットずつ読む）
2. 読みながら照合するもの（IPS シグネチャ）と、読み終えてからまとめて判定するもの（振る舞い）
3. シグネチャ型: SQL インジェクション（WEB-SQLI-1）
4. ポートスキャン（宛先ポート 8 個以上で検知）
5. C2 ビーコン（接続の間隔のばらつき）
6. DNS トンネリング（ランダムで長い名前）
7. TLS（復号せず、SNI が無いことを記録）
8. ホスト別リスクスコア（ポートスキャン20 + C2ビーコニング25 + DNSトンネリング25 + SNIなしの外部TLS10 = 80点「重大」）
9. 結果の見え方（パケット解析タブ・ATT&CK Navigator・AI 診断は任意）

画面のパケット・アドレス・ドメインは説明用の仮想データです（文書用アドレスと example ドメインだけ）。
動画の数字は、同じ仮想パケットを実際の `analyze_pcap()` にかけた結果と同じです。
[story_pcap.py](story_pcap.py) でその pcap を作り直し、結果を表示できます（通信は送りません）。

```bash
python3 docs/videos/story_pcap.py story.pcap
```

**英語版:** [pcap-analysis-explainer.en.mp4](pcap-analysis-explainer.en.mp4) … 2分5秒・1920×1080・BGMつき。
ナレーション原稿は[pcap-analysis-explainer.en-script.md](pcap-analysis-explainer.en-script.md)、
制作パイプライン（オフラインTTS: Piper〈ニューラルTTS〉・PlaywrightでのCSSアニメーション収録・
ffmpegで合成した著作権フリーのアンビエントBGM・ffmpeg結合）は[en-build/](en-build/)に置いています
（詳細は`en-build/README.md`）。構成は日本語版の9項目と1対1で対応していますが、
映像は日本語版を再現したものではなく、この説明に合わせて新しく作ったものです。

---

## パケットキャプチャ解析 深掘り（実装済み機能の詳解）

[pcap-analysis-deep-dive.ja.mp4](pcap-analysis-deep-dive.ja.mp4) … 3分29秒・1920×1080・日本語ナレーション（Piperニューラルtts）とBGMつき

上の解説動画がツール全体の入口なのに対し、こちらは**パケットキャプチャ解析（`pcap_analyzer.py`）だけに絞って**、
ある程度ネットワーク・セキュリティに詳しい人向けに、実装済みの機能をより詳しく紹介します。

1. タイトル
2. シグネチャ検知（daffainfo/suricata-rules由来の1,200件超のルール・Aho-Corasick事前フィルタで約20〜30倍高速化）
3. 挙動ベース検知はツールを問わない（Nikto/Nucleiだけでなく、Strix/CairnのようなAI自律ペンテストやzgrab2も同じ挙動パターンで検知）
4. 複数パケットにまたがるパターン（横展開8手口・C2ビーコニング・DNSトンネリング）
5. デセプション（おとりホスト）検知（1回のアクセスでリスクスコア+70点）
6. HTTPアプリケーション応答時間の計測（TCPフロー単位でFIFO対応付け、HTTPSは対象外）
7. 複数キャプチャ地点をまたいだE2E相関（トレースIDでクライアント→LB→APサーバー→DBをつなぎ合わせ、最も遅いホップを特定）
8. 検知結果をホスト単位のリスクスコアに集約
9. MITRE ATT&CK Navigatorへの出力とAI診断
10. CTF・フォレンジック機能
11. まとめ

> **動画の内容の訂正**（日本語版・英語版とも）
> - 「1,200件超のルール」は、外部のルールを取り込んだ環境での件数です。リポジトリに入っているシグネチャは47件です。
> - 「約20〜30倍高速化」は以前の構成での計測値です。取り込んだルールの多くは今はこの事前フィルタを通らないため、当てはまりません。
> - HTTPの応答時間には、キャプチャした場所からサーバーまでの往復時間も含みます。サーバーの処理時間に近いのは、サーバー側で取ったときだけです。

画面の数値・アドレス・ドメインはすべて説明用の合成データです。ナレーション原稿は
[pcap-analysis-deep-dive.ja-script.md](pcap-analysis-deep-dive.ja-script.md)、
制作パイプラインは[deep-dive-build/](deep-dive-build/)に置いています（詳細は`deep-dive-build/README.md`）。

**英語版:** [pcap-analysis-deep-dive.en.mp4](pcap-analysis-deep-dive.en.mp4) … 2分48秒・1920×1080・BGMつき。
ナレーション原稿は[pcap-analysis-deep-dive.en-script.md](pcap-analysis-deep-dive.en-script.md)。
構成は日本語版の11項目と1対1で対応しています。

---

**English:** [pcap-analysis-explainer.mp4](pcap-analysis-explainer.mp4) is a 2 min 42 s walkthrough (Japanese narration by VOICEVOX:冥鳴ひまり) of how `analyze_pcap()` goes from reading a pcap to detections and per-host risk scores, using synthetic packets. The numbers on screen match what `analyze_pcap()` returns for the same synthetic pcap; `docs/videos/story_pcap.py` rebuilds it and prints the results.

**English version:** [pcap-analysis-explainer.en.mp4](pcap-analysis-explainer.en.mp4) (2 min 5 s, 1920×1080, with background music). The narration script is at [pcap-analysis-explainer.en-script.md](pcap-analysis-explainer.en-script.md); the fully offline build pipeline (Piper neural-TTS narration, Playwright-recorded CSS animation per scene, an ffmpeg-synthesized royalty-free ambient track, ffmpeg assembly) is under [en-build/](en-build/) — see `en-build/README.md` for details. Its content maps one-to-one onto the Japanese video's 9 points above, but the visuals are original motion graphics built for this video, not a recreation of the Japanese video's actual footage.

---

## Packet capture analysis deep dive (a detailed walkthrough of what's implemented)

[pcap-analysis-deep-dive.en.mp4](pcap-analysis-deep-dive.en.mp4) … 2 min 48 s, 1920×1080, with Piper neural-TTS narration and background music.

Unlike the overview video above, this one **focuses specifically on the packet-capture analysis engine**
(`pcap_analyzer.py`) and is aimed at viewers with some networking/security background. It covers 11
points: signature detection at scale (1,200+ rules from daffainfo/suricata-rules, ~20–30x faster via an
Aho-Corasick pre-filter), why behavior-based detection catches AI autonomous pentest tools (Strix/Cairn)
and mass scanners (zgrab2) the same way it catches classic scanners, multi-packet patterns (lateral
movement, C2 beaconing, DNS tunneling), deception/decoy-host detection, HTTP application response-time
measurement, E2E correlation across multiple capture points, per-host risk-score aggregation, MITRE
ATT&CK Navigator export, and CTF/forensics features. All data on screen is synthetic. The narration
script is at [pcap-analysis-deep-dive.en-script.md](pcap-analysis-deep-dive.en-script.md); the build
pipeline is under [deep-dive-build/](deep-dive-build/) (see `deep-dive-build/README.md`).

> **Corrections to the video** (both languages)
> - "Over 1,200 rules" was the count in an environment where external rules had been imported. The repository ships 47 signatures.
> - "~20–30x faster" was measured on an earlier design. Most imported rules no longer go through this pre-filter, so the figure does not apply today.
> - HTTP response time includes the round trip between the capture point and the server. It approximates server processing time only when captured at the server.

**日本語版:** [pcap-analysis-deep-dive.ja.mp4](pcap-analysis-deep-dive.ja.mp4) (3 min 29 s). Script at
[pcap-analysis-deep-dive.ja-script.md](pcap-analysis-deep-dive.ja-script.md); same 11-point outline.
