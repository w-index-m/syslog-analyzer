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

**English:** [pcap-analysis-explainer.mp4](pcap-analysis-explainer.mp4) is a 2 min 42 s walkthrough (Japanese narration by VOICEVOX:冥鳴ひまり) of how `analyze_pcap()` goes from reading a pcap to detections and per-host risk scores, using synthetic packets. The numbers on screen match what `analyze_pcap()` returns for the same synthetic pcap; `docs/videos/story_pcap.py` rebuilds it and prints the results.

**English version:** [pcap-analysis-explainer.en.mp4](pcap-analysis-explainer.en.mp4) (2 min 5 s, 1920×1080, with background music). The narration script is at [pcap-analysis-explainer.en-script.md](pcap-analysis-explainer.en-script.md); the fully offline build pipeline (Piper neural-TTS narration, Playwright-recorded CSS animation per scene, an ffmpeg-synthesized royalty-free ambient track, ffmpeg assembly) is under [en-build/](en-build/) — see `en-build/README.md` for details. Its content maps one-to-one onto the Japanese video's 9 points above, but the visuals are original motion graphics built for this video, not a recreation of the Japanese video's actual footage.
