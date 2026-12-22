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
8. ホスト別リスクスコア（ポートスキャン20 + C2ビーコニング25 + DNSトンネリング25 = 70点「重大」※本ブランチの重み付けで再検証済み。動画収録時のmainブランチでは80点）
9. 結果の見え方（パケット解析タブ・ATT&CK Navigator・AI 診断は任意）

画面のパケット・アドレス・ドメインは説明用の仮想データです（文書用アドレスと example ドメインだけ）。
動画の数字は、同じ仮想パケットを実際の `analyze_pcap()` にかけた結果と同じです。
[story_pcap.py](story_pcap.py) でその pcap を作り直し、結果を表示できます（通信は送りません）。

```bash
python3 docs/videos/story_pcap.py story.pcap
```

**英語版について:** 動画本体はまだ無く、ナレーション原稿（英訳・画面構成案）のみ
[pcap-analysis-explainer.en-script.md](pcap-analysis-explainer.en-script.md) として用意しています。
映像制作用の素材・英語TTS・動画編集パイプラインが揃い次第、実際の動画化を行う想定です。

---

**English:** [pcap-analysis-explainer.mp4](pcap-analysis-explainer.mp4) is a 2 min 42 s walkthrough (Japanese narration by VOICEVOX:冥鳴ひまり) of how `analyze_pcap()` goes from reading a pcap to detections and per-host risk scores, using synthetic packets. The numbers on screen match what `analyze_pcap()` returns for the same synthetic pcap; `docs/videos/story_pcap.py` rebuilds it and prints the results.

**English version status:** no video yet — only a narration script/storyboard is ready, at [pcap-analysis-explainer.en-script.md](pcap-analysis-explainer.en-script.md). Producing the actual video still needs visual assets, an English TTS voice, and a video editing/rendering pipeline (see the script's own notes).
