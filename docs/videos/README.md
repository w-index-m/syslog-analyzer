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

> 組み込みのシグネチャは、動画では46件（2026年12月14日時点）、今は47件です。ポートスキャンは、今はポートの数に加えて、
> 60秒以内かどうかと、データのやり取りがあったかも見ます。

**英語版:** [pcap-analysis-explainer.en.mp4](pcap-analysis-explainer.en.mp4) … 2分13秒。原稿は
[pcap-analysis-explainer.en-script.md](pcap-analysis-explainer.en-script.md)。構成は日本語版と同じ順番ですが、映像は別に作ったものです。

---

## パケットキャプチャ解析 深掘り

[pcap-analysis-deep-dive.ja.mp4](pcap-analysis-deep-dive.ja.mp4) … 3分57秒・1920×1080 / [原稿](pcap-analysis-deep-dive.ja-script.md)

ネットワークやセキュリティの基礎を知っている人向けに、判定の中身を1つずつ説明します。

1. シグネチャ検知（組み込み47件。Snort / Suricata のルールも追加できる。TCP はつないでから照合）
2. ポートスキャン（60秒以内に8個以上、半分以上でデータのやり取りなし。ツールの名前は見ない）
3. 複数パケットのパターン（横展開8手口・C2ビーコン・DNSトンネリング）
4. おとりホスト（一度の接続で +70点。監視ツールなどが触れることもある）
5. HTTP応答時間（キャプチャした場所からサーバーまでの往復時間も含む）
6. 複数地点の突き合わせ（トレースIDで対応づけ、隣どうしの差で遅い場所を探す。MCPツールとして利用）
7. ホスト別リスクスコア
8. 結果の見え方（考えられるリスクと次にすること、ATT&CK Navigator 用の JSON）
9. CTFでの利用

画面の通信と数値は、すべて説明用に作ったものです。

**英語版:** [pcap-analysis-deep-dive.en.mp4](pcap-analysis-deep-dive.en.mp4) … 3分46秒 / [原稿](pcap-analysis-deep-dive.en-script.md)

---

## ショート動画（縦型 1080×1920・20〜40秒）

| 内容 | 日本語 | 英語 |
|---|---|---|
| ポートスキャンは動きで見つける | [mp4](shorts/short-scan.ja.mp4) | [mp4](shorts/short-scan.en.mp4) |
| 2つに分かれた攻撃を、つないで見つける | [mp4](shorts/short-split.ja.mp4) | [mp4](shorts/short-split.en.mp4) |
| 応答時間は、取る場所で変わる | [mp4](shorts/short-timing.ja.mp4) | [mp4](shorts/short-timing.en.mp4) |
| AIにパケットをそのまま渡した結果 | [mp4](shorts/short-llm.ja.mp4) | [mp4](shorts/short-llm.en.mp4) |

字幕は画面に入っています。最後の1本は、Qwen2.5 7B Instruct と合成した pcap 1つ（145パケット）で試した結果です。
原稿と図は [shorts/scenes.py](shorts/scenes.py) にあります。

---

## YouTube への投稿

タイトル、説明文、タグは [youtube/upload-text.md](youtube/upload-text.md) に、字幕とサムネイルは [youtube/](youtube/) にあります。
動画の作り方と、使っている音声・フォントの利用条件は [deep-dive-build/README.md](deep-dive-build/README.md) を見てください。

---

## English

- [pcap-analysis-explainer.en.mp4](pcap-analysis-explainer.en.mp4) (2 min 13 s): how a capture becomes findings and per-host risk scores. [Script](pcap-analysis-explainer.en-script.md)
- [pcap-analysis-deep-dive.en.mp4](pcap-analysis-deep-dive.en.mp4) (3 min 46 s): how each detection decides, for viewers with some networking or security background. [Script](pcap-analysis-deep-dive.en-script.md)
- [pcap-analysis-explainer.mp4](pcap-analysis-explainer.mp4) and [pcap-analysis-deep-dive.ja.mp4](pcap-analysis-deep-dive.ja.mp4) are the Japanese versions (the first is narrated by VOICEVOX:冥鳴ひまり).

- [shorts/](shorts/): four vertical shorts (20 to 40 seconds each) in English and Japanese, with captions on screen.

All traffic on screen is synthetic. `docs/videos/story_pcap.py` rebuilds the capture behind the explainers and prints what `analyze_pcap()` returns for it.
Upload text, subtitles and thumbnails are in [youtube/](youtube/). Build steps and the licences of the voices and font are in [deep-dive-build/README.md](deep-dive-build/README.md).
