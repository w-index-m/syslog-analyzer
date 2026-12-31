# Reading Packets with an LLM（英語の教材）

パケットキャプチャをLLMに読ませるときの、初心者向けの教材です。「数える → 要約 → 聞く → 確かめる」の手順で進めます。

| ファイル | 中身 |
|---|---|
| `reading-packets-with-an-llm_ch1-3.md` | 1〜3章 |
| `reading-packets-with-an-llm_ch4-7.md` | 4〜7章と演習の解答（準備中） |
| `labs/` | 実習用のpcap 6個と、読者が使うスクリプト4本 |
| `experiments/` | 本文に載せた実験のスクリプトと、モデルの回答の記録（JSONL） |

- pcapはすべて合成したものです。実際の攻撃の記録ではありません。
- 実験には公開モデル Qwen2.5 7B Instruct（Q4_K_M）を使いました。モデルのファイルは大きいため入れていません。`experiments/qwen7b.gguf` に置くと `part2` のスクリプトを動かせます。
- 実験は小さなモデル1つでの結果です。ほかのモデルでは変わることがあります。
