# 外部IDS（Suricata / Snort）連携のサンプル / Samples for the Suricata / Snort integration

| ファイル / File | 中身 / What it is |
|---|---|
| `demo.rules` | `scen_pcap_showcase.pcap` に当たるデモ用ルール 2 本 / Two demo rules that fire on `scen_pcap_showcase.pcap` |
| `suricata_eve_sample.json` | Suricata 7.0.3 を `demo.rules` で動かした eve.json（alert 5 行 + dns 1 行）/ Real eve.json from Suricata 7.0.3 |
| `suricata_fast_sample.log` | 同じ実行の fast.log / fast.log from the same run |
| `snort2_fast_sample.log` | Snort 2.9.20（Ubuntu 標準ルール）の `-A fast` 出力 / Real `-A fast` output from Snort 2.9.20 |
| `snort3_alert_json_sample.txt` | Snort 3 の alert_json の形に合わせて手で作った例（既定の列だけの行・IPv6 の行を含む）/ Hand-made Snort 3 alert_json in its documented field layout |

アプリの pcap タブ →「🧪 外部IDSエンジン」でこれらをアップロードすると表示を試せます。
Upload any of these in the pcap tab → "🧪 外部IDSエンジン" to try the view.
