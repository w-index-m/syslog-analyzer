"""解説動画(pcap-analysis-explainer.mp4)の筋書きどおりの仮想 pcap を作り、analyze_pcap() にかけて結果を表示する。
Builds the synthetic pcap used in the explainer video and prints what analyze_pcap() finds in it.

  python3 docs/videos/story_pcap.py [出力ファイル / output.pcap]

通信は一切送らない(test_pcaps/scenarios.py の道具で、ファイルを作るだけ)。
"""
import json
import random
import sys
from pathlib import Path

REPO = str(Path(__file__).resolve().parents[2])
OUT = sys.argv[1] if len(sys.argv) > 1 else None
sys.path.insert(0, REPO); sys.path.insert(0, REPO + "/test_pcaps")
import dpkt
from scenarios import (
    T0,
    Flow,
    client_hello,
    dns_answer,
    dns_query,
    http_req,
    http_resp,
    http_session,
    raw_tcp,
    udp,
    write_pcap,
)

import pcap_analyzer as pa

INF = "10.10.1.23"      # 感染した社内の端末(仮想)
pk = []
S, A, R = dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK, dpkt.tcp.TH_RST
# 1) ポートスキャン: 社内サーバーの 12 ポートへ SYN
for i, p in enumerate([21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3389, 8080]):
    t = T0 + i * 0.05
    pk.append((t, raw_tcp(INF, "10.10.1.10", 40000, p, S, 7000)))
    pk.append((t + 0.001, raw_tcp("10.10.1.10", INF, p, 40000, R | A, 0, 7001)))
# 2) C2 ビーコン: 約60秒ごとに外部へ TLS(SNI なし)
rnd = random.Random(7)
t = T0 + 5
for i, g in enumerate([60, 61, 59, 60, 62, 58, 60, 0]):
    f = Flow(pk, t, INF, "203.0.113.50", 51000 + i, 443).handshake()
    f.c2s(client_hello(None)).c2s(bytes(rnd.getrandbits(8) for _ in range(80))).close()
    t += g
# 3) DNS トンネリング: ランダムな長い名前の TXT 問い合わせ 20 件
for i in range(20):
    sub = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(32))
    name = f"{sub}.tunnel.example"
    tt = T0 + 100 + i * 0.7
    pk.append((tt, udp(INF, "10.10.0.53", 33000 + i, 53, dns_query(name, 200 + i, qtype=16))))
    pk.append((tt + 0.01, udp("10.10.0.53", INF, 53, 33000 + i, dns_answer(name, 200 + i, rcode=3))))
# 4) SQL インジェクション: 外部から社内 Web サーバーへ
http_session(pk, T0 + 200, "198.51.100.7", "10.10.1.80", 52000,
             http_req("GET", "/item?id=1%20UNION%20SELECT%20name,pass%20FROM%20users", "shop.example"),
             http_resp(200))
data = write_pcap(pk)
if OUT:
    Path(OUT).write_bytes(data)
r = pa.analyze_pcap(data)
print("error", r["error"], "packets", r["total_packets"], "dur", r["capture_duration_sec"])
for k in ["scan_patterns", "beaconing", "dns_tunneling", "tls_anomalies", "ips_alerts", "host_risk"]:
    for x in r.get(k, []):
        keys = ("type", "sig_id", "src", "client", "dst", "interval_sec", "count", "domain", "query_count",
                "severity", "host", "risk_score", "risk_level", "factors")
        print(k, json.dumps({kk: x[kk] for kk in keys if x.get(kk) not in (None, "")}, ensure_ascii=False))
