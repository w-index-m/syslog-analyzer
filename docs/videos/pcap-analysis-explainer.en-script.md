# English narration script — "How pcap analysis works"

Source material for an English-language version of `pcap-analysis-explainer.mp4`.
No video has been rendered from this yet — this is the script/outline only.
Translated and adapted from the Japanese original (`docs/videos/README.md`),
with the on-screen numbers re-verified against this branch's `analyze_pcap()`
by running `python3 docs/videos/story_pcap.py` (see "Verified numbers" below).

Target runtime: ~2:40 (matching the original's 2:42). Timings below are cues
for whoever builds the video, not a locked edit.

---

## Scene 1 — Title (0:00–0:10)

**On screen:** Title card — "How pcap analysis works" / Syslog AI Analyzer (NetScore AI)

**Narration:**
> This is a quick walkthrough of how this tool reads a packet capture and turns it into findings and a per-host risk score — using a synthetic, made-up capture, not real traffic.

---

## Scene 2 — Reading the pcap (0:10–0:25)

**On screen:** A pcap file icon → magnifying glass on its first 4 bytes → a stream of packets flowing one at a time into a parser box labeled `analyze_pcap()`.

**Narration:**
> It starts by reading the first 4 bytes of the file to tell pcap from pcapng apart, then reads the capture one packet at a time with `dpkt` — nothing is buffered into memory all at once.

---

## Scene 3 — Two detection styles (0:25–0:40)

**On screen:** Split screen. Left: "while reading" with a packet flowing straight into a signature-matching box. Right: "after reading" with packets piling into a bucket, then a single arrow out labeled "behavior analysis."

**Narration:**
> Detections fall into two groups. Some are matched packet by packet as the capture is read — that's signature matching. Others need the whole picture — behavior patterns that only show up once every packet has been seen.

---

## Scene 4 — Signature match: SQL injection (0:40–1:00)

**On screen:** An HTTP request packet with a highlighted query string `?id=1%20UNION%20SELECT%20name,pass%20FROM%20users` → signature `WEB-SQLI-1` lights up → an alert card: "SQL injection detected."

**Narration:**
> Here, an inbound request's URL contains a UNION SELECT pattern. It matches the WEB-SQLI-1 signature and immediately becomes an alert — no need to wait for more packets.

---

## Scene 5 — Port scan (1:00–1:18)

**On screen:** One source IP (`10.10.1.23`) fanning out SYN packets to many different destination ports on `10.10.1.10`. A counter climbs past 8 distinct ports, then flags "port scan."

**Narration:**
> One internal host sends SYN packets to many different ports on the same target. Once it passes 8 distinct ports, that's flagged as a likely port scan.

---

## Scene 6 — C2 beaconing (1:18–1:38)

**On screen:** Repeated TLS ClientHello packets from `10.10.1.23` to `203.0.113.50`, each with no SNI, at roughly 60-second intervals (a small timeline with ticks at 58–62s apart). A line labeled "interval ≈ 60s, count: 8" appears.

**Narration:**
> The same host also opens a TLS connection to one external address every 60 seconds or so, with no server name in the handshake. That steady, machine-like rhythm — not the bursty pattern of a real user — is flagged as possible C2 beaconing.

---

## Scene 7 — DNS tunneling (1:38–1:58)

**On screen:** A stream of DNS queries with long, random-looking subdomains (`xk3f9q...tunnel.example`) — 20 of them ticking by, each answered NXDOMAIN. A counter: "20 queries, 1 domain."

**Narration:**
> Twenty queries for long, random-looking subdomains under the same base domain, all coming back NXDOMAIN — a pattern consistent with DNS tunneling rather than normal lookups.

---

## Scene 8 — TLS, without decrypting anything (1:58–2:10)

**On screen:** A TLS handshake packet with a magnifying glass on the ClientHello's SNI extension — shown empty. Caption: "No decryption. Just: was an SNI present?"

**Narration:**
> None of this requires decrypting TLS. For the beaconing traffic, the tool simply records that no SNI was presented — that absence is itself a signal.

---

## Scene 9 — Per-host risk score (2:10–2:30)

**On screen:** Two host cards building up:
- `10.10.1.23` — port scan (+20) → C2 beaconing (+25) → DNS tunneling (+25) → no-SNI external TLS (+10) → total **80, "Critical"**
- `198.51.100.7` — SQL injection IPS hit (+25) → total **25, "Medium"**

**Narration:**
> Every finding adds weighted points to its source host. Here, 10.10.1.23 racks up 80 points from four separate behaviors and lands in the Critical band, while the host that sent the SQL injection attempt sits at Medium. No single behavior had to be severe on its own — it's the combination that matters.

---

## Scene 10 — Where results show up, and closing (2:30–2:40)

**On screen:** Quick cuts: the Packet Analysis tab in the Streamlit UI → a downloaded MITRE ATT&CK Navigator layer JSON → an AI-generated diagnosis panel (all three marked "optional"). Closing card: project name, GitHub star prompt, demo link.

**Narration:**
> All of this shows up in the Packet Analysis tab, can be exported as a MITRE ATT&CK Navigator layer, and can optionally get an AI-written diagnosis on top. Thanks for watching.

---

## Verified numbers (reproducible)

Regenerate the same synthetic pcap and re-check these numbers at any time:

```bash
python3 docs/videos/story_pcap.py /tmp/story.pcap
```

Output after merging `main`'s detection-engine work (Suricata/Snort rule engine,
TLS anomaly detection) into this branch, confirmed by running the command above:

```
scan_patterns   {"type": "port_scan", "src": "10.10.1.23", "severity": "medium"}
beaconing       {"src": "10.10.1.23", "dst": "203.0.113.50", "interval_sec": 60.0, "count": 8}
dns_tunneling   {"domain": "tunnel.example", "query_count": 20}
tls_anomalies   {"type": "no_sni", "client": "10.10.1.23", "count": 8, "severity": "medium"}
ips_alerts      {"sig_id": "WEB-SQLI-1", "src": "198.51.100.7", "dst": "10.10.1.80", "severity": "high"}
host_risk       {"host": "10.10.1.23", "risk_score": 80, "risk_level": "Critical", "factors": ["C2 beaconing", "port scan", "DNS tunneling", "no-SNI external TLS"]}
host_risk       {"host": "198.51.100.7", "risk_score": 25, "risk_level": "Medium", "factors": ["IPS detection: SQL injection"]}
```

This matches the original Japanese video's spoken figure (80, Critical) again —
the tls_anomalies detection (not yet present on this branch before the merge)
accounts for the 4th factor and the last 10 points.

## Status: produced

This script has been turned into an actual video,
`docs/videos/pcap-analysis-explainer.en.mp4`, using a fully offline pipeline
(Piper neural-TTS narration, Playwright-recorded CSS motion graphics per
scene, an ffmpeg-synthesized ambient track, ffmpeg assembly). See
`docs/videos/en-build/README.md` for how it was built and how to regenerate
it. Its visuals are original — built for this video, not a recreation of the
Japanese video's actual footage (whose source project was never committed to
this repo, only the final render).
