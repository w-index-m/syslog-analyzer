# Packet Capture Analysis Deep Dive — Narration Script (English)

This video is separate from [pcap-analysis-explainer.en.mp4](pcap-analysis-explainer.en.mp4) (the tool-wide
intro covering 9 basic points). This one **focuses specifically on the packet-capture analysis engine
(`pcap_analyzer.py`) and goes deeper into what's actually implemented**, aimed at viewers with some
networking/security background.

All numbers, addresses, and domains on screen are synthetic (no real traffic involved).

## Outline (11 scenes)

1. **Title** — How packet capture analysis works. A synthetic-data walkthrough.
2. **Signature detection** — Over 1,200 rules imported from daffainfo/suricata-rules. An Aho-Corasick
   pre-filter makes inspection roughly 20–30x faster.
3. **Behavior-based detection** — Classic scanners (Nikto/Nuclei), AI autonomous pentest agents
   (Strix/Cairn, which call Nmap/Nuclei internally), and zgrab2 are all caught by the same
   User-Agent-independent behavioral pattern.
4. **Multi-packet patterns** — 8 lateral-movement techniques, C2 beaconing (steady interval, no SNI),
   DNS tunneling (random subdomains + NXDOMAIN).
5. **Deception (decoy host) detection** — A single contact with a registered decoy IP adds +70 to the
   risk score (critical). Near-zero false positives.
6. **HTTP application response-time measurement** — Application-layer processing time, not TCP RTT.
   Requests/responses paired FIFO within the same TCP flow. HTTPS is out of scope.
7. **E2E correlation across multiple capture points** — A trace ID (X-Request-Id/traceparent) stitches
   client → LB → app server → DB hops together and identifies the slowest one.
8. **Risk-score aggregation** — Weighted points per detection type, summed per host, classified into
   4 tiers (critical/high/medium/low).
9. **MITRE ATT&CK Navigator export + AI diagnosis** — Findings auto-map to ATT&CK techniques and export
   directly as a Navigator layer (JSON). An AI-written diagnosis is optional.
10. **CTF / forensics features** — flag detection, automatic multi-layer decoding, image steganography
    detection, file extraction.
11. **Wrap-up** — Everything runs from a single uploaded pcap file, entirely offline.

## Production

Built with the same fully-offline pipeline as [pcap-analysis-explainer.en.mp4](pcap-analysis-explainer.en.mp4)
(see [en-build/](en-build/)), reused for both languages this time. Details in
[deep-dive-build/README.md](deep-dive-build/README.md).

- Narration: Piper neural TTS, offline. Japanese uses `ja_JP-kokoro-medium`; English uses `en_US-lessac-medium`.
- Visuals: HTML/CSS animations recorded with Playwright (original motion graphics, not real Wireshark screens).
- BGM: fully synthesized offline with ffmpeg (royalty-free).
