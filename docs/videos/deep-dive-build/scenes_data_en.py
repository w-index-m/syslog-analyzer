# -*- coding: utf-8 -*-
"""Scene definitions for the packet-capture-analysis deep-dive video (English)."""

NARRATIONS = [
    "In this video we take a closer look at the packet-capture analysis engine in "
    "Syslog AI Analyzer, covering what's actually implemented. All data shown is synthetic, not real traffic.",

    "Signature detection uses over 1,200 rules imported from daffainfo slash suricata-rules. "
    "Instead of testing every regular expression against every packet, an Aho-Corasick string index "
    "scans the payload once and narrows it down to only the signatures that could possibly match, "
    "making inspection roughly 20 to 30 times faster.",

    "Port-scan and vulnerability-scan detection look at behavior, not at a User-Agent string. "
    "That means classic scanners like Nikto and Nuclei, and A I-driven autonomous pentest agents "
    "like Strix or Cairn that call Nmap or Nuclei internally, all get caught by the same behavioral pattern.",

    "Some attacks can't be judged from a single packet. Eight lateral-movement techniques, "
    "C2 beaconing that reaches out to the same external address at a steady interval, "
    "and D N S tunneling that queries a flood of random-looking subdomains — "
    "these only surface once the whole capture has been seen.",

    "A single contact with a registered decoy host is enough to trigger an immediate critical finding. "
    "Since a legitimate user should never touch that address at all, this check produces far fewer "
    "false positives than most other detections.",

    "Rather than TCP round-trip time, this measures the application-layer processing time between "
    "a server receiving a request and sending its response. Requests and responses are paired in arrival "
    "order within the same TCP flow; HTTPS traffic is out of scope since its contents aren't visible.",

    "When captures are taken simultaneously at multiple points — client side, load balancer, "
    "application server — a trace ID from headers like X-Request-Id or traceparent lets the tool "
    "stitch the same logical request together hop by hop, and identify which segment is taking the longest.",

    "Every finding so far adds a weighted score to its source host. A behavior that isn't damning on its "
    "own can still push a host into the critical band once enough separate signals land on it.",

    "Findings are automatically mapped to MITRE ATT&CK techniques and can be exported directly as a "
    "Navigator layer file. An optional A I-written diagnosis can be layered on top as well.",

    "Although this is primarily a breach-investigation engine, it also includes flag pattern detection, "
    "automatic multi-layer decoding, image steganography detection, and file extraction — "
    "so it works just as well on pcaps from network-forensics C T F challenges.",

    "Everything shown here runs from a single uploaded pcap file. No external license, "
    "no persistent connection required — it's entirely offline. Thanks for watching.",
]

# (title, html_body)
SCENES = [
    ("Title", """
      <div class="eyebrow">Syslog AI Analyzer &middot; NetScore AI</div>
      <h1 class="big">How Packet Capture Analysis Works</h1>
      <div class="sub">A deep dive into what's implemented &mdash; synthetic data only</div>
    """),
    ("Signature detection", """
      <h1>Signature Detection at Scale</h1>
      <div class="row">
        <div class="chip delay1">daffainfo /<br>suricata-rules</div>
        <div class="arrow delay2">&#8594;</div>
        <div class="chip accent delay3">1,200+<br>signatures</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="chip delay5">Aho-Corasick<br><span class="small">pre-filter</span></div>
      </div>
      <div class="counter delay6">~20-30x faster</div>
      <div class="sub delay7">One string-index pass narrows candidates; regex only runs on those</div>
    """),
    ("Behavior-based detection", """
      <h1>Behavior-Based Detection Is Tool-Agnostic</h1>
      <div class="split">
        <div class="col delay1"><div class="col-label">Classic scanners</div>
          <div class="chip">Nikto / Nuclei</div></div>
        <div class="col delay3"><div class="col-label">AI autonomous pentest</div>
          <div class="chip accent">Strix / Cairn</div></div>
        <div class="col delay5"><div class="col-label">Mass scanner</div>
          <div class="chip">zgrab2</div></div>
      </div>
      <div class="arrow down delay6">&#8595;</div>
      <div class="pill critical delay7">Same behavioral pattern, regardless of User-Agent</div>
    """),
    ("Multi-packet patterns", """
      <h1>Patterns That Span Multiple Packets</h1>
      <div class="row">
        <div class="chip delay1">8 lateral-movement<br><span class="small">techniques (PsExec, WinRM, RDP...)</span></div>
        <div class="chip accent delay3">C2 beaconing<br><span class="small">steady interval, no SNI</span></div>
        <div class="chip delay5">DNS tunneling<br><span class="small">random subdomains + NXDOMAIN</span></div>
      </div>
      <div class="sub delay7">Only visible once the whole capture has been seen</div>
    """),
    ("Deception detection", """
      <h1>Deception (Decoy Host) Detection</h1>
      <div class="row">
        <div class="chip delay1">Registered<br>decoy IP</div>
        <div class="arrow delay2">&#8594;</div>
        <div class="chip accent delay3">Flagged on a<br>single contact</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="pill critical delay5">Risk score +70 (critical)</div>
      </div>
      <div class="sub delay7">No legitimate user should ever touch it &mdash; near-zero false positives</div>
    """),
    ("HTTP response time", """
      <h1>HTTP Application Response-Time Measurement</h1>
      <div class="row">
        <div class="codebox delay1">GET /api/orders</div>
        <div class="arrow delay2">&#8594;</div>
        <div class="chip accent delay3">Paired FIFO<br>within a TCP flow</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="pill medium delay5">Latency: 1,500ms</div>
      </div>
      <div class="sub delay7">HTTPS is out of scope &mdash; contents aren't visible</div>
    """),
    ("E2E correlation", """
      <h1>E2E Correlation Across Multiple Capture Points</h1>
      <div class="row">
        <div class="chip delay1">Client</div>
        <div class="arrow delay2">&#8594;</div>
        <div class="chip delay3">LB</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="chip accent delay5">App server</div>
        <div class="arrow delay6">&#8594;</div>
        <div class="chip delay7">DB</div>
      </div>
      <div class="codebox delay7">X-Request-Id / traceparent</div>
      <div class="pill medium delay7">Identifies the slowest hop</div>
    """),
    ("Risk scoring", """
      <h1>Findings Aggregate Into a Per-Host Risk Score</h1>
      <div class="riskhost delay1">10.0.0.5</div>
      <div class="factor delay2">IPS signature match +25</div>
      <div class="factor delay3">Port scan +20</div>
      <div class="factor delay4">C2 beaconing +25</div>
      <div class="score critical delay6">Total: 70 &mdash; Critical</div>
    """),
    ("MITRE export + AI", """
      <h1>MITRE ATT&amp;CK Navigator Export + AI Diagnosis</h1>
      <div class="row">
        <div class="chip delay1">Findings</div>
        <div class="arrow delay2">&#8594;</div>
        <div class="chip accent delay3">Auto-mapped to<br>ATT&amp;CK techniques</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="chip delay5">Exported as a<br>Navigator layer (JSON)</div>
      </div>
      <div class="sub delay7">An optional AI-written diagnosis can be added</div>
    """),
    ("CTF / forensics", """
      <h1>CTF &amp; Forensics Features</h1>
      <div class="row">
        <div class="chip delay1">flag&#123;...&#125;<br>pattern detection</div>
        <div class="chip accent delay2">Auto-decode<br>multi-layer encoding</div>
        <div class="chip delay4">Image<br>steganography detection</div>
        <div class="chip delay6">File extraction</div>
      </div>
    """),
    ("Wrap-up", """
      <h1 class="big">All From a Single pcap File</h1>
      <div class="sub">Just upload it in the Packet Analysis tab &mdash; entirely offline.</div>
    """),
]
