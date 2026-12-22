# -*- coding: utf-8 -*-
"""Scene definitions for the English pcap-analysis-explainer video."""

NARRATIONS = [
    "This is a quick walkthrough of how this tool reads a packet capture and turns it "
    "into findings and a per-host risk score, using a synthetic, made-up capture, not real traffic.",

    "It starts by reading the first four bytes of the file to tell pcap from pcapng apart, "
    "then reads the capture one packet at a time with dpkt. Nothing is buffered into memory all at once.",

    "Detections fall into two groups. Some are matched packet by packet as the capture is read; "
    "that's signature matching. Others need the whole picture: behavior patterns that only show up "
    "once every packet has been seen.",

    "Here, an inbound request's U R L contains a UNION SELECT pattern. "
    "It matches the WEB-SQLI-1 signature and immediately becomes an alert. No need to wait for more packets.",

    "One internal host sends SYN packets to many different ports on the same target. "
    "Once it passes eight distinct ports, that's flagged as a likely port scan.",

    "The same host also opens a TLS connection to one external address every sixty seconds or so, "
    "with no server name in the handshake. That steady, machine-like rhythm, "
    "not the bursty pattern of a real user, is flagged as possible C2 beaconing.",

    "Twenty queries for long, random-looking subdomains under the same base domain, "
    "all coming back N X DOMAIN. A pattern consistent with D N S tunneling rather than normal lookups.",

    "None of this requires decrypting TLS. For the beaconing traffic, the tool simply records "
    "that no S N I was presented. That absence is itself a signal.",

    "Every finding adds weighted points to its source host. Here, ten dot ten dot one dot twenty three "
    "racks up eighty points from four separate behaviors and lands in the Critical band, "
    "while the host that sent the SQL injection attempt sits at Medium. "
    "No single behavior had to be severe on its own. It's the combination that matters.",

    "All of this shows up in the Packet Analysis tab, can be exported as a MITRE ATT&CK Navigator layer, "
    "and can optionally get an AI-written diagnosis on top. Thanks for watching.",
]

# (title, html_body) — html_body is injected into the scene template's #stage div.
SCENES = [
    ("How pcap analysis works", """
      <div class="eyebrow">Syslog AI Analyzer · NetScore AI</div>
      <h1 class="big">How pcap analysis works</h1>
      <div class="sub">A synthetic walkthrough — no real traffic involved</div>
    """),
    ("Reading the pcap", """
      <h1>Reading the capture</h1>
      <div class="row">
        <div class="chip delay1">pcap / pcapng file</div>
        <div class="arrow delay2">&#8594;</div>
        <div class="chip accent delay3">first 4 bytes<br><span class="small">format check</span></div>
        <div class="arrow delay4">&#8594;</div>
        <div class="chip delay5">dpkt<br><span class="small">one packet at a time</span></div>
        <div class="arrow delay6">&#8594;</div>
        <div class="chip accent delay7">analyze_pcap()</div>
      </div>
    """),
    ("Two detection styles", """
      <h1>Two detection styles</h1>
      <div class="split">
        <div class="col delay1">
          <div class="col-label">while reading</div>
          <div class="chip">packet</div>
          <div class="arrow down">&#8595;</div>
          <div class="chip accent">signature match</div>
        </div>
        <div class="col delay2">
          <div class="col-label">after reading</div>
          <div class="chip">packet ×N</div>
          <div class="arrow down">&#8595;</div>
          <div class="chip accent">behavior analysis</div>
        </div>
      </div>
    """),
    ("Signature match: SQL injection", """
      <h1>Signature match — SQL injection</h1>
      <div class="codebox delay1">GET /item?id=1<span class="hl">%20UNION%20SELECT%20name,pass%20FROM%20users</span></div>
      <div class="row center delay2">
        <div class="pill critical">WEB-SQLI-1</div>
        <div class="arrow">&#8594;</div>
        <div class="alert">SQL injection detected</div>
      </div>
    """),
    ("Port scan", """
      <h1>Port scan</h1>
      <div class="row center delay1">
        <div class="chip">10.10.1.23</div>
        <div class="fan">&#8594;&#8594;&#8594;&#8594;&#8594;</div>
        <div class="chip">10.10.1.10<br><span class="small">many ports</span></div>
      </div>
      <div class="counter delay2">8+ distinct ports</div>
      <div class="pill medium delay3">port scan flagged</div>
    """),
    ("C2 beaconing", """
      <h1>C2 beaconing</h1>
      <div class="row center delay1">
        <div class="chip">10.10.1.23</div>
        <div class="arrow">&#8594;</div>
        <div class="chip">203.0.113.50<br><span class="small">no SNI</span></div>
      </div>
      <div class="timeline delay2">
        <div class="tick"></div><div class="tick"></div><div class="tick"></div>
        <div class="tick"></div><div class="tick"></div><div class="tick"></div>
      </div>
      <div class="counter delay3">interval &#8776; 60s &middot; count: 8</div>
    """),
    ("DNS tunneling", """
      <h1>DNS tunneling</h1>
      <div class="codebox delay1">xk3f9qa7h2...<span class="dim">.tunnel.example</span> &#8594; NXDOMAIN</div>
      <div class="codebox delay2">zp82mdq1lw...<span class="dim">.tunnel.example</span> &#8594; NXDOMAIN</div>
      <div class="counter delay3">20 queries &middot; 1 base domain</div>
    """),
    ("TLS, without decrypting", """
      <h1>TLS — without decrypting anything</h1>
      <div class="codebox delay1">ClientHello &rarr; SNI: <span class="dim">(empty)</span></div>
      <div class="sub delay2">No decryption. Just: was an SNI present?</div>
    """),
    ("Per-host risk score", """
      <h1>Per-host risk score</h1>
      <div class="split">
        <div class="col delay1">
          <div class="riskhost">10.10.1.23</div>
          <div class="factor">port scan +20</div>
          <div class="factor">C2 beaconing +25</div>
          <div class="factor">DNS tunneling +25</div>
          <div class="factor">no-SNI TLS +10</div>
          <div class="score critical">80 &middot; Critical</div>
        </div>
        <div class="col delay2">
          <div class="riskhost">198.51.100.7</div>
          <div class="factor">SQL injection IPS hit +25</div>
          <div class="score medium">25 &middot; Medium</div>
        </div>
      </div>
    """),
    ("Where results show up", """
      <h1>Where results show up</h1>
      <div class="row delay1">
        <div class="chip">Packet Analysis tab</div>
        <div class="chip">ATT&amp;CK Navigator JSON</div>
        <div class="chip">AI diagnosis <span class="small">(optional)</span></div>
      </div>
      <div class="sub delay2">Syslog AI Analyzer &middot; NetScore AI</div>
      <div class="sub delay3">&#9733; github.com/w-index-m/syslog-analyzer</div>
      <div class="sub delay3">netscore-ai.streamlit.app</div>
    """),
]
