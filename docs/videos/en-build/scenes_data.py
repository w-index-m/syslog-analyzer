# -*- coding: utf-8 -*-
"""Scene definitions for the English pcap-analysis-explainer video.

Built with ../deep-dive-build/build.py (target: explainer-en).
"""

SPEAK = [
    ("AI", "A.I."), ("SQL", "sequel"), ("URL", "U R L"), ("TLS", "T L S"), ("SYN", "sin"), ("C2", "C two"),
    ("DNS", "D N S"), ("NXDOMAIN", "N X domain"), ("MITRE ATT&CK", "mitre attack"), ("pcap", "P cap"), ("pcapng", "P cap N G"),
    ("WEB-SQLI-1", "web S Q L I one"), ("10.10.1.23", "ten dot ten dot one dot twenty-three"),
]

NARRATIONS = [
    ["This is a quick look at how the tool reads a packet capture and turns it into findings and a risk score for each host.",
     "The capture is made up. No real traffic is involved."],

    ["First, it checks the first four bytes of the file to tell pcap from pcapng.",
     "Then it goes through the capture one packet at a time."],

    ["Detections fall into two groups.",
     "Signatures are matched against the contents while the capture is being read.",
     "Behavior patterns are judged at the end, when every packet has been seen."],

    ["Here, the URL of an incoming request contains UNION SELECT.",
     "It matches the signature WEB-SQLI-1, so the tool reports SQL injection."],

    ["One internal host sends SYN packets to twelve different ports on the same target.",
     "Eight or more ports within sixty seconds, with no data exchanged, is treated as a suspected port scan."],

    ["The same host also connects to one external address about every sixty seconds.",
     "A rhythm that steady looks more like a program than a person, so it is flagged as a possible C2 beacon."],

    ["Next come twenty queries for long, random names under one domain, all answered with NXDOMAIN.",
     "That looks more like DNS tunneling than normal lookups."],

    ["None of this decrypts TLS. The tool only looks at what is visible from the outside.",
     "Here, the beacon connections don't give a server name, and that is recorded as another sign."],

    ["Every finding adds points to the host it came from.",
     "10.10.1.23 reaches eighty points from four different signs, which is rated critical.",
     "The host that sent the SQL injection has twenty-five points, which is medium."],

    ["The results appear in the Packet Analysis tab. You can export them for MITRE ATT&CK Navigator, and an AI diagnosis is optional.",
     "Detection uses rules of thumb, so expect some false alarms and misses. Always check the original packets.",
     "Thanks for watching."],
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
        <div class="chip">10.10.1.10<br><span class="small">12 ports</span></div>
      </div>
      <div class="counter delay2">8 or more ports in 60 seconds, no data</div>
      <div class="pill medium delay3">suspected port scan</div>
    """),
    ("C2 beaconing", """
      <h1>C2 beaconing</h1>
      <div class="row center delay1">
        <div class="chip">10.10.1.23</div>
        <div class="arrow">&#8594;</div>
        <div class="chip">203.0.113.50<br><span class="small">no SNI</span></div>
      </div>
      <div class="timeline delay2">
        <div class="tick"></div><div class="tick"></div><div class="tick"></div><div class="tick"></div>
        <div class="tick"></div><div class="tick"></div><div class="tick"></div><div class="tick"></div>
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
      <div class="sub delay3">github.com/w-index-m/syslog-analyzer</div>
      <div class="note delay5">Expect false alarms and misses. Check the original packets.</div>
    """),
]
