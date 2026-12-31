# -*- coding: utf-8 -*-
"""Scene definitions for the packet-capture-analysis deep-dive video (English).

Narration is a list of sentences per scene: each sentence is synthesized on its
own, and the same text becomes a subtitle. SPEAK maps the written form to
what the voice should read.
"""

SPEAK = [
    ("Syslog AI Analyzer", "Sis-log A.I. analyzer"), ("Suricata", "Soorikahta"), ("AI", "A.I."), ("SQL", "sequel"), ("TCP", "T C P"), ("HTTPS", "H T T P S"), ("HTTP", "H T T P"),
    ("Nmap", "N-map"), ("zgrab2", "Z grab two"), ("PsExec", "P S exec"), ("WinRM", "Win R M"), ("RDP", "R D P"),
    ("C2", "C two"), ("DNS", "D N S"), ("ID", "I D"), ("MITRE ATT&CK", "mitre attack"),
    ("CTF", "C T F"), ("X-Request-Id", "X request I D"), ("pcap", "P cap"), ("47", "forty-seven"),
]

NARRATIONS = [
    ["This video shows, step by step, how Syslog AI Analyzer examines a packet capture.",
     "All the traffic on screen was made up for this explanation."],

    ["First, signature detection. The tool compares the contents of the traffic with known attack patterns.",
     "It comes with 47 built-in signatures, and you can import Snort and Suricata rules as well.",
     "TCP data is joined together before matching, so an attack string split across two packets is still found."],

    ["Next, port scans. If a host tries eight or more ports within sixty seconds, and at least half of them carry no data, the tool suspects a scan.",
     "It looks at the behavior, not at the name of the tool.",
     "Nmap started by a person and Nmap started by an AI agent are found in the same way, if they behave in the same way.",
     "Tools like zgrab2, which check one port on many hosts, are caught by a separate rule."],

    ["Some attacks can't be judged from a single packet.",
     "Lateral movement inside the network, using PsExec, WinRM or RDP.",
     "C2 beacons, which connect to the outside at a steady interval.",
     "And DNS tunneling, which asks for a large number of long, random names.",
     "For these, the tool looks at the whole capture."],

    ["You can also use decoy hosts. You register addresses that nobody normally uses.",
     "Any machine that connects to one, even once, gets seventy points and is rated critical.",
     "Your own monitoring tools might touch a decoy too, so always check who connected."],

    ["The tool also measures HTTP response time: the time from seeing a request to seeing its response.",
     "That includes the round trip between the capture point and the server.",
     "The same exchange can take fifty milliseconds when captured at the server, and two hundred and fifty at the client.",
     "Only a server-side capture comes close to the server's processing time. HTTPS is not covered, because its contents are encrypted."],

    ["If you capture at several points at the same time, you can follow one request through them.",
     "The link is a trace ID, such as the X-Request-Id header. If your systems don't pass it on, the captures can't be joined.",
     "The outer times include the inner ones, so look at the difference between neighbors.",
     "In this example, the application server used four hundred and forty of the four hundred and eighty milliseconds."],

    ["Each sign that is found adds points to the host it came from.",
     "Twenty-five for a signature match, twenty for a port scan, twenty-five for a C2 beacon. That makes seventy, which is critical.",
     "Signs that are weak on their own become a reason to look at that host first."],

    ["The results page lists possible risks in order: urgent, action needed, and check.",
     "Each one comes with the evidence and what to do next.",
     "Findings are also mapped to MITRE ATT&CK, and you can export them as a Navigator file."],

    ["It works for CTF network challenges, too.",
     "It can find flags, undo several layers of encoding, detect data hidden in images, and extract files."],

    ["To start a basic analysis, you upload one pcap file.",
     "Detection runs on rules and statistics, so the AI diagnosis is optional.",
     "These are rules of thumb. There will be false alarms, and some attacks will be missed. Always check the original packets.",
     "Thanks for watching."],
]

# (chapter name, html_body)
SCENES = [
    ("Introduction", """
      <div class="eyebrow">Syslog AI Analyzer &middot; NetScore AI</div>
      <h1 class="big">Inside Packet Capture Analysis</h1>
      <div class="sub">What it looks at, and how it decides</div>
      <div class="note delay3">All traffic on screen is synthetic</div>
    """),
    ("Signature detection", """
      <h1>Signatures: matching the contents</h1>
      <div class="row">
        <div class="chip accent delay1">47 built-in<br>signatures</div>
        <div class="arrow delay2">+</div>
        <div class="chip delay2">Import Snort and<br>Suricata rules</div>
      </div>
      <div class="row">
        <div class="codebox delay4">...id=1 UNION <span class="hl">SEL</span></div>
        <div class="arrow delay5">+</div>
        <div class="codebox delay5"><span class="hl">ECT</span> name FROM users</div>
      </div>
      <div class="pill critical delay6">Joined, then matched &#8594; SQL injection found</div>
    """),
    ("Port scans", """
      <h1>Port scans: behavior, not tool names</h1>
      <div class="split">
        <div class="col delay1"><div class="col-label">Within 60 seconds</div><div class="chip accent">8 or more ports</div></div>
        <div class="col delay2"><div class="col-label">On at least half of them</div><div class="chip accent">No data exchanged</div></div>
      </div>
      <div class="pill medium delay3">Suspected port scan</div>
      <div class="row">
        <div class="chip delay4">Nmap started by a person</div>
        <div class="chip delay5">Nmap started by an AI agent</div>
      </div>
      <div class="sub delay5">Same behavior, same result</div>
      <div class="note delay7">zgrab2 (one port, many hosts) is caught by a separate rule</div>
    """),
    ("Patterns across packets", """
      <h1>Only visible in the whole capture</h1>
      <div class="row">
        <div class="chip delay2">Lateral movement<br><span class="small">8 techniques: PsExec, WinRM, RDP...</span></div>
        <div class="chip accent delay4">C2 beacons<br><span class="small">steady connections to the outside</span></div>
        <div class="chip delay5">DNS tunneling<br><span class="small">many long, random names</span></div>
      </div>
      <div class="sub delay7">One packet isn't enough to judge</div>
    """),
    ("Decoy hosts", """
      <h1>Decoy hosts</h1>
      <div class="row">
        <div class="chip delay1">Register an address<br>nobody uses</div>
        <div class="arrow delay3">&#8594;</div>
        <div class="chip accent delay3">One connection<br>is enough</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="pill critical delay4">+70 points (critical)</div>
      </div>
      <div class="note delay6">Monitoring tools might touch it too: check who connected</div>
    """),
    ("HTTP response time", """
      <h1>HTTP response time depends on where you capture</h1>
      <div class="split">
        <div class="col delay3"><div class="col-label">At the server</div>
          <div class="chip accent">50 ms</div><div class="small">close to processing time</div></div>
        <div class="col delay4"><div class="col-label">At the client</div>
          <div class="chip">250 ms</div><div class="small">50 processing + 200 round trip</div></div>
      </div>
      <div class="sub delay5">Only a server-side capture is close to processing time</div>
      <div class="note delay7">HTTPS is not covered: its contents are encrypted</div>
    """),
    ("Following one request", """
      <h1>One request, several capture points</h1>
      <div class="codebox delay2">X-Request-Id: req-1001</div>
      <div class="split">
        <div class="col delay3"><div class="col-label">Client</div><div class="chip">480 ms</div></div>
        <div class="col delay3"><div class="col-label">Load balancer</div><div class="chip">450 ms</div></div>
        <div class="col delay3"><div class="col-label">App server</div><div class="chip accent">440 ms</div></div>
      </div>
      <div class="pill medium delay6">Differences: 30 and 10 ms &#8594; most of the time is in the app server</div>
      <div class="note delay7">Needs a forwarded trace ID &middot; available as an MCP tool</div>
    """),
    ("Risk score", """
      <h1>Points add up per host</h1>
      <div class="riskhost delay1 anim">10.0.0.5</div>
      <div class="factor delay3 anim">Signature match +25</div>
      <div class="factor delay4 anim">Port scan +20</div>
      <div class="factor delay4 anim">C2 beacon +25</div>
      <div class="score critical delay5 anim">Total: 70 &mdash; Critical</div>
      <div class="sub delay7">Weak signs together are a reason to look here first</div>
    """),
    ("Reading the results", """
      <h1>Possible risks, and what to do next</h1>
      <div class="row">
        <div class="pill critical delay1">Urgent</div>
        <div class="pill medium delay2">Action needed</div>
        <div class="pill info delay3">Check</div>
      </div>
      <div class="row">
        <div class="chip delay4">Evidence</div>
        <div class="chip accent delay4">Next step</div>
      </div>
      <div class="sub delay6">Export as MITRE ATT&amp;CK Navigator JSON</div>
    """),
    ("CTF challenges", """
      <h1>Useful for CTF challenges</h1>
      <div class="row">
        <div class="chip delay2">Find<br>flag&#123;...&#125;</div>
        <div class="chip accent delay3">Undo layered<br>encoding</div>
        <div class="chip delay5">Detect data<br>hidden in images</div>
        <div class="chip delay6">Extract<br>files</div>
      </div>
    """),
    ("Summary", """
      <h1 class="big">Start with one pcap file</h1>
      <div class="row">
        <div class="chip delay2">Detection:<br>rules and statistics</div>
        <div class="chip delay3">AI diagnosis:<br>optional</div>
      </div>
      <div class="pill medium delay4">Expect false alarms and misses. Check the original packets.</div>
      <div class="sub delay6">github.com/w-index-m/syslog-analyzer</div>
    """),
]
