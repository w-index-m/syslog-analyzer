# I built a monitoring tool that feeds syslog, SNMP, and pcap into an AI

This article is day 20 of the **Security Operations Advent Calendar 2026**.

Around 2020, I was pulled into a large-scale outage and spent a stretch of time with a team doing packet analysis by hand. That was eye-opening.

Years later, I rarely pull packet captures myself anymore in day-to-day work — but how hard that was has stayed in the back of my mind ever since.

Since then, LLMs (Claude and others) have gotten rapidly better at reading logs and packet contents and explaining them in place of a human. So I started wondering: what would change if I bolted today's AI onto the existing packet-capture workflow? That simple question is what got me building this tool.

This post walks through how the tool I built — **Syslog AI Analyzer (NetScore AI)** — works, and where it's actually useful.

## Where this tool sits

In one line: **it's a tool that checks a network's health from packet analysis.** Breaking that down further, I think checking network health comes down to three axes:

1. **Understanding traffic flow** — where is traffic going, and how much of it
2. **Investigating from packets** — looking at the contents for signs of compromise or security issues
3. **Monitoring device health and performance** — is the equipment itself running fine

The first and third are the same kind of thing "nirvana-lab"-style tools (the old-school network-visualization products from the Interop-era I mentioned above) have always done. I rebuilt that idea myself inside this repo, as `netflow_collector.py` (NetFlow ingestion/flow aggregation) and `health_engine.py` (SNMP-based health scoring).

The second is what I've newly added on top: IPS/IDS-style inspection, lateral-movement detection, C2 beaconing, threat-intel matching, deception (decoy host) detection, and more — all working from packet contents to find security threats.

In short, this tool combines "①③ = the nirvana-lab-style classic monitoring approach, rebuilt for the AI era" with "② = a new security axis," all inside one repository.

## Who this article is for 🎯

- Anyone working in network monitoring, log analysis, or packet analysis
- Anyone curious what "existing packet capture workflows × AI" can do
- Anyone who wants to daydream with me about the future of network operations

## Assumptions

- This is a personal project, not a substitute for commercial IPS/IDS/SIEM products. Treat it as reference material for lightweight first-pass triage.
- The detection logic includes heuristics, so false positives and false negatives are possible. For anything operationally important, always verify against primary sources (the packet itself, official vulnerability advisories, etc.).
- UI screenshots shown anywhere use sample data or the demo simulator, never real personal data.

## The system at a glance ♻️

This tool accepts four kinds of input that operations teams have worked with for a long time:

| Input | What it does |
|---|---|
| syslog | AI summarizes UTM/IPS logs in natural language (FortiGate/Palo Alto/Cisco and 9 vendors) |
| SNMP | Collects CPU/memory/link stats, shows a traffic-light status, threshold alerts |
| NetFlow | Flow aggregation, automatic topology discovery |
| pcap | IPS/IDS-style inspection, lateral movement, ransomware/phishing detection (the main focus of this article) |

Everything runs from just uploading a file in the browser — no agent install required.

## How detection works: three approaches 🛡️

The pcap analysis engine works across three layers:

| Approach | What it looks at | Examples |
|---|---|---|
| Signature-based | String/regex matches against known attack patterns | SQLi, XSS, web shells, Log4Shell, EternalBlue, YARA-based Mimikatz/Cobalt Strike detection |
| Anomaly-based | Statistical anomalies (behavior-based) | Port scans, DDoS, DNS tunneling, vulnerability scanning (mechanical access to many paths) |
| Behavior-based | Patterns spanning multiple packets | 8 lateral-movement techniques (PsExec/WinRM/RDP, etc.), C2 beaconing, data exfiltration |

> 📝 Tip: anomaly- and behavior-based detection is statistical and doesn't depend on a User-Agent string, so it catches the behavior regardless of which tool produced it. Even if an AI-driven autonomous pentest agent (Strix/Cairn, etc.) is running Nmap/Nuclei/Katana under the hood, the port scan or the mechanical access to many paths still trips the detector on its own.

Findings automatically roll up into a per-host risk score (0–100), get cross-referenced against threat intelligence (abuse.ch, etc.), and can be exported as a MITRE ATT&CK Navigator layer JSON. Now that the signature set has grown past 1,200 rules, matching is pre-filtered with an Aho-Corasick index to keep it fast.

There's also a **deception feature**: register "decoy hosts" that legitimate users would never touch, and flag any traffic to them. Since the signal here isn't a pattern match but the simple fact of "touching somewhere nothing should ever touch," false positives are essentially zero.

## From detection to notification 🔔

Detecting something nobody sees is as good as not detecting it, so there's automatic Slack notification too. A vulnerability scan, a port scan, a scanner-tool User-Agent (at high severity or above), or a decoy-host contact all trigger a notification through the existing Slack integration.

> ⚠️ Note: weak signals (like matching a specific crawler's default User-Agent) are never treated as conclusive on their own — they're only used in combination with other behavior-based detections. That's a deliberate design choice to avoid flooding notifications with false positives.

## Bonus: it also works on CTF (network forensics) problems 🚩

This is fundamentally a compromise-investigation engine, but it also has flag{...} pattern detection, automatic multi-stage decoding, image steganography detection, and file carving built in — so it works as-is on network-forensics CTF challenge pcaps too.

## Closing thoughts

"Existing operations monitoring × AI" — how far can that go, in this day and age? That simple question is what got this project started, and building it has turned up more than I expected; I'm still adding features.

You can try every feature for free, with no signup, using the [demo simulator](https://netscore-ai.streamlit.app/) — no real hardware needed. Give it a try if you're curious.
