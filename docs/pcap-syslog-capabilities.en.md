# 📦 What you can do with packet captures and 📜 received syslog (illustrated)

🌐 English (this page) / [日本語](pcap-syslog-capabilities.ja.md)
📊 Slides: [English](slides/pcap-syslog-capabilities.en.pptx) / [日本語](slides/pcap-syslog-capabilities.ja.pptx)
🎬 Explainer video (Japanese narration): [how pcap analysis works, with synthetic packets (2 min 42 s)](videos/pcap-analysis-explainer.mp4) ([notes](videos/README.md))

> 🎄 Written for a 2026 Christmas Advent Calendar. It maps out what packets and syslog can tell you, for year-end troubleshooting or a holiday CTF.

This page maps out, from the code in this repository (mainly `pcap_analyzer.py`, `syslog_server.py`, `parsers/`, `analyzer.py` and `app.py`),
**what you learn when you hand it a pcap** and **what it does once it receives syslog**.
Only features that are implemented in the code are listed (as of `main`, December 2026).
The 2026-12-14 update adds **Suricata / Snort integration** (⑦ in section 3) and **checking detection with test pcaps** ([section 6](#6-checking-detection-with-test-pcaps)).

---

## 1. The big picture

```mermaid
flowchart LR
  subgraph IN["Inputs"]
    P1["pcap / pcapng file<br/>(zip and gz are unpacked automatically)"]
    P2["Pulled from a device's flash<br/>over SSH/SCP"]
    P3["Live capture<br/>realtime_ids.py"]
    S1["syslog (UDP 514 / 5140)"]
    S2["SNMP Trap (UDP 162 / 16200)"]
    S3["Pasted show logging<br/>REST API POST /api/logs"]
  end

  subgraph ENG["Engines"]
    PA["pcap_analyzer.py<br/>(about 20 protocols parsed with dpkt)"]
    PR["parsers/<br/>(11 vendors, auto-detected)"]
    EX["external_ids.py<br/>(runs Suricata / Snort, imports results)"]
    AI["analyzer.py<br/>(Claude / Gemini / Groq / Ollama)"]
    DB[("SQLite<br/>syslog.db")]
  end

  subgraph OUT["What you see"]
    O1["📦 Packet analysis tab<br/>troubleshooting, IPS/IDS, CTF"]
    O2["📋 Log viewer<br/>attack summary, intrusion alerts"]
    O3["🤖 AI diagnosis, 💬 AI chat"]
    O4["ATT&CK Navigator JSON<br/>CSV, carved files"]
  end

  P1 --> PA
  P1 --> EX
  EX -- "side by side with built-in" --> O1
  P2 --> PA
  P3 --> PA
  PA -- "sends detections as syslog" --> S1
  S1 --> PR
  S2 --> PR
  S3 --> PR
  PR --> DB
  PR -.-> AI
  PA --> O1
  PA --> O4
  PA -.-> AI
  DB --> O2
  AI --> O3
```

- The pcap side and the syslog side work on their own, but they **meet in three places** ([section 5](#5-how-pcap-and-syslog-work-together)).
- The AI (LLM) is optional. Without an API key or Ollama, the detections still run on rules.

---

## 2. Ways to load a pcap

```mermaid
flowchart TB
  U1["📁 Upload<br/>.pcap / .pcapng / .cap<br/>.zip / .gz are unpacked"] --> A
  U2["📡 Pull from a device<br/>list pcaps on flash → download over SSH/SCP"] --> A
  U3["🎬 Demo simulator<br/>scenario pcaps such as the CTF practice set"] --> A
  U4["🧩 MCP server (pcap_mcp_server.py)<br/>point Claude Desktop etc. at a local pcap"] --> A
  U5["🛰️ realtime_ids.py<br/>captures every N seconds with tcpdump / dumpcap"] --> A
  A["analyze_pcap()<br/>+ analyze_wireless() / get_tcp_streams()<br/>scan_email_attachments() and more"]
  A --> R1["📦 Packet analysis tab in Streamlit"]
  A --> R2["JSON replies from the MCP tools"]
  A --> R3["Only new detections sent as syslog<br/>(every 30 s by default, no repeats)"]
```

> Every path uses the same `pcap_analyzer.py`, so the detections match.

---

## 3. What a pcap can tell you

```mermaid
flowchart LR
  PCAP(["pcap"]) --> V["① Traffic overview"]
  PCAP --> N["② Network troubleshooting"]
  PCAP --> S["③ Security detection (IPS/IDS-style)"]
  PCAP --> M["④ Encrypted-traffic metadata and special traffic"]
  PCAP --> F["⑤ CTF / forensics"]
  PCAP --> X["⑥ AI diagnosis and external tools"]
  PCAP --> E["⑦ Run Suricata / Snort side by side"]
```

### ① Traffic overview

| What | Details |
|---|---|
| Capture summary | Packet count, start/end time, duration |
| Timeline | Packets per interval (`get_packet_timeline`) |
| Flow analysis | Protocol mix, top flows, source → destination matrix |
| Distribution dashboard | Application mix, threat-type mix, session-state mix |
| Conversations, top talkers | Volume per pair (`get_conversations` / `get_top_talkers`) |
| Filter / grep | Narrow by IP, port or protocol; search payloads by text, regex or hex |
| ICMP types | Count per ICMP type |

### ② Network troubleshooting

```mermaid
flowchart TB
  subgraph L2L3["L2 / L3"]
    a1["ARP anomalies<br/>(MAC for an IP changes = possible spoofing)"]
    a2["ICMP Redirect<br/>per minute, per router, per pair"]
    a3["IP fragments"]
    a4["RIP packets"]
    a5["OSPF Hello mismatches<br/>area ID / timers / authentication"]
  end
  subgraph L4["TCP"]
    b1["RST storms, heavy retransmission"]
    b2["SYN with no SYN-ACK (failed connects)"]
    b3["Zero window"]
    b4["Root cause split<br/>receiver pressure (shrinking rwnd)<br/>vs path congestion (duplicate ACK bursts)"]
  end
  subgraph L7["Services"]
    c1["DNS: NXDOMAIN / SERVFAIL / REFUSED / slow"]
    c2["DHCP: NAK / DECLINE / no reply"]
    c3["HTTP: 4xx / 5xx"]
    c4["TLS: alerts, handshake result, old TLS"]
    c5["SSH: key exchange result"]
    c6["IPsec: IKE result, weak crypto<br/>known look-alike issue patterns"]
    c7["VoIP/RTP: MOS, jitter, loss"]
  end
```

- OSPF and IPsec mismatches come with **a fix and the commands to check it** (Cisco / Junos show commands).

### ③ Security detection (IPS/IDS-style)

```mermaid
flowchart LR
  subgraph SIG["Signature"]
    s1["Known attack patterns<br/>SQLi / XSS / Log4Shell / worms<br/>F5, FortiOS, PAN-OS and other device CVEs<br/>47 built in (ips_signatures.json)<br/>+ import Snort/Suricata/ET Open rules<br/>(ports, direction, content positions and pcre evaluated as written)"]
    s2["YARA rules<br/>mail attachments, carved files"]
  end
  subgraph ANO["Anomaly"]
    n1["Port scan / SYN flood<br/>FIN, NULL, Xmas / UDP scans<br/>ping and ARP sweeps"]
    n2["DNS tunneling<br/>(caught even at low volume when names look random)"]
    n3["Exfiltration over ICMP"]
    n4["Vulnerability scanning<br/>(mechanical access to many paths)"]
  end
  subgraph BEH["Behavior"]
    h1["8 lateral-movement techniques<br/>PsExec / WinRM / RDP / VNC / DCOM<br/>SSH / Pass-the-Hash / Lateral Tool Transfer"]
    h2["C2 beaconing<br/>(tolerates jitter and missed check-ins; UDP too)"]
    h3["Worm-like spreading"]
    h4["Large data exfiltration"]
    h5["Suspicious outside access<br/>(code-sharing sites, DGA-like domains,<br/>OAST, tunnel and webhook services)"]
    h6["TLS metadata anomalies<br/>no SNI, IP address as SNI, known-bad JA3"]
  end
  subgraph CTX["Lookups"]
    t1["Threat intelligence<br/>abuse.ch / CINS<br/>SSLBL JA3 list"]
    t2["GeoIP (watched countries)<br/>ASN and cloud provider"]
  end
  SIG --> RISK
  ANO --> RISK
  BEH --> RISK
  CTX --> RISK
  RISK["⚠️ Per-host risk score (0–100)<br/>weak signs add up when they overlap"]
  RISK --> NAV["MITRE ATT&CK Navigator<br/>layer JSON export"]
```

It also flags web-assessment or pentest-like activity (**web attack signatures**, **bursts of 401/403 = credential brute force**, **unusual HTTP methods**),
and checks **phishing and ransomware delivery by mail**.

| Mail check | What it looks for |
|---|---|
| Attachments | Executables (PE/ELF), risky extensions, Office macros, EICAR, ransom-note-like file names, YARA hits |
| Headers / subject | Urgent subjects, From and Reply-To on different domains, display-name spoofing, suspicious TLDs |
| Links in the body | Raw-IP links, URL shorteners, punycode, the `@` trick, brand impersonation, DGA-like domains |

### ④ Encrypted-traffic metadata and special traffic

TLS is **not decrypted**. It works from the outside: SNI, destination, volume and timing.

| What | Details |
|---|---|
| TLS | Sessions with SNI, including TLS on ports other than 443 (3128, 8080 and so on) |
| TLS fingerprints | JA3 / JA3S / JA4 / JA4S; one JA3 reaching many destinations (likely a scripted client); known-bad JA3 lookup (when the SSLBL list has been fetched, or listed in `tls_indicators.json`) |
| TLS metadata anomalies | Connections to outside addresses with no SNI, and connections whose SNI is an IP address. A large ClientHello split across packets is not judged, to avoid false alarms |
| Destination names | OAST (interact.sh, Burp Collaborator and others), tunnels (ngrok, Cloudflare Tunnel and others), webhook catchers and the Telegram Bot API (`tls_indicators.json`, which you can extend) |
| QUIC / HTTP3 | Derives the Initial keys as in RFC 9001 and reads the SNI |
| VPN / tunnels | WireGuard / OpenVPN (unapproved VPNs), IPsec ESP flows |
| Generative-AI services | Recognizes AI service host names; flags Whisper Leak-style exposure (streamed chunk sizes that could leak content) |
| Industrial protocols | Modbus TCP read/write counts and write-command warnings |
| Wireless LAN (802.11) | SSIDs, deauth attacks, WPA handshakes (EAPOL), PMKID |
| syslog inside the pcap | Pulls syslog messages out of packets and runs them through the vendor parsers |

### ⑤ CTF / forensics

```mermaid
flowchart LR
  A["Packets"] --> B["TCP stream reassembly<br/>(like Follow TCP Stream)"]
  B --> C["File carving<br/>PNG / JPEG / ZIP / PDF and more"]
  C --> D["Archive extraction"]
  C --> E["Image forensics<br/>trailing data, polyglots<br/>EXIF, LSB stego, JPEG segments"]
  A --> G["flag{...} / Base64 detection"]
  A --> H["Automatic multi-layer decoding<br/>Base64 / Hex / URL / gzip / zlib / ROT13"]
  A --> I["Unknown protocols<br/>words like id / session"]
  I --> J["Same ID value across flows or IPs<br/>(a hint of session hijacking)"]
```

### ⑥ AI diagnosis and external tools

| Feature | Details | Needs |
|---|---|---|
| 🤖 AI diagnosis | One report across all detections (assessment, priorities, likely causes, actions) | An LLM configured |
| 🕵️ Agentic diagnosis | The LLM fetches ID/session correlation details itself to dig deeper | Claude configured |
| 🔬 Multi-model Ollama | Compare diagnoses from several local models | Two or more Ollama models |
| 💬 AI chat | Ask questions about the results in plain language | An LLM configured |
| 🦈 tshark deep dive | Wireshark Expert Info, protocol hierarchy | Only where tshark is installed |
| 🦈 llmshark | TTFT and inter-token latency of plain-text LLM streaming | Only after `pip install llmshark` |
| 🧪 Suricata / Snort | Run the same pcap through an external IDS and compare it with the built-in detection (⑦ in section 3) | Suricata or Snort installed |
| 🧩 MCP server | Exposes `analyze_pcap`, mail phishing scan, ATT&CK layer, grep, conversations, top talkers as tools | `pip install "mcp<2"` |

### ⑦ Run Suricata / Snort side by side

The **🧪 External IDS engines (Suricata / Snort)** part of the Packet analysis tab runs the loaded pcap through Suricata or Snort and compares the result with the built-in detection (`external_ids.py`).

```mermaid
flowchart LR
  P(["Loaded pcap"]) --> B["Built-in detection<br/>(pcap_analyzer.py)"]
  P --> R{"External IDS"}
  R -->|"run it here"| SU["Suricata / Snort<br/>(stops after 5 min)"]
  R -->|"import a result file"| F["eve.json / alert_json / fast.log<br/>(format detected per line)"]
  RU["Rules<br/>ET Open / Snort 3 Community<br/>fetched on first use, cached 24 h"] --> SU
  SU --> C["⚖️ Compare per flow"]
  F --> C
  B --> C
  C --> O1["Both"]
  C --> O2["External only"]
  C --> O3["Built-in only"]
```

| What you see | Details |
|---|---|
| Alert list | External IDS alerts by time, source, destination and rule, with a count per rule |
| Severity | From the rule priority (1 = high, 2 = medium, 3+ = low); admin-privilege, trojan and code-execution classes are critical |
| Comparison | Each flow sorted into "both", "external only" and "built-in only", to find possible misses and false positives |

| Where it runs | Suricata | Snort |
|---|---|---|
| Cloud (Streamlit Cloud) | ✅ (installed via `packages.txt`, low-memory profile) | ✗ (importing result files only) |
| Docker | ✅ | ✅ Snort 3 built from source into the image (`--target app-base` builds without Snort) |
| Local | If you install it | If you install it |

- The rules (ET Open, Snort 3 Community Rules) are **not in the repository**; they are fetched on first use, and the previous copy is used if a fetch fails. The 📥 Fetch / 🔄 Fetch again buttons fetch them too.
- The built-in rule engine is stronger too: imported rules are matched by port, IP, direction, content position, pcre and the `http.uri` / `dns.query` / `tls.sni` buffers. Conditions it can't read (`byte_test`, `flowbits:isset` and the like) are ignored and the hit is marked "some conditions ignored".

---

## 4. What received syslog gives you

### From reception to storage

```mermaid
sequenceDiagram
  participant Dev as Device (Cisco / FortiGate / Palo Alto / Si-R etc.)
  participant Srv as syslog_server.py (UDP)
  participant Prs as parsers/ (vendor auto-detect)
  participant Q as Queue (max 1000)
  participant App as app.py
  participant LLM as analyzer.py (LLM)
  participant DB as SQLite

  Dev->>Srv: syslog (UDP 514 or 5140)
  Srv->>Prs: parse_syslog(raw, source IP)
  Prs-->>Srv: vendor / severity / hostname / message / tags
  Srv->>Q: put_nowait (dropped and counted when full)
  App->>Q: take out (up to 20 per refresh)
  opt Auto AI analysis on
    App->>LLM: analyze() (masked by DLP before sending)
    LLM-->>App: summary / detail / impact / action
    opt LLM-as-a-Judge on
      App->>LLM: judge_quality() (scores the analysis)
    end
  end
  App->>DB: insert_log()
```

- The LLM falls back automatically in the order **Claude → Gemini → Groq → Ollama**; if all fail, a rule-based explanation is attached.
- If you register a device's config, the AI treats it as the known-good setup (for example, judging impact as limited when there is redundancy).
- SNMP Traps follow the same path into the same database.

### Supported vendors (auto-detection order)

```mermaid
flowchart LR
  R["One received line"] --> N1["Cisco NX-OS"] --> N2["Cisco IOS/IOS-XE"] --> N3["Fujitsu IPCOM"] --> N4["Fujitsu SR-S"] --> N5["Fujitsu Si-R"]
  N5 --> N6["FortiGate"] --> N7["Palo Alto"] --> N8["F5 BIG-IP LTM"] --> N9["APRESIA"] --> N10["Windows"] --> N11["RHEL/Linux"] --> G["Generic (severity from PRI header)"]
```

### What you see after reception

```mermaid
flowchart TB
  DB[("Received syslog")] --> V1["📋 Log list, search, filters<br/>auto refresh every 5 s"]
  DB --> V2["🚨 Intrusion alerts (last hour)<br/>many auth failures from one attacker IP to one device<br/>a success right after many failures = possible breach"]
  DB --> V3["🎯 Detected-attack summary<br/>FortiGate / Palo Alto UTM and IPS logs by category,<br/>including how many were not blocked"]
  DB --> V4["📊 Bulk AI analysis (Splunk-style)<br/>up to 200 filtered logs diagnosed together"]
  DB --> V5["🔍 Per-log AI analysis<br/>what happened, impact, recommended action"]
  DB --> V6["🩺 Context for device health diagnosis<br/>the device's recent syslog goes to the LLM with its SNMP values"]
  DB --> V7["🔀 ICMP Redirect cross-check<br/>pcap count, syslog and SNMP side by side"]
```

### Other ways in besides syslog

| Input | Details |
|---|---|
| 📥 show log analysis | Paste `show logging` output or upload a file (zip/gz too). Each line is sorted into **🐛 likely bug / ⚙️ operations or config / ✅ info**, with a health score |
| REST API (`api.py`) | `POST /api/logs` to send logs over HTTP, `POST /api/analyze` to send and analyze at once |
| SNMP Trap | `snmp_trap_server.py` receives v1/v2c/v3 and feeds the same views and analysis as syslog |

---

## 5. How pcap and syslog work together

```mermaid
flowchart LR
  subgraph A["① Live IDS → syslog"]
    a1["realtime_ids.py<br/>captures every N seconds"] --> a2["analyze_pcap()"] --> a3["Only new detections<br/>IDS-LATERAL / IDS-C2BEACON<br/>IDS-SIGNATURE / IDS-SCAN etc."] --> a4["Sent as syslog"] --> a5["Received in this app's<br/>log viewer"]
  end
  subgraph B["② syslog inside a pcap"]
    b1["syslog packets<br/>in the capture"] --> b2["Parsed per vendor<br/>by parsers/"]
  end
  subgraph C["③ Combined ICMP Redirect diagnosis"]
    c1["Redirect count in the pcap"] --> c4["pcap + syslog + SNMP<br/>combined AI diagnosis"]
    c2["ICMP Redirect tag in syslog"] --> c4
    c3["Redirect counter from SNMP"] --> c4
  end
```

---

## 6. Checking detection with test pcaps

`test_pcaps/` holds **41 test pcaps**: 35 attacks and 6 normal traffic captures (rebuilt by `scenarios.py`).
Four checks confirm that the attacks are detected and normal traffic is not.

```mermaid
flowchart LR
  T[("41 test pcaps<br/>35 attacks, 6 normal")] --> A["syslog-analyzer<br/>(all built-in detection)"]
  T --> B["Built-in rule engine<br/>(test.rules imported)"]
  T --> C["Suricata 7"]
  T --> D["Snort 2"]
  A --> R["check_test_pcaps.py<br/>result table (RESULTS.md)"]
  B --> R
  C --> R
  D --> R
  GH["GitHub Actions<br/>test-pcaps.yml"] -.->|"on every PR<br/>also fetches ET Open, SSLBL JA3"| R
```

| Check | Result (2026-12-14) |
|---|---|
| syslog-analyzer (built-in detection) | **41 / 41** (39 / 41 before the fixes) |
| Built-in rule engine | 17 of the 24 attacks with a test rule match; 7 are IP-header-only rules it doesn't cover. No false positives on the 6 normal captures |
| Suricata 7.0.3 | All 24 attacks with a test rule detected, no false positives on the 6 normal captures |
| Snort 2.9.20 | Same |

- 11 attacks (beacons, UDP scan, ICMP and bulk exfiltration, TLS shape anomalies and more) are **behaviour detections** that rules can't express, so only syslog-analyzer is checked on them.
- Two bugs this test found are fixed: Windows ping filler was flagged as ICMP exfiltration, and cleartext on TLS ports wasn't checked.
- It also runs as step 6 of `check_all.py` (`--no-external` skips Suricata / Snort).
- GitHub Actions (`test-pcaps.yml`) runs on every PR and on demand: it installs Suricata and Snort, fetches ET Open and the SSLBL JA3 list, checks every pcap and writes the result table.

---

## 7. Limits and caveats

- **TLS/SSL is not decrypted.** HTTPS URLs and bodies are not visible; detection uses SNI, destination, volume and timing.
- Detections are **heuristics**. Expect false positives and misses, and check the content yourself.
- The built-in IPS signatures in `ips_signatures.json` number **47**. Import Snort / Suricata / ET Open rules with `ips_rule_import.py` to add more (see [IPS signatures: what is built in and how to add more](ips-signatures.en.md)). Imported rules are evaluated by their conditions, but reassembled TCP data is limited to about the first 4 KB of a connection, and `flowbits` state is not tracked.
- **No known-bad JA3 list is bundled.** The SSLBL JA3 list is used once it has been fetched by the threat-intelligence update (`threat_intel.py`). Legitimate tools can share a JA3, so check the destination too.
- Industrial-protocol warnings cover **Modbus TCP only** (DNP3 has a port defined but no detection).
- syslog reception is **UDP only**. Port 514 needs admin rights, so 5140 is the easier choice for trying it out.
- The syslog queue holds **up to 1000 messages**; while it is full, new ones are dropped and counted.
- **Slack notifications come from SNMP threshold alerts.** Receiving syslog alone does not send anything to Slack.
- The Suricata / Snort rulesets (ET Open, Snort 3 Community) and the SSLBL JA3 list are **not in the repository**; they are fetched when used.
- The built-in rule engine can't read ET Open `flowbits`, so with ET Open imported two rules match normal web traffic on part of their conditions (marked "some conditions ignored" and not counted as test failures). Suricata doesn't have this problem.
- **The Snort 3 build in the Docker image has not been run and checked yet.** If it fails, `--target app-base` builds an image without Snort.
- tshark, llmshark and MCP work only where each is installed separately. The cloud version (Streamlit Cloud) cannot receive syslog or SNMP; run it locally for that.

> This page was written by reading the code. The features shown were not run specifically to produce this page.

🎄 Merry Christmas, and happy holidays!
