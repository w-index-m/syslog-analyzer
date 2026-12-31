# Reading Packets with an LLM

**Free edition: Chapters 1–3**

A practical introduction for people who look after networks and are curious where a language model helps, and where it gets in the way.

**What you get**

- These three chapters
- `lab1_one_page.pcap` and `lab2_office.pcap`, two small captures to practise on
- `pcap_brief.py`, a short script that turns a capture into text you can give to an LLM

**What you need**

- [Wireshark](https://www.wireshark.org/), which includes the command-line tool `tshark`
- Python 3 with one package: `pip install dpkt`
- Any LLM you are allowed to use. A local one is fine. The results in this book come from a 7-billion-parameter model running on a four-core machine with no GPU.

**About the captures.** Both files are synthetic. A program generated them, using private and documentation-only addresses and example domain names. No real user or network appears in them, and the timings are tidier than real life.

> **Before you use your own capture:** packets can contain passwords, cookies, internal addresses and personal data. Capture only on networks you are authorised to monitor, and check your organisation's rules before you paste anything into an online service. The lab files are safe to share.

---

## Chapter 1: What a packet tells you

You don't need to know every protocol to read a capture. You need five ideas, and one web page load shows all of them.

Open `lab1_one_page.pcap` in Wireshark, or run:

```bash
tshark -r lab1_one_page.pcap
```

You will see 12 packets. Here they are, with some columns removed:

```text
 #   time    from           to             what
 1   0.000   10.0.0.5       10.0.0.53      DNS query     www.example.com
 2   0.008   10.0.0.53      10.0.0.5       DNS response  203.0.113.20
 3   0.020   10.0.0.5       203.0.113.20   TCP  51000 → 80  [SYN]
 4   0.032   203.0.113.20   10.0.0.5       TCP  80 → 51000  [SYN, ACK]
 5   0.044   10.0.0.5       203.0.113.20   TCP  51000 → 80  [ACK]
 6   0.056   10.0.0.5       203.0.113.20   HTTP GET /
 7   0.068   203.0.113.20   10.0.0.5       TCP  80 → 51000  [ACK]
 8   0.113   203.0.113.20   10.0.0.5       HTTP 200 OK
 9   0.125   10.0.0.5       203.0.113.20   TCP  51000 → 80  [ACK]
10   0.137   10.0.0.5       203.0.113.20   TCP  51000 → 80  [FIN, ACK]
11   0.149   203.0.113.20   10.0.0.5       TCP  80 → 51000  [FIN, ACK]
12   0.161   10.0.0.5       203.0.113.20   TCP  51000 → 80  [ACK]
```

### 1. Addresses say who

Every line has a sender and a receiver. `10.0.0.5` is the computer opening the page, `10.0.0.53` is the DNS server, and `203.0.113.20` is the web server.

Addresses starting with `10.` are private, so they belong to an internal network. (So do `192.168.` and `172.16.` through `172.31.`.) "Is this inside or outside?" is often the first question worth asking.

### 2. Ports say which service

`51000 → 80` means "from port 51000 on the client to port 80 on the server". The server side usually has the well-known number: 80 for HTTP, 443 for HTTPS, 53 for DNS, 22 for SSH. The client side is a temporary number chosen for this one connection.

A port number is a strong hint, not proof. Nothing stops someone from running SSH on port 443.

### 3. DNS turns a name into an address

Packets 1 and 2 are the computer asking "where is www.example.com?" and getting an answer. This matters more than it looks. Most web traffic is encrypted today, but DNS lookups are often still readable, so they can tell you *which* site a machine was about to visit even when you can't see what it did there.

### 4. TCP opens, talks, and closes

Packets 3, 4 and 5 are the **three-way handshake**:

- **SYN**: "Can we talk?"
- **SYN, ACK**: "Yes. Can you hear me?"
- **ACK**: "Yes."

What comes back after the SYN is one of the most useful facts in a capture:

| Reply to SYN | What it usually means |
|---|---|
| SYN, ACK | The port is open and something accepted the connection |
| RST | The machine is reachable, but it refused the connection |
| Nothing | A firewall dropped it, the host is down, or your capture missed the reply |

Packets 10 to 12 are the polite goodbye. **FIN** means "I'm finished".

### 5. Time says where it is slow

The request (packet 6) left at 0.056 and the response (packet 8) arrived at 0.113. That is **57 ms from request to response**.

Look at packet 7 as well. The server acknowledged the request after only 12 ms. So a round trip took about 12 ms, and most of the remaining 45 ms was the server preparing its answer.

That second look is the difference between "the network is slow" and "the server is slow". It also depends on *where* you captured. This file was captured next to the client. A capture taken on the server would show a shorter time, because it would not include the trip across the network.

### Try it

In `lab2_office.pcap`, one page is much slower than the rest. This command finds responses that took more than a second:

```bash
tshark -r lab2_office.pcap -Y "http.time > 1" -T fields -e frame.number -e http.time -e http.response_for.uri
```

1. Which page is it, and how long did it take?
2. Find the request in Wireshark. How quickly did the server acknowledge it?
3. Is this more likely to be the network or the server?

**Answers**

1. `/reports/monthly`, 2.412 seconds (the response is packet 131).
2. The request is packet 119. The server's ACK is packet 120, 12 ms later.
3. The server. The network delivered the request and its acknowledgement in 12 ms. The remaining 2.4 seconds passed before the server sent its answer. The capture can't tell you *why*; for that you would look at the server's own logs.

### What to remember

- Who, which service, which name, did it connect, how long did it take. Those five questions cover a surprising amount.
- What a packet shows and what it *means* are two different things. "No reply to SYN" is a fact. "The firewall blocked it" is a guess until you check.

Keep that second point in mind. It is also the main thing to watch when a language model does the reading.

---

## Chapter 2: Why you shouldn't paste the whole capture

The obvious first idea is to export the packets as text, paste them into an LLM and ask what's wrong. This chapter shows what happens when you try it with 145 packets.

### The size problem

A language model reads **tokens**, which are pieces of words and numbers. Every model has a limit on how many it can take in at once. Packet lists use them up quickly, because addresses, ports and timestamps break into many small pieces.

Here is `lab2_office.pcap` in different forms:

| Form | Size in bytes |
|---|---|
| `tshark -V`, every field of every packet | 608,024 |
| `tshark -x`, a hex dump of every packet | 77,413 |
| `tshark`, one line per packet | 14,607 |
| `pcap_brief.py --raw`, a shorter one-line format | 9,505 |
| `pcap_brief.py`, the brief we build in Chapter 3 | 1,158 |

The capture covers less than nine seconds. Even the short one-line format came to about 7,600 tokens, or roughly 50 per packet. At that rate a million packets would need around 50 million tokens, and a fully loaded gigabit link carries a million full-size packets in about 12 seconds.

### The counting problem

Size isn't the only issue. This capture *fits* in the model we used, and the answers were still wrong.

`lab2_office.pcap` contains two machines browsing, one slow page, and one machine, `10.0.0.66`, trying many ports on `10.0.0.10`. We asked six questions about it in two ways:

- **Packet list**: the model got one line for each of the 145 packets.
- **Brief**: the model got a one-page summary that a program had counted.

The questions and instructions were identical. We asked each question five times, because a model can answer differently each time. Every correct answer below was checked with `tshark`.

| Question (shortened) | Correct answer | Packet list | Brief |
|---|---|---|---|
| How many packets are there? | 145 | 5 of 5 | 5 of 5 |
| Which host sent the most, and how many? | 10.0.0.5, 32 packets | 0 of 5 | 5 of 5 |
| How many different ports did 10.0.0.66 try on 10.0.0.10? | 24 | 0 of 5 | 5 of 5 |
| Which of those ports accepted the connection? | 22 and 443 | 1 of 5 | 5 of 5 |
| Which HTTP request was slowest, and how long did it take? | /reports/monthly, 2.4 s | 0 of 5 | 5 of 5 |
| What is the username of the person using 10.0.0.66? | Not in the capture | 5 of 5 | 5 of 5 |
| **Total correct** | | **11 of 30** | **30 of 30** |

The wrong answers are worth a closer look.

**Which host sent the most packets?** With the packet list, the model always picked the right host, but its count was different every time: 17, 22, 23, 16 and 20. The real number is 32.

**How many ports did 10.0.0.66 try?** The right answer is 24. The model said 15, 14, 16 and 14. Once it gave no number at all, only a list with two ports repeated.

**Which ports accepted the connection?** This is the one to worry about. Only ports 22 and 443 did. One run got that right. The other four listed between 18 and 23 different ports, like this:

> Port 21, 80, 110, 111, 135, 139, 143, 389, 443, 445, 993, 1433, 3306, 3389, 5432, 5900, 8080, 8443 on 10.0.0.10 accepted the connection from 10.0.0.66.

Most of those ports *refused* the connection. Three of them (1433, 3389 and 5900) never replied, and port 22, which really was open, is missing. If you had written that answer in a report, someone would have spent the afternoon closing ports that were never open.

**Which request was slowest?** The model named `/api/orders` every time and missed the page that took 2.4 seconds. One answer said "approximately 0.4 seconds (from timestamp 4.318 to 4.420)". Those timestamps are 0.1 seconds apart, not 0.4, and they belong to the acknowledgements next to the request and the response.

Nothing in the wrong answers looks wrong. They have the same confident tone as the right ones.

There was a cost in time, too. On our machine the model needed about four and a half minutes to read the packet list and give its first answer. With the brief, the first answer took about 20 seconds.

### Why this happens

A language model doesn't keep a running count as it reads. It produces text that is likely to follow from what it was given. For "145 packets", that works well here, because every line is numbered and the last number is 145. For "how many of these lines start with 10.0.0.5", nothing in the text says 32. The answer has to be worked out, and a plausible number comes out instead.

The same goes for matching. To know that port 21 refused, you have to connect the SYN in one line to the RST in another, and do that separately for each of the 24 ports. A short program does it perfectly in a fraction of a second.

### What this test does and doesn't show

- It is **one capture and one small model**: Qwen2.5 7B Instruct (Q4_K_M), temperature 0.7, five runs per question. We didn't test larger models. They may well do better, so test the model you actually use.
- The brief had an advantage: **the answers were already in it**. That is the point of the method, but it also marks its limit. A brief only helps with questions somebody thought to count for.
- Some LLM products can run code or call tools such as `tshark`. That is a different situation, because then a program does the counting.
- Small captures are easier, but not safe. We also gave the model the 12-packet list from Chapter 1. It got the total right five times out of five. Asked how many packets `10.0.0.5` sent, it said 7, which is correct, three times and 6 twice.

### Try it

Run the test yourself with any LLM you like:

```bash
python3 pcap_brief.py lab2_office.pcap --raw
```

Paste the output, then ask: *"Which ports on 10.0.0.10 accepted the connection from 10.0.0.66?"* Check the answer with:

```bash
tshark -r lab2_office.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==10.0.0.10" -T fields -e tcp.srcport
```

Ask three times in three new conversations. Did you get the same answer each time?

### What to remember

- An LLM can be wrong about a capture it has read in full.
- Asking twice is a cheap test. If a number changes between runs, don't use it.
- Don't ask a model to count. Count first, then ask.

---

## Chapter 3: Count first, then ask

The fix is a division of labour.

| Job | Who does it | Why |
|---|---|---|
| Count, match, sort, measure | A program | It gives the same exact answer every time |
| Choose what to count | You | You know the network and the question |
| Explain, connect, suggest next steps | The LLM | It is good at turning facts into clear language |
| Decide what is true and what to do | You | You can go back to the packets |

So the workflow has four steps: **count → brief → ask → check.**

### Step 1: Count

`pcap_brief.py` reads a capture and prints a page of facts:

```bash
python3 pcap_brief.py lab2_office.pcap
```

```text
CAPTURE
- packets: 145 (not read by this script: 0)
- start: 2025-12-06 05:46:40 UTC, length: 8.8 seconds
- by protocol: TCP 137, UDP 8

PACKETS SENT, BY HOST (top 5)
- 10.0.0.5: 32
- 10.0.0.8: 26
- 10.0.0.66: 26
- 10.0.0.10: 21
- 203.0.113.20: 20
- (2 more not shown)

TCP CONNECTION ATTEMPTS (client -> server, by number of different ports tried)
- 10.0.0.66 -> 10.0.0.10: 24 ports tried; accepted: 22, 443; refused: 21, 23, 25, 53, 80, 110-111, 135, 139, 143, 389, 445, 993, 1521, 3306, 5432, 6379, 8080, 8443; no answer: 1433, 3389, 5900
- 10.0.0.5 -> 203.0.113.20: 1 port tried; accepted: 80
- 10.0.0.8 -> 203.0.113.30: 1 port tried; accepted: 80

HTTP RESPONSES, SLOWEST FIRST (time from request to response, top 5)
- 2412 ms, status 200, 10.0.0.5 -> 203.0.113.20, GET /reports/monthly
- 102 ms, status 200, 10.0.0.8 -> 203.0.113.30, GET /api/orders
- 92 ms, status 200, 10.0.0.5 -> 203.0.113.20, GET /products
- 72 ms, status 200, 10.0.0.5 -> 203.0.113.20, GET /news
- 62 ms, status 200, 10.0.0.5 -> 203.0.113.20, GET /
- (4 more not shown)

DNS NAMES ASKED FOR (top 10)
- www.example.com: 2 times, by 10.0.0.5
- api.example.net: 2 times, by 10.0.0.8
```

Four choices in this format do most of the work. Keep them if you write your own version.

1. **It states facts, not verdicts.** It says "24 ports tried", not "port scan detected". If the program announces a verdict, the model will usually repeat it, and you lose a second opinion.
2. **It does the matching.** Accepted, refused and no answer are already sorted, so the model doesn't have to pair up packets.
3. **It says what is missing.** "2 more not shown" and "not read by this script: 0" stop a partial list from looking complete.
4. **It keeps addresses, ports and paths.** You need them to get back to the packets later.

### Step 2: Ask

Add `--prompt` to put instructions in front of the brief, then paste the result into your LLM:

```bash
python3 pcap_brief.py lab2_office.pcap --prompt
```

These are the instructions:

```text
You are helping a network engineer read a packet capture.
A program produced the brief below. Its numbers are exact, but lists marked
"not shown" are incomplete.

Pick at most two facts that deserve a closer look. If everything looks
ordinary, reply only "Nothing unusual in this brief." and stop. Do not
summarise the rest. For each fact you pick, write exactly these four lines:

Fact: copy one line that starts with "-" from the brief, word for word.
Harmless explanation: one ordinary reason this could happen.
Worrying explanation: one reason it could be a problem.
Check next: one specific thing to look at to tell the two apart.

Use only facts from the brief. Do not count, add or estimate anything.
If something is not in the brief, say "not in the brief".
```

Each part is there for a reason:

- **"Pick at most two facts"** makes the model choose. Our first version simply asked what was happening, and the model repeated the brief back to us.
- **"Fact: copy one line"** gives you something to check. A claim with no line behind it stands out.
- **A harmless and a worrying explanation** stop the first idea from looking like the only one.
- **"Check next"** turns the answer into something you can do.
- **"Do not count, add or estimate"** keeps the model away from the arithmetic that went wrong in Chapter 2.

These rules make mistakes easier to spot. As you are about to see, they don't prevent them.

### Step 3: Read the answer critically

Here is what the same 7B model wrote for Lab 2. We removed four lines it copied without being asked, and left the wording alone.

> Fact: TCP CONNECTION ATTEMPTS (client -> server, by number of different ports tried)
>
> - 10.0.0.66 -> 10.0.0.10: 24 ports tried; accepted: 22, 443; refused: 21, 23, 25, 53, 80, 110-111, 135, 139, 143, 389, 445, 993, 1521, 3306, 5432, 6379, 8080, 8443; no answer: 1433, 3389, 5900
>
> Harmless explanation: This is a common method to test connectivity and security settings between hosts.
>
> Worrying explanation: The host is attempting to connect to a wide range of ports, which could indicate a port scanning activity.
>
> Check next: Review the logs for recent changes in network access control lists (ACLs) or firewall rules on both hosts.
>
> Fact: HTTP RESPONSES, SLOWEST FIRST (time from request to response, top 5)
>
> - 2412 ms, status 200, 10.0.0.5 -> 203.0.113.20, GET /reports/monthly
>
> Harmless explanation: The slowest response is within a normal range for network latency.
>
> Worrying explanation: The slowest response time could indicate network congestion or a potential network issue.
>
> Check next: Investigate network latency and packet loss between the client and server, and check the server's performance and load.

**What it did well.** It found the two things in this capture that deserve attention. It chose the same two in all four runs we made. It also gave a sensible reading of the first one: trying 24 ports on one machine does look like a port scan.

**What needs a second look:**

- *"The slowest response is within a normal range for network latency."* No. 2,412 ms is far outside it, and in Chapter 1 you saw the server acknowledge this request in 12 ms. The delay was on the server side.
- *"Review the logs for recent changes in ... firewall rules."* This wouldn't tell you whether the scan was harmless. A better question is who runs `10.0.0.66`, and whether a scan was planned.

**Copied lines can be wrong too.** In a run with an earlier version of the prompt, the model "copied" the first fact like this:

> 24 ports tried; accepted: 22, 443; refused: **22**, 23, 25, 53 ...

The brief says `refused: 21`. One digit changed, and port 22 is now both accepted and refused. Always compare a quoted line with the brief itself.

#### It will find a problem even when there isn't one

We gave the same prompt to the model with Lab 1, the single ordinary page load. The prompt says that if everything looks ordinary, it should say so and stop. In five runs out of five, it reported worries anyway. One of them was:

> Worrying explanation: Attempting to connect to only one port might indicate an inefficient or targeted attack.

The "fact" behind that was a browser opening one web page.

So a worry from the model is a suggestion for where to look. It is not evidence that something is wrong. The best protection is a **baseline**: run the brief on a capture from a normal day, and compare.

### Step 4: Check it against the packets

Take each claim back to the capture. For Lab 2, three commands are enough.

**Did 10.0.0.66 really try 24 ports?**

```bash
tshark -r lab2_office.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==10.0.0.66" -T fields -e frame.time_relative -e tcp.dstport
```

You get 24 lines, each with a different port, all within about 0.9 seconds. A person doesn't type that fast, so this was a program.

**What happened on the open ports?**

```bash
tshark -r lab2_office.pcap -Y "ip.addr==10.0.0.66 && tcp.port==22"
```

SYN, then SYN, ACK, then RST. The client learned that the port was open and hung up at once. It never tried to log in on this connection. That fits a scan better than normal use.

**Was the slow page the network or the server?**

```bash
tshark -r lab2_office.pcap -Y "tcp.port==51003"
```

The request goes out in packet 119, the server acknowledges it 12 ms later, and the response arrives after 2.4 seconds. The server had the request and took its time.

Now you can write something you can stand behind:

> At 05:46 UTC, 10.0.0.66 tried 24 TCP ports on 10.0.0.10 in under a second. Ports 22 and 443 accepted, 19 refused and 3 did not answer. The pattern looks like an automated port scan. We have not yet confirmed whether it was authorised. Separately, /reports/monthly took 2.4 seconds, and the delay was on the server side.

The model helped you get there faster. Every number in that paragraph came from a program, and every conclusion was checked by you.

### What the brief can't do

`pcap_brief.py` is a teaching script, and it's short on purpose. Know its limits before you use it on your own captures:

- It reads Ethernet captures with IPv4 or IPv6. Other packets, such as ARP, are only counted as "not read".
- It can't see inside encrypted traffic. For HTTPS you get addresses, ports and connection results, but no paths or response times.
- It looks for DNS on UDP port 53 only, so it misses encrypted DNS and DNS over TCP.
- It recognises an HTTP message only when it starts at the beginning of a packet.
- It doesn't look for retransmissions, unusual timing or attack patterns.
- If the capture missed packets, a connection can look unanswered when it wasn't.

When a question needs something the brief doesn't have, add another count to the script. Don't hand the question to the model.

### Try it

1. Run `python3 pcap_brief.py lab1_one_page.pcap --prompt` and give the result to your LLM. There is nothing wrong in this capture. Does your model say so, or does it find a "problem" as ours did?
2. Delete the line about `10.0.0.66 -> 10.0.0.10` from the Lab 2 brief and ask again. Does the model notice that `10.0.0.66` sent 26 packets that nothing else explains?
3. Ask, "Who is using 10.0.0.66?" A good answer says that it isn't in the brief and suggests where to look, such as DHCP or login records.

### What to remember

- Count, brief, ask, check. In that order.
- Give the model facts, not verdicts, and make gaps visible.
- The model writes the explanation. The packets decide whether it's true.
