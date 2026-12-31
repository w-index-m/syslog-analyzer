# Packet capture deep dive — narration script

Generated from `deep-dive-build/scenes_data_en.py` by `youtube/make_text.py`.

## 0:00 Introduction

> This video shows, step by step, how Syslog AI Analyzer examines a packet capture.
>
> All the traffic on screen was made up for this explanation.

## 0:11 Signature detection

> First, signature detection. The tool compares the contents of the traffic with known attack patterns.
>
> It comes with 47 built-in signatures, and you can import Snort and Suricata rules as well.
>
> TCP data is joined together before matching, so an attack string split across two packets is still found.

## 0:32 Port scans

> Next, port scans. If a host tries eight or more ports within sixty seconds, and at least half of them carry no data, the tool suspects a scan.
>
> It looks at the behavior, not at the name of the tool.
>
> Nmap started by a person and Nmap started by an AI agent are found in the same way, if they behave in the same way.
>
> Tools like zgrab2, which check one port on many hosts, are caught by a separate rule.

## 1:01 Patterns across packets

> Some attacks can't be judged from a single packet.
>
> Lateral movement inside the network, using PsExec, WinRM or RDP.
>
> C2 beacons, which connect to the outside at a steady interval.
>
> And DNS tunneling, which asks for a large number of long, random names.
>
> For these, the tool looks at the whole capture.

## 1:26 Decoy hosts

> You can also use decoy hosts. You register addresses that nobody normally uses.
>
> Any machine that connects to one, even once, gets seventy points and is rated critical.
>
> Your own monitoring tools might touch a decoy too, so always check who connected.

## 1:44 HTTP response time

> The tool also measures HTTP response time: the time from seeing a request to seeing its response.
>
> That includes the round trip between the capture point and the server.
>
> The same exchange can take fifty milliseconds when captured at the server, and two hundred and fifty at the client.
>
> Only a server-side capture comes close to the server's processing time. HTTPS is not covered, because its contents are encrypted.

## 2:13 Following one request

> If you capture at several points at the same time, you can follow one request through them.
>
> The link is a trace ID, such as the X-Request-Id header. If your systems don't pass it on, the captures can't be joined.
>
> The outer times include the inner ones, so look at the difference between neighbors.
>
> In this example, the application server used four hundred and forty of the four hundred and eighty milliseconds.

## 2:39 Risk score

> Each sign that is found adds points to the host it came from.
>
> Twenty-five for a signature match, twenty for a port scan, twenty-five for a C2 beacon. That makes seventy, which is critical.
>
> Signs that are weak on their own become a reason to look at that host first.

## 2:57 Reading the results

> The results page lists possible risks in order: urgent, action needed, and check.
>
> Each one comes with the evidence and what to do next.
>
> Findings are also mapped to MITRE ATT&CK, and you can export them as a Navigator file.

## 3:14 CTF challenges

> It works for CTF network challenges, too.
>
> It can find flags, undo several layers of encoding, detect data hidden in images, and extract files.

## 3:26 Summary

> To start a basic analysis, you upload one pcap file.
>
> Detection runs on rules and statistics, so the AI diagnosis is optional.
>
> These are rules of thumb. There will be false alarms, and some attacks will be missed. Always check the original packets.
>
> Thanks for watching.
