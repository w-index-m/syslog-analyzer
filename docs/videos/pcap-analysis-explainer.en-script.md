# How pcap analysis works — narration script (English)

Generated from `en-build/scenes_data.py` by `youtube/make_text.py`.

## 0:00 How pcap analysis works

> This is a quick look at how the tool reads a packet capture and turns it into findings and a risk score for each host.
>
> The capture is made up. No real traffic is involved.

## 0:11 Reading the pcap

> First, it checks the first four bytes of the file to tell pcap from pcapng.
>
> Then it goes through the capture one packet at a time.

## 0:22 Two detection styles

> Detections fall into two groups.
>
> Signatures are matched against the contents while the capture is being read.
>
> Behavior patterns are judged at the end, when every packet has been seen.

## 0:34 Signature match: SQL injection

> Here, the URL of an incoming request contains UNION SELECT.
>
> It matches the signature WEB-SQLI-1, so the tool reports SQL injection.

## 0:46 Port scan

> One internal host sends SYN packets to twelve different ports on the same target.
>
> Eight or more ports within sixty seconds, with no data exchanged, is treated as a suspected port scan.

## 1:00 C2 beaconing

> The same host also connects to one external address about every sixty seconds.
>
> A rhythm that steady looks more like a program than a person, so it is flagged as a possible C2 beacon.

## 1:14 DNS tunneling

> Next come twenty queries for long, random names under one domain, all answered with NXDOMAIN.
>
> That looks more like DNS tunneling than normal lookups.

## 1:25 TLS, without decrypting

> None of this decrypts TLS. The tool only looks at what is visible from the outside.
>
> Here, the beacon connections don't give a server name, and that is recorded as another sign.

## 1:38 Per-host risk score

> Every finding adds points to the host it came from.
>
> 10.10.1.23 reaches eighty points from four different signs, which is rated critical.
>
> The host that sent the SQL injection has twenty-five points, which is medium.

## 1:54 Where results show up

> The results appear in the Packet Analysis tab. You can export them for MITRE ATT&CK Navigator, and an AI diagnosis is optional.
>
> Detection uses rules of thumb, so expect some false alarms and misses. Always check the original packets.
>
> Thanks for watching.
