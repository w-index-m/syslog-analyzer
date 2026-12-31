#!/usr/bin/env python3
"""
pcap_brief.py - count first, then ask.

Turns a capture into a short, factual brief that you can paste into an LLM.
Nothing is sent anywhere: the script only reads a file and prints text.

    pip install dpkt
    python3 pcap_brief.py capture.pcap            # the brief
    python3 pcap_brief.py capture.pcap --prompt   # the brief plus instructions for the LLM
    python3 pcap_brief.py capture.pcap --raw      # one line per packet, for comparison

Reads Ethernet captures (pcap or pcapng), IPv4 and IPv6. Anything it cannot
read is counted and reported, not silently dropped.
"""
import argparse
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone

import dpkt
from dpkt.tcp import TH_ACK, TH_FIN, TH_PUSH, TH_RST, TH_SYN

METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ")

PROMPT = """You are helping a network engineer read a packet capture.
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
"""


def packets(path):
    """Yield (time, src, dst, protocol, transport or None, payload). None instead of a tuple = unreadable."""
    with open(path, "rb") as f:
        reader = dpkt.pcap.UniversalReader(f)
        if reader.datalink() != dpkt.pcap.DLT_EN10MB:
            sys.exit("This script reads Ethernet captures only.")
        for ts, buf in reader:
            try:
                ip = dpkt.ethernet.Ethernet(buf).data
                if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                    yield None
                    continue
                src, dst = (dpkt.utils.inet_to_str(a) for a in (ip.src, ip.dst))
                l4 = ip.data
                if isinstance(l4, dpkt.tcp.TCP):
                    yield ts, src, dst, "TCP", l4, bytes(l4.data)
                elif isinstance(l4, dpkt.udp.UDP):
                    yield ts, src, dst, "UDP", l4, bytes(l4.data)
                else:
                    yield ts, src, dst, "other", None, b""
            except (dpkt.UnpackError, ValueError):
                yield None


def flag_names(flags):
    names = ((TH_SYN, "SYN"), (TH_FIN, "FIN"), (TH_RST, "RST"), (TH_PUSH, "PSH"), (TH_ACK, "ACK"))
    return ",".join(n for bit, n in names if flags & bit)


def first_line(data):
    """The HTTP request or status line, or an empty string."""
    if data.startswith(METHODS) or data.startswith(b"HTTP/1."):
        return data.split(b"\r\n", 1)[0].decode("latin-1")[:100]
    return ""


def dns_name(data):
    """(is_answer, name) for a DNS message, or None."""
    try:
        m = dpkt.dns.DNS(data)
        return (m.qr == dpkt.dns.DNS_R, m.qd[0].name) if m.qd else None
    except (dpkt.UnpackError, IndexError, UnicodeDecodeError):
        return None


def raw_lines(path):
    start = None
    for n, p in enumerate(packets(path), 1):
        if p is None:
            yield f"{n} (not read)"
            continue
        ts, src, dst, proto, l4, data = p
        start = ts if start is None else start
        info = ""
        if proto == "TCP":
            info = f"{l4.sport} > {l4.dport} [{flag_names(l4.flags)}] Len={len(data)} {first_line(data)}"
        elif proto == "UDP":
            q = dns_name(data) if 53 in (l4.sport, l4.dport) else None
            info = f"{l4.sport} > {l4.dport} Len={len(data)}" + (
                f" DNS {'answer' if q[0] else 'query'} {q[1]}" if q else "")
        yield f"{n} {ts - start:.3f} {src} > {dst} {proto} {info}".rstrip()


def ports_text(ports):
    """Compact form: 20-25, 80, 443"""
    out, ports = [], sorted(ports)
    while ports:
        a = b = ports.pop(0)
        while ports and ports[0] == b + 1:
            b = ports.pop(0)
        out.append(str(a) if a == b else f"{a}-{b}")
    return ", ".join(out)


def top(rows, n):
    """The first n rows. Says so when rows are left out, so that nobody reads the list as complete."""
    rows = list(rows)
    return (rows[:n] + ([f"- ({len(rows) - n} more not shown)"] if len(rows) > n else [])) or ["- none seen"]


def brief(path):
    total = unread = 0
    first = last = None
    protos, sent, names = Counter(), Counter(), Counter()
    tries = defaultdict(dict)       # (client, server) -> port -> "accepted" / "refused" / "no answer"
    waiting, http = defaultdict(deque), []
    for p in packets(path):
        total += 1
        if p is None:
            unread += 1
            continue
        ts, src, dst, proto, l4, data = p
        first = ts if first is None else first
        last = ts
        protos[proto] += 1
        sent[src] += 1
        if proto == "UDP" and l4.dport == 53:
            q = dns_name(data)
            if q and not q[0]:
                names[(src, q[1])] += 1
        if proto != "TCP":
            continue
        syn, ack, rst = l4.flags & TH_SYN, l4.flags & TH_ACK, l4.flags & TH_RST
        if syn and not ack:
            tries[(src, dst)].setdefault(l4.dport, "no answer")
        elif syn and ack:
            tries[(dst, src)][l4.sport] = "accepted"
        elif rst and tries.get((dst, src), {}).get(l4.sport) == "no answer":
            tries[(dst, src)][l4.sport] = "refused"
        line = first_line(data)
        if line.startswith("HTTP/1."):
            queue = waiting[(dst, src, l4.dport, l4.sport)]
            if queue:
                asked, request = queue.popleft()
                http.append((ts - asked, dst, src, request, line.split(" ", 2)[1]))
        elif line:
            waiting[(src, dst, l4.sport, l4.dport)].append((ts, line.rsplit(" ", 1)[0]))

    if first is None:
        return f"CAPTURE\n- packets: {total}, none of them readable by this script"
    when = datetime.fromtimestamp(first, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    out = ["CAPTURE",
           f"- packets: {total} (not read by this script: {unread})",
           f"- start: {when}, length: {last - first:.1f} seconds",
           "- by protocol: " + ", ".join(f"{k} {v}" for k, v in protos.most_common()),
           "", "PACKETS SENT, BY HOST (top 5)"]
    out += top((f"- {h}: {n}" for h, n in sent.most_common()), 5)
    out += ["", "TCP CONNECTION ATTEMPTS (client -> server, by number of different ports tried)"]
    rows = []
    for (c, s), ports in sorted(tries.items(), key=lambda x: -len(x[1])):
        by = defaultdict(list)
        for port, result in ports.items():
            by[result].append(port)
        detail = "; ".join(f"{k}: {ports_text(by[k])}" for k in ("accepted", "refused", "no answer") if by[k])
        rows.append(f"- {c} -> {s}: {len(ports)} port{'s' * (len(ports) > 1)} tried; {detail}")
    out += top(rows, 10)
    if http:
        out += ["", "HTTP RESPONSES, SLOWEST FIRST (time from request to response, top 5)"]
        out += top((f"- {t * 1000:.0f} ms, status {code}, {c} -> {s}, {r}"
                    for t, c, s, r, code in sorted(http, key=lambda x: -x[0])), 5)
    unanswered = sum(len(q) for q in waiting.values())
    if unanswered:
        out.append(f"- requests with no response in this capture: {unanswered}")
    if names:
        out += ["", "DNS NAMES ASKED FOR (top 10)"]
        out += top((f"- {n}: {k} time{'s' * (k > 1)}, by {c}" for (c, n), k in names.most_common()), 10)
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="Turn a capture into a short, factual brief for an LLM.")
    ap.add_argument("pcap")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--prompt", action="store_true", help="add instructions for the LLM")
    mode.add_argument("--raw", action="store_true", help="print one line per packet instead")
    args = ap.parse_args()
    if args.raw:
        print("\n".join(raw_lines(args.pcap)))
    elif args.prompt:
        print(f"{PROMPT}\n<brief>\n{brief(args.pcap)}\n</brief>")
    else:
        print(brief(args.pcap))


if __name__ == "__main__":
    main()
