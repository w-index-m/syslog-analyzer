#!/usr/bin/env python3
"""
pcap_brief_plus.py - the brief from Chapter 3, with the extra counts from Chapter 4.

    python3 pcap_brief_plus.py capture.pcap
    python3 pcap_brief_plus.py capture.pcap --prompt
    python3 pcap_brief_plus.py capture.pcap --hide-text key.txt --prompt
    python3 pcap_brief_plus.py capture.pcap --mask key.txt --prompt

--hide-text replaces domain names and paths, which other machines wrote, with
labels such as path-1, and leaves query strings out. Addresses stay.
--mask does the same and replaces addresses too. Both write the list of labels
to key.txt. Keep that file to yourself.
Keep pcap_brief.py in the same folder: this script uses it.
"""
import argparse
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from urllib.parse import unquote_plus

import dpkt
from dpkt.tcp import TH_ACK, TH_RST, TH_SYN

from pcap_brief import PROMPT, first_line, packets, ports_text, top

RCODES = {0: "answered", 3: "no such name"}
TYPES = {1: "A", 28: "AAAA", 16: "TXT", 5: "CNAME", 15: "MX", 12: "PTR"}


class Labels:
    """Gives each real value a stable label. Kinds that are not hidden stay as they are."""

    def __init__(self, hidden=()):
        self.hidden, self.seen, self.count = hidden, {}, Counter()

    def __call__(self, kind, value):
        if kind not in self.hidden:
            return printable(value)
        if (kind, value) not in self.seen:
            self.count[kind] += 1
            self.seen[(kind, value)] = f"{kind}-{self.count[kind]}"
        return self.seen[(kind, value)]

    def key(self):
        return "".join(f"{label}\t{printable(value, 2000)}\n" for (_, value), label in self.seen.items())


def printable(text, limit=100):
    """One line, no control characters. Says so when the text was cut."""
    text = re.sub(r"[^\x20-\x7e]", "?", text)
    return text if len(text) <= limit else text[:limit] + "...(cut)"


def span(times):
    return f"{max(times) - min(times):.1f} s"


def parent(name):
    """The part that stays the same: the last three labels of a long name, otherwise the last two."""
    parts = name.lower().rstrip(".").split(".")
    return ".".join(parts[-3:] if len(parts) > 3 else parts[-2:])


def read(path):
    """One pass over the capture. Returns plain counts and lists."""
    d = dict(total=0, unread=0, times=[], sent=Counter(), tcp={}, http=[], dns=defaultdict(list), answers={})
    waiting, current = defaultdict(deque), {}
    for p in packets(path):
        d["total"] += 1
        if p is None:
            d["unread"] += 1
            continue
        ts, src, dst, proto, l4, data = p
        d["times"].append(ts)
        d["sent"][src] += 1
        if proto == "UDP" and 53 in (l4.sport, l4.dport):
            try:
                m = dpkt.dns.DNS(data)
                name, kind = m.qd[0].name, m.qd[0].type
            except (dpkt.UnpackError, IndexError, UnicodeDecodeError):
                continue
            if m.qr == dpkt.dns.DNS_Q:
                d["dns"][(src, parent(name))].append((ts, name, kind, (src, l4.sport, m.id)))
            else:
                d["answers"][(dst, l4.dport, m.id)] = m.rcode
        if proto != "TCP":
            continue
        syn, ack, rst = l4.flags & TH_SYN, l4.flags & TH_ACK, l4.flags & TH_RST
        out, back = (src, dst, l4.dport), (dst, src, l4.sport)
        if syn and not ack:
            d["tcp"].setdefault(out, dict(result="no answer", data=False, times=[]))["times"].append(ts)
        elif syn and back in d["tcp"]:
            d["tcp"][back]["result"] = "accepted"
        elif rst and d["tcp"].get(back, {}).get("result") == "no answer":
            d["tcp"][back]["result"] = "refused"
        if not data:
            continue
        for k in (out, back):
            if k in d["tcp"]:
                d["tcp"][k]["data"] = True
        line, conn = first_line(data), (dst, src, l4.dport, l4.sport)
        if line.startswith("HTTP/1."):
            if waiting[conn]:
                r = current[conn] = waiting[conn].popleft()
                r.update(status=line.split(" ", 2)[1], ms=(ts - r["ts"]) * 1000, size=len(data))
        elif line:
            target = data.split(b"\r\n", 1)[0].decode("latin-1").split(" ")[1]
            r = dict(ts=ts, client=src, server=dst, path=target.split("?")[0], query=target.partition("?")[2],
                     status="none", ms=0, size=0)
            waiting[(src, dst, l4.sport, l4.dport)].append(r)
            d["http"].append(r)
        elif conn in current:
            current[conn]["size"] += len(data)
    return d


def brief(path, label):
    d = read(path)
    if not d["times"]:
        return f"CAPTURE\n- packets: {d['total']}, none of them readable by this script"
    start = datetime.fromtimestamp(min(d["times"]), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    host = lambda a: label("host", a)
    out = ["CAPTURE", f"- packets: {d['total']} (not read by this script: {d['unread']})",
           f"- start: {start}, length: {span(d['times'])}", "", "PACKETS SENT, BY HOST (top 5)"]
    out += top((f"- {host(h)}: {n}" for h, n in d["sent"].most_common()), 5)

    pairs, sweeps = defaultdict(dict), defaultdict(dict)
    for (c, s, port), v in d["tcp"].items():
        pairs[(c, s)][port] = v
        sweeps[(c, port)][s] = v
    out += ["", "ONE CLIENT, ONE SERVER, BY NUMBER OF PORTS TRIED (top 5)"]
    rows = []
    for (c, s), ports in sorted(pairs.items(), key=lambda x: -len(x[1])):
        by = defaultdict(list)
        for port, v in ports.items():
            by[v["result"]].append(port)
        detail = "; ".join(f"{k}: {ports_text(by[k])}" for k in ("accepted", "refused", "no answer") if by[k])
        rows.append(f"- {host(c)} -> {host(s)}: {len(ports)} port{'s' * (len(ports) > 1)} tried over "
                    f"{span([t for v in ports.values() for t in v['times']])}; {detail}; "
                    f"data exchanged on {sum(v['data'] for v in ports.values())}")
    out += top(rows, 5)

    many = [(k, v) for k, v in sweeps.items() if len(v) >= 5]
    if many:
        out += ["", "ONE CLIENT, SAME PORT, 5 OR MORE SERVERS"]
        for (c, port), servers in sorted(many, key=lambda x: -len(x[1])):
            n = Counter(v["result"] for v in servers.values())
            out.append(f"- {host(c)} -> port {port} on {len(servers)} servers over "
                       f"{span([t for v in servers.values() for t in v['times']])}; "
                       + ", ".join(f"{k}: {n[k]}" for k in ("accepted", "refused", "no answer") if n[k]))

    if d["http"]:
        groups = defaultdict(list)
        for r in d["http"]:
            groups[(r["client"], r["server"], r["path"])].append(r)
        out += ["", "HTTP REQUESTS, BY CLIENT AND PATH (top 8)"]
        rows = []
        for (c, s, p), rs in sorted(groups.items(), key=lambda x: -len(x[1])):
            codes = ", ".join(f"{k} x{n}" for k, n in sorted(Counter(r["status"] for r in rs).items()))
            sizes = [r["size"] for r in rs]
            rows.append(f"- {host(c)} -> {host(s)} {label('path', p)}: {len(rs)} request{'s' * (len(rs) > 1)}; "
                        f"status {codes}; response size {min(sizes)} to {max(sizes)} bytes; "
                        f"slowest {max(r['ms'] for r in rs):.0f} ms")
        out += top(rows, 8)
        queries = [r for r in d["http"] if r["query"]]
        if queries and "path" in label.hidden:
            out.append(f"- query strings seen: {len(queries)} (left out on purpose)")
        elif queries:
            out += ["", "QUERY STRINGS, DECODED, LONGEST FIRST (top 8; text sent by clients)"]
            out += top((f"- {host(r['client'])} -> {label('path', r['path'])} status {r['status']}, {r['size']} bytes: "
                        f"{printable(unquote_plus(r['query']))}"
                        for r in sorted(queries, key=lambda r: -len(r["query"]))), 8)

    if d["dns"]:
        out += ["", "DNS QUERIES, BY CLIENT AND PARENT DOMAIN (top 8)"]
        rows = []
        for (c, dom), qs in sorted(d["dns"].items(), key=lambda x: -len(x[1])):
            names = {n.lower() for _, n, _, _ in qs}
            extra = [len(n.rstrip(".")) - len(dom) - 1 for n in names if len(n.rstrip(".")) > len(dom)]
            codes = Counter(RCODES.get(d["answers"].get(k), "other") if k in d["answers"] else "no answer"
                            for *_, k in qs)
            kinds = Counter(TYPES.get(k, str(k)) for _, _, k, _ in qs)
            rows.append(f"- {host(c)} asked for {label('domain', dom)}: {len(qs)} queries, {len(names)} different name{'s' * (len(names) > 1)} "
                        f"over {span([t for t, *_ in qs])}; average length in front of the domain: "
                        f"{sum(extra) / len(extra) if extra else 0:.0f}; types "
                        + ", ".join(f"{k} x{n}" for k, n in kinds.most_common()) + "; "
                        + ", ".join(f"{k} x{n}" for k, n in codes.most_common()))
        out += top(rows, 8)
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="A brief with more counts, and optional masking.")
    ap.add_argument("pcap")
    ap.add_argument("--prompt", action="store_true", help="add instructions for the LLM")
    hide = ap.add_mutually_exclusive_group()
    hide.add_argument("--hide-text", metavar="KEYFILE", help="replace domain names and paths with labels")
    hide.add_argument("--mask", metavar="KEYFILE", help="the same, and replace addresses too")
    args = ap.parse_args()
    key = args.mask or args.hide_text
    label = Labels(("host", "path", "domain") if args.mask else ("path", "domain") if args.hide_text else ())
    text = brief(args.pcap, label)
    if key:
        with open(key, "w", encoding="utf-8") as f:
            f.write(label.key())
    print(f"{PROMPT}\n<brief>\n{text}\n</brief>" if args.prompt else text)


if __name__ == "__main__":
    main()
