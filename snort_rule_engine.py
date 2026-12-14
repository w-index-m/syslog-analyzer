"""
Snort / Suricata ルールを「ルールのまま」評価する内蔵の照合エンジン。

ips_rule_import.py で取り込んだルールは、以前は content を 1 本の正規表現に
つないで先頭 2000 バイトに当てるだけだった。このモジュールはルールの主な条件を
読んで、本物のエンジンに近い判定をする（外部エンジン不要）。

読める条件:
  ヘッダー     プロトコル(tcp/udp/icmp/ip と http/dns/tls などのアプリ層)、
               送信元/宛先の IP・ポート（any・CIDR・リスト・否定・範囲・$変数）、
               向き（-> と <>）
  content      複数指定、否定(!)、|XX XX| の16進、nocase、offset/depth、
               distance/within（直前の一致からの相対）、startswith/endswith
  pcre         /.../ismx、否定、R（相対）、Snort 2 の U/H/P/C/M などのバッファ指定
  バッファ     http.uri / http_uri / http.header / http.method / http.host /
               http.user_agent / http.cookie / http.request_body / http.stat_code /
               http.response_body / file_data / dns.query / tls.sni / pkt_data
               （Suricata の「先に書く」書き方と Snort 2 の「後に書く」書き方の両方）
  そのほか     flow の向き（to_server/to_client/from_server/from_client）、dsize、
               urilen、isdataat、flowbits:noalert（警告しないルールとして扱う）

読めない条件（byte_test・flowbits:isset など）は無視して評価し、結果に
partial=True と、無視した条件の一覧を付ける。誤検知の見込みを利用者が判断できる
ようにするため。

使い方:
    rule = compile_rule('alert tcp any any -> any 80 (msg:"x"; content:"GET"; ...)')
    hit = match_rule(rule, payload, {"proto": "TCP", "src": "10.0.0.5", "dst": "...",
                                     "sp": 51000, "dp": 80, "to_server": True})
"""
from __future__ import annotations

import functools
import ipaddress
import re
import urllib.parse

# ── 変数の既定値（Snort / Suricata の設定ファイルの代わり） ──
# EXTERNAL_NET は本来 !$HOME_NET だが、検証用のキャプチャは内部どうしの通信が
# 多く、そのままだとルールがほとんど当たらないため any にしている。
DEFAULT_IP_VARS = {
    "HOME_NET": "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,fc00::/7,fe80::/10]",
    "EXTERNAL_NET": "any",
}
_HTTP_PORTS = "[80,81,311,383,591,593,901,1220,1414,1741,1830,2301,2381,2809,3037,3128,3702,4343,4848,5250,6988,7000,7001,7144,7145,7510,7777,7779,8000,8008,8014,8028,8080,8085,8088,8090,8118,8123,8180,8181,8243,8280,8300,8800,8888,8899,9000,9060,9080,9090,9091,9443,9999,11371,34443,34444,41080,50002,55555]"
DEFAULT_PORT_VARS = {
    "HTTP_PORTS": _HTTP_PORTS,
    "SHELLCODE_PORTS": "!80",
    "ORACLE_PORTS": "1521",
    "SSH_PORTS": "22",
    "DNP3_PORTS": "20000",
    "MODBUS_PORTS": "502",
    "FTP_PORTS": "[21,2100,3535]",
    "FILE_DATA_PORTS": "[" + _HTTP_PORTS[1:-1] + ",110,143]",
    "GTP_PORTS": "[2123,2152,3386]",
    "SIP_PORTS": "[5060,5061,5600]",
}

# アプリ層プロトコル → (下位プロトコル, 判定に使う既定ポート。None ならポートを見ない)
_APP_PROTOS = {
    "http": ("TCP", None), "http1": ("TCP", None), "http2": ("TCP", None),
    "tls": ("TCP", None), "ssl": ("TCP", None),
    "dns": (None, {53, 5353}),
    "smtp": ("TCP", {25, 465, 587}), "ftp": ("TCP", {21}), "ftp-data": ("TCP", None),
    "smb": ("TCP", {139, 445}), "dcerpc": ("TCP", None), "ssh": ("TCP", {22}),
    "imap": ("TCP", {143, 993}), "pop3": ("TCP", {110, 995}),
    "sip": (None, {5060, 5061}), "snmp": ("UDP", {161, 162}), "ntp": ("UDP", {123}),
    "dhcp": ("UDP", {67, 68}), "tftp": ("UDP", {69}), "krb5": (None, {88}),
    "rdp": ("TCP", {3389}), "modbus": ("TCP", {502}), "dnp3": ("TCP", {20000}),
    "mqtt": ("TCP", {1883, 8883}), "rfb": ("TCP", None), "nfs": (None, {2049}),
    "ikev2": ("UDP", {500, 4500}), "ike": ("UDP", {500, 4500}),
}

# バッファ名の正規化（Suricata の dotted 名 / Snort 2 の修飾子 / Snort 3 の sticky 名）
_BUFFER_ALIASES = {
    "pkt_data": "pkt", "raw_data": "pkt",
    "http.uri": "uri", "http_uri": "uri", "http.uri.raw": "raw_uri", "http_raw_uri": "raw_uri",
    "http.method": "method", "http_method": "method",
    "http.header": "header", "http_header": "header", "http.header.raw": "header",
    "http_raw_header": "header", "http.request_header": "header", "http.response_header": "header",
    "http.host": "host", "http_host": "host", "http.host.raw": "host", "http_raw_host": "host",
    "http.user_agent": "ua", "http_user_agent": "ua",
    "http.cookie": "cookie", "http_cookie": "cookie", "http_raw_cookie": "cookie",
    "http.request_body": "body", "http_client_body": "body", "http.response_body": "body",
    "http_server_body": "body", "file_data": "body", "file.data": "body",
    "http.stat_code": "stat_code", "http_stat_code": "stat_code",
    "http.stat_msg": "stat_msg", "http_stat_msg": "stat_msg",
    "http.request_line": "request_line", "http.response_line": "response_line",
    "http.protocol": "protocol", "http.accept": "accept", "http.referer": "referer",
    "http.content_type": "content_type", "http.content_len": "content_len",
    "http.start": "start", "http.server": "server", "http.location": "location",
    "dns.query": "dns_query", "dns_query": "dns_query",
    "tls.sni": "sni", "tls_sni": "sni", "ssl_sni": "sni",
}
# Snort 2 では直前の content に掛かる修飾子（Snort 3 / Suricata では後ろに掛かる sticky）
_MODIFIER_STYLE = {"http_uri", "http_raw_uri", "http_header", "http_raw_header", "http_method",
                   "http_cookie", "http_raw_cookie", "http_client_body", "http_server_body",
                   "http_stat_code", "http_stat_msg", "http_user_agent", "http_host", "http_raw_host"}
_CONTENT_MOD_KEYS = {"content", "nocase", "offset", "depth", "distance", "within", "fast_pattern",
                     "rawbytes", "startswith", "endswith"}

# Snort 2 の pcre バッファ修飾子
_PCRE_BUFFER_FLAGS = {"U": "uri", "I": "raw_uri", "H": "header", "D": "header", "M": "method",
                      "C": "cookie", "K": "cookie", "P": "body", "S": "stat_code", "Y": "stat_msg",
                      "W": "host", "V": "ua"}

# 判定に影響しない（メタ情報・性能用）キーワード
_IGNORED = {
    "msg", "sid", "rev", "gid", "classtype", "reference", "metadata", "priority", "target",
    "fast_pattern", "rawbytes", "service", "app-layer-protocol", "app-layer-event",
    "threshold", "detection_filter", "tag", "noalert", "nocase", "offset", "depth",
    "distance", "within", "startswith", "endswith", "content", "pcre", "flow", "dsize",
    "urilen", "isdataat", "flowbits", "rem", "sticky-buffer", "http_encode",
}
_ALWAYS_TO_SERVER_BUFS = {"uri", "raw_uri", "method", "host", "ua", "cookie", "request_line", "dns_query", "sni"}


class RuleParseError(ValueError):
    pass


def _parse_count_filter(kind: str, v: str):
    """threshold / detection_filter を {kind, type, track, count, seconds} にする。読めなければ None。

    detection_filter: 同じ相手で seconds 秒内に count 回を超えた分から警告
    threshold type threshold / both: seconds 秒内に count 回そろったら警告
    threshold type limit: 先頭 count 回だけ警告（集約して表示するので件数の絞り込みは不要）
    """
    d = {}
    for part in (v or "").split(","):
        bits = part.strip().split(None, 1)
        if len(bits) == 2:
            d[bits[0].lower()] = bits[1].strip().lower()
    track = d.get("track", "")
    try:
        count, seconds = int(d["count"]), float(d["seconds"])
    except (KeyError, ValueError):
        return None
    if track not in ("by_src", "by_dst", "by_rule", "by_both"):
        return None
    typ = "detection_filter" if kind == "detection_filter" else d.get("type", "")
    if typ not in ("detection_filter", "threshold", "both", "limit"):
        return None
    return {"type": typ, "track": track, "count": count, "seconds": seconds}


# ───────────────────────── ルール文字列の分解 ─────────────────────────

def _split_options(body: str) -> list:
    """'msg:"a;b"; content:"x"; nocase;' を [(key, value or None), ...] に分ける。"""
    opts, buf, in_q, esc = [], [], False, False
    for ch in body:
        if esc:
            buf.append(ch); esc = False; continue
        if ch == "\\":
            buf.append(ch); esc = True; continue
        if ch == '"':
            in_q = not in_q
        if ch == ";" and not in_q:
            tok = "".join(buf).strip()
            if tok:
                opts.append(tok)
            buf = []
            continue
        buf.append(ch)
    tok = "".join(buf).strip()
    if tok:
        opts.append(tok)
    out = []
    for tok in opts:
        if ":" in tok:
            k, v = tok.split(":", 1)
            out.append((k.strip().lower(), v.strip()))
        else:
            out.append((tok.strip().lower(), None))
    return out


def _unquote(v: str) -> tuple:
    """'!"abc"' → ('abc', negated)。"""
    v = (v or "").strip()
    neg = v.startswith("!")
    if neg:
        v = v[1:].strip()
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        v = v[1:-1]
    return v, neg


def content_to_bytes(content: str) -> bytes:
    """Snort の content 文字列（|41 42| の16進・\\" などのエスケープ）をバイト列にする。"""
    out = bytearray()
    i = 0
    while i < len(content):
        c = content[i]
        if c == "|":
            end = content.find("|", i + 1)
            if end == -1:
                raise RuleParseError("16進部分の | が閉じていません")
            for h in content[i + 1:end].split():
                out.append(int(h, 16))
            i = end + 1
            continue
        if c == "\\" and i + 1 < len(content):
            i += 1
            c = content[i]
        out += c.encode("latin-1", errors="replace")
        i += 1
    return bytes(out)


def _int_or_var(v: str):
    try:
        return int(v.strip())
    except (TypeError, ValueError):
        return None  # byte_extract の変数名などは評価できない


# ───────────────────────── IP / ポート ─────────────────────────

def _expand_var(tok: str, table: dict) -> str:
    seen = 0
    while tok.startswith("$") or tok.startswith("!$"):
        neg = tok.startswith("!")
        name = tok.lstrip("!$")
        val = table.get(name, "any")
        tok = ("!" if neg else "") + val
        seen += 1
        if seen > 10:
            break
    return tok


def _split_list(s: str) -> list:
    s = s.strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    parts, depth, buf = [], 0, []
    for ch in s:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(buf).strip()); buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


@functools.lru_cache(maxsize=4096)
def _addr(ip: str):
    """IP 文字列 → ipaddress オブジェクト（読めなければ None）。同じ IP を何度も読むので覚えておく。"""
    try:
        return ipaddress.ip_address(ip)
    except ValueError:
        return None


def _compile_ip(spec: str, ip_vars: dict):
    """IP 指定を判定関数にする。any は None（常に一致）。"""
    spec = _expand_var(spec.strip(), ip_vars)
    if spec in ("any", ""):
        return None
    neg = False
    if spec.startswith("!"):
        neg, spec = True, spec[1:].strip()
        spec = _expand_var(spec, ip_vars)
    if spec == "any":
        return (lambda ip: False) if neg else None
    if spec.startswith("["):
        subs = [_compile_ip(p, ip_vars) for p in _split_list(spec)]
        pos = [f for f, p in zip(subs, _split_list(spec)) if not p.startswith("!")]
        negs = [f for f, p in zip(subs, _split_list(spec)) if p.startswith("!")]

        def _f(ip, pos=pos, negs=negs):
            if any(f is not None and not f(ip) for f in negs):
                return False
            if not pos:
                return True
            return any(f is None or f(ip) for f in pos)
    else:
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except ValueError:
            return None  # 読めない指定は「どれでも」とみなす

        def _f(ip, net=net):
            a = _addr(ip)
            return a is not None and a.version == net.version and a in net
    if neg:
        return lambda ip, f=_f: not f(ip)
    return _f


def _compile_port(spec: str, port_vars: dict):
    spec = _expand_var(spec.strip(), port_vars)
    if spec in ("any", ""):
        return None
    neg = False
    if spec.startswith("!"):
        neg, spec = True, _expand_var(spec[1:].strip(), port_vars)
    if spec == "any":
        return (lambda p: False) if neg else None
    if spec.startswith("["):
        items = _split_list(spec)
        subs = [(_compile_port(p, port_vars), p.startswith("!")) for p in items]

        def _f(p, subs=subs):
            if any(f is not None and not f(p) for f, n in subs if n):
                return False
            pos = [f for f, n in subs if not n]
            if not pos:
                return True
            return any(f is None or f(p) for f in pos)
    elif ":" in spec:
        lo, hi = spec.split(":", 1)
        lo = int(lo) if lo.strip() else 0
        hi = int(hi) if hi.strip() else 65535
        _f = lambda p, lo=lo, hi=hi: lo <= p <= hi  # noqa: E731
    else:
        try:
            n = int(spec)
        except ValueError:
            return None
        _f = lambda p, n=n: p == n  # noqa: E731
    if neg:
        return lambda p, f=_f: not f(p)
    return _f


# ───────────────────────── コンパイル ─────────────────────────

def compile_rule(line: str, ip_vars: dict | None = None, port_vars: dict | None = None) -> dict:
    """ルール 1 行を評価用の辞書にする。読めないルールは RuleParseError。"""
    ip_vars = {**DEFAULT_IP_VARS, **(ip_vars or {})}
    port_vars = {**DEFAULT_PORT_VARS, **(port_vars or {})}
    line = line.strip()
    lp, rp = line.find("("), line.rfind(")")
    if lp == -1 or rp < lp:
        raise RuleParseError("オプション部 ( ... ) がありません")
    header = line[:lp].split()
    body = line[lp + 1:rp]
    if not header:
        raise RuleParseError("ヘッダーがありません")
    action = header[0].lower()
    proto = header[1].lower() if len(header) > 1 else "ip"
    if len(header) >= 7:
        src_ip, src_port, direction, dst_ip, dst_port = header[2:7]
    elif len(header) == 2:  # Snort 3 のサービスルール: alert http ( ... )
        src_ip = src_port = dst_ip = dst_port = "any"
        direction = "<>"
    else:
        raise RuleParseError("ヘッダーの形が読めません")
    if direction not in ("->", "<>"):
        raise RuleParseError(f"向き {direction} が読めません")

    rule = {
        "action": action, "proto": proto, "bidirectional": direction == "<>",
        "src_ip": _compile_ip(src_ip, ip_vars), "src_port": _compile_port(src_port, port_vars),
        "dst_ip": _compile_ip(dst_ip, ip_vars), "dst_port": _compile_port(dst_port, port_vars),
        "items": [],        # content / pcre を出現順に
        "flow": None,       # "to_server" / "to_client"
        "dsize": None, "urilen": None, "isdataat": [],
        "noalert": False, "unsupported": [], "msg": "", "sid": "0",
    }

    opts = _split_options(body)
    sticky = "pkt"
    last = None  # 直前の content / pcre 項目
    for idx, (k, v) in enumerate(opts):
        if k == "msg":
            rule["msg"] = _unquote(v)[0]
        elif k == "sid":
            rule["sid"] = (v or "0").strip()
        elif k == "content":
            text, neg = _unquote(v)
            # Snort 3 は content:"x",nocase のようにカンマで修飾子を続けられる
            extra = []
            if not (v or "").strip().endswith('"'):
                _q = (v or "").rfind('"')
                extra = [e.strip() for e in (v or "")[_q + 1:].split(",") if e.strip()]
                text, neg = _unquote((v or "")[:_q + 1])
            try:
                pat = content_to_bytes(text)
            except (RuleParseError, ValueError) as e:
                raise RuleParseError(f"content を読めません: {e}")
            last = {"type": "content", "pat": pat, "neg": neg, "nocase": False,
                    "offset": None, "depth": None, "distance": None, "within": None,
                    "startswith": False, "endswith": False, "buf": sticky}
            rule["items"].append(last)
            for e in extra:
                ek, _, ev = e.partition(" ")
                _apply_content_mod(last, ek.lower(), ev or None, rule)
        elif k == "pcre":
            text, neg = _unquote(v)
            m = re.match(r"^/(.*)/([A-Za-z]*)$", text, re.S)
            if not m:
                raise RuleParseError("pcre の形が読めません")
            pat, flags = m.group(1), m.group(2)
            reflags = 0
            buf = sticky
            relative = False
            for f in flags:
                if f == "i":
                    reflags |= re.I
                elif f == "s":
                    reflags |= re.S
                elif f == "m":
                    reflags |= re.M
                elif f == "x":
                    reflags |= re.X
                elif f == "R":
                    relative = True
                elif f in _PCRE_BUFFER_FLAGS:
                    buf = _PCRE_BUFFER_FLAGS[f]
                elif f == "A":
                    pat = r"\A(?:" + pat + ")"
                elif f == "E":
                    pat = "(?:" + pat + r")\Z"
                elif f in ("B", "O"):
                    pass
                else:
                    rule["unsupported"].append(f"pcre/{f}")
            try:
                rx = re.compile(pat.encode("latin-1", errors="replace"), reflags)
            except re.error as e:
                raise RuleParseError(f"pcre を Python で読めません: {e}")
            last = {"type": "pcre", "re": rx, "neg": neg, "relative": relative, "buf": buf}
            rule["items"].append(last)
        elif k in ("nocase", "offset", "depth", "distance", "within", "startswith", "endswith"):
            if last is None or last["type"] != "content":
                continue
            _apply_content_mod(last, k, v, rule)
        elif k in _BUFFER_ALIASES:
            buf = _BUFFER_ALIASES[k]
            # Snort 2 の書き方: content の直後に http_uri; → その content に掛かる
            prev_k = opts[idx - 1][0] if idx > 0 else ""
            if (k in _MODIFIER_STYLE and last is not None and last["type"] == "content"
                    and prev_k in _CONTENT_MOD_KEYS):
                last["buf"] = buf
            else:
                sticky = buf
        elif k == "flow":
            for part in (v or "").lower().split(","):
                part = part.strip()
                if part in ("to_server", "from_client"):
                    rule["flow"] = "to_server"
                elif part in ("to_client", "from_server"):
                    rule["flow"] = "to_client"
                elif part in ("established", "stateless", "not_established", "no_stream",
                              "only_stream", "no_frag", "only_frag", ""):
                    pass
                else:
                    rule["unsupported"].append(f"flow:{part}")
        elif k == "dsize":
            rule["dsize"] = _parse_size_cmp(v)
            if rule["dsize"] is None:
                rule["unsupported"].append(f"dsize:{v}")
        elif k == "urilen":
            rule["urilen"] = _parse_size_cmp(v)
            if rule["urilen"] is None:
                rule["unsupported"].append(f"urilen:{v}")
        elif k == "isdataat":
            parts = [p.strip() for p in (v or "").split(",")]
            neg = parts[0].startswith("!")
            n = _int_or_var(parts[0].lstrip("!"))
            if n is None:
                rule["unsupported"].append(f"isdataat:{v}")
            else:
                rule["isdataat"].append({"n": n, "neg": neg, "relative": "relative" in parts,
                                         "after": len(rule["items"]), "buf": sticky})
        elif k == "flowbits":
            cmd = (v or "").split(",")[0].strip().lower()
            if cmd == "noalert":
                rule["noalert"] = True
            elif cmd in ("set", "unset", "toggle"):
                pass
            else:
                rule["unsupported"].append(f"flowbits:{v}")
        elif k == "noalert":
            rule["noalert"] = True
        elif k in ("threshold", "detection_filter"):
            cf = _parse_count_filter(k, v)
            if cf is None:
                rule["unsupported"].append(f"{k}:{v}")
            else:
                rule["count_filter"] = cf
        elif k in _IGNORED:
            continue
        else:
            rule["unsupported"].append(k)

    if not rule["items"] and rule["dsize"] is None:
        raise RuleParseError("content / pcre がありません")
    rule["unsupported"] = list(dict.fromkeys(rule["unsupported"]))
    rule["partial"] = bool(rule["unsupported"])
    # 速く絞り込むための「必ず含まれるはずの文字列」: 否定でない content のうち最長
    _pos = [it for it in rule["items"] if it["type"] == "content" and not it["neg"] and it["pat"]]
    if _pos:
        best = max(_pos, key=lambda it: len(it["pat"]))
        rule["prefilter"] = (best["pat"].lower() if best["nocase"] else best["pat"], best["nocase"],
                             best["buf"])
    else:
        rule["prefilter"] = None
    # アプリ層プロトコル
    app = _APP_PROTOS.get(proto)
    rule["l4"] = (app[0] if app else {"tcp": "TCP", "udp": "UDP", "icmp": "ICMP"}.get(proto))
    rule["app_ports"] = app[1] if app else None
    return rule


def _apply_content_mod(item: dict, k: str, v, rule: dict) -> None:
    if k == "nocase":
        item["nocase"] = True
    elif k in ("offset", "depth", "distance", "within"):
        n = _int_or_var(v)
        if n is None:
            rule["unsupported"].append(f"{k}:{v}")
        else:
            item[k] = n
    elif k == "startswith":
        item["startswith"] = True
    elif k == "endswith":
        item["endswith"] = True
    elif k in ("fast_pattern", "rawbytes"):
        pass
    else:
        rule["unsupported"].append(k)


def _parse_size_cmp(v):
    v = (v or "").replace(" ", "")
    m = re.match(r"^(\d+)<>(\d+)$", v)
    if m:
        lo, hi = int(m.group(1)), int(m.group(2))
        return lambda n, lo=lo, hi=hi: lo < n < hi
    m = re.match(r"^(<=|>=|<|>|=|!)?(\d+)(?:,.*)?$", v)
    if not m:
        return None
    op, n = m.group(1) or "=", int(m.group(2))
    return {"<": lambda x: x < n, ">": lambda x: x > n, "<=": lambda x: x <= n,
            ">=": lambda x: x >= n, "=": lambda x: x == n, "!": lambda x: x != n}[op]


# ───────────────────────── バッファの取り出し ─────────────────────────

def _parse_http(payload: bytes) -> dict | None:
    if not payload:
        return None
    head, sep, body = payload.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = payload.partition(b"\n\n")
    first, _, hdrs = head.partition(b"\n")
    first = first.rstrip(b"\r")
    out = {}
    m = re.match(rb"^([A-Z][A-Z_-]{1,15}) (\S+) HTTP/\d", first)
    if m:
        out.update(method=m.group(1), raw_uri=m.group(2), request_line=first)
        try:
            out["uri"] = urllib.parse.unquote_to_bytes(m.group(2))
        except Exception:
            out["uri"] = m.group(2)
        out["_dir"] = "to_server"
    else:
        m = re.match(rb"^HTTP/\d(?:\.\d)? (\d{3})(?: (.*))?$", first)
        if not m:
            return None
        out.update(stat_code=m.group(1), stat_msg=m.group(2) or b"", response_line=first)
        out["_dir"] = "to_client"
    out["header"] = hdrs + (b"\r\n" if hdrs and not hdrs.endswith(b"\n") else b"")
    out["body"] = body
    for line in hdrs.split(b"\n"):
        name, _, val = line.partition(b":")
        name = name.strip().lower()
        val = val.strip()
        key = {b"host": "host", b"user-agent": "ua", b"cookie": "cookie", b"accept": "accept",
               b"referer": "referer", b"content-type": "content_type",
               b"content-length": "content_len", b"server": "server",
               b"location": "location"}.get(name)
        if key and key not in out:
            out[key] = val
    if "host" in out:
        out["host"] = out["host"].lower()
    out["protocol"] = b"HTTP/1.1"
    out["start"] = head
    return out


def parse_dns_qname(payload: bytes, over_tcp: bool = False) -> bytes | None:
    """DNS の質問名をドット区切りで返す（圧縮ポインタには追従しない＝質問部は不要）。"""
    p = payload[2:] if over_tcp else payload
    if len(p) < 13:
        return None
    i, labels = 12, []
    while i < len(p):
        n = p[i]
        if n == 0:
            break
        if n & 0xC0 or i + 1 + n > len(p):
            return None
        labels.append(p[i + 1:i + 1 + n])
        i += 1 + n
    return b".".join(labels) if labels else None


def parse_tls_sni(payload: bytes) -> bytes | None:
    """TLS ClientHello から SNI を取り出す（取れなければ None）。"""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        i = 9 + 2 + 32
        sid_len = payload[i]; i += 1 + sid_len
        cs_len = int.from_bytes(payload[i:i + 2], "big"); i += 2 + cs_len
        cm_len = payload[i]; i += 1 + cm_len
        ext_end = i + 2 + int.from_bytes(payload[i:i + 2], "big"); i += 2
        while i + 4 <= min(ext_end, len(payload)):
            et = int.from_bytes(payload[i:i + 2], "big")
            el = int.from_bytes(payload[i + 2:i + 4], "big")
            if et == 0:
                name_len = int.from_bytes(payload[i + 7:i + 9], "big")
                return payload[i + 9:i + 9 + name_len]
            i += 4 + el
    except (IndexError, ValueError):
        return None
    return None


class _Buffers:
    """パケット 1 つ分のバッファを必要になったときだけ作る。"""

    def __init__(self, payload: bytes, ctx: dict):
        self.payload = payload
        self.ctx = ctx
        self._http = False
        self._cache = {"pkt": payload}
        self._lower = {}

    def get_lower(self, name: str):
        if name not in self._lower:
            b = self.get(name)
            self._lower[name] = b.lower() if b is not None else None
        return self._lower[name]

    def http(self):
        if self._http is False:
            self._http = _parse_http(self.payload)
        return self._http

    def get(self, name: str):
        if name in self._cache:
            return self._cache[name]
        val = None
        if name == "dns_query":
            val = parse_dns_qname(self.payload, over_tcp=(self.ctx.get("proto") == "TCP"))
        elif name == "sni":
            val = self.ctx.get("sni")
            val = val.encode() if isinstance(val, str) else val
            if val is None:
                val = parse_tls_sni(self.payload)
        else:
            h = self.http()
            if h is not None:
                val = h.get(name)
        self._cache[name] = val
        return val


# ───────────────────────── 照合 ─────────────────────────

def _find_all(hay: bytes, needle: bytes, start: int, end: int):
    i = hay.find(needle, start, end)
    while i != -1:
        yield i
        i = hay.find(needle, i + 1, end)


def _content_window(it: dict, cursor: int, blen: int) -> tuple:
    """content の探索範囲 [start, end) を返す（end は一致の終わりの上限）。"""
    if it["distance"] is not None or it["within"] is not None:
        start = cursor + (it["distance"] or 0)
        end = start + it["within"] if it["within"] is not None else blen
    else:
        start = it["offset"] or 0
        end = start + it["depth"] if it["depth"] is not None else blen
    return max(start, 0), min(max(end, 0), blen)


def _match_items(items: list, idx: int, bufs: _Buffers, cursors: dict, budget: list):
    """
    items[idx:] を満たす一致を探す。見つかれば各項目の一致範囲のリスト
    [(バッファ名, 開始, 終了) or None(否定条件)] を、無ければ None を返す。
    相対指定(distance/within/R)で後ろが合わないときは、前の一致を次の候補に
    ずらしてやり直す（Snort / Suricata と同じく後戻りあり。手数は budget で制限）。
    """
    if idx >= len(items):
        return []
    budget[0] -= 1
    if budget[0] < 0:
        return None
    it = items[idx]
    buf = bufs.get(it["buf"])
    if buf is None:
        # バッファが無い（HTTP でない等）: 否定条件なら成立、肯定なら不成立
        if it["neg"]:
            rest = _match_items(items, idx + 1, bufs, cursors, budget)
            return None if rest is None else [None] + rest
        return None
    cursor = cursors.get(it["buf"], 0)
    blen = len(buf)

    if it["type"] == "content":
        pat = it["pat"].lower() if it["nocase"] else it["pat"]
        hay = bufs.get_lower(it["buf"]) if it["nocase"] else buf
        start, end = _content_window(it, cursor, blen)
        if it["startswith"]:
            start, end = 0, min(len(pat), blen)
        spans = []
        if end - start >= len(pat):
            for pos in _find_all(hay, pat, start, end):
                if pos + len(pat) > end:
                    break
                if it["endswith"] and pos + len(pat) != blen:
                    continue
                spans.append((pos, pos + len(pat)))
                if len(spans) >= 32:
                    break
    else:  # pcre
        start = cursor if it["relative"] else 0
        spans = []
        # R（相対）の ^ は「直前の一致の直後」を指すので、切り出してから当てる
        for m in it["re"].finditer(buf[start:] if start else buf):
            spans.append((m.start() + start, m.end() + start))
            if len(spans) >= 16:
                break

    if it["neg"]:
        if spans:
            return None
        rest = _match_items(items, idx + 1, bufs, cursors, budget)
        return None if rest is None else [None] + rest
    for s, e in spans:
        new = dict(cursors)
        new[it["buf"]] = e
        rest = _match_items(items, idx + 1, bufs, new, budget)
        if rest is not None:
            return [(it["buf"], s, e)] + rest
        if budget[0] < 0:
            return None
    return None


def _header_ok(rule: dict, ctx: dict) -> bool:
    proto = (ctx.get("proto") or "").upper()
    if rule["l4"] and proto and rule["l4"] != proto:
        return False
    sp, dp = ctx.get("sp"), ctx.get("dp")
    if rule["app_ports"] and sp is not None and dp is not None:
        if sp not in rule["app_ports"] and dp not in rule["app_ports"]:
            return False
    src, dst = ctx.get("src"), ctx.get("dst")

    def _side(a_ip, a_port, b_ip, b_port):
        if rule["src_ip"] and a_ip and not rule["src_ip"](a_ip):
            return False
        if rule["dst_ip"] and b_ip and not rule["dst_ip"](b_ip):
            return False
        if rule["src_port"] and a_port is not None and not rule["src_port"](a_port):
            return False
        if rule["dst_port"] and b_port is not None and not rule["dst_port"](b_port):
            return False
        return True

    if _side(src, sp, dst, dp):
        return True
    return rule["bidirectional"] and _side(dst, dp, src, sp)


def packet_buffers(payload: bytes, ctx: dict | None = None):
    """1 パケット分のバッファ（HTTP・DNS・SNI の切り出し）。多数のルールで使い回すと速い。"""
    return _Buffers(payload, ctx or {})


def match_rule(rule: dict, payload: bytes, ctx: dict | None = None, max_steps: int = 2000, bufs=None):
    """
    ルールがパケットに当たれば {"matched": 一致した文字列, "buffer": バッファ名} を返す。
    ctx: proto("TCP"/"UDP"), src, dst, sp, dp, to_server(True/False/None), sni(任意)。
    ctx が無い（添付ファイルの検査など）ときはヘッダーと向きを見ない。
    bufs: packet_buffers() で作ったもの（同じ payload・ctx のとき使い回せる）。
    """
    if rule.get("noalert") or rule["action"] not in ("alert", "drop", "reject", "block", "sdrop"):
        return None
    ctx = ctx or {}
    if not payload and rule["items"]:
        return None
    if rule["l4"] and ctx.get("proto") and rule["l4"] != ctx["proto"].upper():
        return None
    if bufs is None:
        bufs = _Buffers(payload, ctx)
    # いちばん長い content がバッファに無ければ、それ以上は見ない（ほとんどのルールはここで外れる）
    pf = rule.get("prefilter")
    if pf:
        pat, nocase, bname = pf
        b = bufs.get_lower(bname) if nocase else bufs.get(bname)
        if b is None or pat not in b:
            return None
    if ctx and not _header_ok(rule, ctx):
        return None

    # 向き（flow:to_server など）。分からないときは見ない
    to_server = ctx.get("to_server")
    if rule["flow"] and to_server is not None:
        if (rule["flow"] == "to_server") != bool(to_server):
            return None
    # HTTP のリクエスト側バッファを使うルールは、応答パケットに当てない
    if rule["proto"] in ("http", "http1") and bufs.http() is None:
        return None
    if rule["proto"] in ("tls", "ssl") and not (payload[:1] in (b"\x16", b"\x17", b"\x15", b"\x14")):
        return None

    if rule["dsize"] is not None and not rule["dsize"](len(payload)):
        return None
    if rule["urilen"] is not None:
        uri = bufs.get("raw_uri")
        if uri is None or not rule["urilen"](len(uri)):
            return None

    spans = _match_items(rule["items"], 0, bufs, {}, [max_steps])
    if spans is None:
        return None
    for ida in rule["isdataat"]:
        b = bufs.get(ida["buf"]) or b""
        prev = spans[ida["after"] - 1] if ida["relative"] and ida["after"] > 0 else None
        base = prev[2] if prev else 0
        has = len(b) > base + ida["n"]
        if has == ida["neg"]:
            return None
    first = next((sp for sp in spans if sp), None)
    if first:
        bname, s, e = first
        text = (bufs.get(bname) or b"")[s:e]
    else:
        bname, text = "pkt", b""
    return {"matched": text[:80].decode("utf-8", errors="replace"), "buffer": bname}


def describe(rule: dict) -> str:
    """読めなかった条件の短い説明（画面・テスト表示用）。"""
    if not rule.get("unsupported"):
        return ""
    return "無視した条件: " + ", ".join(rule["unsupported"][:6])
