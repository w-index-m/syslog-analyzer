"""
パケット解析の土台（pcap_analyzer.py の通常版・軽量版の両方から使う）。

  1. FrameDecoder       リンク種別（Ethernet / Linux cooked / raw IP / loopback）と
                        IPv4 / IPv6 の違いを吸収する。読めなかったパケットは数えておき、
                        「検知なし」と「読めていない」を区別できるようにする
  2. StreamScanner      TCP の分割・順序の入れ替わり・再送をならして、つながったバイト列を
                        少しずつ重ねながら渡す。使うメモリには上限がある
  3. ConnTracker        SYN から始まる接続の結果（データあり・拒否・応答なし）を覚え、
                        時間枠と失敗の割合からポートスキャンを判定する
"""
import socket
from collections import Counter, OrderedDict

import dpkt

# ══════════════════════════════════════════════════════════════════
#  1. フレームの読み取り
# ══════════════════════════════════════════════════════════════════
_DLT_NULL, _DLT_EN10MB, _DLT_LOOP = 0, 1, 108
_DLT_RAW = {12, 14, 101, 228, 229}     # raw IP（OS により番号が違う）
_DLT_SLL, _DLT_SLL2 = 113, 276         # tcpdump -i any
_DLT_WIFI = {105, 119, 127, 163}       # 802.11 は analyze_wireless() が扱う

LINK_NAMES = {
    0: "loopback (NULL)", 1: "Ethernet", 12: "raw IP", 14: "raw IP", 101: "raw IP",
    105: "802.11", 108: "loopback", 113: "Linux cooked (SLL)", 119: "802.11 (Prism)",
    127: "802.11 (radiotap)", 163: "802.11 (AVS)", 228: "raw IPv4", 229: "raw IPv6",
    276: "Linux cooked v2 (SLL2)",
}

_ETH_IP, _ETH_IP6, _ETH_ARP, _ETH_PPPOE = 0x0800, 0x86DD, 0x0806, 0x8864
_VLAN_TYPES = {0x8100, 0x88A8, 0x9100}
_IP6_EXT = {0, 43, 60, 135}            # Hop-by-Hop / Routing / Destination / Mobility


class Frame:
    """dpkt の Ethernet と同じく .data に IP / ARP などが入る。"""
    __slots__ = ("data",)

    def __init__(self, data):
        self.data = data


class IP6Packet:
    """IPv6。dpkt.ip.IP と同じ名前（src / dst / p / data）で読める。

    dpkt.ip6.IP6 は ESP の拡張ヘッダで例外になるため、ヘッダは自前でたどる。
    """
    __slots__ = ("src", "dst", "p", "data", "more_frag", "frag_off")

    def __init__(self, buf: bytes):
        if len(buf) < 40 or buf[0] >> 4 != 6:
            raise dpkt.UnpackError("invalid IPv6 header")
        plen = int.from_bytes(buf[4:6], "big")
        self.src, self.dst = buf[8:24], buf[24:40]
        self.more_frag, self.frag_off = False, 0
        nxt, body = buf[6], (buf[40:40 + plen] if plen else buf[40:])
        while True:
            if nxt in _IP6_EXT and len(body) >= 8:
                nxt, body = body[0], body[(body[1] + 1) * 8:]
            elif nxt == 44 and len(body) >= 8:
                off = int.from_bytes(body[2:4], "big")
                self.frag_off, self.more_frag = off >> 3, bool(off & 1)
                nxt, body = body[0], body[8:]
            else:
                break
            if self.frag_off:
                break
        self.p, self.data = nxt, body
        cls = {6: dpkt.tcp.TCP, 17: dpkt.udp.UDP}.get(nxt)
        if cls and not self.frag_off:
            try:
                self.data = cls(body)
            except dpkt.UnpackError:
                pass


IP_TYPES = (dpkt.ip.IP, IP6Packet)


def ip_str(raw: bytes) -> str:
    try:
        return socket.inet_ntop(socket.AF_INET6, raw) if len(raw) == 16 else socket.inet_ntoa(raw)
    except Exception:
        return "?"


def ip_fragment(ip) -> tuple:
    """(後続の断片があるか, 断片の位置[8バイト単位]) を返す。"""
    if isinstance(ip, IP6Packet):
        return ip.more_frag, ip.frag_off
    word = ip._flags_offset
    return bool(word & dpkt.ip.IP_MF), word & dpkt.ip.IP_OFFMASK


class FrameDecoder:
    """decoder = FrameDecoder(reader); frame = decoder(raw_pkt)。読めなければ例外を投げる。

    pcapng に複数のインターフェースが入っている場合は、最初のリンク種別で読む。
    """

    def __init__(self, reader):
        try:
            self.link = int(reader.datalink())
        except Exception:
            self.link = _DLT_EN10MB
        self.total = 0
        self.kinds = Counter()      # ipv4 / ipv6 / arp / other
        self.unparsed = Counter()   # 読めなかった理由 -> 件数

    def __call__(self, raw: bytes) -> Frame:
        self.total += 1
        try:
            data = self._link_layer(raw)
        except _Unsupported:
            self.unparsed["未対応のリンク種別"] += 1
            raise
        except Exception:
            self.unparsed["壊れた・途中で切れたヘッダ"] += 1
            raise
        if isinstance(data, IP_TYPES):
            self.kinds["ipv4" if isinstance(data, dpkt.ip.IP) else "ipv6"] += 1
            if data.p in (6, 17) and isinstance(data.data, bytes) and not ip_fragment(data)[1]:
                self.unparsed["TCP/UDPヘッダが読めない"] += 1
        elif isinstance(data, dpkt.arp.ARP):
            self.kinds["arp"] += 1
        else:
            self.kinds["other"] += 1    # LLDP・STP など。IP ではないので検知の対象外
        return Frame(data)

    def _link_layer(self, raw):
        link = self.link
        if link == _DLT_EN10MB:
            if len(raw) < 14:
                raise dpkt.NeedData("short Ethernet header")
            etype = int.from_bytes(raw[12:14], "big")
            if etype in (_ETH_IP, _ETH_IP6, _ETH_ARP, _ETH_PPPOE) or etype in _VLAN_TYPES:
                return self._network(etype, raw[14:])
            return dpkt.ethernet.Ethernet(raw).data     # MPLS・802.3 などは dpkt に任せる
        if link == _DLT_SLL:
            return self._network(int.from_bytes(raw[14:16], "big"), raw[16:])
        if link == _DLT_SLL2:
            return self._network(int.from_bytes(raw[0:2], "big"), raw[20:])
        if link in _DLT_RAW:
            return self._raw_ip(raw)
        if link in (_DLT_NULL, _DLT_LOOP):
            return self._raw_ip(raw[4:])
        raise _Unsupported(f"link type {link}")

    def _raw_ip(self, buf):
        if not buf:
            raise dpkt.NeedData("empty packet")
        return IP6Packet(buf) if buf[0] >> 4 == 6 else dpkt.ip.IP(buf)

    def _network(self, etype, buf):
        while etype in _VLAN_TYPES:
            etype, buf = int.from_bytes(buf[2:4], "big"), buf[4:]
        if etype == _ETH_PPPOE:     # フレッツ等。PPPoE(6バイト) + PPP の種別(2バイト)
            etype = {0x0021: _ETH_IP, 0x0057: _ETH_IP6}.get(int.from_bytes(buf[6:8], "big"), 0)
            buf = buf[8:]
        if etype == _ETH_IP:
            return dpkt.ip.IP(buf)
        if etype == _ETH_IP6:
            return IP6Packet(buf)
        if etype == _ETH_ARP:
            return dpkt.arp.ARP(buf)
        return buf

    def stats(self) -> dict:
        """解析結果に載せる「どこまで読めたか」。warning が空でなければ画面にも出す。"""
        bad = sum(self.unparsed.values())
        name = LINK_NAMES.get(self.link, f"不明 ({self.link})")
        pct = round(bad / self.total * 100, 1) if self.total else 0.0
        warning = ""
        if self.unparsed.get("未対応のリンク種別"):
            hint = "無線の解析だけが有効です。" if self.link in _DLT_WIFI else ""
            warning = (f"リンク種別「{name}」は脅威検知に対応していないため、{bad:,} パケットを"
                       f"解析できていません。{hint}「検知なし」は安全を意味しません。")
        elif bad:
            warning = (f"{bad:,} パケット（{pct}%）を読み取れず、検知の対象になっていません"
                       f"（{'、'.join(f'{k} {v:,}件' for k, v in self.unparsed.items())}）。")
        return {
            "link_type": self.link, "link_name": name, "total": self.total,
            "ipv4": self.kinds["ipv4"], "ipv6": self.kinds["ipv6"], "arp": self.kinds["arp"],
            "other": self.kinds["other"], "unparsed": bad, "unparsed_pct": pct,
            "unparsed_reasons": dict(self.unparsed), "warning": warning,
        }


class _Unsupported(Exception):
    pass


# ══════════════════════════════════════════════════════════════════
#  2. TCP ストリームをつないで照合する
# ══════════════════════════════════════════════════════════════════
def looks_like_tls(payload: bytes) -> bool:
    return len(payload) > 1 and 0x14 <= payload[0] <= 0x17 and payload[1] == 0x03


class _Stream:
    __slots__ = ("next_seq", "buf", "parts", "dirty", "pending", "pending_bytes",
                 "seen", "at_start", "ignore", "ts")

    def __init__(self, next_seq, at_start):
        self.next_seq, self.at_start = next_seq, at_start
        self.buf, self.pending = bytearray(), {}
        self.parts = self.pending_bytes = self.seen = 0
        self.dirty = self.ignore = False
        self.ts = 0.0


class StreamScanner:
    """
    片方向ごとに TCP のデータをつなぎ、WINDOW バイトずつ OVERLAP バイト重ねて
    on_window(key, bytes, ts, at_start) へ渡す。key は (src, dst, sport, dport)。

    1 パケットに収まり、先頭 PACKET_LIMIT バイトまでで済むデータは、パケット単位の
    照合が見ているので渡さない。欠けた区間の前後はつながない（別々の文字列が偶然
    つながって誤検知するのを防ぐため）。
    """
    WINDOW, OVERLAP, PACKET_LIMIT = 4096, 1024, 2000

    def __init__(self, on_window, max_flows=8192, max_pending=32 << 20, max_stream=4 << 20):
        self.on_window = on_window
        self.max_flows, self.max_pending, self.max_stream = max_flows, max_pending, max_stream
        self.flows: OrderedDict = OrderedDict()
        self.pending_bytes = 0
        self.gaps = self.truncated = 0

    def syn(self, key, seq):
        start = (seq + 1) & 0xFFFFFFFF
        st = self.flows.get(key)
        if st is not None:
            if st.next_seq == start and not st.seen:
                return      # SYN の再送
            self._drop(key)
        self._add(key, _Stream(start, True))

    def feed(self, key, seq, payload, ts):
        st = self.flows.get(key)
        if st is None:
            st = self._add(key, _Stream(seq, False))
        else:
            self.flows.move_to_end(key)
        if st.ignore:
            return
        if not st.seen and looks_like_tls(payload):
            st.ignore = True        # 暗号文。照合しても意味がない
            return
        st.ts = ts
        delta = self._delta(seq, st.next_seq)
        if delta > 0:
            old = st.pending.get(seq)
            if old is None or len(old) < len(payload):
                added = len(payload) - len(old or b"")
                st.pending[seq] = payload
                st.pending_bytes += added
                self.pending_bytes += added
            if (st.pending_bytes > 65536 or len(st.pending) > 256
                    or self.pending_bytes > self.max_pending):
                self._skip_gap(st, key)
            return
        self._append(st, key, payload, -delta)
        self._drain(st, key)

    def finish(self):
        for key in list(self.flows):
            self._drop(key)

    # ── 内部 ──
    @staticmethod
    def _delta(a, b):
        """シーケンス番号の差。32 ビットで一周しても正しく比べる。"""
        d = (a - b) & 0xFFFFFFFF
        return d - 0x100000000 if d & 0x80000000 else d

    def _add(self, key, st):
        if len(self.flows) >= self.max_flows:
            self._drop(next(iter(self.flows)))
        self.flows[key] = st
        return st

    def _drop(self, key):
        st = self.flows[key]
        while st.pending:
            self._skip_gap(st, key)
        self._scan(st, key)
        del self.flows[key]

    def _append(self, st, key, payload, skip):
        data = payload[skip:] if skip else payload
        if not data or st.ignore:
            return
        st.next_seq = (st.next_seq + len(data)) & 0xFFFFFFFF
        st.seen += len(data)
        st.buf += data
        st.parts += 1
        st.dirty = True
        if len(st.buf) >= self.WINDOW:
            self._scan(st, key)
        if st.seen >= self.max_stream:
            self._scan(st, key)
            st.ignore, st.buf = True, bytearray()
            self.pending_bytes -= st.pending_bytes
            st.pending, st.pending_bytes = {}, 0
            self.truncated += 1

    def _drain(self, st, key):
        while st.pending:
            seq = min(st.pending, key=lambda s: self._delta(s, st.next_seq))
            delta = self._delta(seq, st.next_seq)
            if delta > 0:
                return
            payload = st.pending.pop(seq)
            st.pending_bytes -= len(payload)
            self.pending_bytes -= len(payload)
            self._append(st, key, payload, -delta)

    def _skip_gap(self, st, key):
        self._scan(st, key)
        self.gaps += 1
        st.buf, st.parts, st.at_start = bytearray(), 0, False
        st.next_seq = min(st.pending, key=lambda s: self._delta(s, st.next_seq))
        self._drain(st, key)

    def _scan(self, st, key):
        if not st.dirty:
            return
        if st.parts > 1 or len(st.buf) > self.PACKET_LIMIT:
            data, pos = bytes(st.buf), 0
            while True:
                self.on_window(key, data[pos:pos + self.WINDOW], st.ts, st.at_start and pos == 0)
                if pos + self.WINDOW >= len(data):
                    break
                pos += self.WINDOW - self.OVERLAP
        st.dirty = False
        if len(st.buf) > self.OVERLAP:
            st.buf = st.buf[-self.OVERLAP:]
            st.at_start = False
        st.parts = 1


# ══════════════════════════════════════════════════════════════════
#  3. 接続の結果とポートスキャン
# ══════════════════════════════════════════════════════════════════
SCAN_WINDOW_SEC = 60
SCAN_MIN_PORTS = 8
SCAN_HIGH_PORTS = 30


class ConnTracker:
    """SYN から始まる接続ごとに、相手の応答とデータの有無を覚える。"""
    _SYNACK, _DATA, _REFUSED = 1, 2, 4

    def __init__(self):
        self.conns: dict = {}       # (src, dst, sport, dport) -> [SYN の時刻, 状態]

    def packet(self, src, dst, sport, dport, flags, data_len, ts):
        syn, ack = flags & dpkt.tcp.TH_SYN, flags & dpkt.tcp.TH_ACK
        key = (src, dst, sport, dport)
        if syn and not ack:
            self.conns.setdefault(key, [ts, 0])
            return
        if data_len:
            conn = self.conns.get(key) or self.conns.get((dst, src, dport, sport))
            if conn:
                conn[1] |= self._DATA
            return
        if syn or flags & dpkt.tcp.TH_RST:
            conn = self.conns.get((dst, src, dport, sport))     # サーバーからの返事
            if conn:
                conn[1] |= self._SYNACK if syn else self._REFUSED

    def port_scans(self) -> list:
        """
        ポートスキャンの疑いを返す。普通の利用と分けるため、データをやり取りした
        ポートは「実際に使った」とみなして数えない。

          速いスキャン: 60 秒以内に 8 個以上のポートへ接続し、その半分以上でデータのやり取りがない
          遅いスキャン: 時間枠に収まらなくても、8 個以上のポートが応答なし・拒否で、
                        接続したポート全体の 8 割以上を占める
        """
        by_src: dict = {}
        for (src, _dst, _sp, dport), (ts, state) in self.conns.items():
            by_src.setdefault(src, []).append((ts, dport, state))
        out = []
        for src, events in by_src.items():
            ports = {p for _, p, _ in events}
            if len(ports) < SCAN_MIN_PORTS:
                continue
            used = {p for _, p, s in events if s & self._DATA}
            opened = {p for _, p, s in events if s & self._SYNACK and not s & self._REFUSED}
            idle, failed = ports - used, ports - used - opened
            burst = self._burst(sorted(events), idle)
            slow = len(failed) >= SCAN_MIN_PORTS and len(failed) >= len(ports) * 0.8
            if not burst and not slow:
                continue
            count = max(burst, len(failed) if slow else 0)
            how = (f"{SCAN_WINDOW_SEC}秒以内に {burst} 個" if burst
                   else f"時間をかけて {len(failed)} 個")
            out.append({
                "type": "port_scan", "src": src,
                "severity": "high" if count >= SCAN_HIGH_PORTS else "medium",
                "port_count": len(ports), "failed_ports": len(failed),
                "speed": "fast" if burst else "slow",
                "detail": f"{src} から {len(ports)} 個の異なるポートへ接続要求"
                          f"（データのやり取りがないポートが{how}、応答なし・拒否は計 {len(failed)} 個）"
                          "— ポートスキャンの可能性",
            })
        return out

    @staticmethod
    def _burst(events, idle) -> int:
        """時間枠の中で、データのやり取りがないポートが最も多いときの数（条件を満たさなければ 0）。"""
        best, left, counts, idle_now = 0, 0, Counter(), 0
        for ts, port, _ in events:
            counts[port] += 1
            if counts[port] == 1 and port in idle:
                idle_now += 1
            while ts - events[left][0] > SCAN_WINDOW_SEC:
                old = events[left][1]
                counts[old] -= 1
                if not counts[old]:
                    del counts[old]
                    idle_now -= old in idle
                left += 1
            if idle_now >= SCAN_MIN_PORTS and idle_now * 2 >= len(counts):
                best = max(best, idle_now)
        return best
