"""
ログの型（テンプレート）の自動抽出と、「初めて出た型」の検知。

似たログを 1 つの型にまとめる。考え方は Drain（オンラインのログ解析手法）と同じで、
変わる部分を伏せ、語数と並びが同じログを束ねる。

    Failed password for alice from 10.0.0.1 port 4242 ssh2
    Failed password for bob   from 10.0.0.9 port 5151 ssh2
      → Failed password for <*> from <IP> port <N> ssh2

Drain は「語の何割が同じか」で束ねるが、それだと「changed state to up / down」や
「fan failed / power failed」が 1 つの型になり、初めての故障を見落とす。そこで
  - 数字・IP・インターフェース名などと、user / for / by などの直後の名前だけを伏せる
  - それ以外の語は、同じ位置に MERGE_VARIANTS 種類以上現れたときに初めて伏せる
  - up / down / failed など状態を表す語は、何種類あっても伏せない
という決め方にしている。AI は使わないので、ログが多くても費用はかからない。

「初めて出た型」は、その機器のログを LEARN_HOURS 時間以上かつ LEARN_LOGS 件以上
見たあとに初めて現れた型だけを指す（それまでは何もかも初めてになるため）。
"""
import ipaddress
import json
import os
import re
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

from db import since

DB_PATH = Path(os.environ.get("DB_PATH", str(Path(__file__).parent / "syslog.db")))

LEARN_HOURS = 24
LEARN_LOGS = 100
MERGE_VARIANTS = 8
MAX_TEMPLATES = 5000        # 型の数の上限（でたらめなログを送り付けられたときの備え）
MAX_TOKENS = 60
BATCH = 5000

ANY = "<*>"

# 状態や結果を表す語。違いそのものが意味を持つので伏せない
_KEEP = set("""
up down on off ok ng fail failed failure fails success successful succeeded accepted rejected
denied deny allow allowed permit permitted block blocked drop dropped error errors warning critical
major minor normal abnormal enabled disabled active inactive standby master slave primary secondary
backup start started starting stop stopped stopping restart restarted open opened close closed
connected disconnected online offline full loading exstart exchange init idle established
inserted removed added deleted created cleared raised detected lost recovered restored expired
invalid valid unknown timeout crash crashed reset reload reboot login logout logged
high low over under exceeded not no in out inbound outbound
""".split())
# この語の直後は名前が来る
_NAME_AFTER = {"user", "for", "by", "username", "account", "host", "hostname", "admin",
               "administrator", "client", "peer", "neighbor", "group", "ruser", "rhost", "session"}
# ただし名前ではないもの
_NOT_NAME = {"user", "username", "account", "host", "hostname", "group", "session", "client", "peer",
             "neighbor", "name", "from", "to", "is", "was", "has", "with", "at", "via", "and", "or",
             "the", "a", "an", "this", "all", "because", "due", "reason"}

_PRI = re.compile(r"^<\d{1,3}>\s*(?:\d+:\s+)?")
_MASKS = [(re.compile(p, re.IGNORECASE), r) for p, r in (
    (r"\b[a-z][a-z0-9+.-]*://\S+", "<URL>"),
    (r"\b\d{4}[-/]\d{1,2}[-/]\d{1,2}(?:[T ]\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?", "<TIME>"),
    (r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}(?:\s+\d{4})?\s+\d{1,2}:\d{2}(?::\d{2})?(?:\.\d+)?", "<TIME>"),
    (r"\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?(?:\s+(?:UTC|JST|GMT))?(?![:\w])", "<TIME>"),
    (r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}\b", "<MAC>"),
    (r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2}\b)?", "<IP>"),
    (r"\b(?:(?:Two|Five|Ten|TwentyFive|Forty|Hundred)?(?:Gig(?:abit)?|G)(?:E|Eth(?:ernet)?)?|GigabitEthernet|FastEthernet|Ethernet|Eth|Gi|Te|Fa|Fo|Hu|Twe|Po|Port-channel|Vlan|Tunnel|Tu|Loopback|Serial|ether|ens|enp|eno)[- ]?\d+(?:[/.:s]\d+)*\b|\b(?:port|lan|wan)\d+\b", "<IF>"),
    # イベント番号は型を見分ける手掛かりなので残す
    (r"\b(EventID|EvtID|logid|event_id|signature_id|code)([=:]\s*)(\d+)", r"\1\2#\3"),
    (r"\b0x[0-9a-f]+\b|\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}\b", "<HEX>"),
)]
_IP6_TOKEN = re.compile(r"(?<![\w:])[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?:/\d+)?")
_NUMBER = re.compile(r"(?<!#)(?<![#\d])\d+(?:\.\d+)?")
_EDGE = "\"'()[]{}<>,.;:|"


def _mask_ip6(m) -> str:
    text = m.group(0)
    body = text.split("/")[0].rstrip(".:") if not text.endswith("::") else text
    try:
        ipaddress.IPv6Address(body)
    except ValueError:
        return text
    return "<IP>" + text[len(body):] if "/" not in text else "<IP>"


def tokenize(message: str) -> list[str]:
    """ログ 1 行を、変わる部分を伏せた語の並びにする。"""
    text = _PRI.sub("", message or "")
    for rx, rep in _MASKS[:4]:
        text = rx.sub(rep, text)
    text = _IP6_TOKEN.sub(_mask_ip6, text)
    for rx, rep in _MASKS[4:]:
        text = rx.sub(rep, text)
    tokens = re.sub(r"=(?=\S)", "= ", text).split()[:MAX_TOKENS]
    out, prev = [], ""
    for tok in tokens:
        core = tok.strip(_EDGE)
        low = core.lower()
        if prev in _NAME_AFTER and core and low not in _KEEP and low not in _NOT_NAME \
                and not core.endswith("=") and not core.isdigit() and not re.search(r"<[A-Z]+>", tok):
            tok, low = tok.replace(core, ANY), ""
        elif "#" in tok and re.search(r"#\d", tok):
            tok = tok.replace("#", "")
        else:
            tok = _NUMBER.sub("<N>", tok)
        out.append(tok)
        prev = low.rstrip("=:")
    return out


def _is_variable(token: str) -> bool:
    return "<" in token and re.search(r"<(?:\*|[A-Z]+)>", token) is not None


def _process_key(process: str) -> str:
    return re.sub(r"\[\d+\]$", "", process or "")


class _Model:
    """型の一覧。DB から読み込み、増えた分だけ書き戻す。"""

    def __init__(self, conn):
        self.conn = conn
        self.exact: dict[tuple, int] = {}       # (vendor, process, 語の並び) -> 型の番号
        self.wild: dict[tuple, list] = {}       # (vendor, process, 語数) -> [(語の並び, 番号)]
        self.holes: dict[tuple, dict] = {}      # 1 か所だけ伏せた並び -> {語: 番号}
        self.count = 0
        for r in conn.execute("SELECT id, vendor, process, tokens FROM log_templates"):
            self._index(r["id"], r["vendor"], r["process"], tuple(json.loads(r["tokens"])))

    def _index(self, tid, vendor, process, tokens):
        self.count += 1
        self.exact[(vendor, process, tokens)] = tid
        if ANY in tokens:
            self.wild.setdefault((vendor, process, len(tokens)), []).append((tokens, tid))
        for hole, word in self._holes(vendor, process, tokens):
            self.holes.setdefault(hole, {})[word] = tid

    def _unindex(self, tid, vendor, process, tokens):
        self.count -= 1
        self.exact.pop((vendor, process, tokens), None)
        key = (vendor, process, len(tokens))
        if key in self.wild:
            self.wild[key] = [w for w in self.wild[key] if w[1] != tid]
        for hole, word in self._holes(vendor, process, tokens):
            self.holes.get(hole, {}).pop(word, None)

    @staticmethod
    def _holes(vendor, process, tokens):
        for i, tok in enumerate(tokens):
            if not _is_variable(tok) and tok.strip(_EDGE).lower() not in _KEEP:
                yield (vendor, process, i, tokens[:i], tokens[i + 1:]), tok

    def match(self, vendor, process, tokens):
        tid = self.exact.get((vendor, process, tokens))
        if tid is not None:
            return tid
        for pattern, tid in self.wild.get((vendor, process, len(tokens)), ()):
            if all(p == t or (p == ANY and t.strip(_EDGE).lower() not in _KEEP)
                   for p, t in zip(pattern, tokens)):
                return tid
        return None

    def add(self, vendor, process, tokens, ts):
        """新しい型を登録する。戻り値: (番号, 既存の型をまとめたか)"""
        for hole, word in self._holes(vendor, process, tokens):
            variants = self.holes.get(hole, {})
            if len(variants) + 1 >= MERGE_VARIANTS:
                return self._merge(vendor, process, hole, dict(variants)), True
        cur = self.conn.execute(
            "INSERT INTO log_templates (vendor, process, tokens, first_seen) VALUES (?,?,?,?)",
            (vendor, process, json.dumps(tokens, ensure_ascii=False), ts))
        self._index(cur.lastrowid, vendor, process, tokens)
        return cur.lastrowid, False

    def _merge(self, vendor, process, hole, variants):
        """1 か所だけ違う型を 1 つにまとめる。機器ごとの記録も合算する。"""
        _, _, i, before, after = hole
        ids = sorted(variants.values())
        keep, marks = ids[0], ",".join("?" * len(ids))
        for word, tid in variants.items():
            self._unindex(tid, vendor, process, before + (word,) + after)
        merged = before + (ANY,) + after
        rows = self.conn.execute(
            f"SELECT * FROM log_template_devices WHERE template_id IN ({marks}) ORDER BY first_seen", ids).fetchall()
        self.conn.execute(f"DELETE FROM log_template_devices WHERE template_id IN ({marks})", ids)
        self.conn.execute(f"DELETE FROM log_templates WHERE id IN ({marks}) AND id<>?", ids + [keep])
        self.conn.execute("UPDATE log_templates SET tokens=? WHERE id=?",
                          (json.dumps(merged, ensure_ascii=False), keep))
        first: dict = {}
        for r in rows:      # 古い順なので、最初に見た行の first_seen・novel が残る
            d = first.setdefault(r["device"], dict(r, count=0))
            d["count"] += r["count"]
            d["last_seen"] = max(d["last_seen"], r["last_seen"])
        for d in first.values():
            _insert_device(self.conn, dict(d, template_id=keep))
        self._index(keep, vendor, process, merged)
        return keep


_DEVICE_COLS = ("template_id", "device", "first_seen", "last_seen", "count", "novel",
                "severity", "example")


def _insert_device(conn, row):
    conn.execute(f"INSERT INTO log_template_devices ({','.join(_DEVICE_COLS)}) "
                 f"VALUES ({','.join('?' * len(_DEVICE_COLS))})", [row[c] for c in _DEVICE_COLS])


def _connect():
    conn = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("""CREATE TABLE IF NOT EXISTS log_templates (
        id INTEGER PRIMARY KEY AUTOINCREMENT, vendor TEXT, process TEXT,
        tokens TEXT NOT NULL, first_seen TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS log_template_devices (
        template_id INTEGER, device TEXT, first_seen TEXT, last_seen TEXT, count INTEGER,
        novel INTEGER, severity TEXT, example TEXT, PRIMARY KEY (template_id, device))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS log_template_learning (
        device TEXT PRIMARY KEY, first_seen TEXT, logs INTEGER)""")
    conn.execute("CREATE TABLE IF NOT EXISTS log_template_state (key TEXT PRIMARY KEY, value INTEGER)")
    return conn


def _state(conn, key) -> int:
    row = conn.execute("SELECT value FROM log_template_state WHERE key=?", (key,)).fetchone()
    return row["value"] if row else 0


def _set_state(conn, key, value):
    conn.execute("INSERT INTO log_template_state VALUES (?,?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))


def _learned(first_seen: str, logs: int, now: str) -> bool:
    start = datetime.fromisoformat(first_seen)
    return logs >= LEARN_LOGS and datetime.fromisoformat(now) - start >= timedelta(hours=LEARN_HOURS)


def update(limit: int = BATCH) -> int:
    """前回の続きから未処理のログを読み、型を更新する。戻り値: まだ残っている件数。"""
    conn = _connect()
    try:
        newest = conn.execute("SELECT MAX(id) AS m FROM logs").fetchone()["m"] or 0
        if newest <= _state(conn, "last_id"):
            return 0
        conn.execute("BEGIN IMMEDIATE")     # 画面を複数開いていても二重に数えない
        try:
            last = _state(conn, "last_id")
            rows = conn.execute(
                "SELECT id, received_at, source_ip, vendor, hostname, process, message, severity, tags "
                "FROM logs WHERE id > ? ORDER BY id LIMIT ?", (last, limit)).fetchall()
            if rows:
                _learn(conn, rows)
                last = rows[-1]["id"]
                _set_state(conn, "last_id", last)
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        return conn.execute("SELECT COUNT(*) AS c FROM logs WHERE id > ?", (last,)).fetchone()["c"]
    finally:
        conn.close()


def _learn(conn, rows):
    model = _Model(conn)
    devices = {r["device"]: [r["first_seen"], r["logs"]]
               for r in conn.execute("SELECT * FROM log_template_learning")}
    seen: dict[tuple, list] = {}        # 既に知っている (型, 機器) -> [増えた件数, 最後の時刻]
    skipped = 0

    def flush():
        conn.executemany("UPDATE log_template_devices SET count=count+?, last_seen=MAX(last_seen,?) "
                         "WHERE template_id=? AND device=?",
                         [(n, ts, tid, dev) for (tid, dev), (n, ts) in seen.items()])
        seen.clear()

    known = {(r["template_id"], r["device"]) for r in
             conn.execute("SELECT template_id, device FROM log_template_devices")}
    for r in rows:
        if '"トラフィック"' in (r["tags"] or ""):
            continue        # ファイアウォールの通信ログは firewall_judge.py が見る
        ts, device = r["received_at"], r["hostname"] or r["source_ip"] or "不明"
        dev = devices.setdefault(device, [ts, 0])
        vendor, process = r["vendor"] or "", _process_key(r["process"])
        tokens = tuple(tokenize(r["message"]))
        if tokens:
            tid = model.match(vendor, process, tokens)
            if tid is None and model.count >= MAX_TEMPLATES:
                skipped += 1
            else:
                if tid is None:
                    flush()     # まとめる処理が件数を読むので、先に書き出す
                    tid, merged = model.add(vendor, process, tokens, ts)
                    if merged:
                        known = {(x["template_id"], x["device"]) for x in
                                 conn.execute("SELECT template_id, device FROM log_template_devices")}
                if (tid, device) in known:
                    s = seen.setdefault((tid, device), [0, ts])
                    s[0] += 1
                    s[1] = max(s[1], ts)
                else:
                    known.add((tid, device))
                    _insert_device(conn, {
                        "template_id": tid, "device": device, "first_seen": ts, "last_seen": ts,
                        "count": 1, "novel": int(_learned(dev[0], dev[1], ts)),
                        "severity": r["severity"] or "", "example": (r["message"] or "")[:500]})
        dev[1] += 1
    flush()
    conn.executemany("INSERT INTO log_template_learning VALUES (?,?,?) "
                     "ON CONFLICT(device) DO UPDATE SET logs=excluded.logs",
                     [(d, first, n) for d, (first, n) in devices.items()])
    if skipped:
        _set_state(conn, "skipped", _state(conn, "skipped") + skipped)


_SEVERE = {"EMERGENCY", "ALERT", "CRITICAL", "ERROR"}


def get_new_templates(hours: float = 24, limit: int = 100) -> list[dict]:
    """
    直近hours時間に「この機器で初めて」出た型を、重要な順に返す。

    level: high=エラー以上 / medium=警告、またはどの機器でも初めて / low=それ以外
    """
    conn = _connect()
    try:
        rows = conn.execute("""
            SELECT d.*, t.vendor, t.process, t.tokens,
                   (SELECT COUNT(*) FROM log_template_devices o
                    WHERE o.template_id = d.template_id AND o.device <> d.device
                      AND o.first_seen < d.first_seen) AS elsewhere
            FROM log_template_devices d JOIN log_templates t ON t.id = d.template_id
            WHERE d.novel = 1 AND d.first_seen >= ?
        """, (since(hours),)).fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        level = ("high" if r["severity"] in _SEVERE else
                 "medium" if r["severity"] == "WARNING" or not r["elsewhere"] else "low")
        out.append({
            "device": r["device"], "vendor": r["vendor"], "process": r["process"],
            "template": render(json.loads(r["tokens"])), "example": r["example"],
            "first_seen": r["first_seen"], "count": r["count"], "severity": r["severity"],
            "elsewhere": r["elsewhere"], "level": level,
        })
    order = {"high": 0, "medium": 1, "low": 2}
    out.sort(key=lambda x: x["first_seen"], reverse=True)
    out.sort(key=lambda x: (order[x["level"]], x["elsewhere"] > 0))
    return out[:limit]


def get_status() -> dict:
    """学習の進み具合。"""
    now = datetime.now().isoformat()
    conn = _connect()
    try:
        devices = [{"device": r["device"], "logs": r["logs"], "first_seen": r["first_seen"],
                    "learned": _learned(r["first_seen"], r["logs"], now)}
                   for r in conn.execute("SELECT * FROM log_template_learning ORDER BY logs DESC")]
        return {"templates": conn.execute("SELECT COUNT(*) AS c FROM log_templates").fetchone()["c"],
                "devices": devices, "skipped": _state(conn, "skipped")}
    finally:
        conn.close()


def get_top_templates(limit: int = 50) -> list[dict]:
    """件数の多い順の型の一覧。"""
    conn = _connect()
    try:
        return [{"count": r["n"], "devices": r["devs"], "vendor": r["vendor"], "process": r["process"],
                 "template": render(json.loads(r["tokens"])), "last_seen": r["last"]}
                for r in conn.execute("""
                    SELECT t.*, SUM(d.count) AS n, COUNT(*) AS devs, MAX(d.last_seen) AS last
                    FROM log_templates t JOIN log_template_devices d ON d.template_id = t.id
                    GROUP BY t.id ORDER BY n DESC LIMIT ?""", (limit,))]
    finally:
        conn.close()


def render(tokens) -> str:
    out = ""
    for tok in tokens:      # 分けておいた key= と値をつなぐ。値が空の key= はつながない
        out += tok if out.endswith("=") and not tok.endswith("=") else " " + tok
    return out.strip()


def reset() -> None:
    """覚えた型をすべて忘れ、今あるログから学習し直す。"""
    conn = _connect()
    try:
        for t in ("log_templates", "log_template_devices", "log_template_learning", "log_template_state"):
            conn.execute(f"DELETE FROM {t}")
    finally:
        conn.close()
