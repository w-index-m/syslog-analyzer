"""
外部IDSエンジン（Suricata / Snort）連携モジュール。

pcap_analyzer.py の組み込みシグネチャ（先頭 2000 バイトの正規表現照合）とは別に、
本物の IDS エンジンに pcap を読ませ、その検知結果を取り込んで表示するためのもの。

2 つの使い方がある:
  1. 取り込み … 自分の環境で Suricata / Snort を動かした結果ファイルを読む
       - Suricata eve.json（event_type="alert" の行だけ使う）
       - Snort 3 alert_json（alert_json.txt）
       - fast 形式（Suricata fast.log / Snort 2・3 の alert_fast）
  2. 実行 … このアプリを動かしているマシンに suricata / snort が入っていれば、
       アップロード済みの pcap をその場で読ませる（suricata -r / snort -r）

どちらも結果を同じ形の辞書（pcap_analyzer の ips_alerts とほぼ同じ列）にそろえる。
エンジンが入っていない環境（Streamlit Cloud など）でも import は失敗しない。

ルールセット（ET Open / Snort Community 等）はリポジトリに含めない。
各自がライセンス条件に従って suricata-update / snort.org から取得すること。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from collections import Counter
from pathlib import Path

# ── 重大度 ──────────────────────────────────────────────
# Suricata / Snort の priority は 1 が最も高い。分類（classtype）が
# 管理者権限奪取・トロイの木馬などのときは critical に引き上げる
# （ips_rule_import.py の classtype → 重大度の考え方に合わせる）。
_PRIORITY_SEV = {1: "high", 2: "medium", 3: "low", 4: "low"}

_CRITICAL_CLASSES = {
    # classtype の短い名前
    "attempted-admin", "successful-admin", "trojan-activity", "shellcode-detect",
    # classification.config の説明文（eve.json / alert_json / fast 形式はこちらが入る）
    "attempted administrator privilege gain",
    "successful administrator privilege gain",
    "a network trojan was detected",
    "executable code was detected",
}

_CVE_RE = re.compile(r"CVE[-_ ](\d{4})[-_ ](\d{4,7})", re.IGNORECASE)

# fast 形式: Suricata fast.log / Snort 2 -A fast / Snort 3 alert_fast で共通
#   12/14/2026-03:30:00.123456  [**] [1:2034647:1] ET ... [**] [Classification: ...] [Priority: 1] {TCP} 1.2.3.4:5555 -> 5.6.7.8:80
_FAST_RE = re.compile(
    r'^(?P<ts>\S+)\s+\[\*\*\]\s+\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+'
    r'(?P<msg>.*?)\s+\[\*\*\]'
    r'(?:\s+\[Classification:\s*(?P<cls>[^\]]*)\])?'
    r'(?:\s+\[Priority:\s*(?P<pri>\d+)\])?'
    r'.*?\{(?P<proto>[^}]+)\}\s+(?P<src>\S+)\s+->\s+(?P<dst>\S+)\s*$'
)

# Snort 3 に alert_json で書かせる列（既定の列には msg が無いので指定する）
SNORT3_JSON_FIELDS = (
    "timestamp pkt_num proto pkt_len dir src_addr src_port dst_addr dst_port "
    "gid sid rev msg class priority action service"
)

MAX_EVENTS = 200_000   # 巨大な eve.json でも画面が固まらないよう上限を設ける
DEFAULT_TIMEOUT = 300  # 秒


# ═══════════════════════════════════════════════════════
#  共通の整形
# ═══════════════════════════════════════════════════════
def severity_from(priority, classification: str = "") -> str:
    cls = (classification or "").strip().lower()
    if cls in _CRITICAL_CLASSES:
        return "critical"
    try:
        p = int(priority)
    except (TypeError, ValueError):
        return "medium"
    return _PRIORITY_SEV.get(p, "low" if p > 4 else "high")


def _extract_cve(*texts) -> str:
    for t in texts:
        if not t:
            continue
        if isinstance(t, (list, dict)):
            t = json.dumps(t, ensure_ascii=False)
        m = _CVE_RE.search(str(t))
        if m:
            return f"CVE-{m.group(1)}-{m.group(2)}"
    return ""


def _to_port(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def split_addr_port(ap: str, proto: str = ""):
    """'1.2.3.4:80' / '[2001:db8::1]:80' / '2001:db8::1' を (addr, port) に分ける。"""
    ap = (ap or "").strip()
    if not ap:
        return "", None
    if ap.startswith("["):
        addr, _, rest = ap[1:].partition("]")
        return addr, _to_port(rest.lstrip(":"))
    n = ap.count(":")
    if n == 0:
        return ap, None
    if n == 1:
        addr, port = ap.split(":")
        return addr, _to_port(port)
    # 括弧なし IPv6。ポートの無いプロトコル（ICMP 等）ならそのまま返す
    if (proto or "").upper().startswith("ICMP") or (proto or "").upper() in ("IPV6-ICMP", "IP"):
        return ap, None
    addr, port = ap.rsplit(":", 1)
    return addr, _to_port(port)


def _alert(engine: str, *, ts="", proto="", src="", sp=None, dst="", dp=None,
           gid=1, sid=0, rev=0, msg="", classification="", priority=None,
           action="", app_proto="", reference="", extra_cve_text=None) -> dict:
    gid = _to_port(gid) or 1
    sid = _to_port(sid) or 0
    rev = _to_port(rev) or 0
    return {
        "engine": engine,
        "timestamp": ts or "",
        "protocol": (proto or "").upper(),
        "app_proto": app_proto or "",
        "src": src or "",
        "src_port": sp,
        "dst": dst or "",
        "dst_port": dp,
        "gid": gid, "sid": sid, "rev": rev,
        "sig_id": f"{gid}:{sid}:{rev}",
        "msg": msg or "",
        "classification": classification or "",
        "priority": _to_port(priority),
        "severity": severity_from(priority, classification),
        "action": action or "",
        "cve": _extract_cve(msg, extra_cve_text),
        "reference": reference or "",
    }


# ═══════════════════════════════════════════════════════
#  形式ごとの読み取り
# ═══════════════════════════════════════════════════════
def _from_suricata_eve(obj: dict) -> dict | None:
    if obj.get("event_type") != "alert":
        return None
    a = obj.get("alert") or {}
    meta = a.get("metadata") or {}
    ref = ""
    refs = meta.get("reference") if isinstance(meta, dict) else None
    if isinstance(refs, list) and refs:
        ref = str(refs[0])
    return _alert(
        "Suricata",
        ts=obj.get("timestamp", ""), proto=obj.get("proto", ""),
        src=obj.get("src_ip", ""), sp=_to_port(obj.get("src_port")),
        dst=obj.get("dest_ip", ""), dp=_to_port(obj.get("dest_port")),
        gid=a.get("gid", 1), sid=a.get("signature_id", 0), rev=a.get("rev", 0),
        msg=a.get("signature", ""), classification=a.get("category", ""),
        priority=a.get("severity"), action=a.get("action", ""),
        app_proto=obj.get("app_proto", ""), reference=ref,
        extra_cve_text=meta,
    )


def _from_snort3_json(obj: dict) -> dict | None:
    # rule は "gid:sid:rev"。個別の gid/sid/rev 列があればそちらを優先
    gid = obj.get("gid")
    sid = obj.get("sid")
    rev = obj.get("rev")
    rule = str(obj.get("rule", ""))
    if rule and (sid is None):
        parts = rule.split(":")
        if len(parts) == 3:
            gid, sid, rev = parts
    if sid is None:
        return None
    proto = obj.get("proto", "")
    src, sp = obj.get("src_addr"), _to_port(obj.get("src_port"))
    dst, dp = obj.get("dst_addr"), _to_port(obj.get("dst_port"))
    if not src and obj.get("src_ap"):
        src, sp = split_addr_port(obj["src_ap"], proto)
    if not dst and obj.get("dst_ap"):
        dst, dp = split_addr_port(obj["dst_ap"], proto)
    return _alert(
        "Snort 3",
        ts=obj.get("timestamp", ""), proto=proto,
        src=src, sp=sp, dst=dst, dp=dp,
        gid=gid, sid=sid, rev=rev,
        msg=obj.get("msg", ""), classification=obj.get("class", ""),
        priority=obj.get("priority"), action=obj.get("action", ""),
        app_proto=obj.get("service", ""),
    )


def parse_fast_line(line: str, engine: str = "Snort") -> dict | None:
    m = _FAST_RE.match(line.strip())
    if not m:
        return None
    proto = m.group("proto").strip()
    src, sp = split_addr_port(m.group("src"), proto)
    dst, dp = split_addr_port(m.group("dst"), proto)
    msg = m.group("msg").strip()
    if len(msg) >= 2 and msg[0] == msg[-1] == '"':
        msg = msg[1:-1]
    return _alert(
        engine, ts=m.group("ts"), proto=proto, src=src, sp=sp, dst=dst, dp=dp,
        gid=m.group("gid"), sid=m.group("sid"), rev=m.group("rev"),
        msg=msg, classification=(m.group("cls") or "").strip(),
        priority=m.group("pri"),
    )


def _guess_fast_engine(line: str, name: str = "") -> str:
    # Suricata の fast.log は日付が mm/dd/yyyy-、Snort は mm/dd-（-y 指定時を除く）
    if "fast.log" in (name or "").lower():
        return "Suricata"
    ts = line.split(" ", 1)[0]
    if re.match(r"^\d{2}/\d{2}/\d{4}-", ts):
        return "Suricata"
    return "Snort"


def parse_ids_output(data, name: str = "", max_events: int = MAX_EVENTS) -> dict:
    """
    Suricata eve.json / Snort 3 alert_json / fast 形式を自動判別して読む。
    1 行ずつ判別するので、別エンジンの出力を結合したファイルでも読める。

    返り値:
      {"alerts": [...], "engines": {"Suricata": n, ...}, "formats": {...},
       "lines": 総行数, "skipped": 読めなかった行数, "truncated": bool}
    """
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode("utf-8", errors="replace")
    alerts: list = []
    formats: Counter = Counter()
    lines = skipped = 0
    truncated = False
    for raw in data.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lines += 1
        if len(alerts) >= max_events:
            truncated = True
            break
        a = None
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except ValueError:
                skipped += 1
                continue
            if not isinstance(obj, dict):
                skipped += 1
                continue
            if "event_type" in obj:
                if obj.get("event_type") != "alert":
                    formats["suricata-eve(他イベント)"] += 1
                    continue
                a = _from_suricata_eve(obj)
                fmt = "suricata-eve"
            else:
                a = _from_snort3_json(obj)
                fmt = "snort3-alert_json"
        else:
            a = parse_fast_line(line, _guess_fast_engine(line, name))
            fmt = "fast"
        if a is None:
            skipped += 1
            continue
        formats[fmt] += 1
        alerts.append(a)
    return {
        "alerts": alerts,
        "engines": dict(Counter(a["engine"] for a in alerts)),
        "formats": dict(formats),
        "lines": lines,
        "skipped": skipped,
        "truncated": truncated,
    }


# ═══════════════════════════════════════════════════════
#  集約・比較
# ═══════════════════════════════════════════════════════
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def aggregate_alerts(alerts: list) -> list:
    """(エンジン, 送信元, 宛先, 宛先ポート, ルール) ごとに回数をまとめ、重大度・回数の順に並べる。"""
    groups: dict = {}
    for a in alerts:
        key = (a["engine"], a["src"], a["dst"], a["dst_port"], a["gid"], a["sid"])
        g = groups.get(key)
        if g is None:
            g = dict(a)
            g["count"] = 1
            g["first_seen"] = a["timestamp"]
            g["last_seen"] = a["timestamp"]
            groups[key] = g
        else:
            g["count"] += 1
            if a["timestamp"] and (not g["first_seen"] or a["timestamp"] < g["first_seen"]):
                g["first_seen"] = a["timestamp"]
            if a["timestamp"] and a["timestamp"] > g["last_seen"]:
                g["last_seen"] = a["timestamp"]
    return sorted(groups.values(),
                  key=lambda g: (_SEV_ORDER.get(g["severity"], 9), -g["count"]))


def top_signatures(alerts: list, n: int = 15) -> list:
    """ルール別の件数（エンジン・ルール・メッセージ・重大度・件数）。"""
    c: Counter = Counter()
    info: dict = {}
    for a in alerts:
        key = (a["engine"], a["gid"], a["sid"])
        c[key] += a.get("count", 1)
        info.setdefault(key, a)
    out = []
    for key, cnt in c.most_common(n):
        a = info[key]
        out.append({"engine": a["engine"], "sig_id": a["sig_id"], "msg": a["msg"],
                    "severity": a["severity"], "classification": a["classification"],
                    "count": cnt})
    return out


def compare_with_builtin(external: list, builtin: list) -> dict:
    """
    外部エンジンと組み込みシグネチャの検知を、(送信元, 宛先, 宛先ポート) の単位で突き合わせる。
    ルールの書き方が違うので「同じ通信を怪しいと見たか」で比べる。
    """
    def _key(a):
        return (a.get("src", ""), a.get("dst", ""), _to_port(a.get("dst_port")))

    ext_by: dict = {}
    for a in external:
        ext_by.setdefault(_key(a), set()).add(a["engine"])
    bi_by: dict = {}
    for a in builtin or []:
        bi_by.setdefault(_key(a), set()).add(a.get("category") or a.get("sig_id", ""))
    keys = sorted(set(ext_by) | set(bi_by), key=lambda k: (k[0], k[1], k[2] or 0))
    rows = []
    for k in keys:
        if k in ext_by and k in bi_by:
            where = "両方"
        elif k in ext_by:
            where = "外部エンジンのみ"
        else:
            where = "組み込みのみ"
        rows.append({"src": k[0], "dst": k[1], "dst_port": k[2], "detected_by": where,
                     "external_engines": ", ".join(sorted(ext_by.get(k, ()))),
                     "builtin_signatures": ", ".join(sorted(bi_by.get(k, ())))})
    counts = Counter(r["detected_by"] for r in rows)
    return {"rows": rows, "both": counts.get("両方", 0),
            "external_only": counts.get("外部エンジンのみ", 0),
            "builtin_only": counts.get("組み込みのみ", 0)}


# ═══════════════════════════════════════════════════════
#  エンジンの実行
# ═══════════════════════════════════════════════════════
def _which(name: str, env_key: str) -> str | None:
    p = os.environ.get(env_key, "").strip()
    if p:
        return p if (Path(p).is_file() and os.access(p, os.X_OK)) else None
    return shutil.which(name)


def _version(cmd: list) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    out = (r.stdout or "") + (r.stderr or "")
    m = re.search(r"[Vv]ersion\s+(\d+(?:\.\d+)+)", out)
    return m.group(1) if m else ""


def engine_status() -> dict:
    """インストール状況: {"suricata": {"path", "version"}, "snort": {"path", "version", "major"}}"""
    st: dict = {}
    sp = _which("suricata", "SURICATA_BIN")
    st["suricata"] = {"path": sp, "version": _version([sp, "-V"]) if sp else ""}
    np = _which("snort", "SNORT_BIN")
    nv = _version([np, "-V"]) if np else ""
    major = int(nv.split(".")[0]) if nv[:1].isdigit() else None
    st["snort"] = {"path": np, "version": nv, "major": major}
    return st


def _abs(p: str | None) -> str | None:
    """実行時は一時フォルダで動かすので、相対パスは呼び出し側の場所で絶対パスにしておく。"""
    return str(Path(p).expanduser().resolve()) if p else None


def _first_existing(*paths) -> str | None:
    for p in paths:
        if p and Path(p).is_file():
            return str(p)
    return None


def _run(cmd: list, timeout: int, cwd: str) -> tuple:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd, check=False)
        return r.returncode, (r.stderr or "") + (r.stdout or "")
    except subprocess.TimeoutExpired:
        return -1, f"{timeout} 秒で打ち切りました（pcap が大きすぎるか、ルールが多すぎる可能性があります）"
    except OSError as e:
        return -1, f"起動できませんでした: {e}"


def _tail(text: str, n: int = 15) -> str:
    return "\n".join((text or "").strip().splitlines()[-n:])


def _result(engine, version, cmd, ok, error="", log="", parsed=None) -> dict:
    parsed = parsed or {"alerts": [], "engines": {}, "formats": {}, "lines": 0, "skipped": 0,
                        "truncated": False}
    return {"engine": engine, "version": version, "ok": ok, "error": error,
            "command": " ".join(cmd), "log_tail": _tail(log), **parsed}


# ═══════════════════════════════════════════════════════
#  無料ルールセットの取得（起動後に必要になった時点でダウンロードする）
#  ルールはリポジトリに含めない。取得したものはキャッシュに置き、24 時間は使い回す。
# ═══════════════════════════════════════════════════════
RULESETS = {
    # ET Open（Proofpoint）。suricata-update の既定と同じ配布元
    "et_open": {
        "label": "ET Open（Suricata 用）",
        "urls": ["https://rules.emergingthreats.net/open/suricata-{ver}/emerging.rules.tar.gz"],
        "file": "et-open.rules",
    },
    # Snort 3 Community Rules（Cisco Talos、GPLv2、登録不要）
    "snort3_community": {
        "label": "Snort 3 Community Rules",
        "urls": ["https://www.snort.org/downloads/community/snort3-community-rules.tar.gz"],
        "file": "snort3-community.rules",
    },
}
RULES_MAX_AGE_HOURS = 24
MAX_RULES_DOWNLOAD = 100 * 1024 * 1024  # 100MB


def rules_dir() -> Path:
    """ルールの置き場所。IDS_RULES_DIR が無ければ ~/.cache、書けなければ一時フォルダ。"""
    d = os.environ.get("IDS_RULES_DIR", "").strip()
    cand = Path(d).expanduser() if d else Path.home() / ".cache" / "syslog-analyzer" / "ids-rules"
    try:
        cand.mkdir(parents=True, exist_ok=True)
        return cand
    except OSError:
        return Path(tempfile.gettempdir()) / "syslog-analyzer-ids-rules"


def cached_rules(kind: str) -> dict | None:
    """取得済みのルールがあれば {"path", "rules", "fetched_at", "source", "age_hours"} を返す。"""
    spec = RULESETS[kind]
    path = rules_dir() / spec["file"]
    meta_path = path.with_suffix(".json")
    if not path.is_file():
        return None
    meta = {}
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    fetched = meta.get("fetched_at") or path.stat().st_mtime
    return {"path": str(path), "rules": meta.get("rules"), "fetched_at": fetched,
            "source": meta.get("source", ""), "age_hours": (time.time() - fetched) / 3600}


def _download(url: str, timeout: int = 60) -> bytes:
    import requests
    with requests.get(url, timeout=timeout, stream=True,
                      headers={"User-Agent": "syslog-analyzer-ids-rules"}) as r:
        r.raise_for_status()
        buf = bytearray()
        for chunk in r.iter_content(1024 * 256):
            buf.extend(chunk)
            if len(buf) > MAX_RULES_DOWNLOAD:
                raise ValueError("ダウンロードが大きすぎます")
        return bytes(buf)


def _combine_rules_from_tar(data: bytes) -> tuple:
    """tar.gz の中の *.rules をつないで 1 本にする。ディスクには展開しない。(本文, 有効なルール数)"""
    import io
    parts = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        for m in sorted(tf.getmembers(), key=lambda m: m.name):
            if not (m.isfile() and m.name.endswith(".rules")):
                continue
            f = tf.extractfile(m)
            if f is None:
                continue
            parts.append(f"# ---- {Path(m.name).name}\n" + f.read().decode("utf-8", errors="replace"))
    text = "\n".join(parts)
    count = sum(1 for ln in text.splitlines()
                if ln.lstrip().startswith(("alert ", "drop ", "reject ", "pass ", "block ")))
    return text, count


def _ruleset_urls(kind: str, engine_version: str = "") -> list:
    urls = []
    for tmpl in RULESETS[kind]["urls"]:
        if "{ver}" not in tmpl:
            urls.append(tmpl)
            continue
        v = engine_version or "7.0.3"
        major = v.split(".")[0]
        for cand in dict.fromkeys([v, f"{major}.0", f"{major}.0.0"]):
            urls.append(tmpl.format(ver=cand))
    return urls


def fetch_rules(kind: str, engine_version: str = "", force: bool = False,
                max_age_hours: float = RULES_MAX_AGE_HOURS) -> dict:
    """
    無料ルールセットを取得してキャッシュに保存する。新しいキャッシュがあればそれを返す。
    返り値: {"ok", "path", "rules", "cached", "source", "error"}
    """
    have = cached_rules(kind)
    if have and not force and have["age_hours"] < max_age_hours:
        return {"ok": True, "cached": True, "error": "", **have}
    errors = []
    for url in _ruleset_urls(kind, engine_version):
        try:
            text, count = _combine_rules_from_tar(_download(url))
        except Exception as e:  # noqa: BLE001  取得元ごとに失敗理由だけ残して次を試す
            errors.append(f"{url}: {type(e).__name__}: {e}")
            continue
        if count == 0:
            errors.append(f"{url}: ルールが入っていませんでした")
            continue
        d = rules_dir()
        d.mkdir(parents=True, exist_ok=True)
        path = d / RULESETS[kind]["file"]
        tmp = path.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(path)
        meta = {"source": url, "rules": count, "fetched_at": time.time()}
        path.with_suffix(".json").write_text(json.dumps(meta), encoding="utf-8")
        return {"ok": True, "cached": False, "error": "", "path": str(path), **meta}
    if have:  # 取得できなくても古いキャッシュがあればそれを使う
        return {"ok": True, "cached": True, "error": "更新に失敗したため前回のルールを使います: "
                + " / ".join(errors), **have}
    return {"ok": False, "cached": False, "path": None, "rules": 0, "source": "",
            "error": " / ".join(errors) or "取得元がありません"}


def run_suricata(pcap_bytes: bytes, rules_path: str | None = None,
                 config_path: str | None = None, timeout: int = DEFAULT_TIMEOUT,
                 low_memory: bool | None = None, use_cached_rules: bool = True) -> dict:
    """
    suricata -r で pcap を読ませ、eve.json（無ければ fast.log）を取り込む。
    rules_path を渡すと -S でそのファイルだけを使う（省略時は suricata.yaml の設定どおり。
    suricata-update を使っていれば /var/lib/suricata/rules/suricata.rules）。
    """
    bin_ = _which("suricata", "SURICATA_BIN")
    if not bin_:
        return _result("Suricata", "", [], False,
                       "suricata が見つかりません。docs/external-ids.ja.md の手順で入れてください。")
    rules_path = rules_path or os.environ.get("SURICATA_RULES") or None
    if not rules_path and use_cached_rules:
        _c = cached_rules("et_open")
        rules_path = _c["path"] if _c else None
    rules_path = _abs(rules_path)
    config_path = _abs(config_path or os.environ.get("SURICATA_CONFIG") or None)
    if low_memory is None:
        low_memory = os.environ.get("SURICATA_LOW_MEMORY", "") == "1"
    for _p in (rules_path, config_path):
        if _p and not Path(_p).is_file():
            return _result("Suricata", "", [], False, f"ファイルが見つかりません: {_p}")
    ver = _version([bin_, "-V"])
    with tempfile.TemporaryDirectory(prefix="ids_suricata_") as tmp:
        pcap = Path(tmp) / "input.pcap"
        pcap.write_bytes(pcap_bytes)
        out = Path(tmp) / "out"
        out.mkdir()
        cmd = [bin_, "-r", str(pcap), "-l", str(out), "-k", "none", "--runmode", "single"]
        if config_path:
            cmd += ["-c", config_path]
        if rules_path:
            cmd += ["-S", rules_path]
        if low_memory:
            # 検知エンジンのメモリを抑える（ET Open 全体を小さなサーバーで読むとき用）
            cmd += ["--set", "detect.profile=low", "--set", "detect.sgh-mpm-context=single"]
        rc, log = _run(cmd, timeout, tmp)
        eve, fast = out / "eve.json", out / "fast.log"
        if eve.is_file() and eve.stat().st_size:
            parsed = parse_ids_output(eve.read_bytes(), "eve.json")
        elif fast.is_file():
            parsed = parse_ids_output(fast.read_bytes(), "fast.log")
        else:
            parsed = None
        if rc != 0 and parsed is None:
            return _result("Suricata", ver, cmd, False, f"suricata が終了コード {rc} で止まりました", log)
        if parsed is None:
            return _result("Suricata", ver, cmd, False,
                           "eve.json も fast.log も出力されませんでした（suricata.yaml の outputs を確認してください）",
                           log)
        return _result("Suricata", ver, cmd, True, log=log, parsed=parsed)


def run_snort(pcap_bytes: bytes, config_path: str | None = None, rules_path: str | None = None,
              timeout: int = DEFAULT_TIMEOUT) -> dict:
    """
    snort -r で pcap を読ませる。
      Snort 3: -A alert_json（ファイル出力・msg 等の列つき）。-c snort.lua は任意、-R でルール指定
      Snort 2: -A fast。-c snort.conf が必須（ルールは snort.conf の include で指定）
    """
    bin_ = _which("snort", "SNORT_BIN")
    if not bin_:
        return _result("Snort", "", [], False,
                       "snort が見つかりません。docs/external-ids.ja.md の手順で入れてください。")
    ver = _version([bin_, "-V"])
    major = int(ver.split(".")[0]) if ver[:1].isdigit() else 3
    config_path = _abs(config_path or os.environ.get("SNORT_CONFIG") or None)
    rules_path = rules_path or os.environ.get("SNORT_RULES") or None
    if not rules_path and major >= 3:
        _c = cached_rules("snort3_community")
        rules_path = _c["path"] if _c else None
    rules_path = _abs(rules_path)
    for _p in (rules_path, config_path):
        if _p and not Path(_p).is_file():
            return _result("Snort", ver, [], False, f"ファイルが見つかりません: {_p}")
    engine = f"Snort {major}"
    with tempfile.TemporaryDirectory(prefix="ids_snort_") as tmp:
        pcap = Path(tmp) / "input.pcap"
        pcap.write_bytes(pcap_bytes)
        out = Path(tmp) / "out"
        out.mkdir()
        if major >= 3:
            cfg = config_path or _first_existing("/usr/local/etc/snort/snort.lua",
                                                 "/etc/snort/snort.lua")
            cmd = [bin_, "-q", "-r", str(pcap), "-l", str(out), "-k", "none",
                   "-A", "alert_json",
                   "--lua", f"alert_json = {{ file = true, fields = '{SNORT3_JSON_FIELDS}' }}"]
            if cfg:
                cmd += ["-c", cfg]
            if rules_path:
                cmd += ["-R", rules_path]
            out_file = out / "alert_json.txt"
        else:
            cfg = config_path or _first_existing("/etc/snort/snort.conf",
                                                 "/usr/local/etc/snort/snort.conf")
            if not cfg:
                return _result(engine, ver, [], False,
                               "Snort 2 は snort.conf が必要です（SNORT_CONFIG で場所を指定できます）")
            cmd = [bin_, "-q", "-r", str(pcap), "-l", str(out), "-k", "none",
                   "-A", "fast", "-K", "none", "-c", cfg]
            out_file = out / "alert"
        rc, log = _run(cmd, timeout, tmp)
        if not out_file.is_file():
            if rc != 0:
                return _result(engine, ver, cmd, False, f"snort が終了コード {rc} で止まりました", log)
            # 検知ゼロのときはファイル自体が作られないことがある
            return _result(engine, ver, cmd, True, log=log)
        parsed = parse_ids_output(out_file.read_bytes(), out_file.name)
        for a in parsed["alerts"]:
            a["engine"] = engine
        parsed["engines"] = {engine: len(parsed["alerts"])} if parsed["alerts"] else {}
        if rc != 0 and not parsed["alerts"]:
            return _result(engine, ver, cmd, False, f"snort が終了コード {rc} で止まりました", log)
        if major < 3 and rules_path:
            log = ("※ Snort 2 は -R でルールを渡せないため、SNORT_RULES は使っていません。"
                   "snort.conf の include で指定してください。\n" + log)
        return _result(engine, ver, cmd, True, log=log, parsed=parsed)
