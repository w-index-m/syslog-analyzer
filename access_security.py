"""
不正アクセス検知（ブルートフォース・分散攻撃・認証突破の疑い）

logsテーブルの「認証失敗」/「認証成功」タグは各ベンダーパーサーがログ1行ごとに
付けている。本モジュールはそれを 3 つの切り口で数える。

  攻撃元 → 機器     同じ攻撃元から同じ機器への大量失敗（ブルートフォース）
  攻撃元 → 複数機器  1 台あたりは少なくても、多くの機器を順に試している（スプレー）
  複数攻撃元 → 機器 / ユーザー  攻撃元を分散させ、1 つずつは目立たないようにしている

さらに、これらの失敗のあとに同じ攻撃元が成功していないか（突破の疑い）を見る。

攻撃元IPは logs.source_ip カラムではなく、各ベンダーのログ本文
（例: "Failed password ... from 203.0.113.1 port 55234 ssh2"、
"[Source: 203.0.113.200]"、"src=1.2.3.4"、"rhost=2001:db8::5"）から抽出する。
source_ipカラムは機器（syslog送信元）自身のIPであり、攻撃元IPとは別物のため。
"""
import ipaddress
import os
import re
import sqlite3
from pathlib import Path

from db import since

DB_PATH = Path(os.environ.get("DB_PATH", str(Path(__file__).parent / "syslog.db")))

SPRAY_MIN_TARGETS = 5        # 1 つの攻撃元が失敗した機器の数
DISTRIBUTED_MIN_IPS = 10     # 1 台の機器で失敗した攻撃元の数
DISTRIBUTED_USER_MIN_IPS = 5  # 1 人のユーザー名で、複数の機器にわたって失敗した攻撃元の数

# ベンダーごとに書式が異なるため、優先順で複数パターンを試す。値が IP アドレスかは
# ipaddress で確かめる（"from ssh(203.0.113.5)" のような形もあるので語ごと取り出す）
_ATTACKER_IP_PATTERNS = [re.compile(p, re.IGNORECASE) for p in (
    r"\bfrom[:\s]\s*(\S+)",                                        # SSH/Linux・SR-S・FortiGate
    r"\brhost\s*=\s*(\S+)",                                   # PAM
    r"\b(?:Source(?:\s+Network\s+Address)?|IpAddress|ソース\s*ネットワーク\s*アドレス)\"?\s*[=:]\s*(\S+)",  # Cisco・Windows
    r"\b(?:src(?:_?ip)?|remip|client(?:_?ip)?)\s*[:=]\s*(\S+)",  # FW/汎用
)]
_USER_PATTERNS = [re.compile(p, re.IGNORECASE) for p in (
    r"\b(?:for\s+)?invalid user (\S+) from",
    r"\bfor user '([^']+)'",
    r"\bfor (?:user )?(\S+) from",
    r"\bUser (\S+) logged in",
    r"\b(?:user|TargetUserName|Account)\"?\s*[=:]\s*\"?([^\s\",;\]]+)",
    r"\bfailed login (\S+) on",
    r"\bAdministrator (\S+) login",
)]


def _to_ip(token: str) -> str:
    """"[2001:db8::5]:22" や "ssh(203.0.113.5)" から IP アドレスだけを取り出す。"""
    token = token.strip("\"'")
    m = re.search(r"\(([^()]+)\)|\[([0-9A-Fa-f:.]+)\]", token)
    cands = [g for g in m.groups() if g] if m else []
    token = token.rstrip("\"'].,;)}")
    cands += [token, re.sub(r":\d+$", "", token)]
    for c in cands:
        try:
            ip = ipaddress.ip_address(c)
        except ValueError:
            continue
        return str(getattr(ip, "ipv4_mapped", None) or ip)
    return ""


def _extract_attacker_ip(message: str, raw: str = "") -> str:
    """ログ本文（なければ生ログ）から攻撃元(接続元)IPを抽出する。見つからなければ空文字。"""
    for text in (message or "", raw or ""):
        for pat in _ATTACKER_IP_PATTERNS:
            for m in pat.finditer(text):
                ip = _to_ip(m.group(1))
                if ip:
                    return ip
    return ""


def _extract_user(message: str, raw: str = "") -> str:
    for text in (message or "", raw or ""):
        for pat in _USER_PATTERNS:
            m = pat.search(text)
            if m:
                return m.group(1).strip("\"'").lower()
    return ""


def _auth_events(hours: float) -> list[dict]:
    """直近hours時間の認証の成否を、古い順に返す。攻撃元IPが分からないものは除く。"""
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT received_at, source_ip, hostname, message, raw, tags
            FROM logs
            WHERE received_at >= ?
              AND (tags LIKE '%"認証失敗"%' OR tags LIKE '%"認証成功"%' OR tags LIKE '%"ログイン成功"%')
            ORDER BY received_at ASC, id ASC
        """, (since(hours),)).fetchall()
    events = []
    for r in rows:
        ip = _extract_attacker_ip(r["message"], r["raw"])
        if ip:
            events.append({
                "ts": r["received_at"], "ip": ip, "ok": '"認証失敗"' not in r["tags"],
                "target": r["hostname"] or r["source_ip"] or "不明",
                "user": _extract_user(r["message"], r["raw"]),
            })
    return events


def _period(events: list[dict]) -> str:
    return f"{events[0]['ts'][:19]} 〜 {events[-1]['ts'][:19]}"


def get_brute_force_alerts(hours: float = 1, threshold: int = 5) -> list[dict]:
    """
    同一の攻撃元IPから同一機器へ、直近hours時間でthreshold回以上の認証失敗が
    発生していないかを検知する（ブルートフォース攻撃の兆候。シグネチャ不要）。
    """
    groups: dict[tuple, list] = {}
    for e in _auth_events(hours):
        if not e["ok"]:
            groups.setdefault((e["ip"], e["target"]), []).append(e)

    alerts = []
    for (atk_ip, target), evs in groups.items():
        if len(evs) >= threshold:
            alerts.append({
                "attacker_ip": atk_ip, "target": target, "count": len(evs),
                "first_seen": evs[0]["ts"], "last_seen": evs[-1]["ts"],
                "severity": "critical" if len(evs) >= threshold * 4 else "high",
                "detail": f"{atk_ip} → {target} への認証失敗が {len(evs)}回"
                          f"（{_period(evs)}） — ブルートフォース攻撃の可能性",
            })
    alerts.sort(key=lambda a: a["count"], reverse=True)
    return alerts


def get_distributed_alerts(hours: float = 1) -> list[dict]:
    """
    1 組ずつ見ると目立たない攻撃を、攻撃元別・機器別・ユーザー別に数えて検知する。

      spray             1 つの攻撃元が、多くの機器で失敗している
      distributed_host  1 台の機器で、多くの攻撃元が失敗している
      distributed_user  1 人のユーザー名で、複数の機器にわたり多くの攻撃元が失敗している

    同じ攻撃元が同じ機器で成功もしている組は、打ち間違えた正規の利用者とみなして数えない
    （成功が攻撃によるものかは get_breach_suspected_alerts() が見る）。
    """
    events = _auth_events(hours)
    succeeded = {(e["ip"], e["target"]) for e in events if e["ok"]}
    fails = [e for e in events if not e["ok"] and (e["ip"], e["target"]) not in succeeded]

    def group(key):
        out: dict[str, list] = {}
        for e in fails:
            if e[key]:
                out.setdefault(e[key], []).append(e)
        return out

    alerts = []

    def add(kind, subject, evs, n, high, text):
        alerts.append({
            "kind": kind, "subject": subject, "count": len(evs), "distinct": n,
            "first_seen": evs[0]["ts"], "last_seen": evs[-1]["ts"],
            "severity": "critical" if n >= high else "high",
            "detail": f"{text}（認証失敗 {len(evs)}回、{_period(evs)}）",
        })

    for ip, evs in group("ip").items():
        n = len({e["target"] for e in evs})
        if n >= SPRAY_MIN_TARGETS:
            add("spray", ip, evs, n, SPRAY_MIN_TARGETS * 4,
                f"{ip} が {n}台の機器でログインに失敗 — 多くの機器を順に試す攻撃の可能性")
    flagged = set()
    for target, evs in group("target").items():
        n = len({e["ip"] for e in evs})
        if n >= DISTRIBUTED_MIN_IPS:
            flagged.add(target)
            add("distributed_host", target, evs, n, DISTRIBUTED_MIN_IPS * 3,
                f"{target} に対し {n}個の攻撃元からログイン失敗 — 攻撃元を分散させた攻撃の可能性")
    for user, evs in group("user").items():
        targets = {e["target"] for e in evs}
        n = len({e["ip"] for e in evs})
        # 1 台だけ、または機器別の警告で全部出ているものは重ねて出さない
        if n >= DISTRIBUTED_USER_MIN_IPS and len(targets) >= 2 and not targets <= flagged:
            add("distributed_user", user, evs, n, DISTRIBUTED_USER_MIN_IPS * 4,
                f"ユーザー「{user}」が {n}個の攻撃元から {len(targets)}台の機器で狙われています"
                " — アカウントを絞った分散攻撃の可能性")
    alerts.sort(key=lambda a: (a["severity"] != "critical", -a["distinct"]))
    return alerts


def get_breach_suspected_alerts(hours: float = 1, fail_threshold: int = 3) -> list[dict]:
    """
    認証失敗のあとに同じ攻撃元が成功していないかを検知する（不正アクセス成功の疑い。
    最重要アラート）。次のどれかに当てはまる成功を拾う。

      - 同じ機器で fail_threshold 回以上失敗したあと
      - SPRAY_MIN_TARGETS 台以上の機器で失敗したあと（どの機器での成功でも）
      - 多くの攻撃元に狙われている機器で、自分も失敗したあと。本人の打ち間違いとの
        区別がつかないので、重大度は high にとどめる
    """
    pair_fails: dict[tuple, int] = {}
    ip_targets: dict[str, set] = {}
    target_ips: dict[str, set] = {}
    alerts, alerted = [], set()
    for e in _auth_events(hours):
        ip, target = e["ip"], e["target"]
        key = (ip, target)
        if not e["ok"]:
            pair_fails[key] = pair_fails.get(key, 0) + 1
            ip_targets.setdefault(ip, set()).add(target)
            target_ips.setdefault(target, set()).add(ip)
            continue
        own, spread = pair_fails.get(key, 0), len(ip_targets.get(ip, ()))
        rivals = len(target_ips.get(target, set()) - {ip})
        severity = "critical"
        if own >= fail_threshold:
            how = f"{target} へ {own}回の認証失敗後"
            why = "ブルートフォース突破"
        elif spread >= SPRAY_MIN_TARGETS:
            how = f"{spread}台の機器で認証に失敗した後"
            why = "多くの機器を試した末の突破"
        elif own and rivals >= DISTRIBUTED_MIN_IPS:
            how = f"{rivals}個の攻撃元に狙われている {target} で、{own}回の認証失敗後"
            why, severity = "分散攻撃による突破、または本人の打ち間違い", "high"
        else:
            how = ""
        if how and key not in alerted:
            alerted.add(key)
            alerts.append({
                "attacker_ip": ip, "target": target, "fail_count": own,
                "success_at": e["ts"], "severity": severity,
                "detail": f"{ip} が {how}、{e['ts'][:19]} に {target} で認証成功 — "
                          f"{why}（不正アクセス成功）の疑い。至急確認してください",
            })
        pair_fails[key] = 0     # 成功したのでリセット
    return alerts
