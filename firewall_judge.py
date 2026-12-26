"""
ファイアウォール（FortiGate / Palo Alto）の通信・脅威ログから、対応が要るものを判定する。

1 行ずつではなく、同じ送信元・宛先の動きを並べて判断する。通信ログの拒否は 1 件だけなら
「正しく守れた」記録にすぎず、続けて見て初めて意味が出るため。AI は使わない。

  critical  検知後に内部から攻撃元へ接続 / 内部の端末が多数の相手を探索
  high      遮断できていない攻撃 / 拒否が続いたあとに許可 / 管理用ポートが外から通っている
  medium    外部からのスキャン（拒否済み） / 内部から外への拒否が多い / 外への大量送信

IP が内部か外部かは、プライベートアドレスかどうかで決める（社内でグローバル IP を
使っている場合、その端末は外部として扱われる）。
"""
import ipaddress
import os
import sqlite3
from pathlib import Path

from db import since
from parsers import fortigate, paloalto

DB_PATH = Path(os.environ.get("DB_PATH", str(Path(__file__).parent / "syslog.db")))

MAX_ROWS = 50000
SCAN_PORTS = 15             # 1 台に対して拒否されたポートの種類
SCAN_HOSTS = 15             # 同じポートで拒否された宛先の数
DENY_BEFORE_ALLOW = 5       # 許可の前に拒否された（宛先, ポート）の組の数
OUTBOUND_DENY_HOSTS = 20    # 内部の 1 台が拒否された外部の宛先の数
OUTBOUND_BYTES = 1024 ** 3  # 内部の 1 台から外部の 1 宛先へ送った量

ADMIN_PORTS = {22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "ファイル共有(SMB)",
               1433: "SQL Server", 1521: "Oracle", 3306: "MySQL", 3389: "リモートデスクトップ",
               5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 6379: "Redis", 27017: "MongoDB"}
_SEVERE = ("EMERGENCY", "ALERT", "CRITICAL", "ERROR")
_INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
_LOCAL = [ipaddress.ip_network(n) for n in ("169.254.0.0/16", "127.0.0.0/8", "fe80::/10", "::1/128")]


class _Zones:
    """IP が内部か外部かを答える（同じ IP を何度も調べないよう覚えておく）。"""

    def __init__(self):
        self.memo: dict[str, str] = {}

    def __call__(self, ip: str) -> str:
        z = self.memo.get(ip)
        if z is None:
            try:
                a = ipaddress.ip_address(ip)
                if a.is_multicast or a.is_unspecified or ip == "255.255.255.255" \
                        or any(a in n for n in _LOCAL if n.version == a.version):
                    z = "other"
                else:
                    z = "in" if any(a in n for n in _INTERNAL if n.version == a.version) else "out"
            except ValueError:
                z = "other"
            self.memo[ip] = z
        return z


def load_events(hours: float) -> tuple[list[dict], bool]:
    """直近hours時間の通信・脅威ログを古い順に返す。戻り値: (一覧, 上限で打ち切ったか)"""
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute("""
            SELECT received_at, source_ip, hostname, vendor, raw FROM logs
            WHERE received_at >= ? AND vendor IN ('FortiGate', 'Palo Alto')
            ORDER BY id DESC LIMIT ?""", (since(hours), MAX_ROWS + 1)).fetchall()
    events = []
    for ts, source_ip, hostname, vendor, raw in reversed(rows[:MAX_ROWS]):
        ev = (fortigate if vendor == "FortiGate" else paloalto).firewall_event(raw)
        if ev:
            ev.update(ts=ts, device=hostname or source_ip or "不明")
            events.append(ev)
    return events, len(rows) > MAX_ROWS


def judge(events: list[dict]) -> list[dict]:
    """古い順の通信・脅威ログから判定を作る。重要な順に返す。"""
    zone = _Zones()
    found: list[dict] = []

    def add(level, title, subject, evs, detail, action):
        found.append({
            "level": level, "title": title, "subject": subject, "detail": detail, "action": action,
            "count": len(evs), "first_seen": evs[0]["ts"], "last_seen": evs[-1]["ts"],
            "devices": sorted({e["device"] for e in evs}),
        })

    threats: dict[tuple, list] = {}         # (攻撃元, 宛先, 脅威名) -> 遮断できていないもの
    attacked: dict[tuple, dict] = {}        # (内部の宛先, 外部の攻撃元) -> 最初の未遮断の検知
    callbacks: dict[tuple, list] = {}
    ports: dict[tuple, list] = {}           # (送信元, 宛先) -> 拒否
    hosts: dict[tuple, list] = {}           # (送信元, ポート) -> 拒否
    denied_by: dict[str, set] = {}          # 外部の送信元 -> 拒否された (宛先, ポート)
    after_deny: dict[str, list] = {}
    admin_open: dict[tuple, list] = {}
    out_denied: dict[str, list] = {}
    sent: dict[tuple, dict] = {}            # (内部, 外部) -> {セッション: イベント}

    for n, e in enumerate(events):
        src, dst, port = e["src"], e["dst"], e["dport"]
        # 公開サーバーは外から見た IP で記録されるので、変換後の宛先が内部なら内部とみなす
        inside = dst if zone(dst) == "in" else (
            e["nat_dst"] if e["nat_dst"] and zone(e["nat_dst"]) == "in" else "")
        inbound = zone(src) == "out" and bool(inside)
        outbound = zone(src) == "in" and zone(dst) == "out" and not inside

        if e["kind"] == "threat":
            if e["allowed"] and e["severity"] in _SEVERE + ("WARNING",):
                threats.setdefault((src, dst, e["threat"]), []).append(e)
                if inbound and e["severity"] in _SEVERE:
                    attacked.setdefault((inside, src), e)
            continue

        if not e["allowed"]:
            if port and e["proto"] in ("tcp", "udp", ""):
                ports.setdefault((src, dst), []).append(e)
                hosts.setdefault((src, port), []).append(e)
                if zone(src) == "out":
                    denied_by.setdefault(src, set()).add((dst, port))
            if outbound:
                out_denied.setdefault(src, []).append(e)
            continue

        # 応答が無いまま終わった通信は「通った」とは数えない
        answered = e["action"] != "ip-conn" and (e["received"] > 0 or not e["sent"])
        if inbound and answered:
            if len(denied_by.get(src, ())) >= DENY_BEFORE_ALLOW:
                after_deny.setdefault(src, []).append(e)
            if port in ADMIN_PORTS and e["proto"] in ("tcp", ""):
                admin_open.setdefault((inside, port), []).append(e)
        if outbound:
            if (src, dst) in attacked:
                callbacks.setdefault((src, dst), []).append(e)
            # 長いセッションは途中経過も記録されるので、セッションごとに最大の値だけを使う
            s = sent.setdefault((src, dst), {})
            key = (e["device"], e["session"]) if e["session"] not in ("", "0") else n
            if key not in s or e["sent"] >= s[key]["sent"]:
                s[key] = e

    for (inside, attacker), evs in callbacks.items():
        t = attacked[(inside, attacker)]
        add("critical", "攻撃の検知後に、内部から攻撃元へ接続", f"{inside} → {attacker}", evs,
            f"{attacker} から「{t['threat']}」を検知（遮断なし）したあと、狙われた {inside} が "
            f"{attacker}:{evs[0]['dport']} へ接続しました。侵入された可能性があります。",
            f"{inside} をネットワークから切り離し、動いているプログラムと直近のログインを確認する")

    for (src, dst, name), evs in threats.items():
        severe = any(e["severity"] in _SEVERE for e in evs)
        add("high" if severe else "medium", "攻撃を検知したが、遮断していない", f"{src} → {dst}", evs,
            f"「{name}」を {len(evs)}回検知しました（動作: {evs[-1]['action']}）。通信は通っています。",
            "宛先の機器が影響を受ける版かを確認し、問題なければ動作を遮断に変える")

    scanned = set()
    for (src, port), evs in hosts.items():
        n = len({e["dst"] for e in evs})
        if n >= SCAN_HOSTS:
            scanned.add(src)
            internal = zone(src) == "in"
            add("critical" if internal and port in ADMIN_PORTS else "high" if internal else "medium",
                "内部の端末が多数の相手を探索" if internal else "外部からの横断スキャン（拒否済み）",
                f"{src} → ポート {port}", evs,
                f"{src} が {n}個の宛先のポート {port} へ接続を試み、拒否されました。"
                + ("マルウェアが感染先を探している可能性があります。" if internal else ""),
                f"{src} を調べ、心当たりがなければ切り離す（監視・資産管理ツールなら除外する）" if internal
                else "拒否できているので急ぎではない。続くなら送信元を遮断リストに入れる")
    for (src, dst), evs in ports.items():
        n = len({e["dport"] for e in evs})
        if n >= SCAN_PORTS:
            scanned.add(src)
            internal = zone(src) == "in"
            add("high" if internal else "medium",
                "内部の端末からのポートスキャン" if internal else "外部からのポートスキャン（拒否済み）",
                f"{src} → {dst}", evs, f"{src} が {dst} の {n}種類のポートを試し、拒否されました。",
                f"{src} の利用者と動いているプログラムを確認する" if internal
                else "拒否できているので急ぎではない。続くなら送信元を遮断リストに入れる")

    for src, evs in after_deny.items():
        targets = sorted({f"{e['nat_dst'] or e['dst']}:{e['dport']}" for e in evs})
        # 公開 Web サーバーには、ポートを一通り試すだけのスキャナーが常に来る
        web_only = all(e["dport"] in (80, 443) for e in evs)
        add("medium" if web_only else "high", "拒否が続いたあとに、通信が通った", src, evs,
            f"{src} は {len(denied_by[src])}か所で拒否されたあと、{'、'.join(targets[:5])}"
            f"{' ほか' if len(targets) > 5 else ''} への通信が許可されました。",
            "通った先のサーバーのログで、不審な操作やログインがないかを確認する")

    for (inside, port), evs in admin_open.items():
        srcs = {e["src"] for e in evs}
        add("high", "管理用のポートに外部から接続できている", f"{inside}:{port}（{ADMIN_PORTS[port]}）", evs,
            f"外部の {len(srcs)}個の送信元（{'、'.join(sorted(srcs)[:3])}{' ほか' if len(srcs) > 3 else ''}）"
            f"から許可されています（ルール: {evs[-1]['rule'] or '不明'}）。",
            "意図した公開かを確認し、不要なら閉じる。必要なら接続元を絞るか VPN 経由にする")

    for src, evs in out_denied.items():
        n = len({e["dst"] for e in evs})
        if n >= OUTBOUND_DENY_HOSTS and src not in scanned:
            add("medium", "内部から外への拒否が多い", src, evs,
                f"{src} が {n}個の外部の宛先へ接続しようとして、拒否されました。",
                "その端末のソフトを確認する（設定の誤りか、マルウェアの通信の可能性）")

    for (src, dst), sessions in sent.items():
        total = sum(e["sent"] for e in sessions.values())
        if total >= OUTBOUND_BYTES:
            add("medium", "外部への大量の送信", f"{src} → {dst}",
                sorted(sessions.values(), key=lambda e: e["ts"]),
                f"{src} から {dst} へ、合計 {total / 1024 ** 3:.1f} GB を送信しました。",
                "バックアップやクラウド同期など、予定された転送かを確認する")

    order = {"critical": 0, "high": 1, "medium": 2}
    found.sort(key=lambda f: (order[f["level"]], -f["count"]))
    return found


def analyze(hours: float = 1) -> dict:
    """直近hours時間の判定。戻り値: {"findings", "traffic", "denied", "threats", "truncated"}"""
    events, truncated = load_events(hours)
    traffic = [e for e in events if e["kind"] == "traffic"]
    return {"findings": judge(events), "traffic": len(traffic),
            "denied": sum(not e["allowed"] for e in traffic),
            "threats": len(events) - len(traffic), "truncated": truncated}
