#!/usr/bin/env python3
"""
syslog の判定のテスト（一時 DB を使い、手元の syslog.db には触れない）。

  1. Palo Alto / FortiGate などのログが正しく読めるか
  2. 不正ログイン（access_security.py）と期間の絞り込み
  3. ファイアウォールの判定（firewall_judge.py）
  4. ログの型と「初めて出た型」（log_templates.py）
  5. 受信サービスが、止めた直前のログまで保存するか
どれも、当たるべきものに当たり、普段の動きに当たらないことを確かめる。

実行:  python3 test_syslog_detection.py
"""
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path

_TMP = tempfile.TemporaryDirectory()
os.environ["DB_PATH"] = str(Path(_TMP.name) / "t.db")
os.environ["TZ"] = "Asia/Tokyo"         # UTC と 9 時間ずれた環境で、期間の計算を確かめる
if hasattr(time, "tzset"):
    time.tzset()

import access_security as acs  # noqa: E402
import db  # noqa: E402
import firewall_judge as fj  # noqa: E402
import log_templates as lt  # noqa: E402
import threat_log_summary as tls  # noqa: E402
from parsers import parse_syslog  # noqa: E402

FAILS, OK = [], 0
db.init_db()


def check(name, cond, got=""):
    global OK
    if cond:
        OK += 1
    else:
        FAILS.append(f"{name}  {got}")


def clear():
    db.clear_logs()
    lt.reset()


def put(logs, device="192.0.2.1"):
    """logs: (何分前か, 生ログ[, 送信元の機器]) を古い順に入れる。"""
    now = datetime.now()
    rows = []
    for item in sorted(logs, key=lambda x: -x[0]):
        ago, raw, dev = (*item, device)[:3]
        p = parse_syslog(raw, dev)
        rows.append(((now - timedelta(minutes=ago)).isoformat(), dev, raw, p["vendor"], p["severity"],
                     p["hostname"], p["process"], p["message"], db.json.dumps(p["tags"], ensure_ascii=False)))
    with sqlite3.connect(db.DB_PATH) as c:
        c.executemany("INSERT INTO logs (received_at,source_ip,raw,vendor,severity,hostname,process,message,tags)"
                      " VALUES (?,?,?,?,?,?,?,?,?)", rows)


def ssh(host, ip, ok=False, user="root"):
    return (f"<86>Dec 26 10:00:01 {host} sshd[12]: "
            f"{'Accepted' if ok else 'Failed'} password for {user} from {ip} port 5522 ssh2")


# ── Palo Alto / FortiGate のログ ─────────────────────────
def pa(body, host="PA-01"):
    return f"<14>Dec 26 10:00:01 {host} 1,2026/12/26 10:00:01,0011C1,{body}"


def pa_traffic(src, dst, port, action="allow", sent=500, rcvd=700, nat="0.0.0.0", rule="web, public", sid=1):
    return pa(f'TRAFFIC,{"end" if action == "allow" else "drop"},2561,2026/12/26 10:00:01,{src},{dst},0.0.0.0,{nat},'
              f'"{rule}",,,ssl,vsys1,untrust,dmz,ethernet1/1,ethernet1/2,fwd,2026/12/26 10:00:01,{sid},1,51000,{port},'
              f'0,0,0x19,tcp,{action},{sent + rcvd},{sent},{rcvd},10,2026/12/26 09:59:30,30,any,,701,0x0,JP,JP')


def pa_threat(src, dst, action="alert", name="HTTP SQL Injection Attempt(35823)", sub="vulnerability", sev="high"):
    return pa(f'THREAT,{sub},2561,2026/12/26 10:00:01,{src},{dst},0.0.0.0,0.0.0.0,web,,,web-browsing,vsys1,'
              f'untrust,dmz,ethernet1/1,ethernet1/2,fwd,2026/12/26 10:00:01,9,1,51000,80,0,0,0x2000,tcp,{action},'
              f'"index.php?q=virus,drop",{name},any,{sev},client-to-server,701,0x0,JP,JP')


def pa_system(event, text, sev="medium"):
    return pa(f'SYSTEM,auth,0,2026/12/26 10:00:01,,{event},,0,0,general,{sev},"{text}",701,0x0,0,0,0,0,,PA-01')


def pa_gp(ip, status, user="taro", event="gateway-auth"):
    return pa(f"GLOBALPROTECT,0,2561,2026/12/26 10:00:01,vsys1,{event},login,LDAP,,{user},JP,PC01,{ip},0.0.0.0,"
              f"10.9.9.9,0.0.0.0,id,sn,Windows,Win11,1,,,Invalid password,{status},,0,,0,GP-GW,701,0x0")


def fgt(kv, host="FGT1"):
    return f'<189>date=2026-12-26 time=10:00:01 devname="{host}" devid="FG1" logid="0000000013" vd="root" {kv}'


def fgt_traffic(src, dst, port, action="close", sent=500, rcvd=700, extra="", sid=1):
    return fgt(f'type="traffic" subtype="forward" level="notice" srcip={src} srcport=5000 dstip={dst} dstport={port} '
               f'proto=6 action="{action}" policyid=3 sessionid={sid} sentbyte={sent} rcvdbyte={rcvd} {extra}')


def fgt_ips(src, dst, action="detected"):
    return fgt(f'type="utm" subtype="ips" level="alert" severity="high" srcip={src} dstip={dst} dstport=443 proto=6 '
               f'action="{action}" attack="Apache.Log4j.Error.Log.Remote.Code.Execution" msg="applications3: Log4j"')


def fgt_admin(ip, ok=False):
    return fgt(f'type="event" subtype="system" level="alert" logdesc="Admin login {"successful" if ok else "failed"}" '
               f'user="admin" ui="https({ip})" action="login" status="{"success" if ok else "failed"}" '
               f'msg="Administrator admin {"logged in successfully" if ok else "login failed"} from https({ip})"')


def fgt_vpn(ip, ok=False, user="taro"):
    a, m = ("tunnel-up", "SSL tunnel established") if ok else ("ssl-login-fail", "SSL user failed to logged in")
    return fgt(f'type="event" subtype="vpn" level="alert" action="{a}" remip={ip} user="{user}" msg="{m}"')


FWS = {"PA": (pa_traffic, pa_threat, "drop", "alert"), "FGT": (fgt_traffic, fgt_ips, "deny", "detected")}


def test_parsers():
    A = "203.0.113.5"
    for name, raw, want, user in (
        ("sshd 失敗", ssh("s", A), "認証失敗", "root"), ("sshd 成功", ssh("s", A, True), "認証成功", "root"),
        ("PAM", f"<86>Dec 26 10:00:01 s sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 "
                f"ruser= rhost={A}  user=root", "認証失敗", "root"),
        ("Cisco 失敗", f"<188>Dec 26 10:00:01 sw %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: {A}] "
                     "[localport: 22] at 10:00:01 JST", "認証失敗", "admin"),
        ("Cisco 成功", f"<189>Dec 26 10:00:01 sw %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] "
                     f"[Source: {A}] [localport: 22]", "認証成功", "admin"),
        ("Windows", f"<14>Jun 30 10:00:00 W MSWinEventLog[Security]: EventID=4625 User=Taro Source={A}", "認証失敗", "taro"),
        ("Winlogbeat", '<14>Jun 30 10:00:00 W winlogbeat: {"event":{"code":"4625"},"winlog":{"event_data":'
                       '{"TargetUserName":"taro","IpAddress":"%s"}}}' % A, "認証失敗", "taro"),
        ("PA 管理者 失敗", pa_system("auth-fail", f"failed authentication for user 'admin'. Reason: Invalid "
                                              f"username/password. From: {A}."), "認証失敗", "admin"),
        ("PA 管理者 成功", pa_system("general", f"User admin logged in via Web from {A} using https"), "認証成功", "admin"),
        ("PA GP 失敗", pa_gp(A, "failure"), "認証失敗", "taro"), ("PA GP 成功", pa_gp(A, "success"), "認証成功", "taro"),
        ("FGT 管理者 失敗", fgt_admin(A), "認証失敗", "admin"), ("FGT 管理者 成功", fgt_admin(A, True), "認証成功", "admin"),
        ("FGT VPN 失敗", fgt_vpn(A), "認証失敗", "taro"), ("FGT VPN 成功", fgt_vpn(A, True), "認証成功", "taro"),
    ):
        p = parse_syslog(raw, "192.0.2.1")
        got = (acs._extract_attacker_ip(p["message"], raw), acs._extract_user(p["message"], raw))
        check(f"{name}: 成否・攻撃元・ユーザーを読める", want in p["tags"] and got == (A, user), (p["tags"], got))
        check(f"{name}: 成功と失敗の両方が付かない", ("認証失敗" in p["tags"]) + ("認証成功" in p["tags"]) == 1, p["tags"])

    ipsec = parse_syslog(fgt('type="event" subtype="vpn" action="tunnel-up" remip=198.51.100.1 user="N/A" '
                             'msg="IPsec connection status change"'), "x")["tags"]
    check("FGT: IPsec の接続をログイン成功と数えない", "認証成功" not in ipsec, ipsec)
    for act, want in (("deny", "通信拒否"), ("accept", "通信許可"), ("close", "通信許可"), ("timeout", "通信許可"),
                      ("client-rst", "通信許可"), ("server-rst", "通信許可")):
        t = parse_syslog(fgt_traffic("10.0.0.1", "8.8.8.8", 443, act), "x")["tags"]
        check(f"FGT: action={act} は{want}", want in t and ("通信拒否" in t) != ("通信許可" in t), t)
    for act, want in (("allow", "通信許可"), ("deny", "通信拒否"), ("reset client", "通信拒否")):
        p = parse_syslog(pa_traffic("10.0.0.1", "8.8.8.8", 443, act, rule="deny, drop"), "x")
        check(f"PA: action={act} は{want}（規則の名前に左右されない）", want in p["tags"], p["tags"])
        check("PA: 通信ログの本文に送信元と宛先が出る", "10.0.0.1 -> 8.8.8.8:443" in p["message"], p["message"])
    t = parse_syslog(pa_threat(A, "10.0.0.80"), "x")
    check("PA: URL の中の語で、マルウェアや遮断と誤らない",
          "脆弱性攻撃" in t["tags"] and not {"マルウェア", "遮断"} & set(t["tags"]), t["tags"])
    check("PA: 脅威の重大度", t["severity"] == "ERROR", t["severity"])
    t = parse_syslog(pa_threat("10.0.0.1", "8.8.8.8", "alert", "(9999)", "url", "informational"), "x")["tags"]
    check("PA: URL の閲覧記録は要確認にしない", "要確認" not in t, t)
    old = parse_syslog("<14>Jul 4 10:00:00 PA 1,2026/07/04 10:00:00,1,TRAFFIC,deny,2049,,,10.0.0.9,8.8.8.8,,,r,,,dns,"
                       "vsys1,trust,untrust,,,,deny", "x")
    check("PA: 欄を省いた形式も今までどおり読める", "通信拒否" in old["tags"], old["tags"])


def test_login():
    B = [f"203.0.113.{i}" for i in range(1, 61)]
    kinds = lambda: {a["kind"] for a in acs.get_distributed_alerts()}

    clear(); put([(9, ssh("sv1", B[0]))] * 10)
    check("1 つの攻撃元から 10 回: 検知", len(acs.get_brute_force_alerts()) == 1)
    check("1 つの攻撃元から 10 回: 分散とは言わない", not kinds(), kinds())
    clear(); put([(9, ssh("sv1", ip)) for ip in B])
    a = acs.get_distributed_alerts()
    check("60 個の攻撃元 → 1 台", [x["kind"] for x in a] == ["distributed_host"] and a[0]["severity"] == "critical", a)
    clear(); put([(9, ssh(f"sv{i}", B[0])) for i in range(60)])
    a = acs.get_distributed_alerts()
    check("1 つの攻撃元 → 60 台", [x["kind"] for x in a] == ["spray"] and a[0]["severity"] == "critical", a)
    clear(); put([(9, ssh(f"sv{i}", B[i], user="yamada")) for i in range(8)])
    check("1 人を 8 個の攻撃元が 8 台で狙う", kinds() == {"distributed_user"}, kinds())
    clear(); put([(9, ssh("sv1", "2001:db8::5"))] * 10)
    check("IPv6 の攻撃元", [x["attacker_ip"] for x in acs.get_brute_force_alerts()] == ["2001:db8::5"])
    for ago, want in ((50, 1), (70, 0), (150, 0), (60 * 8, 0), (60 * 20, 0)):
        clear(); put([(ago, ssh("sv1", B[0]))] * 10)
        got = len(acs.get_brute_force_alerts(hours=1))
        check(f"{ago} 分前の失敗は、直近 1 時間に{'入る' if want else '入らない'}", got == want, got)
    clear(); put([(26 * 60, pa_threat(B[0], "10.0.0.80")), (23 * 60, pa_threat(B[0], "10.0.0.80"))])
    check("攻撃サマリーの期間", tls.get_attack_summary(24)["total"] == 1, tls.get_attack_summary(24)["total"])

    clear(); put([(20, ssh("sv1", B[0]))] * 3 + [(5, ssh("sv1", B[0], True))])
    check("失敗 3 回のあと成功: 突破の疑い", [x["severity"] for x in acs.get_breach_suspected_alerts()] == ["critical"])
    clear(); put([(20, ssh(f"sv{i}", B[0])) for i in range(6)] + [(5, ssh("db1", B[0], True))])
    check("6 台で失敗したあと別の 1 台で成功: 突破の疑い", len(acs.get_breach_suspected_alerts()) == 1)
    clear(); put([(20, ssh("sv1", ip)) for ip in B[:12]] + [(5, ssh("sv1", B[3], True))])
    check("分散攻撃の中の 1 つが成功: 突破の疑い（high）",
          [x["severity"] for x in acs.get_breach_suspected_alerts()] == ["high"])
    clear(); put([(20, fgt_vpn(B[0]))] * 5 + [(5, fgt_vpn(B[0], True))])
    check("FGT SSL-VPN の突破", len(acs.get_breach_suspected_alerts()) == 1)
    clear(); put([(20, pa_gp(B[0], "failure"))] * 5 + [(5, pa_gp(B[0], "success"))])
    check("PA GlobalProtect の突破", len(acs.get_breach_suspected_alerts()) == 1)

    # 普段の動き: 30 人が 1 回ずつ打ち間違えてから、VPN とサーバーに入る
    clear()
    put([(30, pa_gp(ip, "failure", f"u{i}")) for i, ip in enumerate(B[:30])]
        + [(29, pa_gp(ip, "success", f"u{i}")) for i, ip in enumerate(B[:30])]
        + [(20, ssh(f"sv{i % 4}", f"10.0.0.{i}", user=f"u{i}")) for i in range(6)]
        + [(9, ssh(f"sv{i}", "10.0.0.250", True, "ansible")) for i in range(40)])
    got = [acs.get_brute_force_alerts(), acs.get_distributed_alerts(), acs.get_breach_suspected_alerts()]
    check("打ち間違いと運用ツールでは何も出ない", not any(x for x in got[:2]), got)
    check("朝の一斉ログインを、突破と言い切らない",
          all(x["severity"] == "high" for x in got[2]), [x["severity"] for x in got[2]])


def test_firewall():
    A, S, SP = "203.0.113.5", "10.0.0.80", "198.51.100.80"

    def titles(logs, hours=1):
        clear(); put(logs)
        return {(f["level"], f["title"]) for f in fj.analyze(hours)["findings"]}

    for v, (tr, th, deny, det) in FWS.items():
        dnat = {"nat": S} if v == "PA" else {"extra": f'trandisp="dnat" tranip={S}'}
        scan = [(9, tr(A, S, p, deny, 60, 0)) for p in range(1, 21)]
        check(f"{v}: 外部からのポートスキャン", titles(scan) == {("medium", "外部からのポートスキャン（拒否済み）")}, titles(scan))
        sweep = [(9, tr("10.0.1.9", f"10.0.2.{i}", 445, deny, 60, 0)) for i in range(20)]
        check(f"{v}: 内部の端末が 445 番を探索", titles(sweep) == {("critical", "内部の端末が多数の相手を探索")}, titles(sweep))
        got = titles([(9, th(A, S, det))])
        check(f"{v}: 遮断していない攻撃", got == {("high", "攻撃を検知したが、遮断していない")}, got)
        check(f"{v}: 遮断した攻撃では何も出ない", not titles([(9, th(A, S, "drop" if v == "PA" else "dropped"))] * 5))
        got = titles([(9, th(A, S, det)), (5, tr(S, A, 4444))])
        check(f"{v}: 攻撃のあと内部から攻撃元へ接続",
              ("critical", "攻撃の検知後に、内部から攻撃元へ接続") in got, got)
        got = titles([(9, tr(S, A, 443)), (5, th(A, S, det))])
        check(f"{v}: 攻撃より前の接続は、侵入と結び付けない", not any(x[0] == "critical" for x in got), got)
        got = titles([(9, tr(A, SP, 3389, "allow" if v == "PA" else "close", **dnat))])
        check(f"{v}: 変換後のアドレスで、外からの RDP に気づく",
              got == {("high", "管理用のポートに外部から接続できている")}, got)
        got = titles([(9, tr(A, S, 3389, "allow" if v == "PA" else "timeout", 60, 0))])
        check(f"{v}: 応答の無い RDP は、通ったと言わない", not got, got)
        got = titles([(9, tr(A, S, p, deny, 60, 0)) for p in range(8000, 8006)] + [(5, tr(A, S, 8443))])
        check(f"{v}: 拒否が続いたあとに許可", got == {("high", "拒否が続いたあとに、通信が通った")}, got)
        got = titles([(9, tr("10.0.1.9", f"203.0.113.{i}", 6667, deny, 60, 0)) for i in range(20)])
        check(f"{v}: 内部から外への拒否が多い", len(got) >= 1, got)
        g = 1024 ** 3
        big = [(9, tr("10.0.1.9", A, 443, sent=g * 2, sid=7))]
        check(f"{v}: 大量送信", titles(big) == {("medium", "外部への大量の送信")}, titles(big))
        cum = [(9 - i, tr("10.0.1.9", A, 443, sent=g * i // 10, sid=7)) for i in range(1, 9)]
        check(f"{v}: 同じセッションの途中経過を足し合わせない", not titles(cum), titles(cum))
        # 普段の動き
        normal = ([(30, tr(f"10.0.1.{i}", f"93.184.{i}.{j}", 443, sid=i * 100 + j)) for i in range(30) for j in range(30)]
                  + [(20, tr(f"203.0.113.{i}", S, 443)) for i in range(50)]
                  + [(20, tr(f"198.51.100.{i}", S, 23, deny, 60, 0)) for i in range(50)]
                  + [(15, tr("10.0.1.7", f"10.0.0.{i}", 22)) for i in range(40)])
        check(f"{v}: 普段の通信 1,000 件で何も出ない", not titles(normal), titles(normal))
        check(f"{v}: 期間の外は見ない", not titles([(90, th(A, S, det))]))
    clear(); put([(9, pa_traffic(A, S, 443, "allow")), (9, fgt_traffic(A, S, 443, "deny"))])
    r = fj.analyze(1)
    check("件数の集計", (r["traffic"], r["denied"], r["threats"]) == (2, 1, 0), r)


def test_templates():
    r = lambda m: lt.render(lt.tokenize(m))
    same = lambda a, b: r(a) == r(b)
    check("名前・IP・番号だけ違うログは同じ型",
          same("Failed password for alice from 10.0.0.1 port 4242 ssh2",
               "Failed password for bob from 2001:db8::1 port 51 ssh2"), r("Failed password for bob from 2001:db8::1 port 51 ssh2"))
    check("型の見た目", r("Failed password for bob from 10.0.0.1 port 51 ssh2")
          == "Failed password for <*> from <IP> port <N> ssh<N>" or
          r("Failed password for bob from 10.0.0.1 port 51 ssh2") == "Failed password for <*> from <IP> port <N> ssh2",
          r("Failed password for bob from 10.0.0.1 port 51 ssh2"))
    check("インターフェース名を伏せる", same("Interface GigabitEthernet1/0/1, changed state to down",
                                 "Interface Te2/1, changed state to down"))
    check("up と down は別の型", not same("Interface Gi1/0/1, changed state to down", "Interface Gi1/0/1, changed state to up"))
    check("別のイベント番号は別の型", not same("EventID=4625 x", "EventID=4740 x"))
    check("空の値と次の項目をつなげない", "logname= uid=<N>" in r("logname= uid=0 euid=0"), r("logname= uid=0 euid=0"))
    check("user admin from: 名前だけ伏せる", r("failed login for admin from 10.0.0.1") == "failed login for <*> from <IP>",
          r("failed login for admin from 10.0.0.1"))

    base = [(60 * 30 - i, f"<86>Dec 26 10:00:01 sv1 app[1]: job {i} finished in {i * 3} ms") for i in range(150)]
    fan = (5, "<83>Dec 26 10:00:01 sv1 hwmon[1]: chassis fan 2 stopped spinning")
    news = lambda: [(t["device"], t["level"]) for t in lt.get_new_templates(24)]
    clear(); put(base + [fan]); lt.update()
    check("学習後に初めて出た型だけを知らせる", news() == [("sv1", "high")], news())
    check("同じ型は 1 つにまとまる", lt.get_top_templates()[0]["count"] == 150, lt.get_top_templates()[:2])
    put([(4, fan[1].replace("fan 2", "fan 3"))]); lt.update()
    n = lt.get_new_templates(24)
    check("2 回目は件数が増えるだけ", len(n) == 1 and n[0]["count"] == 2, n)
    check("続きがなければ何もしない", lt.update() == 0)
    clear(); put([(60 * 2 - i // 2, base[i][1]) for i in range(150)] + [fan]); lt.update()
    check("学習時間が足りない機器では知らせない", not news(), news())
    clear(); put(base[:20] + [fan]); lt.update()
    check("ログの少ない機器では知らせない", not news(), news())
    clear(); put(base + [(60 * 20, fan[1].replace("sv1", "sv9")), fan]); lt.update()
    check("他の機器で既出なら、そう分かる", [t["elsewhere"] for t in lt.get_new_templates(24)] == [1])

    clear()
    put(base + [(200 - i, f"<86>Dec 26 10:00:01 sv1 app[1]: loaded plugin {w} ok") for i, w in enumerate(
        "alpha bravo charlie delta echo foxtrot golf hotel india juliett kilo lima".split())]); lt.update()
    top = [t for t in lt.get_top_templates() if "plugin" in t["template"]]
    check("語の種類が増えたら 1 つの型にまとめ、件数も合う",
          [(t["template"], t["count"]) for t in top] == [("loaded plugin <*> ok", 12)], top)
    clear()
    put(base + [(200 - i, f"<86>Dec 26 10:00:01 sv1 app[1]: link is {w} now") for i, w in enumerate(
        "up down failed disabled enabled blocked offline online expired".split())]); lt.update()
    check("状態を表す語は、何種類あってもまとめない",
          len([t for t in lt.get_top_templates() if "link is" in t["template"]]) == 9)
    clear(); put([(9, pa_traffic("10.0.0.1", "8.8.8.8", 443))] * 5); lt.update()
    check("ファイアウォールの通信ログは型にしない", lt.get_status()["templates"] == 0)

    # 分けて処理しても、一度に処理しても同じ結果になる
    logs = base + [fan] + [(300 - i, f"<86>Dec 26 10:00:01 sv{i % 3} x[1]: item {chr(97 + i % 20) * 3} from pool {i}")
                           for i in range(100)]
    snap = lambda: sorted((t["template"], t["count"], t["devices"]) for t in lt.get_top_templates())
    clear(); put(logs); lt.update(); whole = snap()
    lt.reset()
    while lt.update(limit=7):
        pass
    check("少しずつ処理しても同じ結果", snap() == whole, (len(snap()), len(whole)))
    check("件数の合計が合う", sum(t[1] for t in whole) == len(logs), sum(t[1] for t in whole))

    limit, lt.MAX_TEMPLATES = lt.MAX_TEMPLATES, 20
    clear()
    put([(9, "<14>Dec 26 10:00:01 sv1 x[1]: " + " ".join(chr(97 + (i * k) % 26) * 4 for k in range(1, 8)))
         for i in range(60)]); lt.update()
    st = lt.get_status()
    check("型の数に上限がある", st["templates"] <= 20 and st["skipped"] > 0, st)
    lt.MAX_TEMPLATES = limit


def test_receive():
    """UDP で一度に大量に届いても、画面を開かずに全件が保存され、判定に出るか。"""
    import socket
    import syslog_server
    clear()
    srv = syslog_server.SyslogServer("127.0.0.1", 0)
    srv.start()
    port = srv._server.server_address[1]
    n = 3000
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for i in range(n):
            s.sendto(pa_traffic(f"10.0.1.{i % 200}", "93.184.1.1", 443, sid=i).encode(), ("127.0.0.1", port))
            if i % 50 == 0:
                time.sleep(0.005)       # ループバックで OS のバッファをあふれさせない
        for raw in (pa_threat("203.0.113.5", "10.0.0.80"), pa_traffic("10.0.0.80", "203.0.113.5", 4444)):
            s.sendto(raw.encode(), ("127.0.0.1", port))
    end = time.time() + 20
    count = lambda: db.get_telemetry_summary()["total"]
    while count() < n + 2 and time.time() < end:
        time.sleep(0.05)
    srv.stop()
    check(f"受信した {n + 2} 件をすべて保存", count() == n + 2, count())
    check("届いた順に保存", "203.0.113.5:4444" in db.get_logs(limit=1)[0]["message"], db.get_logs(limit=1)[0]["message"])
    r = fj.analyze(1)
    check("受信したログから侵入の疑いを判定", r["findings"][0]["level"] == "critical", r["findings"][:1])
    check("AI の解説待ちに通信ログを入れない", len(syslog_server.ai_backlog) == 1, len(syslog_server.ai_backlog))


def test_speed():
    """1 万件で、画面を待たせない時間に収まるか（遅い CI でも通るよう余裕を見る）。"""
    clear()
    put([(30, (pa_traffic if i % 2 else fgt_traffic)(f"10.0.{i % 50}.{i % 200}", f"93.184.{i % 250}.{i % 7}", 443, sid=i))
         for i in range(10000)])
    t = time.time(); fj.analyze(1); t = time.time() - t
    check("通信ログ 1 万件の判定が 5 秒以内", t < 5, f"{t:.2f}s")
    clear(); put([(30, ssh(f"sv{i % 30}", f"10.0.{i % 250}.{i % 200}", True, f"u{i % 99}")) for i in range(5000)])
    t2 = time.time(); lt.update(); t2 = time.time() - t2
    check("ログ 5 千件の型の抽出が 5 秒以内", t2 < 5, f"{t2:.2f}s")
    if "-v" in sys.argv:
        print(f"判定 1万件 {t:.2f}s / 型 5千件 {t2:.2f}s")


def test_receiver_process():
    """画面なしで動かす受信サービス（docker-compose.yml の syslog サービス）。"""
    root = Path(__file__).resolve().parent
    path = Path(_TMP.name) / "recv.db"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    cmd = [sys.executable, "-u", str(root / "syslog_server.py"), "--host", "127.0.0.1", "--port", str(port)]
    env = {**os.environ, "DB_PATH": str(path)}
    p = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        first = p.stdout.readline()
        check("受信サービスが起動する", "Listening" in first, first)
        second = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)
        check("ポートが使用中なら、エラーで終わる", second.returncode == 1, second.stdout)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for i in range(300):
                s.sendto(ssh("h", f"192.0.2.{i % 250}").encode(), ("127.0.0.1", port))
                if i % 20 == 19:
                    time.sleep(0.01)
        time.sleep(0.2)
        p.terminate()
        out, _ = p.communicate(timeout=15)
        check("止めたときに正常に終わる", p.returncode == 0 and "0件" in out, (p.returncode, out))
    finally:
        p.kill()
    with sqlite3.connect(path) as c:
        n = c.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    check("止める直前のログも残る", n == 300, n)

    try:
        import yaml
    except ImportError:
        return
    doc = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    envs = [s["environment"] for s in doc["services"].values()]
    check("docker-compose.yml が読め、全サービスが同じ DB と時刻を使う",
          len(envs) == 3 and all(e == envs[0] for e in envs) and {"DB_PATH", "TZ"} <= set(envs[0]), envs)


def main() -> int:
    for t in (test_parsers, test_login, test_firewall, test_templates, test_receive, test_receiver_process, test_speed):
        t()
    print(f"{OK}/{OK + len(FAILS)} 件 OK")
    for f in FAILS:
        print("[FAIL]", f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    code = main()
    _TMP.cleanup()
    sys.exit(code)
