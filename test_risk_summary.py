#!/usr/bin/env python3
"""
「考えられるリスク」のまとめ（risk_summary.py）のテスト。

  1. test_pcaps/ の攻撃は必ず 1 件以上のリスクになり、普通の通信はリスクにならないか
  2. 狙われた側が載り、攻撃の「あと」に攻撃元へ接続したときだけ至急になるか
  3. 読めないパケットや検知なしを「安全」と取り違えないか
  4. 根拠にパスワードそのものが出ないか

実行:  python3 test_risk_summary.py
"""
import contextlib
import io
import sys
import warnings
from pathlib import Path

import dpkt

REPO = Path(__file__).parent
sys.path.insert(0, str(REPO / "test_pcaps"))

import pcap_analyzer as pa  # noqa: E402
import risk_summary as rs  # noqa: E402
import scenarios as sc  # noqa: E402

warnings.filterwarnings("ignore")
FAILS, OK = [], 0
IN, IN2, OUT = "10.0.0.5", "10.0.0.80", "203.0.113.9"
SQLI = "/i?id=1%20UNION%20SELECT%20a,b%20FROM%20users"


def check(name, cond, detail=""):
    global OK
    if cond:
        OK += 1
        print(f"  [OK] {name}")
    else:
        FAILS.append(name)
        print(f"  [NG] {name} {detail}")


def summarize(data):
    with contextlib.redirect_stdout(io.StringIO()):
        res, streams = pa.analyze_pcap(data), pa.get_tcp_streams(data)
        return rs.build(res, streams, pa.scan_email_attachments(streams=streams)), res


def pcap(*sessions):
    """(時刻, 接続元, 接続先, 送信元ポート, 要求, 応答, 宛先ポート) の並びから pcap を作る。"""
    pk = []
    for t, cli, srv, sp, req, resp, dp in sessions:
        sc.http_session(pk, sc.T0 + t, cli, srv, sp, req, resp, dp)
    return sc.write_pcap(sorted(pk, key=lambda x: x[0]))


def find(out, kind, host=None):
    return next((r for r in out["risks"] if r["kind"] == kind and host in (None, r["host"])), None)


def brief(out):
    return [(r["level"], r["title"], r["host"], r["evidence"]) for r in out["risks"]]


def test_samples():
    for f in sorted((REPO / "test_pcaps").glob("*.pcap")):
        if f.stem == "attack_tls_bad_ja3":      # 指紋を登録したときだけ当たる
            continue
        out, _ = summarize(f.read_bytes())
        if f.stem.startswith("attack_"):
            ok = bool(out["risks"]) and all(r["evidence"] and r["impact"] and r["action"] for r in out["risks"])
            check(f"{f.stem}: リスクとして載る", ok, brief(out))
        else:
            # 平文のログインは攻撃ではないが、実際のリスクなので載せてよい
            check(f"{f.stem}: 攻撃や感染と言わない", all(r["kind"] == "plaintext" for r in out["risks"]), brief(out))


def test_attack_then_callback():
    attack = (0, OUT, IN2, 40000, sc.http_req("GET", SQLI, "x"), sc.http_resp(), 80)
    back = lambda t: (t, IN2, OUT, 50000, b"hello", b"world", 8081)
    out, _ = summarize(pcap(attack))
    r = find(out, "attacked", IN2)
    check("狙われたサーバーが載る", r and r["level"] == "high", brief(out))
    check("サーバーが 200 を返したことを根拠に書く", r and "200" in r["evidence"][0], brief(out))
    check("攻撃を受けただけでは感染と言わない", not find(out, "compromise"), brief(out))
    out, _ = summarize(pcap(attack, back(5)))
    r = find(out, "compromise", IN2)
    check("攻撃のあとに攻撃元へ接続したら至急", r and r["level"] == "critical", brief(out))
    check("至急が先頭に来る", out["risks"][0]["level"] == "critical", brief(out))
    again = (5, OUT, IN2, 40001, sc.http_req("GET", "/", "x"), sc.http_resp(), 80)
    out, _ = summarize(pcap(attack, again))
    check("攻撃元からの次の接続を、逆向きの接続と取り違えない", not find(out, "compromise"), brief(out))
    out, _ = summarize(pcap(back(-60), attack))
    check("攻撃の前からあった接続は根拠にしない", not find(out, "compromise"), brief(out))
    blocked = (0, OUT, IN2, 40000, sc.http_req("GET", SQLI, "x"), sc.http_resp(403, "Forbidden"), 80)
    out, _ = summarize(pcap(blocked))
    r = find(out, "attacked", IN2)
    check("エラーで返した攻撃は、エラーと書く", r and "エラー（403）" in r["evidence"][0], brief(out))


def test_outgoing_and_bruteforce():
    out, _ = summarize(pcap((0, IN, OUT, 40000, sc.http_req("GET", SQLI, "x"), sc.http_resp(), 80)))
    r = find(out, "compromise", IN)
    check("攻撃を出しただけの端末を感染と断定しない", r and "攻撃の通信を出している" in r["title"], brief(out))
    fails = [(i, OUT, IN2, 41000 + i, sc.http_req("GET", "/admin", "x"), sc.http_resp(401, "Unauthorized"), 80)
             for i in range(12)]
    out, res = summarize(pcap(*fails))
    check("総当たりは、受けたサーバーのリスクになる", find(out, "bruteforce", IN2), brief(out))
    check("外部の攻撃元を、感染した端末として扱わない", not find(out, "compromise"), brief(out))
    check("総当たりの送信元に点数が付く",
          any(h["host"] == OUT and h["risk_score"] >= 20 for h in res["host_risk"]), res["host_risk"])


def test_plaintext():
    secret = "S3cretPw99"
    body = f"user=a&password={secret}".encode()
    out, _ = summarize(pcap((0, IN, IN2, 40000, sc.http_req("POST", "/login", "x", body=body), sc.http_resp(), 80)))
    r = find(out, "plaintext")
    check("平文のパスワード送信が載る", r and r["host"] == f"{IN2}:80", brief(out))
    check("パスワードそのものは出さない", secret not in str(out), "")


def test_decoy():
    class Decoy:
        is_configured = staticmethod(lambda: True)
        lookup = staticmethod(lambda ip: {"label": "test"} if ip == IN2 else None)
    data = pcap((0, IN, IN2, 40000, b"hi", b"hello", 8081))
    old, pa._deception = pa._deception, Decoy
    try:
        out, res = summarize(data)
    finally:
        pa._deception = old
    hosts = {h["host"] for h in res["host_risk"]}
    check("おとりに触れた端末は至急", (find(out, "compromise", IN) or {}).get("level") == "critical", brief(out))
    check("応答しただけのおとりは疑わない", IN2 not in hosts and not find(out, "compromise", IN2), (hosts, brief(out)))


def test_limits():
    out, _ = summarize(pcap((0, IN, OUT, 40000, b"hi", b"hello", 8081)))
    check("普通の通信ではリスクなし", not out["risks"], brief(out))
    check("検知なしでも、分からないことを伝える", any("短い" in x for x in out["limits"]), out["limits"])
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf, linktype=147)     # 中身の形式が決まっていない種別
    for i in range(20):
        w.writepkt(b"\xff" * 60, ts=sc.T0 + i)
    out, res = summarize(buf.getvalue())
    warning = (res.get("parse_stats") or {}).get("warning")
    check("読めないパケットがあれば、範囲の欄に出す", (warning and warning in out["limits"]) or res.get("error"),
          (res.get("parse_stats"), out["limits"]))
    check("空の結果でも落ちない", rs.build({}) and rs.build({})["risks"] == [])


def main() -> int:
    for t in (test_samples, test_attack_then_callback, test_outgoing_and_bruteforce,
              test_plaintext, test_decoy, test_limits):
        t()
    print(f"{OK}/{OK + len(FAILS)} 件 OK")
    for f in FAILS:
        print("[FAIL]", f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
