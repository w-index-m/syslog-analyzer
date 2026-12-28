#!/usr/bin/env python3
"""
「直近○時間」の絞り込みと、古い記録の自動削除（retention.py）のテスト。一時 DB を使う。

  1. UTC と 9 時間ずれた環境で、各画面の期間が正しく絞れるか
  2. 保存期間を過ぎた記録だけが消え、設定・サマリー・帯域トレンドが壊れないか
  3. 削除の最中も、受信したログを保存できるか

実行:  python3 test_retention.py
"""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

_TMP = tempfile.TemporaryDirectory()
os.environ["DB_PATH"] = str(Path(_TMP.name) / "t.db")
os.environ["TZ"] = "Asia/Tokyo"
if hasattr(time, "tzset"):
    time.tzset()

import ai_workload_monitor as ai  # noqa: E402
import app_probe as probe  # noqa: E402
import cloud_audit_collector as cloud  # noqa: E402
import db  # noqa: E402
import health_engine as he  # noqa: E402
import log_templates as lt  # noqa: E402
import netflow_collector as nf  # noqa: E402
import retention as rt  # noqa: E402
import sflow_collector as sf  # noqa: E402
import snmp_poller as snmp  # noqa: E402

FAILS, OK = [], 0
DAY = 24


def check(name, cond, got=""):
    global OK
    if cond:
        OK += 1
    else:
        FAILS.append(f"{name}  {got}")


def ago(hours, sep="T"):
    return (datetime.now() - timedelta(hours=hours)).isoformat(sep=sep)


def sql(q, args=(), many=False):
    with sqlite3.connect(db.DB_PATH) as c:
        return (c.executemany if many else c.execute)(q, args).fetchall()


def count(table, where="1=1"):
    return sql(f"SELECT COUNT(*) FROM {table} WHERE {where}")[0][0]


def fresh():
    """表は残して中身だけ空にする。"""
    db.init_db()
    for init in (nf._init_tables, sf._init_tables, snmp._init_snmp_tables, he._init_health_tables,
                 probe._init_tables, ai._init_tables, cloud._init_tables):
        init()
    for (t,) in sql("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
        sql(f"DELETE FROM {t}")
    rt._scanned.clear()
    rt._compacted.clear()


def add_logs(rows):
    """rows: (何時間前か, 通信ログか)"""
    db.insert_logs([{"received_at": ago(h), "source_ip": "192.0.2.1", "raw": "x",
                     "parsed": {"vendor": "FortiGate", "severity": "info", "message": "x",
                                "tags": ["トラフィック"] if t else ["認証失敗"]}} for h, t in rows])


def add_flows(rows):
    """rows: (何時間前か, バイト数[, tos])"""
    sql("INSERT INTO netflow_flows (received_at,exporter_ip,src_ip,dst_ip,dst_port,protocol,packets,bytes,tcp_flags,tos)"
        " VALUES (?,'e','10.0.0.1','10.0.0.2',443,6,1,?,2,?)", [(ago(h), b, (*r, 0)[0]) for h, b, *r in rows], many=True)


# ── 期間の絞り込み ───────────────────────────────────────
def test_windows():
    fresh()
    ages = (0.5, 2, 8)      # 8 時間前は、以前「直近 1 時間」に入っていた
    add_flows([(h, 10) for h in ages])
    for name, got in {
        "概要": nf.get_summary(1)["total_flows"], "トップ": nf.get_top_talkers(1)[0]["flows"],
        "プロトコル": nf.get_protocol_stats(1)[0]["flows"], "ポート": nf.get_port_stats(1)[0]["flows"],
        "推移": sum(r["flows"] for r in nf.get_traffic_timeline(1)), "一覧": len(nf.get_recent_flows(1)),
        "内訳": sum(v["flows"] for v in nf.get_source_breakdown(1).values()),
        "図解": nf.get_top_flow_pairs(1)[0]["flows"],
    }.items():
        check(f"NetFlow {name}: 直近1時間は1件", got == 1, got)
    check("NetFlow: 直近3時間は2件", nf.get_summary(3)["total_flows"] == 2)
    at = (datetime.now() - timedelta(hours=0.5))
    check("NetFlow: グラフの時刻がずれない",
          nf.get_traffic_timeline(1)[0]["ts"] in {at.strftime("%Y-%m-%d %H:%M"),
                                                  (at - timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M")},
          nf.get_traffic_timeline(1))
    check("NetFlow: 攻撃の検出も期間を守る", nf.get_ddos_alerts(1) == [] and nf.get_lateral_movement_alerts(1) == [])

    sql("INSERT INTO sflow_counters (received_at,agent_ip,if_index,in_pkts,in_discards) VALUES (?,'a',1,?,?)",
        [(ago(8), 0, 0), (ago(.5), 1000, 500)], many=True)
    check("sFlow: 期間外の値と比べない", sf.get_interface_issues(1) == [], sf.get_interface_issues(1))
    check("sFlow: 期間内なら破棄を検出", len(sf.get_interface_issues(9)) == 1)

    sql("INSERT INTO snmp_metrics (recorded_at,source_ip,oid,oid_name,value,alert_level) VALUES (?,'d','1','cpu','99','critical')",
        [(ago(h),) for h in (0.05, .5, 8)], many=True)
    check("SNMP: 閾値超過は直近10分だけ", len(snmp.get_alert_metrics()) == 1, len(snmp.get_alert_metrics()))
    check("SNMP: 推移", len(snmp.get_metric_trend("d", "cpu", 1)) == 2)

    cols = [r[1] for r in sql("PRAGMA table_info(health_scores)")]
    base = {"source_ip": "d", "health_score": 90, "status": "healthy"}
    for h in ages:
        row = {k: v for k, v in dict(base, recorded_at=ago(h)).items() if k in cols}
        sql(f"INSERT INTO health_scores ({','.join(row)}) VALUES ({','.join('?' * len(row))})", list(row.values()))
    check("ヘルス: 推移", len(he.get_health_trend("d", 1)) == 1)

    sql("INSERT INTO probe_targets (id,name,url,probe_type) VALUES (1,'t','http://x','http')")
    sql("INSERT INTO probe_results (measured_at,target_id,target_url,rtt_ms,success) VALUES (?,1,'x',5,1)",
        [(ago(h),) for h in ages], many=True)
    check("応答時間: 履歴と集計", (len(probe.get_probe_history(1, 1)), probe.get_probe_summary(1)[0]["total"]) == (1, 1))

    sql("INSERT INTO ai_calls (ts,provider,prompt_chars,success,latency_ms) VALUES (?,'g',1,1,1)",
        [(ago(h),) for h in ages], many=True)
    check("AI 利用状況", ai.get_summary(1)["total"] == 1)


def test_cloud():
    fresh()
    utc = lambda h: (datetime.now(timezone.utc) - timedelta(hours=h)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rec = lambda h, ip: {"eventTime": utc(h), "eventName": "GetObject", "userIdentity": {"userName": "u"},
                         "sourceIPAddress": ip, "awsRegion": "x"}
    cloud.ingest_events(cloud.parse_audit_log(json.dumps([rec(.5, "1.0.1.5"), rec(5, "192.0.2.1"), rec(30, "192.0.2.2")])))
    check("クラウド: UTC の時刻でも直近1時間は1件", cloud.get_summary(1)["total_events"] == 1)
    check("クラウド: 直近24時間は2件", cloud.get_summary(24)["total_events"] == 2)
    check("クラウド: 現地時刻で保存", cloud.get_recent_events(1)[0]["event_time"][:15] == ago(.5)[:15])
    check("クラウド: 読めない時刻は元のまま", cloud._local_time("bad") == "bad")
    # 以前の版が UTC のまま保存した行
    sql("UPDATE cloud_audit_events SET event_time=? WHERE source_ip='192.0.2.1'", (utc(5),))
    cloud._migrated.clear()
    check("クラウド: 以前の行も直る", cloud.get_summary(4)["total_events"] == 1 and cloud.get_summary(6)["total_events"] == 2)


# ── 自動削除 ─────────────────────────────────────────────
def test_delete():
    fresh()
    s = rt.get_settings()
    check("初期値は 7 日と 90 日", (s["traffic_days"], s["other_days"]) == (7, 90), s)
    add_logs([(1, 1), (6.9 * DAY, 1), (7.1 * DAY, 1), (80 * DAY, 1), (8 * DAY, 0), (89 * DAY, 0), (91 * DAY, 0)])
    expect = rt.count_expired(7, 90)
    n = rt.run_once()
    traffic = count("logs", "tags LIKE '%トラフィック%'")
    check("通信ログは 7 日で消える", traffic == 2, traffic)
    check("その他は 90 日で消える", count("logs") - traffic == 2)
    check("事前の件数と実際が同じ", expect == n + 0 and rt.get_settings()["last_deleted"] == n, (expect, n))
    check("2 回目は何も消さない", rt.run_once() == 0)

    rt.save_settings(0, 0)
    add_logs([(999 * DAY, 1), (999 * DAY, 0)])
    check("0 日なら消さない", rt.run_once() == 0 and rt.count_expired(0, 0) == 0)
    rt.save_settings(1, 30)
    rt.run_once()
    check("期間を短くすると、残りにも効く", count("logs") == 2, count("logs"))
    try:
        rt.save_settings(-1, 5)
        check("負の日数は断る", False)
    except ValueError:
        check("負の日数は断る", rt.get_settings()["traffic_days"] == 1)


def test_other_tables():
    fresh()
    old, new = ago(100 * DAY), ago(50 * DAY)
    for table, col, extra in (("sflow_counters", "received_at", {"agent_ip": "a", "if_index": 1}),
                              ("snmp_metrics", "recorded_at", {"source_ip": "d", "oid": "1", "oid_name": "x", "value": "1"}),
                              ("probe_results", "measured_at", {"target_id": 1, "target_url": "x"})):
        for t in (old, new):
            row = {col: t, **extra}
            sql(f"INSERT INTO {table} ({','.join(row)}) VALUES ({','.join('?' * len(row))})", list(row.values()))
    db.save_device_config("192.0.2.1", "hostname x")
    sql("UPDATE device_configs SET uploaded_at=?", (old,))
    cloud.ingest_events([{"event_time": old, "identity": "u", "source_ip": "", "region": "", "event_name": "",
                          "event_source": "", "event_class": "other", "resource_name": ""}])
    rt.run_once()
    for t in ("sflow_counters", "snmp_metrics", "probe_results"):
        check(f"{t}: 古い行だけ消える", count(t) == 1, count(t))
    check("機器コンフィグは消さない", count("device_configs") == 1)
    check("クラウド監査ログは消さない", count("cloud_audit_events") == 1)


def test_bandwidth():
    fresh()
    add_flows([(h, 100) for h in range(1, 20 * DAY, 5)] + [(10 * DAY, 999999, 250)])
    real = lambda: [(r["hour"], r["total_bytes"], r["flows"]) for r in nf.get_bandwidth_history(30)]
    sql("DELETE FROM netflow_flows WHERE tos=250")
    before = real()
    add_flows([(10 * DAY, 999999, 250)])
    n = rt.run_once()
    check("古いフローは消える", n > 0 and count("netflow_flows", f"received_at < '{ago(7 * DAY + .1)}'") == 0)
    check("帯域トレンドは削除の前後で同じ", real() == before, (len(real()), len(before)))
    rt.run_once()
    check("もう一度動いても二重に数えない", real() == before)


def test_telemetry():
    fresh()
    t = ago(5)
    db.insert_logs([{"received_at": t, "source_ip": f"192.0.2.{i % 2}", "raw": "x",
                     "parsed": {"vendor": "v", "severity": "info", "tags": []}} for i in range(100)])
    add_logs([(0.1, 0)] * 5)
    before = db.get_telemetry_summary()
    rt.run_once()
    check("同じ分の行をまとめる", count("telemetry") == 2 + 5, count("telemetry"))
    check("集計は変わらない", db.get_telemetry_summary() == before)


def test_templates_and_growth():
    fresh()
    add_logs([(100 * DAY, 0), (1, 0)])
    lt.update()
    rt.run_once()
    add_logs([(0.1, 0)])
    lt.update()
    check("削除のあとも、ログの型の学習が続く", sum(r[0] for r in sql("SELECT count FROM log_template_devices")) == 3)
    pages = lambda: sqlite3.connect(db.DB_PATH).execute("PRAGMA page_count").fetchone()[0]
    add_logs([(8 * DAY, 1)] * 20000)
    size = pages()
    rt.run_once()
    add_logs([(1, 1)] * 15000)
    check("空いた場所が使い回され、ファイルが増えない", pages() <= size * 1.02, (size, pages()))
    check("空きの大きさが分かる", rt.get_db_size()["file_mb"] > 0)


def test_concurrent():
    fresh()
    add_logs([(8 * DAY, 1)] * 30000)
    waits, stop = [], threading.Event()

    def receive():
        while not stop.is_set():
            t = time.perf_counter()
            add_logs([(0, 1)] * 20)
            waits.append(time.perf_counter() - t)

    th = threading.Thread(target=receive)
    th.start()
    n = rt.run_once()
    stop.set()
    th.join()
    check("削除しながら受信したログは、すべて残る", n == 30000 and count("logs") == len(waits) * 20, (n, count("logs"), len(waits)))
    check("保存を 2 秒以上待たせない", waits and max(waits) < 2, max(waits, default=None))


def test_thread():
    fresh()
    add_logs([(8 * DAY, 1)])
    rt.start()
    first = rt._thread
    rt.start()
    time.sleep(.3)
    check("起動直後には消さない", count("logs") == 1)
    check("スレッドは 1 つだけ", rt._thread is first)
    rt.run_soon()
    for _ in range(50):
        if not count("logs"):
            break
        time.sleep(.1)
    check("今すぐ始められる", count("logs") == 0)


def main() -> int:
    for t in (test_windows, test_cloud, test_delete, test_other_tables, test_bandwidth, test_telemetry,
              test_templates_and_growth, test_concurrent, test_thread):
        t()
    print(f"{OK}/{OK + len(FAILS)} 件 OK")
    for f in FAILS:
        print("[FAIL]", f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    os._exit(code) if code else sys.exit(code)
