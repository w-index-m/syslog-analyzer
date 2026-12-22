"""
サイト統計モジュール（接続先ドメイン/IPの継続監視・リスク判定）。

analyze_pcap()の結果を継続的に取り込み、「どんなサイト・IPと通信しているか」を
SQLiteに蓄積し、CSV/JSONへ定期エクスポートする。ラズベリーパイ等の常設Linux機で
realtime_ids.pyと組み合わせて使うことを想定（Streamlit UIが無い環境でも
ローカルファイルだけで接続状況を確認できるようにする）。

「問題あり」判定基準（この粒度で十分という前提で設計）:
  - 脅威インテリジェンス(abuse.ch等)との一致
  - 監視対象国への通信（geo_alertsのsevirity critical/high）
  - IPS検知（ips_alertsの宛先に一致）
のいずれか1つでも該当すれば problem=1 とする。

サイトは2種類をまとめて同じテーブルで扱う:
  - site_type="domain": DNS/TLS-SNI/QUIC-SNIから収集したドメイン名ベース
  - site_type="ip":      GeoIP/ASN判定・IPSアラートの宛先IPベース
"""
import csv
import json
import os
import sqlite3
from datetime import datetime
from pathlib import Path

DB_PATH = Path(os.environ.get("SITE_STATS_DB_PATH", str(Path(__file__).parent / "site_stats.db")))


def _conn():
    return sqlite3.connect(DB_PATH, check_same_thread=False)


def init_db() -> None:
    with _conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS site_stats (
                site_type TEXT NOT NULL,
                site TEXT NOT NULL,
                first_seen TEXT,
                last_seen TEXT,
                contact_count INTEGER DEFAULT 0,
                clients TEXT,
                country TEXT,
                country_label TEXT,
                asn_org TEXT,
                threat_intel_feed TEXT,
                monitored_country INTEGER DEFAULT 0,
                ips_alert_count INTEGER DEFAULT 0,
                problem INTEGER DEFAULT 0,
                last_detail TEXT,
                PRIMARY KEY (site_type, site)
            )
        """)
        conn.commit()


def _upsert(conn, site_type: str, site: str, now: str, *, clients=None, count_add: int = 0,
            country: str = None, country_label: str = None, asn_org: str = None,
            threat_intel_feed: str = None, monitored_country: bool = None,
            ips_alert_add: int = 0, detail: str = None) -> None:
    row = conn.execute(
        "SELECT clients, contact_count, ips_alert_count, threat_intel_feed, monitored_country "
        "FROM site_stats WHERE site_type=? AND site=?", (site_type, site)).fetchone()

    if row is None:
        prev_clients, prev_count, prev_ips, prev_feed, prev_mc = "[]", 0, 0, "", 0
        first_seen = now
    else:
        prev_clients, prev_count, prev_ips, prev_feed, prev_mc = row
        first_seen = None  # 既存行は更新しない

    try:
        _prev_client_set = set(json.loads(prev_clients or "[]"))
    except Exception:
        _prev_client_set = set()
    if clients:
        _prev_client_set |= set(clients)
    new_clients = json.dumps(sorted(_prev_client_set)[:20], ensure_ascii=False)

    new_count = prev_count + max(count_add, 1)
    new_ips = prev_ips + ips_alert_add
    new_feed = threat_intel_feed or prev_feed or ""
    new_mc = 1 if (monitored_country or prev_mc) else 0
    problem = 1 if (new_feed or new_mc or new_ips > 0) else 0

    if row is None:
        conn.execute("""
            INSERT INTO site_stats
                (site_type, site, first_seen, last_seen, contact_count, clients,
                 country, country_label, asn_org, threat_intel_feed, monitored_country,
                 ips_alert_count, problem, last_detail)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (site_type, site, first_seen, now, new_count, new_clients,
              country, country_label, asn_org, new_feed, new_mc,
              new_ips, problem, detail or ""))
    else:
        conn.execute("""
            UPDATE site_stats SET
                last_seen=?, contact_count=?, clients=?,
                country=COALESCE(?, country), country_label=COALESCE(?, country_label),
                asn_org=COALESCE(?, asn_org), threat_intel_feed=?, monitored_country=?,
                ips_alert_count=?, problem=?, last_detail=COALESCE(?, last_detail)
            WHERE site_type=? AND site=?
        """, (now, new_count, new_clients, country, country_label, asn_org,
              new_feed, new_mc, new_ips, problem, detail,
              site_type, site))


def record(result: dict) -> dict:
    """analyze_pcap()の結果を1サイクル分取り込み、サイト統計を更新する。
    戻り値: {"domains": 件数, "ips": 件数, "problems": 新規に問題ありとなった件数}"""
    if not result or result.get("error"):
        return {"domains": 0, "ips": 0, "problems": 0}

    init_db()
    now = datetime.now().isoformat(timespec="seconds")

    # 脅威インテリジェンス一致を site -> feed名 の辞書にしておく
    _ti_domain = {}
    _ti_ip = {}
    for th in result.get("threat_intel_hits", []) or []:
        if th.get("type") == "domain":
            _ti_domain[th["indicator"]] = th.get("feed", "")
        elif th.get("type") == "ip":
            _ti_ip[th["indicator"]] = th.get("feed", "")

    # 監視対象国(geo_alerts critical/high)・GeoIP国名 を ip -> (country, label, monitored) にしておく
    _geo_by_ip = {}
    for g in result.get("geo_alerts", []) or []:
        _geo_by_ip[g["ip"]] = {
            "country": g.get("country", ""), "label": g.get("country_label", ""),
            "monitored": g.get("severity") in ("critical", "high"),
        }

    # ASN/クラウド事業者 を ip -> org_label にしておく
    _asn_by_ip = {a["ip"]: a.get("org_label", "") for a in (result.get("asn_hosts") or [])}

    # IPS検知の宛先IPごとの件数
    _ips_by_dst: dict = {}
    for a in result.get("ips_alerts", []) or []:
        dst = a.get("dst")
        if dst:
            _ips_by_dst[dst] = _ips_by_dst.get(dst, 0) + 1

    n_domains = n_ips = n_problems = 0
    with _conn() as conn:
        for d in result.get("accessed_domains", []) or []:
            dom = d["domain"]
            feed = _ti_domain.get(dom)
            _upsert(conn, "domain", dom, now, clients=d.get("clients"),
                    count_add=d.get("count", 1), threat_intel_feed=feed,
                    detail=f"via {','.join(d.get('via', []))}" if d.get("via") else None)
            n_domains += 1
            if feed:
                n_problems += 1

        _all_ips = set(_geo_by_ip) | set(_asn_by_ip) | set(_ti_ip) | set(_ips_by_dst)
        for ip in _all_ips:
            _geo = _geo_by_ip.get(ip, {})
            feed = _ti_ip.get(ip)
            n_ips_hit = _ips_by_dst.get(ip, 0)
            _upsert(conn, "ip", ip, now, count_add=1,
                    country=_geo.get("country") or None, country_label=_geo.get("label") or None,
                    asn_org=_asn_by_ip.get(ip) or None, threat_intel_feed=feed,
                    monitored_country=_geo.get("monitored", False), ips_alert_add=n_ips_hit)
            n_ips += 1
            if feed or _geo.get("monitored") or n_ips_hit > 0:
                n_problems += 1
        conn.commit()

    return {"domains": n_domains, "ips": n_ips, "problems": n_problems}


def _all_rows() -> list:
    init_db()
    with _conn() as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM site_stats ORDER BY problem DESC, contact_count DESC").fetchall()
        return [dict(r) for r in rows]


def export_csv(path) -> int:
    """現在のサイト統計をCSVへ書き出す。書き出した行数を返す。"""
    rows = _all_rows()
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["site_type", "site", "first_seen", "last_seen", "contact_count",
                  "clients", "country", "country_label", "asn_org", "threat_intel_feed",
                  "monitored_country", "ips_alert_count", "problem", "last_detail"]
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow(r)
    return len(rows)


def export_json(path) -> int:
    """現在のサイト統計をJSONへ書き出す。書き出した行数を返す。"""
    rows = _all_rows()
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "total_sites": len(rows),
        "problem_sites": sum(1 for r in rows if r["problem"]),
        "sites": rows,
    }
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return len(rows)


def summary() -> dict:
    rows = _all_rows()
    return {
        "total_sites": len(rows),
        "domain_sites": sum(1 for r in rows if r["site_type"] == "domain"),
        "ip_sites": sum(1 for r in rows if r["site_type"] == "ip"),
        "problem_sites": sum(1 for r in rows if r["problem"]),
    }


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "export":
        out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(".")
        n_csv = export_csv(out_dir / "site_stats.csv")
        n_json = export_json(out_dir / "site_stats.json")
        print(f"CSV {n_csv}件 / JSON {n_json}件 を {out_dir} に書き出しました。")
    else:
        print(summary())
