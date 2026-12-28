"""
保存期間を過ぎた記録を、裏のスレッドが 1 時間ごとに消す。

  - 通信の記録（ファイアウォールの通信ログ・NetFlow）: 件数が多いので短め（初期値 7 日）
  - その他のログと測定値                             : 長め（初期値 90 日）

消さないもの: 機器コンフィグ、クラウド監査ログ、パケットの解析結果など、利用者が自分で入れた記録。
消す前に、NetFlow は 1 時間ごとの合計（netflow_hourly）を残すので、帯域トレンドは引き続き見られる。

保存期間は DB の中に置く。画面と API は別のプロセスで動くので、片方だけが古い設定で消すのを防ぐため。
SQLite のファイルは消しても小さくならないが、空いた場所は次の記録に使い回される。
"""
import sqlite3
import threading
import time
from datetime import datetime

import db
from db import since

DEFAULTS = {"traffic_days": 7, "other_days": 90}    # 0 は「消さない」
FIRST_RUN_SEC = 600         # 起動直後は消さない（設定を変える時間を残す）
INTERVAL_SEC = 3600
_BATCH = 5000               # 1 回の書き込みを短くし、受信したログの保存を待たせない
_SAMPLE_TOS = 250           # netflow_collector のサンプルデータの目印

_IS_TRAFFIC = "COALESCE(tags,'') LIKE '%トラフィック%'"
# (表, 時刻の列, どちらの保存期間か, 条件)
_TABLES = [
    ("logs", "received_at", "traffic_days", _IS_TRAFFIC),
    ("logs", "received_at", "other_days", f"NOT ({_IS_TRAFFIC})"),
    ("netflow_flows", "received_at", "traffic_days", ""),
    ("netflow_hourly", "hour", "other_days", ""),
    ("telemetry", "recorded_at", "other_days", ""),
    ("sflow_counters", "received_at", "other_days", ""),
    ("snmp_metrics", "recorded_at", "other_days", ""),
    ("interface_counters", "recorded_at", "other_days", ""),
    ("health_scores", "recorded_at", "other_days", ""),
    ("probe_results", "measured_at", "other_days", ""),
    ("probe_traceroute_results", "measured_at", "other_days", ""),
]
# 区切りが T ではなく空白の時刻を持つ表
_SPACE_TIME = {"telemetry", "netflow_hourly"}

_run_lock = threading.Lock()
# (DB, 表, 条件) -> (日付, 保存日数, ここまでの番号は調べ終わった)。時計のずれなどで番号と時刻の順が
# そろわない記録も残さないよう、日付か保存日数が変わったら最初から調べ直す
_scanned: dict = {}
_compacted: dict = {}       # DB -> telemetry をここまでまとめ終わった


def _connect():
    conn = sqlite3.connect(db.DB_PATH, timeout=30, isolation_level=None)
    conn.execute("CREATE TABLE IF NOT EXISTS retention_state (key TEXT PRIMARY KEY, value TEXT)")
    return conn


def _tables(conn) -> set:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _cutoff(table: str, days: int) -> str:
    return since(days * 24, "%Y-%m-%d %H:%M" if table in _SPACE_TIME else "%Y-%m-%dT%H:%M:%S")


def get_settings() -> dict:
    conn = _connect()
    try:
        saved = dict(conn.execute("SELECT key, value FROM retention_state"))
    finally:
        conn.close()
    return {**{k: int(saved.get(k, v)) for k, v in DEFAULTS.items()},
            "last_run": saved.get("last_run", ""), "last_deleted": int(saved.get("last_deleted", 0))}


def save_settings(traffic_days: int, other_days: int) -> None:
    if min(traffic_days, other_days) < 0:
        raise ValueError("保存期間は 0 以上にしてください")
    conn = _connect()
    try:
        _put(conn, traffic_days=int(traffic_days), other_days=int(other_days))
    finally:
        conn.close()


def _put(conn, **values):
    conn.execute("BEGIN IMMEDIATE")
    conn.executemany("INSERT INTO retention_state VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     [(k, str(v)) for k, v in values.items()])
    conn.execute("COMMIT")


def count_expired(traffic_days: int, other_days: int) -> int:
    """この保存期間にすると消える件数（設定を変える前の確認用）。"""
    days = {"traffic_days": traffic_days, "other_days": other_days}
    conn = _connect()
    try:
        have = _tables(conn)
        return sum(conn.execute(f"SELECT COUNT(*) FROM {t} WHERE {col} < ?" + (f" AND {cond}" if cond else ""),
                                (_cutoff(t, days[kind]),)).fetchone()[0]
                   for t, col, kind, cond in _TABLES if t in have and days[kind])
    finally:
        conn.close()


def run_once() -> int:
    """保存期間を過ぎた記録を消し、消した件数を返す。"""
    with _run_lock:
        conn = _connect()
        try:
            have = _tables(conn)
            deleted = 0
            for table, col, kind, cond in _TABLES:
                if table in have:
                    deleted += _delete_old(conn, table, col, kind, cond)
            if "telemetry" in have:
                _compact_telemetry(conn)
            _put(conn, last_run=datetime.now().isoformat(timespec="seconds"), last_deleted=deleted)
            return deleted
        finally:
            conn.close()


def _delete_old(conn, table, col, kind, cond) -> int:
    key, deleted = (str(db.DB_PATH), table, cond), 0
    while True:
        # 途中で保存期間を延ばされたら、すぐに従う
        row = conn.execute("SELECT value FROM retention_state WHERE key=?", (kind,)).fetchone()
        days = int(row[0]) if row else DEFAULTS[kind]
        if not days:
            return deleted
        cutoff = _cutoff(table, days)
        if cond:
            # 残す記録が間に混ざる表は、番号順に 1 度だけ調べる（毎回先頭から探し直さない）
            mark = (datetime.now().date(), days)
            seen = _scanned.get(key)
            last = seen[2] if seen and seen[:2] == mark else 0
            upper = conn.execute(f"SELECT MAX(id) FROM {table} WHERE {col} < ?", (cutoff,)).fetchone()[0] or 0
            rows = conn.execute(f"SELECT id, {cond} FROM {table} WHERE id > ? AND id <= ? AND {col} < ? "
                                f"ORDER BY id LIMIT {_BATCH}", (last, upper, cutoff)).fetchall()
            ids = [(r[0],) for r in rows if r[1]]
        else:
            rows = conn.execute(f"SELECT rowid FROM {table} WHERE {col} < ? ORDER BY {col} LIMIT {_BATCH}",
                                (cutoff,)).fetchall()
            ids = rows
        if not rows:
            return deleted
        if ids:
            conn.execute("BEGIN IMMEDIATE")
            try:
                if table == "netflow_flows":
                    _keep_hourly_totals(conn, ids)
                deleted += conn.executemany(f"DELETE FROM {table} WHERE rowid=?", ids).rowcount
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            time.sleep(0.01)
        if cond:
            _scanned[key] = (*mark, rows[-1][0])


def _keep_hourly_totals(conn, ids) -> None:
    conn.execute("""CREATE TABLE IF NOT EXISTS netflow_hourly (
        hour TEXT PRIMARY KEY, total_bytes INTEGER, total_packets INTEGER, flows INTEGER)""")
    totals: dict = {}
    for (rowid,) in ids:
        # 画面と API が同時に消しても、もう無い行は数えない
        r = conn.execute("SELECT strftime('%Y-%m-%d %H:00', received_at), bytes, packets FROM netflow_flows "
                         "WHERE rowid=? AND tos<>?", (rowid, _SAMPLE_TOS)).fetchone()
        if r and r[0]:
            t = totals.setdefault(r[0], [0, 0, 0])
            t[0] += r[1] or 0
            t[1] += r[2] or 0
            t[2] += 1
    conn.executemany("""INSERT INTO netflow_hourly VALUES (?,?,?,?) ON CONFLICT(hour) DO UPDATE SET
        total_bytes=total_bytes+excluded.total_bytes, total_packets=total_packets+excluded.total_packets,
        flows=flows+excluded.flows""", [(h, *t) for h, t in totals.items()])


def _compact_telemetry(conn) -> None:
    """ログ 1 件ごとに 1 行ある telemetry を、同じ分・同じ機器の行どうしで 1 行にまとめる（合計は変わらない）。"""
    path = str(db.DB_PATH)
    while True:
        conn.execute("BEGIN IMMEDIATE")
        try:
            rows = conn.execute("SELECT id, recorded_at, source_ip, vendor, severity, count FROM telemetry "
                                "WHERE id > ? AND recorded_at < ? ORDER BY id LIMIT ?",
                                (_compacted.get(path, 0), since(1, "%Y-%m-%d %H:%M"), _BATCH)).fetchall()
            groups: dict = {}
            for rowid, *key, count in rows:
                groups.setdefault(tuple(key), []).append((rowid, count or 0))
            merged = [g for g in groups.values() if len(g) > 1]
            conn.executemany("UPDATE telemetry SET count=? WHERE id=?", [(sum(c for _, c in g), g[0][0]) for g in merged])
            conn.executemany("DELETE FROM telemetry WHERE id=?", [(i,) for g in merged for i, _ in g[1:]])
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        if not rows:
            return
        _compacted[path] = rows[-1][0]
        time.sleep(0.01)


def get_db_size() -> dict:
    """{"file_mb": ファイルの大きさ, "free_mb": そのうち空いていて使い回せる分}"""
    conn = _connect()
    try:
        page, total, free = (conn.execute(f"PRAGMA {p}").fetchone()[0]
                             for p in ("page_size", "page_count", "freelist_count"))
    finally:
        conn.close()
    return {"file_mb": page * total / 1048576, "free_mb": page * free / 1048576}


# ── 裏のスレッド ─────────────────────────────────────────
_thread = None
_thread_lock = threading.Lock()
_wake = threading.Event()


def _loop():
    _wake.wait(FIRST_RUN_SEC)
    while True:
        _wake.clear()
        try:
            n = run_once()
            if n:
                print(f"[retention] 保存期間を過ぎた記録を {n:,}件 消しました")
        except Exception as e:      # 他の書き込みと重なったときなど。次の回でやり直す
            print(f"[retention] 削除に失敗: {type(e).__name__}: {e}")
        _wake.wait(INTERVAL_SEC)


def start() -> None:
    """何度呼んでも、動くスレッドは 1 つだけ。"""
    global _thread
    with _thread_lock:
        if _thread is None or not _thread.is_alive():
            _thread = threading.Thread(target=_loop, daemon=True, name="retention")
            _thread.start()


def run_soon() -> None:
    """次の回を待たずに、裏のスレッドで今すぐ始める。"""
    start()
    _wake.set()
