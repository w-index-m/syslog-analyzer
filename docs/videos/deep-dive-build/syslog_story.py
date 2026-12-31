"""syslog の動画に出す数字を確かめる。動画と同じ場面のログを作り、実際の判定に通す。

  python3 syslog_story.py          一時 DB を使うので、手元の syslog.db には触れない
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import test_syslog_detection as t  # noqa: E402  ログの組み立てと一時 DB を借りる

acs, fj, lt = t.acs, t.fj, t.lt


def show(title, *groups):
    print(f"\n== {title}")
    for g in groups:
        for a in g or [{"detail": "（警告なし）"}]:
            print("  ", a.get("severity") or a.get("level") or "-", "|", a.get("title", ""), "|", a.get("detail") or a.get("template"))


def logins(title, logs):
    t.clear()
    t.put(logs)
    show(title, acs.get_brute_force_alerts(1), acs.get_distributed_alerts(1), acs.get_breach_suspected_alerts(1))


logins("1台から12回失敗", [(30 - i, t.ssh("web-01", "203.0.113.50")) for i in range(12)])
many = [(50 - i * 0.7, t.ssh("web-01", f"198.51.100.{i + 1}")) for i in range(60)]
logins("60個のIPから1回ずつ失敗", many)
logins("1個のIPから、60台へ1回ずつ失敗", [(50 - i * 0.7, t.ssh(f"srv-{i + 1:02d}", "203.0.113.50")) for i in range(60)])
logins("6回失敗したあと成功", [(20 - i, t.ssh("web-01", "203.0.113.50")) for i in range(6)]
       + [(10, t.ssh("web-01", "203.0.113.50", True))])
logins("打ち間違い2回のあと成功（普段の動き）", [(20, t.ssh("web-01", "10.0.0.8", user="sato")), (19, t.ssh("web-01", "10.0.0.8", user="sato")),
                                    (18, t.ssh("web-01", "10.0.0.8", True, "sato"))])

for name, traffic, ips in (("FortiGate", t.fgt_traffic, t.fgt_ips), ("Palo Alto", t.pa_traffic, t.pa_threat)):
    t.clear()
    t.put([(20, ips("203.0.113.66", "10.0.0.20")), (18, traffic("10.0.0.20", "203.0.113.66", 4444))])
    show(f"{name}: 攻撃の検知後に、狙われた側から接続", fj.analyze(1)["findings"])
    t.clear()
    t.put([(18, traffic("10.0.0.20", "203.0.113.66", 4444))])
    show(f"{name}: 同じ接続だけ（検知なし）", fj.analyze(1)["findings"])

t.clear()
usual = [(60 * 30 - i * 10, f"<78>Dec 26 10:00:01 web-01 CRON[{900 + i}]: (root) CMD (/usr/local/bin/backup.sh)") for i in range(150)]
t.put(usual + [(5, "<86>Dec 26 10:00:01 web-01 useradd[4242]: new user: name=support2, UID=0, GID=0, home=/root, shell=/bin/bash")])
while lt.update():
    pass
show("初めて出た型のログ", lt.get_new_templates(1))
