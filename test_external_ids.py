#!/usr/bin/env python3
"""
外部IDS連携（external_ids.py）のテスト。

samples/external_ids/ のサンプル出力（Suricata eve.json・fast.log、Snort 2 fast、
Snort 3 alert_json）を読み、件数・列・重大度・集約・突き合わせを確かめる。
suricata / snort が入っている環境では、scen_pcap_showcase.pcap を実際に読ませる確認も行う
（入っていなければその部分は飛ばす）。dpkt は不要。

実行:  python3 test_external_ids.py
"""
import sys
from pathlib import Path

import external_ids as ei

HERE = Path(__file__).parent
SAMPLES = HERE / "samples" / "external_ids"
PCAP = HERE / "scen_pcap_showcase.pcap"

failures = []


def check(cond, label):
    print(("  ok   " if cond else "  NG   ") + label)
    if not cond:
        failures.append(label)


def read(name):
    return (SAMPLES / name).read_bytes()


print("Suricata eve.json")
r = ei.parse_ids_output(read("suricata_eve_sample.json"), "eve.json")
check(len(r["alerts"]) == 5, "alert 行だけを 5 件読む（dns 行は数えない）")
check(r["engines"] == {"Suricata": 5}, "エンジン名が Suricata")
check(r["skipped"] == 0, "読めない行がない")
a = next(x for x in r["alerts"] if x["sid"] == 9000001)
check(a["src"] == "192.168.1.110" and a["dst"] == "192.168.1.200" and a["dst_port"] == 80,
      "送信元・宛先・宛先ポート")
check(a["sig_id"] == "1:9000001:1" and a["msg"].startswith("DEMO Nimda"), "ルールIDとメッセージ")
check(a["severity"] == "high" and a["classification"] == "Web Application Attack",
      "severity 1 は high、分類はそのまま")

print("Suricata fast.log")
r = ei.parse_ids_output(read("suricata_fast_sample.log"), "fast.log")
check(len(r["alerts"]) == 5 and r["formats"] == {"fast": 5}, "fast 形式を 5 件読む")
check(r["engines"] == {"Suricata": 5}, "日付の形から Suricata と判別")
tftp = [x for x in r["alerts"] if x["sid"] == 9000002]
check(len(tftp) == 2 and tftp[0]["dst_port"] == 69 and tftp[0]["protocol"] == "UDP", "UDP/69 の行")
check(tftp[0]["severity"] == "high", "Priority: 1 は high")

print("Snort 2 fast")
r = ei.parse_ids_output(read("snort2_fast_sample.log"), "alert")
check(len(r["alerts"]) == 6 and r["engines"] == {"Snort": 6}, "6 件・エンジン名 Snort")
icmp = [x for x in r["alerts"] if x["protocol"] == "ICMP"]
check(len(icmp) == 3 and icmp[0]["dst_port"] is None, "ICMP はポートなし")
check(icmp[0]["severity"] == "medium", "Priority: 2 は medium")

print("Snort 3 alert_json")
r = ei.parse_ids_output(read("snort3_alert_json_sample.txt"), "alert_json.txt")
check(len(r["alerts"]) == 4 and r["engines"] == {"Snort 3": 4}, "4 件・エンジン名 Snort 3")
d = next(x for x in r["alerts"] if x["dst"] == "192.168.1.202")
check(d["sid"] == 9000001 and d["dst_port"] == 80 and d["src_port"] == 3141,
      "既定の列（rule・src_ap・dst_ap）だけの行も読める")
v6 = next(x for x in r["alerts"] if x["dst"] == "2001:db8::20")
check(v6["dst_port"] == 8080, "IPv6 の宛先とポート")
check(v6["severity"] == "critical", "管理者権限奪取の分類は critical に上げる")
check(v6["cve"] == "CVE-2021-44228", "メッセージから CVE を取り出す")

print("自動判別・異常系")
mixed = read("suricata_eve_sample.json") + b"\n" + read("snort3_alert_json_sample.txt") + b"\nnot an alert\n{broken"
r = ei.parse_ids_output(mixed)
check(r["engines"] == {"Suricata": 5, "Snort 3": 4}, "混ざったファイルも行ごとに判別")
check(r["skipped"] == 2, "読めない行を数える")
check(ei.parse_ids_output(b"")["alerts"] == [], "空のファイル")
check(ei.parse_ids_output(read("suricata_eve_sample.json"), max_events=2)["truncated"], "上限で打ち切る")
check(ei.split_addr_port("[2001:db8::1]:443") == ("2001:db8::1", 443), "角括弧つき IPv6")
check(ei.split_addr_port("2001:db8::1", "ICMP") == ("2001:db8::1", None), "ICMP の IPv6")

print("集約・上位ルール・突き合わせ")
eve = ei.parse_ids_output(read("suricata_eve_sample.json"))["alerts"]
agg = ei.aggregate_alerts(eve + eve)
check(len(agg) == 5 and all(g["count"] == 2 for g in agg), "同じ通信・同じルールはまとめて数える")
top = ei.top_signatures(agg)
check(top[0]["sig_id"] == "1:9000001:1" and top[0]["count"] == 6, "ルール別の件数")
builtin = [{"src": "192.168.1.110", "dst": "192.168.1.200", "dst_port": 80, "category": "WORM-NIMDA"},
           {"src": "10.0.0.1", "dst": "10.0.0.2", "dst_port": 443, "category": "X"}]
cmp_ = ei.compare_with_builtin(agg, builtin)
check((cmp_["both"], cmp_["external_only"], cmp_["builtin_only"]) == (1, 4, 1), "両方・外部のみ・組み込みのみ")

print("ルールセットの取得（ダウンロードは差し替えて試す）")
import io
import os
import tarfile
import tempfile


def _tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, body in files.items():
            data = body.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


_demo = (SAMPLES / "demo.rules").read_text()
_tgz = _tar({"rules/emerging-demo.rules": _demo, "rules/classification.config": "x",
             "rules/emerging-off.rules": "# alert tcp any any -> any any (sid:1;)\n"})
_tmp_rules = tempfile.mkdtemp(prefix="ids_rules_test_")
os.environ["IDS_RULES_DIR"] = _tmp_rules
_calls = []
_orig_download = ei._download


def _fake_download(url, timeout=60):
    _calls.append(url)
    if "suricata-7.0.3/" in url:
        raise OSError("404")
    return _tgz


ei._download = _fake_download
fr = ei.fetch_rules("et_open", "7.0.3")
check(fr["ok"] and not fr["cached"] and fr["rules"] == 2, "tar.gz の *.rules をつないで有効なルール 2 件")
check(len(_calls) == 2 and "suricata-7.0/" in _calls[1], "版の名前で無ければ 7.0 の配布先を試す")
check(Path(fr["path"]).parent == Path(_tmp_rules), "IDS_RULES_DIR に保存")
fr2 = ei.fetch_rules("et_open", "7.0.3")
check(fr2["cached"] and len(_calls) == 2, "24 時間以内はダウンロードしない")


def _fail(url, timeout=60):
    raise OSError("network down")


ei._download = _fail
fr3 = ei.fetch_rules("et_open", "7.0.3", force=True)
check(fr3["ok"] and fr3["cached"] and "前回のルール" in fr3["error"], "取得に失敗しても前回のルールを使う")
fr4 = ei.fetch_rules("snort3_community")
check(not fr4["ok"] and "network down" in fr4["error"], "キャッシュも無ければ失敗を返す")
ei._download = _orig_download

st = ei.engine_status()
if st["suricata"]["path"]:
    print(f"Suricata {st['suricata']['version']} を実行")
    rr = ei.run_suricata(PCAP.read_bytes(), rules_path=str(SAMPLES / "demo.rules"))
    check(rr["ok"] and rr["engines"].get("Suricata") == 5, "demo.rules で 5 件検知")
    rc = ei.run_suricata(PCAP.read_bytes(), low_memory=True)
    check(rc["ok"] and rc["engines"].get("Suricata") == 5 and "-S" in rc["command"]
          and "detect.profile=low" in rc["command"], "取得済みルールを自動で使い、省メモリ設定で動く")
    bad = ei.run_suricata(PCAP.read_bytes(), rules_path=str(SAMPLES / "nope.rules"))
    check(not bad["ok"] and "見つかりません" in bad["error"], "無いルールファイルはエラー")
else:
    print("suricata が無いので実行テストは飛ばします")
if st["snort"]["path"]:
    print(f"Snort {st['snort']['version']} を実行")
    rr = ei.run_snort(PCAP.read_bytes())
    check(rr["ok"], "エラーなく終わる")
    check(all(x["engine"].startswith("Snort") for x in rr["alerts"]), "エンジン名が Snort n")
else:
    print("snort が無いので実行テストは飛ばします")

print()
if failures:
    print(f"NG {len(failures)} 件")
    sys.exit(1)
print("すべて OK")
