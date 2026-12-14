#!/usr/bin/env python3
"""
テスト用 pcap（test_pcaps/*.pcap）で、検知が当たるか・普通の通信で誤検知しないかを確かめる。

  1. syslog-analyzer（pcap_analyzer.analyze_pcap）: 各シナリオで当たるべき検知が出るか。
     benign_*.pcap では検知系の結果が 1 件も出ないか
  2. 内蔵ルールエンジン: test_pcaps/test.rules を取り込んで、当たるべき sid が出るか
  3. Suricata / Snort 2（インストールされていれば）: 同じ test.rules で同じ pcap を読み、
     当たるべき sid が出るか（無ければ「未実行」と表示するだけで失敗にはしない）

実行:
  python3 check_test_pcaps.py             # 確認だけ
  python3 check_test_pcaps.py --regen     # pcap を作り直してから確認
  python3 check_test_pcaps.py --markdown test_pcaps/RESULTS.md   # 結果表を書き出す
  python3 check_test_pcaps.py --no-external                      # Suricata/Snort を使わない
終了コード: すべて期待どおりなら 0、1 つでも外れたら 1

Check the synthetic test pcaps: expected detections hit, benign traffic stays quiet.
Suricata / Snort 2 are used only when installed.
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).parent
PCAP_DIR = REPO / "test_pcaps"
RULES = PCAP_DIR / "test.rules"
sys.path.insert(0, str(PCAP_DIR))

import scenarios  # noqa: E402


def regen():
    for name, *_rest in scenarios.SCENARIOS:
        build = _rest[2]
        (PCAP_DIR / f"{name}.pcap").write_bytes(scenarios.write_pcap(build()))
    print(f"{len(scenarios.SCENARIOS)} 個の pcap を作り直しました: {PCAP_DIR}")


def _match(entry: dict, cond: dict) -> bool:
    return all(entry.get(k) == v for k, v in cond.items())


def _load_test_rules(pa):
    """test.rules を内蔵エンジン用に取り込み、pcap_analyzer のシグネチャに足す"""
    import ips_rule_import
    sigs = ips_rule_import.import_rules_text(RULES.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "imported.json"
        ips_rule_import.save_imported(sigs, p)
        loaded = pa._load_signatures_from(p)
    pa._IPS_SIGNATURES = [s for s in pa._IPS_SIGNATURES if not s["id"].startswith("IMPORT-SID-8")] + loaded
    return {int(s["id"].rsplit("-", 1)[1]) for s in loaded}


def run_builtin():
    import pcap_analyzer as pa
    imported = _load_test_rules(pa)
    bad_ja3 = pa._compute_ja3(scenarios.client_hello("cdn.example.net", scenarios.BAD_JA3_CIPHERS))["ja3"]
    out = {}
    for name, _ja, _en, _b, expect, sids in scenarios.SCENARIOS:
        data = (PCAP_DIR / f"{name}.pcap").read_bytes()
        added = name == "attack_tls_bad_ja3" and bad_ja3 not in pa._TLS_INDICATORS["ja3"]
        if added:
            pa._TLS_INDICATORS["ja3"][bad_ja3] = "テスト用の指紋 / test fingerprint"
        try:
            res = pa.analyze_pcap(data)
        finally:
            if added:
                pa._TLS_INDICATORS["ja3"].pop(bad_ja3, None)
        if res.get("error"):
            out[name] = {"error": res["error"]}
            continue
        builtin_alerts = [a for a in res["ips_alerts"] if not a["sig_id"].startswith("IMPORT-SID-")]
        res_b = dict(res, ips_alerts=builtin_alerts)
        missed = [f"{k}{c}" for k, c in expect if not any(_match(e, c) for e in res_b.get(k, []))]
        expected_keys = {k for k, _ in expect}
        expected_sigs = {c.get("sig_id") for k, c in expect if k == "ips_alerts"}
        extra = []
        for k in scenarios.ALERT_KEYS:
            for e in res_b.get(k, []):
                if k == "ips_alerts":
                    if e["sig_id"] not in expected_sigs:
                        extra.append(f"ips:{e['sig_id']}")
                elif k not in expected_keys:
                    extra.append(f"{k}:{e.get('type') or e.get('domain') or e.get('src') or e.get('client') or ''}")
        rule_sids = sorted({int(a["sig_id"].rsplit("-", 1)[1]) for a in res["ips_alerts"]
                            if a["sig_id"].startswith("IMPORT-SID-8")})
        out[name] = {"missed": missed, "extra": sorted(set(extra)), "rule_sids": rule_sids}
    return out, imported


def _suricata(pcap: Path):
    with tempfile.TemporaryDirectory() as d:
        cmd = ["suricata", "-r", str(pcap), "-S", str(RULES), "-l", d, "-k", "none",
               "--set", "outputs.1.eve-log.types.0.alert.payload=no",
               "--set", "logging.outputs.0.console.enabled=no"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        eve = Path(d) / "eve.json"
        if not eve.exists():
            return None, (proc.stderr or proc.stdout)[-300:]
        sids, anomalies = set(), []
        for line in eve.read_text().splitlines():
            ev = json.loads(line)
            if ev.get("event_type") == "alert":
                sids.add(ev["alert"]["signature_id"])
            elif ev.get("event_type") == "anomaly":
                a = ev["anomaly"]
                anomalies.append(a.get("event") or a.get("type"))
        return {"sids": sorted(sids), "anomalies": sorted(set(anomalies))}, ""


_SNORT_CONF = """
config classification: web-application-attack,Web Application Attack,1
config classification: attempted-admin,Attempted Administrator Privilege Gain,1
config classification: web-application-activity,Access to a potentially vulnerable web application,2
config classification: trojan-activity,A Network Trojan was detected,1
config classification: misc-activity,Misc activity,3
config classification: policy-violation,Potential Corporate Privacy Violation,1
config classification: attempted-recon,Attempted Information Leak,2
config classification: attempted-dos,Attempted Denial of Service,2
config classification: bad-unknown,Potentially Bad Traffic,2
config classification: attempted-user,Attempted User Privilege Gain,1
config checksum_mode: all
config disable_decode_alerts
preprocessor stream5_global: track_tcp yes, track_udp yes, track_icmp yes
preprocessor stream5_tcp: policy first, ports both all
preprocessor stream5_udp
preprocessor stream5_icmp
include {rules}
"""


def _snort(pcap: Path, conf: Path):
    proc = subprocess.run(["snort", "-q", "-c", str(conf), "-r", str(pcap), "-A", "console", "-k", "none", "-N"],
                          capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout)[-300:]
    sids = sorted({int(m) for m in re.findall(r"\[1:(\d+):\d+\]", proc.stdout + proc.stderr)})
    return {"sids": sids}, ""


def run_external():
    out = {"suricata": None, "snort": None, "versions": {}}
    if shutil.which("suricata"):
        out["versions"]["suricata"] = subprocess.run(["suricata", "-V"], capture_output=True, text=True).stdout.strip()
        out["suricata"] = {}
        for name, *_ in scenarios.SCENARIOS:
            r, err = _suricata(PCAP_DIR / f"{name}.pcap")
            out["suricata"][name] = r if r is not None else {"error": err}
    if shutil.which("snort"):
        v = subprocess.run(["snort", "-V"], capture_output=True, text=True)
        m = re.search(r"Version\s+([\d.]+)", v.stdout + v.stderr)
        out["versions"]["snort"] = f"Snort {m.group(1) if m else '?'}"
        out["snort"] = {}
        with tempfile.TemporaryDirectory() as d:
            conf = Path(d) / "snort.conf"
            conf.write_text(_SNORT_CONF.format(rules=RULES))
            for name, *_ in scenarios.SCENARIOS:
                r, err = _snort(PCAP_DIR / f"{name}.pcap", conf)
                out["snort"][name] = r if r is not None else {"error": err}
    return out


def _sid_verdict(got, want, attack=False):
    if got is None:
        return "-"
    if "error" in got:
        return "ERR"
    g, w = set(got["sids"]), set(want)
    if not w:
        # 攻撃のシナリオでルールを用意していないものは「-」（ルールなし）
        return ("-" if attack else "OK") if not g else "FP " + ",".join(map(str, sorted(g)))
    miss, extra = w - g, g - w
    if not miss and not extra:
        return "OK"
    s = []
    if miss:
        s.append("MISS " + ",".join(map(str, sorted(miss))))
    if extra:
        s.append("FP " + ",".join(map(str, sorted(extra))))
    return " ".join(s)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--regen", action="store_true")
    ap.add_argument("--no-external", action="store_true")
    ap.add_argument("--markdown")
    args = ap.parse_args()
    if args.regen:
        regen()

    builtin, imported = run_builtin()
    ext = {"suricata": None, "snort": None, "versions": {}} if args.no_external else run_external()

    fails = 0
    rows = []
    for name, ja, en, _b, expect, sids in scenarios.SCENARIOS:
        b = builtin[name]
        atk = name.startswith("attack")
        if "error" in b:
            v_b = "ERR"
        elif name.startswith("benign"):
            v_b = "OK" if not b["extra"] else "FP " + ", ".join(b["extra"])
        else:
            v_b = "OK" if not b["missed"] else "MISS " + ", ".join(b["missed"])
        # 内蔵エンジンが取り込めないルール（content も pcre も無い、ヘッダーと flags だけのもの）は
        # 「未対応」と表示し、失敗には数えない
        if sids and not set(sids) & imported:
            v_r = "N/A"
        else:
            v_r = _sid_verdict({"sids": b.get("rule_sids", [])}, [x for x in sids if x in imported], atk)
        v_s = _sid_verdict((ext["suricata"] or {}).get(name), sids, atk) if ext["suricata"] is not None else "-"
        v_n = _sid_verdict((ext["snort"] or {}).get(name), sids, atk) if ext["snort"] is not None else "-"
        note = ""
        if not name.startswith("benign") and b.get("extra"):
            note = "other: " + ", ".join(b["extra"])
        an = ((ext["suricata"] or {}).get(name) or {}).get("anomalies")
        if an:
            note = (note + " / " if note else "") + "suricata anomaly: " + ", ".join(an)
        for v in (v_b, v_r, v_s, v_n):
            if v not in ("OK", "-", "N/A"):
                fails += 1
        rows.append((name, ja, en, v_b, v_r, v_s, v_n, ",".join(map(str, sids)) or "-", note))

    w = max(len(r[0]) for r in rows)
    print(f"{'pcap':<{w}}  builtin  rules  suricata  snort")
    for r in rows:
        print(f"{r[0]:<{w}}  {r[3]:<7}  {r[4]:<5}  {r[5]:<8}  {r[6]:<5}  {r[8]}")
    n_all = len(re.findall(r"^alert ", RULES.read_text(encoding="utf-8"), re.M))
    print(f"内蔵エンジンが取り込めたテストルール: {len(imported)}/{n_all} 本（N/A は取り込めないルール）/ versions: {ext['versions'] or '(external engines not run)'}")
    print("外れ: " + str(fails) if fails else "すべて期待どおり")

    if args.markdown:
        _write_markdown(Path(args.markdown), rows, ext["versions"])
    return 1 if fails else 0


def _write_markdown(path: Path, rows, versions):
    vs = ", ".join(versions.values()) or "Suricata / Snort: not run"
    lines = ["<!-- check_test_pcaps.py --markdown で生成 / generated -->", "",
             f"Engines: syslog-analyzer (built-in), {vs}", "",
             "| pcap | 内容 / What | syslog-analyzer | 内蔵ルールエンジン / built-in rules | Suricata | Snort 2 | sid | 備考 / notes |",
             "|---|---|---|---|---|---|---|---|"]
    for name, ja, en, v_b, v_r, v_s, v_n, sids, note in rows:
        lines.append(f"| {name} | {ja} / {en} | {v_b} | {v_r} | {v_s} | {v_n} | {sids} | {note} |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"結果表を書き出しました: {path}")


if __name__ == "__main__":
    sys.exit(main())
