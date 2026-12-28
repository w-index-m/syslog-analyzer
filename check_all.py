#!/usr/bin/env python3
"""
朝の全スクリプトチェック。

以下を順番に検証する（すべて読み取り専用・副作用なし）:
  1. 構文チェック   - リポジトリ直下の全 .py ファイルが py_compile を通るか
  2. テストスイート - test_analysis.py (pytest) が全件パスするか
  3. IPSシグネチャ  - ips_signatures.json / ips_signatures_imported.json が
                      正しいJSONで、各パターンが実際の読み込みと同じ
                      encode("utf-8") 経由で re.compile できるか
  4. IPS検知テスト  - test_ips_signatures.py で、攻撃らしい要求に当たり
                      普通の要求に当たらないか
  5. 内蔵検知エンジン - test_detection_engine.py で、ルール条件・振る舞い検知・
                      TLSの外側の検知が当たり、普通の通信に当たらないか
  6. テスト pcap    - check_test_pcaps.py --no-external で、test_pcaps/ の攻撃 pcap に
                      当たり、普通の通信の pcap に当たらないか（Suricata/Snort は使わない）
  7. パケットの読み取り - test_packet_core.py で、IPv6・リンク種別・分割された攻撃・
                      通信の向き・スキャンの判定条件が正しいか
  8. syslog の判定   - test_syslog_detection.py で、不正ログイン・ファイアウォール・
                      初めて出たログの型の判定が当たり、普段の動きに当たらないか
  9. リスクのまとめ   - test_risk_summary.py で、攻撃がリスクとして載り、普通の通信や
                      外部の攻撃元を「感染」と言わないか
 10. 期間と自動削除   - test_retention.py で、「直近○時間」が日本時間でも正しく、
                      期間を過ぎた記録だけが消えるか

実行:  python3 check_all.py
終了コード: 全チェック合格時 0 / いずれか失敗時 1
"""
import json
import re
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).parent
SIGNATURE_FILES = ["ips_signatures.json", "ips_signatures_imported.json"]


class Result:
    def __init__(self, name):
        self.name = name
        self.ok = True
        self.detail = ""
        self.elapsed = 0.0


def check_syntax() -> Result:
    r = Result("構文チェック")
    t0 = time.time()
    py_files = sorted(REPO_ROOT.glob("*.py"))
    failures = []
    for f in py_files:
        proc = subprocess.run(
            [sys.executable, "-m", "py_compile", str(f)],
            capture_output=True, text=True,
        )
        if proc.returncode != 0:
            failures.append((f.name, proc.stderr.strip().splitlines()[-1] if proc.stderr else "不明なエラー"))
    r.elapsed = time.time() - t0
    if failures:
        r.ok = False
        r.detail = "\n".join(f"  - {name}: {err}" for name, err in failures)
    else:
        r.detail = f"{len(py_files)}/{len(py_files)} ファイルOK"
    return r


def check_tests() -> Result:
    r = Result("テストスイート")
    t0 = time.time()
    test_file = REPO_ROOT / "test_analysis.py"
    if not test_file.exists():
        r.ok = False
        r.detail = "test_analysis.py が見つかりません"
        r.elapsed = time.time() - t0
        return r
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", str(test_file)],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    r.elapsed = time.time() - t0
    last_line = next((ln for ln in reversed(proc.stdout.strip().splitlines()) if ln.strip()), "")
    if proc.returncode != 0:
        r.ok = False
        tail = "\n".join(proc.stdout.strip().splitlines()[-15:])
        r.detail = f"{last_line}\n{tail}"
    else:
        r.detail = last_line
    return r


def check_ips_signatures() -> Result:
    r = Result("IPSシグネチャ")
    t0 = time.time()
    problems = []
    checked_any = False
    total_sigs = 0
    for fname in SIGNATURE_FILES:
        path = REPO_ROOT / fname
        if not path.exists():
            continue
        checked_any = True
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception as e:
            problems.append(f"{fname}: JSON解析エラー: {e}")
            continue
        sigs = doc.get("signatures", [])
        total_sigs += len(sigs)
        for sig in sigs:
            sig_id = sig.get("id", "?")
            pattern = sig.get("pattern", "")
            try:
                re.compile(pattern.encode("utf-8"))
            except Exception as e:
                problems.append(f"{fname}: シグネチャ「{sig_id}」のパターン不正: {e}")
    # README の件数が、同梱の件数とずれていないか
    builtin = REPO_ROOT / "ips_signatures.json"
    if builtin.exists():
        n = len(json.loads(builtin.read_text(encoding="utf-8")).get("signatures", []))
        for fname in ("README.md", "README.en.md"):
            if f"Signatures-{n}%20" not in (REPO_ROOT / fname).read_text(encoding="utf-8"):
                problems.append(f"{fname}: シグネチャの件数が同梱の {n} 件と違います")
    r.elapsed = time.time() - t0
    if not checked_any:
        r.ok = False
        r.detail = "シグネチャファイルが見つかりません"
    elif problems:
        r.ok = False
        r.detail = "\n".join(f"  - {p}" for p in problems)
    else:
        r.detail = f"{total_sigs}件のシグネチャすべて正常"
    return r


def check_ips_detection() -> Result:
    r = Result("IPS検知テスト")
    t0 = time.time()
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "test_ips_signatures.py")],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    r.elapsed = time.time() - t0
    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    r.ok = proc.returncode == 0
    r.detail = "\n".join([lines[-1] if lines else "出力なし"] + [f"  - {ln}" for ln in lines[:-1]])
    return r


def check_detection_engine() -> Result:
    return _run_check_script("内蔵検知エンジン", "test_detection_engine.py")


def check_packet_core() -> Result:
    return _run_check_script("パケットの読み取り", "test_packet_core.py")


def check_syslog_detection() -> Result:
    return _run_check_script("syslog の判定", "test_syslog_detection.py")


def check_risk_summary() -> Result:
    return _run_check_script("リスクのまとめ", "test_risk_summary.py")


def check_retention() -> Result:
    return _run_check_script("期間と自動削除", "test_retention.py")


def _run_check_script(name: str, script: str) -> Result:
    r = Result(name)
    t0 = time.time()
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / script)],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    r.elapsed = time.time() - t0
    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    r.ok = proc.returncode == 0
    fails = [ln for ln in lines if "[NG]" in ln or "[FAIL]" in ln]
    r.detail = "\n".join([lines[-1] if lines else "出力なし"] + [f"  - {ln.strip()}" for ln in fails])
    return r


def check_test_pcaps() -> Result:
    r = Result("テスト pcap")
    t0 = time.time()
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "check_test_pcaps.py"), "--no-external"],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    r.elapsed = time.time() - t0
    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip() and not ln.startswith("[ips]")]
    r.ok = proc.returncode == 0
    bad = [ln for ln in lines if " MISS" in ln or " FP" in ln or " ERR" in ln]
    r.detail = "\n".join([lines[-1] if lines else "出力なし"] + [f"  - {ln.strip()}" for ln in bad])
    return r


def print_result(r: Result):
    status = "PASS" if r.ok else "FAIL"
    print(f"[{status}] {r.name:<14} {r.detail.splitlines()[0]:<40} ({r.elapsed:.1f}s)")
    if not r.ok:
        for line in r.detail.splitlines()[1:]:
            print(line)


def main():
    t0 = time.time()
    results = [check_syntax(), check_tests(), check_ips_signatures(), check_ips_detection(),
               check_detection_engine(), check_test_pcaps(), check_packet_core(),
               check_syslog_detection(), check_risk_summary(),
               check_retention()]
    print("=" * 70)
    for r in results:
        print_result(r)
    elapsed = time.time() - t0
    passed = sum(1 for r in results if r.ok)
    print("-" * 70)
    overall = "PASS" if passed == len(results) else "FAIL"
    print(f"結果: {overall}  ({passed}/{len(results)} チェック合格, {elapsed:.1f}s)")
    print("=" * 70)
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
