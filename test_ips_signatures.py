#!/usr/bin/env python3
"""
IPS シグネチャ（ips_signatures.json）の検知テスト。

ネットワーク機器・業務サーバーを狙う攻撃のシグネチャについて、
攻撃らしい要求には当たり、普通の要求には当たらないことを確かめる。
pcap_analyzer.scan_ips_signatures と同じく、先頭 2000 バイトと
その URL デコード版の両方で照合する（dpkt は不要）。

実行:  python3 test_ips_signatures.py
"""
import json
import re
import sys
import urllib.parse
from pathlib import Path

SIGS = {
    s["id"]: re.compile(s["pattern"].encode("utf-8"))
    for s in json.loads((Path(__file__).parent / "ips_signatures.json").read_text(encoding="utf-8"))["signatures"]
}


def hits(payload: bytes) -> set:
    chunk = payload[:2000]
    decoded = urllib.parse.unquote_to_bytes(chunk)
    return {i for i, r in SIGS.items() if r.search(chunk) or r.search(decoded)}


# (シグネチャID, 当たるべき要求, 当たってはいけない要求)
CASES = [
    ("CVE-F5-ICONTROL-AUTHBYPASS",
     b"POST /mgmt/tm/util/bash HTTP/1.1\r\nHost: 192.0.2.10\r\nConnection: keep-alive, X-F5-Auth-Token\r\nX-F5-Auth-Token: a\r\nAuthorization: Basic YWRtaW46\r\n\r\n{\"command\":\"run\",\"utilCmdArgs\":\"-c id\"}",
     b"GET /mgmt/tm/sys/version HTTP/1.1\r\nHost: 192.0.2.10\r\nConnection: keep-alive\r\nX-F5-Auth-Token: ABCDEF\r\n\r\n"),
    ("CVE-F5-TMUI-RCE",
     b"GET /tmui/login.jsp/..;/tmui/locallb/workspace/fileRead.jsp?fileName=/etc/hosts HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n",
     b"GET /tmui/login.jsp HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n"),
    ("CVE-FORTIOS-SSLVPN-TRAVERSAL",
     b"GET /remote/fgt_lang?lang=/../../../..//////////dev/cmdb/sslvpn_websession HTTP/1.1\r\nHost: 192.0.2.20\r\n\r\n",
     b"GET /remote/fgt_lang?lang=en HTTP/1.1\r\nHost: 192.0.2.20\r\n\r\n"),
    ("CVE-FORTIOS-AUTHBYPASS",
     b"PUT /api/v2/cmdb/system/admin/admin HTTP/1.1\r\nHost: 192.0.2.20\r\nUser-Agent: Report Runner\r\nForwarded: for=\"[127.0.0.1]:8000\";by=\"[127.0.0.1]:9000\"\r\nContent-Type: application/json\r\n\r\n{\"ssh-public-key1\":\"ssh-rsa AAAA\"}",
     b"GET /api/v2/cmdb/system/admin HTTP/1.1\r\nHost: 192.0.2.20\r\nUser-Agent: Mozilla/5.0\r\nAuthorization: Bearer x\r\n\r\n"),
    ("CVE-PANOS-GP-SESSID",
     b"POST /ssl-vpn/hipreport.esp HTTP/1.1\r\nHost: 192.0.2.30\r\nCookie: SESSID=/../../../opt/panlogs/tmp/device_telemetry/minute/aaa`curl${IFS}x`\r\n\r\n",
     b"POST /ssl-vpn/hipreport.esp HTTP/1.1\r\nHost: 192.0.2.30\r\nCookie: SESSID=5f3a9c1e2b; lang=ja\r\n\r\n"),
    ("CVE-IOSXE-WEBUI",
     b"POST /webui/logoutconfirm.html?logon_hash=1 HTTP/1.1\r\nHost: 192.0.2.40\r\n\r\n",
     b"GET /webui/ HTTP/1.1\r\nHost: 192.0.2.40\r\n\r\n"),
    ("CVE-CITRIX-ADC-TRAVERSAL",
     b"GET /vpn/../vpns/cfg/smb.conf HTTP/1.1\r\nHost: 192.0.2.50\r\n\r\n",
     b"GET /vpn/index.html HTTP/1.1\r\nHost: 192.0.2.50\r\n\r\n"),
    ("CVE-IVANTI-ICS",
     b"GET /api/v1/totp/user-backup-code/../../system/system-information HTTP/1.1\r\nHost: 192.0.2.60\r\n\r\n",
     b"POST /api/v1/totp/user-backup-code HTTP/1.1\r\nHost: 192.0.2.60\r\n\r\n"),
    ("CVE-CONFLUENCE-OGNL",
     b"GET /%24%7B%40java.lang.Runtime%40getRuntime%28%29.exec%28%22id%22%29%7D/ HTTP/1.1\r\nHost: 192.0.2.70\r\n\r\n",
     b"GET /display/TEAM/Home HTTP/1.1\r\nHost: 192.0.2.70\r\n\r\n"),
    ("CVE-SPRING4SHELL",
     b"POST /app/greeting HTTP/1.1\r\nHost: 192.0.2.80\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nclass.module.classLoader.resources.context.parent.pipeline.first.pattern=x",
     b"POST /app/greeting HTTP/1.1\r\nHost: 192.0.2.80\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nname=class&module=report"),
    ("CVE-MOVEIT-SQLI",
     b"POST /moveitisapi/moveitisapi.dll?action=m2 HTTP/1.1\r\nHost: 192.0.2.90\r\n\r\n",
     b"GET /human.aspx HTTP/1.1\r\nHost: 192.0.2.90\r\n\r\n"),
    ("CVE-EXCHANGE-PROXYLOGON",
     b"POST /ecp/y.js HTTP/1.1\r\nHost: 192.0.2.100\r\nCookie: X-AnonResource=true; X-AnonResource-Backend=localhost/ecp/default.flt?~3; X-BEResource=localhost/owa/auth/logon.aspx?~3\r\n\r\n",
     b"GET /owa/auth/logon.aspx HTTP/1.1\r\nHost: 192.0.2.100\r\nCookie: ClientId=ABC; PrivateComputer=true\r\n\r\n"),
    ("CVE-EXCHANGE-PROXYLOGON",
     b"GET /autodiscover/autodiscover.json?@evil.example/mapi/nspi/?&Email=autodiscover/autodiscover.json%3F@evil.example HTTP/1.1\r\nHost: 192.0.2.100\r\n\r\n",
     b"POST /autodiscover/autodiscover.xml HTTP/1.1\r\nHost: 192.0.2.100\r\n\r\n"),
]


def main() -> int:
    fails = []
    for sid, bad, good in CASES:
        if sid not in SIGS:
            fails.append(f"{sid}: ips_signatures.json にありません")
            continue
        if sid not in hits(bad):
            fails.append(f"{sid}: 攻撃らしい要求に当たりません")
        if sid in hits(good):
            fails.append(f"{sid}: 普通の要求に当たりました（誤検知）")
    for f in fails:
        print("[FAIL]", f)
    print(f"{len(CASES) * 2 - len(fails)}/{len(CASES) * 2} 件 OK（シグネチャ合計 {len(SIGS)} 件）")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
