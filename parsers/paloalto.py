"""
Palo Alto Networks (PAN-OS) syslog パーサー

PAN-OS のログはカンマ区切り(CSV)。ヘッダ後のフィールド構成:
  FUTURE_USE, RecvTime, SerialNumber, Type, Subtype/ContentVer, ...
  Type は TRAFFIC / THREAT / SYSTEM / CONFIG / HIP-MATCH / GLOBALPROTECT など。

ログ形式例:
  <14>Jul  4 10:00:00 PA-VM 1,2024/07/04 10:00:00,001801000000,TRAFFIC,end,2049,...,10.0.0.5,203.0.113.1,...,allow,...
  <14>Jul  4 10:00:00 PA-FW 1,2024/07/04 10:00:00,001801000000,THREAT,vulnerability,...,critical,...,drop,...
  <14>Jul  4 10:00:00 PA-FW 1,2024/07/04 10:00:00,001801000000,SYSTEM,general,...,high,...,message
  <14>Jul  4 10:00:00 PA-FW 1,2024/07/04 10:00:00,001801000000,CONFIG,...,admin,...,commit,...

CSV の位置はサブタイプで変わるため、Type と主要キーワードで分類する。
"""
import csv
import ipaddress
import re

PRI_SEVERITY = {
    0: "EMERGENCY", 1: "ALERT", 2: "CRITICAL", 3: "ERROR",
    4: "WARNING", 5: "NOTICE", 6: "INFO", 7: "DEBUG",
}

PANOS_TYPES = {"TRAFFIC", "THREAT", "SYSTEM", "CONFIG", "HIP-MATCH",
               "GLOBALPROTECT", "USERID", "AUTHENTICATION", "DECRYPTION",
               "CORRELATION", "GTP", "SCTP", "URL", "DATA", "WILDFIRE"}

# PAN-OS 重大度語 → severity
PAN_SEVERITY = {
    "critical": "CRITICAL", "high": "ERROR", "medium": "WARNING",
    "low": "NOTICE", "informational": "INFO", "info": "INFO",
}

# ホスト名/本文キーワード
PAN_HOST_KEYWORDS = ["pa-", "palo", "panorama", "pan-os", "panos", "-fw", "gp-"]

# syslog ヘッダを剥がすための正規表現
PAN_HEADER_RE = re.compile(
    r"(?:<(\d+)>)?"
    r"(?:\s*(\w{3}\s+\d{1,2}\s+[\d:]+)\s+)?"
    r"(?:([\w\-\.]+)\s+)?"
    r"(.*)"
)

# CSV 内に Type が含まれるか（先頭付近のフィールド）
_TYPE_RE = re.compile(r"(?:^|,)\s*(TRAFFIC|THREAT|SYSTEM|CONFIG|HIP-MATCH|"
                      r"GLOBALPROTECT|USERID|AUTHENTICATION|DECRYPTION|"
                      r"CORRELATION|URL|WILDFIRE)\s*(?:,|$)", re.IGNORECASE)


_BLOCK_ACTIONS = ("deny", "drop", "reset", "block", "sinkhole", "random-drop", "syncookie")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _split(body: str) -> list[str]:
    """CSV として分ける。引用符の中のカンマでは分けない。"""
    try:
        return [f.strip() for f in next(csv.reader([body]))]
    except (csv.Error, StopIteration):
        return [f.strip() for f in body.split(",")]


def _is_blocked(action: str) -> bool:
    return action.lower().startswith(_BLOCK_ACTIONS)


def read_fields(body: str) -> dict:
    """
    CSV の各欄を名前で引けるようにする。

    PAN-OS の版や転送の設定で欄がずれることがあるため、値の形（IP・ポート番号・
    合計バイト数など）が合うときだけ採用し、合わなければその項目は返さない。
    """
    f = _split(body)
    if len(f) < 5:
        return {}
    log_type = f[3].upper()
    out = {"type": log_type, "subtype": f[4].lower()}

    if log_type in ("TRAFFIC", "THREAT"):
        full = len(f) > 31 and _is_ip(f[7]) and _is_ip(f[8]) and f[24].isdigit() and f[25].isdigit()
        if not full:
            # 欄を省いた形式。並んだ 2 つの IP を送信元・宛先とみなす
            for a, b in zip(f[5:12], f[6:13]):
                if _is_ip(a) and _is_ip(b):
                    out.update(src=a, dst=b)
                    break
            return out
        out.update(src=f[7], dst=f[8], rule=f[11], user=f[12], app=f[14], src_zone=f[16],
                   dst_zone=f[17], session=f[22], sport=f[24], dport=f[25], proto=f[29].lower(),
                   action=f[30].lower())
        if _is_ip(f[10]) and f[10] not in ("0.0.0.0", "::"):
            out["nat_dst"] = f[10]
        if log_type == "THREAT":
            if len(f) > 34:
                out.update(object=f[31], threat=f[32], severity=f[34].lower())
        elif len(f) > 33 and all(x.isdigit() for x in f[31:34]) and int(f[31]) == int(f[32]) + int(f[33]):
            out.update(sent=int(f[32]), received=int(f[33]))
    elif log_type == "SYSTEM" and len(f) > 14:
        out.update(event=f[8].lower(), severity=f[13].lower(), description=f[14])
    elif log_type == "GLOBALPROTECT" and len(f) > 16:
        out.update(event=f[8].lower(), stage=f[9].lower(), user=f[12])
        if _is_ip(f[15]):
            out["src"] = f[15]
        for i in range(17, len(f)):
            if f[i].lower() in ("success", "failure"):
                out.update(status=f[i].lower(), description=f[i - 1])
                break
    return out


def _summary(kv: dict) -> str:
    """欄を読めたログの本文を、人が読める 1 行にする。"""
    if kv["type"] in ("TRAFFIC", "THREAT") and kv.get("action"):
        parts = [kv["threat"]] if kv.get("threat") else []
        parts += [f"{kv['src']} -> {kv['dst']}:{kv['dport']}", f"action={kv['action']}",
                  f"app={kv['app']}", f"rule={kv['rule']}"]
        if kv.get("object"):
            parts.append(kv["object"][:200])
        return " | ".join(parts)
    if kv["type"] == "GLOBALPROTECT" and kv.get("status"):
        text = f"GlobalProtect {kv['event']} {kv['status']}: user={kv['user']} src={kv.get('src', '')}"
        return text + (f" | {kv['description']}" if kv["description"] else "")
    return kv.get("description", "") if kv["type"] == "SYSTEM" else ""


def firewall_event(raw: str) -> dict:
    """通信・脅威ログ 1 行を、機種によらない形にする（firewall_judge.py が使う）。"""
    m = PAN_HEADER_RE.search(raw)
    kv = read_fields((m.group(4) or "").strip()) if m else {}
    if kv.get("type") not in ("TRAFFIC", "THREAT") or "src" not in kv or "action" not in kv:
        return {}
    ev = {k: kv.get(k, "") for k in ("src", "dst", "nat_dst", "proto", "action", "rule", "app", "session")}
    ev.update(kind="traffic" if kv["type"] == "TRAFFIC" else "threat", dport=int(kv["dport"]),
              allowed=not _is_blocked(kv["action"]), sent=kv.get("sent", 0),
              received=kv.get("received", 0))
    if ev["kind"] == "threat":
        if kv["subtype"] == "url" or not kv.get("threat"):
            return {}       # URL フィルタの閲覧記録は脅威ではない
        ev.update(threat=kv["threat"], severity=PAN_SEVERITY.get(kv["severity"], "INFO"))
    return ev


def _is_panos(raw: str) -> bool:
    raw_lower = raw.lower()
    # CSV に PAN-OS の Type フィールドがあり、かつカンマ区切りが多い
    if _TYPE_RE.search(raw) and raw.count(",") >= 4:
        return True
    # ホスト名キーワード + CSV っぽさ
    if any(k in raw_lower for k in PAN_HOST_KEYWORDS) and raw.count(",") >= 4:
        return True
    return False


def parse(raw: str, source_ip: str) -> dict | None:
    if not _is_panos(raw):
        return None

    m = PAN_HEADER_RE.search(raw)
    if not m:
        return None
    pri, timestamp, hostname, body = m.groups()
    body = (body or "").strip()
    fields = _split(body)
    kv = read_fields(body)
    low = body.lower()

    # ログ種別 Type を特定
    tm = _TYPE_RE.search(body)
    log_type = tm.group(1).upper() if tm else "UNKNOWN"

    severity = PRI_SEVERITY.get(int(pri) & 0x07, "INFO") if pri else "INFO"
    tags = ["Palo Alto", f"種別:{log_type}"]

    # PAN-OS 重大度語があれば反映
    for w, sev in PAN_SEVERITY.items():
        if re.search(rf"(?:^|,)\s*{w}\s*(?:,|$)", low):
            severity = sev
            break
    if kv.get("severity") in PAN_SEVERITY:
        severity = PAN_SEVERITY[kv["severity"]]

    # ── 種別ごとの分類 ──
    if log_type == "THREAT":
        tags.append("脅威")
        # 欄を読めたときはサブタイプとアクションの欄で、読めないときは語で判断する
        kind = kv["subtype"] if kv.get("action") else low
        if "vulnerability" in kind:
            tags.append("脆弱性攻撃")
        if "virus" in kind or "wildfire" in kind:
            tags.append("マルウェア")
        if "spyware" in kind:
            tags.append("スパイウェア")
        if kv.get("action"):
            blocked, passed = _is_blocked(kv["action"]), True
            if kind == "flood":
                tags.append("異常検知(DoS)")
            elif kind == "url":
                passed = False      # 閲覧の記録なので、通過していても要確認にはしない
                if blocked:
                    tags.append("Webフィルタ")
        else:
            blocked = re.search(r"(?:^|,)\s*(deny|drop|reset-both|reset-client|reset-server|block)", low)
            passed = re.search(r"(?:^|,)\s*alert", low)
        if blocked:
            tags += ["遮断", "防御成功"]
        elif passed:
            tags += ["アラートのみ", "要確認"]
        tags.append("セキュリティ")
        if severity in ("CRITICAL", "ERROR"):
            tags.append("障害候補")

    elif log_type == "TRAFFIC":
        tags.append("トラフィック")
        if kv.get("action"):
            tags.append("通信拒否" if _is_blocked(kv["action"]) else "通信許可")
        elif re.search(r"(?:^|,)\s*(deny|drop)", low):
            tags += ["通信拒否"]
        elif re.search(r"(?:^|,)\s*allow", low):
            tags.append("通信許可")

    elif log_type == "SYSTEM":
        tags.append("システム")
        if any(k in low for k in ("ha ", "failover", "peer", "suspended", "tentative")):
            tags += ["冗長化(HA)"]
            if "suspended" in low or "down" in low or "fail" in low:
                tags.append("障害候補")
        if "autofocus" in low or "license" in low or "expired" in low:
            tags.append("ライセンス")
        if "certificate" in low or "cert " in low:
            tags.append("証明書")
        if any(k in low for k in ("fan", "temperature", "power", "disk", "raid")):
            tags += ["ハードウェア"]
            if "fail" in low or "warn" in low:
                tags.append("障害候補")
        if "commit" in low:
            tags.append("設定コミット")
        # 管理画面・CLI・認証プロファイルでのログインの成否
        desc = kv.get("description", "").lower()
        if kv.get("event") == "auth-fail" or "failed authentication for user" in desc:
            tags += ["認証失敗", "セキュリティ"]
        elif kv.get("event") == "auth-success" or re.search(r"\buser \S+ logged in via\b", desc):
            tags.append("認証成功")

    elif log_type == "CONFIG":
        tags.append("設定変更")
        if "commit" in low:
            tags.append("コミット")
        if re.search(r"(?:^|,)\s*(failed|error)", low):
            tags += ["設定失敗", "障害候補"]

    elif log_type == "GLOBALPROTECT":
        tags.append("GlobalProtect(VPN)")
        # 1 回の接続で何行も出るので、認証の段階の行だけを数える
        if kv.get("event") in ("portal-auth", "gateway-auth"):
            if kv.get("status") == "failure":
                tags += ["認証失敗", "セキュリティ"]
            elif kv.get("status") == "success":
                tags.append("認証成功")
        if "fail" in low or "denied" in low or "error" in low:
            tags += ["接続失敗", "障害候補"]

    elif log_type in ("USERID", "AUTHENTICATION"):
        tags.append("認証/User-ID")
        if "fail" in low or "denied" in low:
            tags += ["認証失敗", "セキュリティ"]

    # ── 汎用 ──
    if severity in ("CRITICAL", "EMERGENCY", "ALERT"):
        if "障害候補" not in tags:
            tags.append("障害候補")

    # メッセージ本文（末尾の説明的フィールドがあれば採用、無ければ body 全体）
    message = _summary(kv) if kv else ""
    if not message:
        message = fields[-1] if fields and len(fields[-1]) > 8 else body

    return {
        "vendor": "Palo Alto",
        "hostname": hostname or source_ip,
        "facility": f"PAN-{log_type}",
        "severity": severity,
        "severity_digit": "",
        "process": log_type,
        "message": message[:500],
        "timestamp": timestamp or "",
        "tags": tags,
    }
