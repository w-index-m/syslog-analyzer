"""
パケット解析の結果から、考えられるリスクを「誰が・何を根拠に・放置するとどうなり・何をするか」の
形にまとめる（AI は使わない）。

検知を 1 件ずつ並べるのではなく、端末やサーバーごとに根拠を束ねる。根拠が重なるほど重くし、
単独では正常なこともある兆候（SNI のない TLS など）は、それだけでは重くしない。
"""
import re

from pcap_analyzer import _is_private_ip

LEVELS = ("critical", "high", "medium", "low")

_ISOLATE = "端末をネットワークから切り離し、動いているプログラム・直近のログイン・自動起動の設定を調べる"
# 種類 -> (見出し, 放置するとどうなるか, 次にすること)
_TEXT = {
    "compromise": ("感染・乗っ取りの疑い", "端末を遠隔操作され、情報の持ち出しやほかの機器への侵入に使われる", _ISOLATE),
    "ransom": ("ランサムウェアの疑い", "ファイルが暗号化され、共有フォルダやバックアップまで被害が広がる",
               "端末と共有フォルダをすぐに切り離し、バックアップが無事かを確認する"),
    "exfil": ("情報の持ち出しの疑い", "顧客情報や認証情報が社外に渡る",
              "送信したプログラムと利用者を確認し、心当たりがなければ送信先を遮断する"),
    "lateral": ("内部での侵入拡大の疑い", "1台の侵害が、サーバーや管理者の端末まで広がる",
                "予定された管理作業かを確認する。違えば操作元の端末を切り離し、使われたアカウントのパスワードを変える"),
    "attacked": ("サーバーが攻撃を受けている", "弱点があれば、データの流出やサーバーの乗っ取りにつながる",
                 "サーバーのログで攻撃が成功していないかを確認し、修正版の適用と送信元の遮断を行う"),
    "bruteforce": ("ログインの総当たりを受けている", "パスワードを当てられ、正規の利用者として侵入される",
                   "ログイン成功の記録を確認し、回数制限と多要素認証を設定する"),
    "recon": ("侵入の下調べを受けている", "見つかった弱点を使って、次に本格的な攻撃を受ける",
              "許可した診断や監視でなければ、送信元を遮断し、開いているポートを見直す"),
    "dos": ("サービス停止を狙った通信", "サーバーが応答できなくなり、サービスが止まる",
            "SYN Cookie や接続数の制限を有効にし、続く場合は回線事業者に相談する"),
    "arp": ("通信の盗み見・なりすましの疑い", "同じネットワークの通信を盗み見られたり、書き換えられたりする",
            "機器の交換や冗長化の切り替えがなかったかを確認し、心当たりがなければスイッチで該当の MAC を探す"),
    "plaintext": ("パスワードが暗号化されずに流れている", "通信を見られる場所にいる人に、パスワードを読み取られる",
                  "SSH・HTTPS・FTPS などに切り替え、流れたパスワードを変更する"),
    "weak_tls": ("暗号化が弱い通信", "通信の内容を解読されたり、偽のサーバーにつながれたりするおそれがある",
                 "サーバーの設定を TLS 1.2 以上にし、弱い暗号と問題のある証明書を入れ替える"),
    "mail": ("不審なメール", "添付やリンクを開くと、端末が感染したり認証情報を盗まれたりする",
             "受信者に開かないよう伝え、すでに開いていないかを確認する"),
    "ot": ("制御機器への書き込み", "設備の設定や動作が、意図せず変わる",
           "予定された操作かを確認し、書き込みできる端末を限定する"),
    "geo": ("監視対象の国との通信", "業務に関係のない相手なら、攻撃や情報の持ち出しの通り道になる",
            "業務上の必要を確認し、不要ならファイアウォールで遮断する"),
    "ai_leak": ("AI サービスの応答の推測", "暗号化されていても、パケットの大きさから会話の話題を推測されるおそれがある",
                "機密を扱う場合は、応答をまとめて返す設定（ストリーミングなし）を検討する"),
}
_FORM_PW = re.compile(rb"(?:^|[&\s?])(?:pass|passwd|password|pwd)=[^&\s]", re.I)
_STATUS = re.compile(rb"^HTTP/1\.[01] (\d{3})", re.M)


class _Host:
    """1 台分の根拠。同じ種類の根拠は、何件あっても点数は 1 回だけ数える。"""

    def __init__(self):
        self.points: dict[str, int] = {}
        self.evidence: list[str] = []
        self.decisive = False
        self.first = ""

    def add(self, kind, points, text, decisive=False, ts=""):
        self.points[kind] = max(points, self.points.get(kind, 0))
        if text not in self.evidence:
            self.evidence.append(text)
        self.decisive |= decisive
        if ts and (not self.first or ts < self.first):
            self.first = ts

    @property
    def level(self):
        n = sum(self.points.values())
        return ("critical" if self.decisive or n >= 5 else "high" if n >= 3 else "medium" if n >= 2 else "low")


def _worst(*levels):
    return min(levels, key=LEVELS.index)


def _statuses(stream) -> set[int]:
    return {int(x) for x in _STATUS.findall(bytes(stream["server_to_client"][:200_000]))}


def _plaintext_login(s) -> str:
    """パスワードを平文で送っていれば、その方式名を返す（値そのものは返さない）。"""
    data = bytes(s["client_to_server"][:20_000])
    port = s["dst_port"]
    if port in (21, 110) and re.search(rb"(?im)^PASS \S", data):
        return "FTP" if port == 21 else "POP3"
    if port == 143 and re.search(rb"(?im)^\S+ LOGIN \S+ \S", data):
        return "IMAP"
    if port == 23 and s["c2s_bytes"] > 20 and s["s2c_bytes"] > 0:
        return "Telnet"
    if re.match(rb"[A-Z]{3,10} \S+ HTTP/1\.", data):
        if re.search(rb"(?im)^Authorization: Basic \S", data):
            return "HTTP（Basic 認証）"
        if data.startswith(b"POST ") and _FORM_PW.search(data):
            return "HTTP（ログインフォーム）"
    return ""


def build(result: dict, streams: list | None = None, mails: list | None = None) -> dict:
    """
    analyze_pcap() の結果（と、あれば get_tcp_streams() / scan_email_attachments() の結果）から
    リスクの一覧を作る。

    戻り値: {"risks": [{level, kind, title, host, evidence, impact, action, first_seen}],
             "limits": [この解析では判断できないこと]}
    """
    r, streams = result, streams or []
    get = lambda key: r.get(key) or []
    risks: list[dict] = []

    def risk(kind, level, host, evidence, first="", action=""):
        title, impact, default_action = _TEXT[kind]
        risks.append({"level": level, "kind": kind, "title": title, "host": host,
                      "evidence": evidence, "impact": impact, "action": action or default_action,
                      "first_seen": first})

    infected: dict[str, _Host] = {}
    ransom: dict[str, _Host] = {}
    exfil: dict[str, _Host] = {}
    lateral: dict[str, _Host] = {}
    attacked: dict[str, _Host] = {}
    recon: dict[str, _Host] = {}
    # 外部の相手が内部へ来た通信は、「内部の端末の感染」の根拠にならない
    inbound = lambda src, dst: _is_private_ip(dst) and not _is_private_ip(src)
    at = lambda group, host: group.setdefault(host, _Host())
    by_flow = {(s["src"], s["src_port"], s["dst"], s["dst_port"]): s for s in streams}

    # ── シグネチャに一致した攻撃 ──
    first_attack: dict[tuple, dict] = {}        # (狙われた側, 攻撃元) -> 最初の検知
    fixes: dict[str, list] = {}
    for a in get("ips_alerts"):
        src, dst, sig, cat = a["src"], a["dst"], a["sig_id"], a["category"]
        ts = a.get("first_seen", "")
        n = f"（{a['count']}回）" if a.get("count", 1) > 1 else ""
        if sig == "MAL-RANSOMNOTE-1":
            for h in {src, dst}:
                if _is_private_ip(h):
                    at(ransom, h).add("note", 5, f"身代金を要求する文面が {src} → {dst} の通信に含まれる", True, ts)
            continue
        if sig == "MAL-REVSHELL-1":
            for h in {src, dst}:
                if _is_private_ip(h):
                    at(infected, h).add("shell", 5, f"遠隔操作用のコマンド画面らしき通信（{src} → {dst}:{a['dst_port']}）", True, ts)
            continue
        if cat == "スキャナー/攻撃ツール":
            at(recon, src).add("tool", 1 if a["severity"] == "low" else 2, f"攻撃・診断ツールの特徴を持つ通信を {dst} へ送信", ts=ts)
            continue
        if sig == "MAL-EICAR":
            at(infected, dst if _is_private_ip(dst) else src).add(
                "eicar", 2, "ウイルス対策の動作確認用ファイル（EICAR）が流れた。試験でなければ経路を確認", ts=ts)
            continue
        if _is_private_ip(src):
            at(infected, src).add("attack", 3, f"{dst} へ攻撃の通信を送信：{cat}{n}", ts=ts)
        if _is_private_ip(dst) or not _is_private_ip(src):
            text = f"{src} から「{cat}」{n}"
            st = _statuses(by_flow[k]) if (k := (src, a["src_port"], dst, a["dst_port"])) in by_flow else set()
            if st and all(x >= 400 for x in st):
                text += f"。サーバーの応答はエラー（{'・'.join(map(str, sorted(st)))}）"
            elif st:
                text += f"。サーバーは {'・'.join(map(str, sorted(st)))} を返しており、受け付けた可能性がある"
            at(attacked, dst).add(sig, {"critical": 3, "high": 3, "medium": 2}.get(a["severity"], 1), text, ts=ts)
            first_attack.setdefault((dst, src), a)
            if a.get("recommended_action"):
                fixes.setdefault(dst, []).append(a["recommended_action"])

    # 攻撃を受けたあとに、狙われた側から攻撃元へ接続していないか
    for s in streams:
        a = first_attack.get((s["src"], s["dst"]))
        if a and s["client_known"] and s["s2c_bytes"] and s["start_ts"] >= a.get("first_seen", ""):
            at(infected, s["src"]).add(
                "callback", 5, f"「{a['category']}」を受けたあと、攻撃元 {s['dst']}:{s['dst_port']} へ自分から接続", True, s["start_ts"])

    # ── 感染・乗っ取りの兆候 ──
    for d in get("deception_alerts"):
        if d.get("initiator", True):
            if _is_private_ip(d["src"]) or d["src"] == d["decoy_ip"]:
                at(infected, d["src"]).add("decoy", 5, f"誰も使わないはずのおとり {d['decoy_ip']} の通信に関与", True, d["timestamp"])
            else:
                at(recon, d["src"]).add("decoy", 3, f"おとり {d['decoy_ip']} に接触")
    for t in get("threat_intel_hits"):
        for h in t.get("clients") or [t.get("src")]:
            if h:
                at(infected, h).add("intel", 3, f"既知の悪性の接続先 {t['indicator']} と通信（{t['feed']}）")
    for b in get("beaconing"):
        if inbound(b["src"], b["dst"]):
            continue
        at(infected, b["src"]).add(
            "beacon", 2, f"{b['sni'] or b['dst']}:{b['dst_port']} へ約{b['interval_sec']:.0f}秒ごとに{b['count']}回の定期通信")
    for t in get("tls_anomalies"):
        if inbound(t["client"], t["server"]):
            continue
        strong = t["type"] == "known_bad_ja3"
        at(infected, t["client"]).add("ja3" if strong else "tls", 3 if strong else 1, {
            "known_bad_ja3": f"マルウェアで知られる TLS の特徴（JA3）で {t['server']} へ接続",
            "no_sni": f"接続先の名前を示さない TLS で {t['server']}:{t['server_port']} へ接続",
            "ip_sni": f"通常のソフトでは起きない形の TLS で {t['server']}:{t['server_port']} へ接続",
        }.get(t["type"], t["detail"]))
    for d in get("suspicious_destinations"):
        reason = d["detail"].split(" — ", 1)[-1]
        for h in d["clients"]:
            at(infected, h).add("dest", 2 if d["severity"] in ("critical", "high") else 1, f"{d['domain']} へアクセス：{reason}")

    # ── 持ち出し ──
    queried = {}
    for d in get("accessed_domains"):
        base = ".".join(d["domain"].split(".")[-2:])
        queried.setdefault(base, set()).update(d["clients"])
    for d in get("dns_tunneling"):
        for h in sorted(queried.get(d["domain"], ())) or ["不明"]:
            at(exfil, h).add("dns", 3, f"{d['domain']} へ、データを詰め込んだような DNS の問い合わせが {d['query_count']}件")
    for e in get("icmp_exfil"):
        at(exfil, e["src"]).add("icmp", 3, f"{e['dst']} への ping の中に、符号化されたデータが入っている（{e['packet_count']}パケット）")
    for e in get("data_exfil"):
        at(exfil, e["src"]).add("bulk", 2 if e["mb"] >= 100 else 1,
                                f"外部の {e['dst']} へ {e['mb']:.0f}MB を送信（バックアップやクラウド利用なら正常）")

    # ── 内部での拡大・下調べ ──
    for w in get("worm_propagation"):
        if w["severity"] == "medium" and w["dst_port"] in (53, 80, 123, 443, 853):
            continue        # 多くのサイトを見るだけで起きる
        text = f"ポート {w['dst_port']}{'（' + w['port_name'] + '）' if w.get('port_name') else ''} で {w['distinct_dsts']}台へ接続"
        group = lateral if _is_private_ip(w["src"]) and w["severity"] != "medium" else recon
        at(group, w["src"]).add("sweep", {"critical": 5, "high": 3}.get(w["severity"], 1), text)
    for m in get("lateral_movement_techniques"):
        if m["severity"] != "low":      # 内部の SSH など、日常の運用で普通に起きるもの
            text = f"{m['technique']}（{m['src']} → {m['dst']}）" if m["dst"] else m["detail"].split(" — ")[0]
            at(lateral, m["src"]).add(m["technique"], {"critical": 4, "high": 3}.get(m["severity"], 2), text, ts=str(m.get("first_seen") or ""))
    for p in get("scan_patterns"):
        if p["type"] == "ddos_synflood":
            continue
        strong = p["type"] in ("port_scan", "stealth_scan") and _is_private_ip(p["src"])
        at(recon, p["src"]).add(p["type"], 3 if strong else 1 if p["severity"] == "low" else 2,
                                re.sub(r"^\S+ (?:から |が |→ )?", "", p["detail"].split("— ")[0]).strip())
    for v in get("vuln_scan_detections"):
        text = f"{v['src']} が {v['distinct_paths']}種類の URL を機械的に試行"
        if v["probe_path_hits"]:
            text += f"（{', '.join(v['sample_probe_paths'][:3])} など、設定ファイルや管理画面を含む）"
        at(recon, v["src"]).add("urls", 3 if _is_private_ip(v["src"]) else 2, f"{v['dst']} に対し{text.split(' が ', 1)[1]}")
        if _is_private_ip(v["dst"]) or not _is_private_ip(v["src"]):
            at(attacked, v["dst"]).add("urls", 2, text)

    # ── 出力 ──
    for h, e in ransom.items():
        risk("ransom", "critical", h, e.evidence, e.first)
    for h, e in infected.items():
        risk("compromise", e.level, h, e.evidence, e.first,
             "" if e.level != "low" else "使っているソフトを確認する。自社開発や監視のツールなら正常なこともある")
        if set(e.points) == {"attack"}:     # 攻撃を出しただけでは、感染とまでは言えない
            risks[-1].update(title="内部の端末が攻撃の通信を出している",
                             impact="端末が感染しているか、無断で攻撃に使われているおそれがある",
                             action="許可した診断かを確認する。違えば" + _ISOLATE)
    for h, e in exfil.items():
        level = e.level
        if level == "high" and h in infected and infected[h].level in ("critical", "high"):
            level = "critical"
        risk("exfil", level, h, e.evidence, e.first)
    for h, e in lateral.items():
        risk("lateral", e.level, h, e.evidence, e.first)
    for h, e in attacked.items():
        # 攻撃を受けただけでは侵入とは言えないので、ここでは high を上限にする
        fix = list(dict.fromkeys(fixes.get(h, [])))
        risk("attacked", _worst("high", e.level) if e.level != "critical" else "high", h, e.evidence, e.first,
             _TEXT["attacked"][2] + (f"。対策: {fix[0]}" if fix else ""))
    for b in get("auth_bruteforce"):
        host = b["server"] if _is_private_ip(b["server"]) or not _is_private_ip(b["client"]) else b["client"]
        risk("bruteforce", "high" if b["total"] >= 50 else "medium", f"{host}",
             [f"{b['client']} → {b['server']}:{b['server_port']} で、認証エラーが {b['duration_sec']:.0f}秒間に {b['total']}回"])
        if host == b["client"]:
            risks[-1].update(title="ログインの総当たりを送信している疑い",
                             impact="端末が攻撃の踏み台に使われ、送信元として責任を問われる", action=_ISOLATE)
    for h, e in recon.items():
        risk("recon", e.level if e.level != "critical" else "high", h, e.evidence, e.first)
        risks[-1]["title"] = "内部の端末が弱点を探している" if _is_private_ip(h) else "外部からの下調べ"
        if _is_private_ip(h):
            risks[-1]["action"] = "許可した診断や監視かを確認する。違えば" + _ISOLATE
    for p in get("scan_patterns"):
        if p["type"] == "ddos_synflood":
            risk("dos", p["severity"], f"{p['dst']}:{p['dst_port']}", [p["detail"].split(" — ")[0]])

    arp: dict[str, list] = {}
    for a in get("arp_anomalies"):
        arp.setdefault(a["ip"], []).append(a)
    for ip, evs in arp.items():
        risk("arp", "high" if len(evs) >= 5 else "medium", ip,
             [f"{ip} の MAC アドレスが {len(evs)}回変わった（{evs[0]['old_mac']} → {evs[0]['new_mac']}）"], evs[0]["timestamp"])

    plain: dict[tuple, int] = {}
    for s in streams:
        how = _plaintext_login(s)
        if how:
            k = (how, s["src"], s["dst"], s["dst_port"])
            plain[k] = plain.get(k, 0) + 1
    for (dst, port), items in _group(plain, lambda k: (k[2], k[3])).items():
        outside = any(not _is_private_ip(k[2]) or not _is_private_ip(k[1]) for k in items)
        risk("plaintext", "high" if outside else "medium", f"{dst}:{port}",
             [f"{k[1]} から {k[0]} でログイン" for k in items[:5]]
             + ([f"ほか {len(items) - 5}台"] if len(items) > 5 else []))

    weak = []
    for h in get("tls_handshakes"):
        name = h["sni"] or h["server"]
        if h.get("weak_cipher"):
            weak.append(f"{name}: 弱い暗号 {h['weak_cipher']}")
        for issue in h.get("cert_issues") or []:
            if not re.search("ライブラリ|解析に失敗|エラー", issue):    # こちらの都合で調べられなかったもの
                weak.append(f"{name}: 証明書の問題 {issue}")
        # 版はサーバーの応答で決まる。端末側の最初の宣言は、互換性のため古い値になるので見ない
        if h["server_hello"] and h["version"] in ("SSL 3.0", "TLS 1.0", "TLS 1.1"):
            weak.append(f"{name}: 古い {h['version']}")
    weak = list(dict.fromkeys(weak))
    if weak:
        risk("weak_tls", "medium" if any("弱い暗号" in w for w in weak) else "low", f"{len(weak)}件の接続",
             weak[:5] + ([f"ほか {len(weak) - 5}件"] if len(weak) > 5 else []))

    for m in mails or []:
        risk("mail", m["severity"], f"{m['src']} → {m['dst']}",
             [f"件名「{m['subject'] or '（なし）'}」、添付: {m['filename']}"]
             + list(dict.fromkeys(v["type"] for v in m["verdicts"]))[:5])
    for o in get("industrial_alerts"):
        risk("ot", "medium", o["dst"], [f"{o['src']} から {o['protocol']} の書き込みが {o['write']}回（{o['write_types']}）"])
    geo = get("geo_alerts")
    if geo:
        risk("geo", "medium", f"{len(geo)}個の相手", [f"{g['ip']}（{g['country_label']}、{g['packets']}パケット）" for g in geo[:5]])
    leak = get("side_channel_exposure")
    if leak:
        risk("ai_leak", "low", "、".join(sorted({x["client"] for x in leak})[:3]), sorted({x["service"] for x in leak})[:5])

    risks.sort(key=lambda x: LEVELS.index(x["level"]))
    return {"risks": risks, "limits": _limits(r, streams)}


def _group(items, key):
    out: dict = {}
    for k in items:
        out.setdefault(key(k), []).append(k)
    return out


def _limits(r, streams) -> list[str]:
    out = []
    stats = r.get("parse_stats") or {}
    if stats.get("warning"):
        out.append(stats["warning"])
    n = len(r.get("tls_handshakes") or [])
    if n:
        out.append(f"暗号化された接続が {n}件あります。接続先や通信の間隔は見ていますが、中身の攻撃は見えません。")
    sec = r.get("capture_duration_sec") or 0
    if sec < 600:
        out.append(f"取得した時間が {f'{sec:.0f}秒' if sec < 60 else f'{sec / 60:.0f}分'}と短いため、"
                   "数分おきの通信や、時間をかけた下調べは見つけにくくなります。")
    try:
        import threat_intel
        if all("sample" in f for f in threat_intel.stats()["feeds"]):
            out.append("既知の悪性 IP・ドメインの一覧が見本のままなので、最新の一覧との照合はできていません。")
    except Exception:
        pass
    return out
