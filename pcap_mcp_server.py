"""
Wireshark/pcap解析 MCPサーバー

このリポジトリのpcap_analyzer.py（ICMP redirect・TCP異常・DNS/DHCP/TLS/IPsec/
OSPF・横展開(PsExec/WinRM/RDP/VNC/DCOM/SSH/Pass-the-Hash/Lateral Tool Transfer)/
ビーコニング等の振る舞い検知・脅威インテリジェンス・GeoIP/ASN・クラウド判定・
生成AIサービス宛通信検知・メールのフィッシング/ランサムウェア配布検知など）を
MCPツールとして公開し、Claude Desktop等のMCPクライアントから、ローカルのpcap
ファイルを直接指定して解析できるようにする。

セットアップ:
    pip install "mcp<2"   # 2.x は書き方が変わり、このサーバーは起動しない
    claude mcp add pcap-analyzer -- python3 /path/to/pcap_mcp_server.py
（またはClaude Desktopのclaude_desktop_config.jsonに mcpServers として登録）

このアプリのStreamlit UI（パケット解析タブ）と全く同じ解析エンジンを
使うため、検知内容はUIでの結果と一致する。
"""
import json
from pathlib import Path

from mcp.server.fastmcp import FastMCP

import pcap_analyzer

mcp = FastMCP("pcap-analyzer")


def _load_pcap_bytes(file_path: str) -> bytes:
    p = Path(file_path).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"ファイルが見つかりません: {file_path}")
    data = p.read_bytes()
    # zip/gz等で圧縮されたキャプチャは自動解凍する（アプリのアップロード処理と同じ挙動）
    decompressed = pcap_analyzer.decompress_upload(data, filename=p.name)
    if decompressed.get("data"):
        return decompressed["data"]
    return data


def _trim_list(items: list, limit: int) -> dict:
    """MCPクライアントへ返すJSONが肥大化しないよう、リストを先頭limit件に切り詰める。"""
    if not isinstance(items, list):
        return items
    return {"total": len(items), "shown": items[:limit]} if len(items) > limit else {
        "total": len(items), "shown": items}


# リスト型フィールドのうち、件数が多くなりがちなものだけ切り詰め対象にする
_TRIM_FIELDS = [
    "tcp_issues", "tcp_retransmissions", "tcp_syn_no_synack", "tcp_zero_window",
    "scan_patterns", "ctf_flag_hits", "dns_tunneling", "icmp_exfil", "ips_alerts",
    "worm_propagation", "beaconing", "suspicious_destinations", "data_exfil",
    "host_risk", "threat_intel_hits", "geo_alerts", "ssh_handshakes", "ospf_issues",
    "ip_fragments", "http_errors", "tls_sessions", "tls_alerts", "ai_service_sessions",
    "side_channel_exposure",
    "tls_handshakes", "tls_anomalies", "dhcp_issues", "dns_issues", "syslog_packets",
    "unknown_proto_hints", "session_id_correlations", "voip_streams",
    "icmp_redirects", "rip_packets", "arp_anomalies", "quic_sessions",
    "industrial_alerts", "lateral_movement_techniques", "asn_hosts",
    "vpn_tunnel_detections", "vuln_scan_detections", "deception_alerts",
    "accessed_domains",
]


@mcp.tool()
def analyze_pcap(file_path: str, max_items_per_category: int = 20) -> str:
    """
    pcap/pcapngファイルを総合解析する（ICMP redirect・TCP異常・ポートスキャン/DDoS・
    横展開(PsExec/WinRM/RDP/VNC/DCOM/SSH/Pass-the-Hash/Lateral Tool Transfer)/
    ビーコニング等の振る舞い検知・DNS/DHCP/TLS/IPsec/OSPF・脅威インテリジェンス照合・
    GeoIP/ASN・クラウド判定・生成AIサービス宛通信検知など）。

    「このpcapにウイルス/マルウェアが入っていそうか」「不審な通信はないか」
    「侵害の痕跡(IoC)はあるか」「ランサムウェアの兆候はあるか」といった曖昧な
    質問にもこのツールで答えられる: 横展開8手口(lateral_movement_techniques)・
    C2ビーコニング(beaconing)・既知の悪性IP/ドメイン照合(threat_intel_hits)・
    データ持ち出し(data_exfil)・不審な持ち出し先アクセス(suspicious_destinations)・
    監視対象国/クラウド事業者(geo_alerts/asn_hosts)・ホストリスクスコア
    (host_risk)・シグネチャ型IPS検知(ips_alerts)を全て含む。
    メール本文中の添付ファイル/ヘッダー/リンク先のフィッシング検知は含まれない
    ため、必要なら scan_pcap_email_phishing を別途呼ぶこと。

    Args:
        file_path: ローカルのpcap/pcapng/zip/gzファイルへの絶対パス
        max_items_per_category: 各検知カテゴリごとに返す件数の上限（デフォルト20件）
    """
    try:
        data = _load_pcap_bytes(file_path)
        result = pcap_analyzer.analyze_pcap(data)
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)

    if result.get("error"):
        return json.dumps({"error": result["error"]}, ensure_ascii=False)

    trimmed = dict(result)
    for field in _TRIM_FIELDS:
        if field in trimmed and isinstance(trimmed[field], list):
            trimmed[field] = _trim_list(trimmed[field], max_items_per_category)

    return json.dumps(trimmed, ensure_ascii=False, default=str)


@mcp.tool()
def scan_pcap_email_phishing(file_path: str, max_matches: int = 20) -> str:
    """
    pcap内のメール通信(SMTP/POP3/IMAP)から、フィッシング/ランサムウェア配布
    メールの兆候を検知する。以下3方向を検査する:
      - 添付ファイルの中身（EICAR/実行ファイル(PE/ELF)/危険な拡張子/
        Officeマクロ/シグネチャ一致）
      - ヘッダー/件名（緊急性を煽る語句、From/Reply-Toのドメイン不一致、
        送信元の不審なTLD、表示名なりすまし）
      - 本文中のリンク先URL（IPアドレス直リンク、URL短縮サービス、
        Punycode/同形異義字ドメイン、URL内の@トリック、ブランドなりすまし、
        不審なTLD、DGAらしきドメイン）

    添付が無いリンク型フィッシングも検知対象（添付の有無に関わらず判定する）。
    analyze_pcap には含まれないため、メールの内容を確認したい場合はこちらを呼ぶこと。

    Args:
        file_path: ローカルのpcap/pcapng/zip/gzファイルへの絶対パス
        max_matches: 返す最大件数
    """
    try:
        data = _load_pcap_bytes(file_path)
        results = pcap_analyzer.scan_email_attachments(data=data)
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)

    # 添付の生バイト列はMCPクライアントへ返す必要が無い（サイズ肥大化・無意味な
    # バイト列表示を避けるため除外し、サイズ等のメタ情報のみ残す）
    cleaned = [{k: v for k, v in r.items() if k != "data"} for r in results]
    return json.dumps({"total": len(cleaned), "shown": cleaned[:max_matches]},
                       ensure_ascii=False, default=str)


@mcp.tool()
def get_pcap_attack_navigator_layer(file_path: str, layer_name: str = "pcap解析結果") -> str:
    """
    pcapの検知結果(横展開・ビーコニング・データ持ち出し・DNS/ICMPトンネリング・
    ポートスキャン・ワーム拡散・脅威インテリジェンス一致・VPNトンネル検知・
    IPSシグネチャ・メール添付ファイルのYARA検知等)をMITRE ATT&CK Enterprise Matrixの
    技術IDにマッピングし、ATT&CK Navigator(https://mitre-attack.github.io/attack-navigator/)
    にそのまま読み込めるレイヤーJSON(v4.5)を返す。マッピングはベストエフォート。

    Args:
        file_path: ローカルのpcap/pcapng/zip/gzファイルへの絶対パス
        layer_name: レイヤーJSON内の表示名
    """
    try:
        data = _load_pcap_bytes(file_path)
        result = pcap_analyzer.analyze_pcap(data)
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)
    if result.get("error"):
        return json.dumps({"error": result["error"]}, ensure_ascii=False)
    try:
        email_results = pcap_analyzer.scan_email_attachments(data=data)
    except Exception:
        email_results = []
    layer = pcap_analyzer.generate_attack_navigator_layer(
        result, layer_name, email_scan_results=email_results)
    return json.dumps(layer, ensure_ascii=False, default=str)


@mcp.tool()
def grep_pcap_content(file_path: str, pattern: str, mode: str = "text",
                       scope: str = "packet", case_sensitive: bool = False,
                       max_matches: int = 50) -> str:
    """
    pcapファイルのパケット中身をgrepする。

    Args:
        file_path: ローカルのpcap/pcapngファイルへの絶対パス
        pattern: 検索パターン
        mode: "text"(部分一致) / "regex"(正規表現) / "hex"(16進バイト列 例 'deadbeef')
        scope: "packet"(パケット単位) / "stream"(TCPストリーム再構成後・跨ぎ検索)
        case_sensitive: 大文字小文字を区別するか
        max_matches: 返す最大一致件数
    """
    try:
        data = _load_pcap_bytes(file_path)
        result = pcap_analyzer.grep_pcap(
            data, pattern, mode=mode, case_sensitive=case_sensitive,
            scope=scope, max_matches=max_matches)
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)
    return json.dumps(result, ensure_ascii=False, default=str)


@mcp.tool()
def get_pcap_conversations(file_path: str, limit: int = 30) -> str:
    """
    pcapファイル内のTCP/UDP会話（送信元⇔宛先の双方向フロー）を、
    バイト数の多い順に取得する。RTT・スループット・TCP状態(SYN/FIN/RST)付き。

    Args:
        file_path: ローカルのpcap/pcapngファイルへの絶対パス
        limit: 返す最大件数
    """
    try:
        data = _load_pcap_bytes(file_path)
        convs = pcap_analyzer.get_conversations(data)
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)
    convs_sorted = sorted(convs, key=lambda c: c.get("bytes", 0), reverse=True)
    return json.dumps({"total": len(convs), "shown": convs_sorted[:limit]},
                       ensure_ascii=False, default=str)


@mcp.tool()
def get_pcap_top_talkers(file_path: str, top_n: int = 20) -> str:
    """
    pcapファイル内で最も通信量(バイト数)が多い送信元/宛先IPアドレスの
    ランキングを取得する。

    Args:
        file_path: ローカルのpcap/pcapngファイルへの絶対パス
        top_n: 返す最大件数
    """
    try:
        data = _load_pcap_bytes(file_path)
        talkers = pcap_analyzer.get_top_talkers(data, top_n=top_n)
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)
    return json.dumps(talkers, ensure_ascii=False, default=str)


@mcp.tool()
def get_pcap_http_transactions(file_path: str, slow_only: bool = False, limit: int = 50) -> str:
    """
    pcapファイル内のHTTP/1.xリクエスト/レスポンスを対応付け、応答が返るまでの
    時間を計測する。キャプチャした場所からサーバーまでの往復時間も含むので、サーバーの
    処理時間に近いのは、サーバー側で取ったキャプチャだけ。
    HTTPSなど暗号化された通信は対象外。X-Request-Id等の相関IDヘッダーが
    あればtrace_idとして返す（複数キャプチャ地点をまたいだE2E相関には
    correlate_pcap_e2e_transactionsを使う）。

    Args:
        file_path: ローカルのpcap/pcapngファイルへの絶対パス
        slow_only: True の場合、1000ms超の遅い応答のみ返す
        limit: 返す最大件数（応答時間が長い順）
    """
    try:
        data = _load_pcap_bytes(file_path)
        txns = pcap_analyzer.get_http_transactions(data)
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)
    if slow_only:
        txns = [t for t in txns if t.get("slow")]
    return json.dumps({"total": len(txns), "shown": txns[:limit]},
                       ensure_ascii=False, default=str)


@mcp.tool()
def correlate_pcap_e2e_transactions(captures: dict) -> str:
    """
    複数地点（例: クライアント側・LB側・APサーバー側・DB側）で同時に取得した
    複数のpcapファイルから、同一トランザクションをホップ間でつなぎ合わせ、
    どこで時間がかかっているかを求める。

    結果の読み方: response_ms は各地点で見た応答時間で、外側の値は内側の時間を含む。
    比べるのは own_ms（1つ内側の地点との差。間のネットワークを含む）。一番内側の地点の
    own_ms は「その地点より先のすべて」。slowest_hop は own_ms が最大の地点で、
    1地点でしか見えなかった場合は null。地点が1列に並ぶ構成を前提とし、途中で複数の
    サービスへ枝分かれする場合は正しく分けられない。

    重要な制約: 相関はHTTPリクエストのX-Request-Id/X-Correlation-Id/
    X-Trace-Id、またはtraceparentのtrace-idが各ホップで転送されている場合
    にのみ成立する。そうしたヘッダーが無い環境では、トランザクションは
    ホップごとに別々にしか見えず（結果のuntraced_countに計上される）、
    E2Eとしてはつなげられない。

    Args:
        captures: {ホップ名: pcapファイルへの絶対パス} の辞書
                  例: {"client_lb": "/path/a.pcap", "lb_app": "/path/b.pcap"}
    """
    try:
        loaded = {hop: _load_pcap_bytes(path) for hop, path in captures.items()}
        result = pcap_analyzer.correlate_e2e_transactions(loaded)
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)
    # per_hop_transactions は詳細すぎるため、主結果のみ返す（必要なら
    # get_pcap_http_transactions を個別のpcapに対して呼び直す）
    return json.dumps({
        "correlated": result["correlated"],
        "untraced_count": result["untraced_count"],
        "untraced_note": result["untraced_note"],
    }, ensure_ascii=False, default=str)


if __name__ == "__main__":
    mcp.run()
