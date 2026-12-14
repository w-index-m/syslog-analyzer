<!-- check_test_pcaps.py --markdown で生成 / generated -->

Engines: syslog-analyzer (built-in), This is Suricata version 7.0.3 RELEASE, Snort 2.9.20

| pcap | 内容 / What | syslog-analyzer | 内蔵ルールエンジン / built-in rules | Suricata | Snort 2 | 追加ルール / extra rules | sid | 備考 / notes |
|---|---|---|---|---|---|---|---|---|
| attack_sqli | SQL インジェクション（UNION SELECT） / SQL injection (UNION SELECT) | OK | OK | OK | OK | hit builtin 1000001 / suricata 1000001 | 8000001 |  |
| attack_xss | クロスサイトスクリプティング / Cross-site scripting | OK | OK | OK | OK | - | 8000002 |  |
| attack_traversal | ディレクトリトラバーサル（/etc/passwd） / Path traversal (/etc/passwd) | OK | OK | OK | OK | - | 8000003 |  |
| attack_cmdi | OS コマンドインジェクション / OS command injection | OK | OK | OK | OK | - | 8000004 |  |
| attack_log4shell | Log4Shell（User-Agent に ${jndi:） / Log4Shell (${jndi: in User-Agent) | OK | OK | OK | OK | hit builtin 2034647 / suricata 2034647 | 8000005 |  |
| attack_shellshock | Shellshock / Shellshock | OK | OK | OK | OK | - | 8000006 |  |
| attack_scanner_ua | 診断ツールの User-Agent（sqlmap） / Scanner User-Agent (sqlmap) | OK | OK | OK | OK | - | 8000007 |  |
| attack_revshell | リバースシェル（/bin/bash -i） / Reverse shell (/bin/bash -i) | OK | OK | OK | OK | hit builtin 1000002 / suricata 1000002 | 8000008 |  |
| attack_eicar | EICAR テストファイルのダウンロード / EICAR test file download | OK | OK | OK | OK | - | 8000009 |  |
| attack_nimda | Nimda 型の cmd.exe 呼び出し / Nimda-style cmd.exe request | OK | OK | OK | OK | - | 8000010 |  |
| attack_eternalblue_shape | EternalBlue 風の SMB1 要求（形だけ） / EternalBlue-shaped SMB1 request (shape only) | OK | OK | OK | OK | hit builtin 2024217 / suricata 2024217 | 8000011 | suricata anomaly: malformed_data |
| attack_prompt_injection | プロンプトインジェクション（AI API 宛て） / Prompt injection to an AI API | OK | OK | OK | OK | - | 8000012 |  |
| attack_cve_iosxe | Cisco IOS XE Web UI（CVE-2023-20198 型） / Cisco IOS XE Web UI (CVE-2023-20198 style) | OK | OK | OK | OK | - | 8000013 |  |
| attack_cve_fortios | FortiOS SSL-VPN のトラバーサル / FortiOS SSL-VPN traversal | OK | OK | OK | OK | - | 8000014 | other: ips:WEB-TRAVERSAL-1 |
| attack_syn_portscan | SYN ポートスキャン（60 ポート） / SYN port scan (60 ports) | OK | N/A | OK | OK | - | 8000020 |  |
| attack_fin_scan | FIN スキャン / FIN scan | OK | N/A | OK | OK | - | 8000021 |  |
| attack_null_scan | NULL スキャン / NULL scan | OK | N/A | OK | OK | - | 8000022 |  |
| attack_xmas_scan | Xmas スキャン / Xmas scan | OK | N/A | OK | OK | - | 8000023 |  |
| attack_udp_scan | UDP スキャン（到達不能 12 ポート） / UDP scan (12 ports unreachable) | OK | - | - | - | - | - |  |
| attack_ping_sweep | ping スイープ（15 台） / Ping sweep (15 hosts) | OK | N/A | OK | OK | - | 8000024 |  |
| attack_arp_sweep | ARP スイープ（40 個） / ARP sweep (40 addresses) | OK | - | - | - | - | - |  |
| attack_synflood | 分散 SYN フラッド（12 送信元） / Distributed SYN flood (12 sources) | OK | N/A | OK | OK | - | 8000025 |  |
| attack_dns_tunnel | DNS トンネル（ランダムな長い名前） / DNS tunnel (long random names) | OK | OK | OK | OK | - | 8000026 |  |
| attack_beacon_tcp | ビーコン（約 60 秒ごと・揺らぎと抜けあり） / Beacon (~60 s, jitter and gaps) | OK | - | - | - | - | - |  |
| attack_beacon_udp | UDP のビーコン（30 秒ごと） / UDP beacon (every 30 s) | OK | - | - | - | - | - |  |
| attack_http_bruteforce | HTTP ログインの総当たり（401 が 10 回） / HTTP login brute force (10x 401) | OK | OK | OK | OK | - | 8000027 |  |
| attack_dirbust | ディレクトリ探索（30 パス・設定ファイル） / Directory brute force (30 paths) | OK | OK | OK | OK | - | 8000028 |  |
| attack_icmp_exfil | ICMP でのデータ持ち出し（Base64） / ICMP exfiltration (Base64) | OK | - | - | - | - | - |  |
| attack_data_exfil | 外部への大容量送信（1.1 MB） / Large outbound transfer (1.1 MB) | OK | - | - | - | - | - |  |
| attack_threat_intel | 脅威インテリジェンスの IP・ドメインへの接続 / Connection to threat-intel IP/domain | OK | N/A | OK | OK | - | 8000030 |  |
| attack_tls_no_sni | SNI なしの外部 TLS / External TLS without SNI | OK | - | - | - | - | - |  |
| attack_tls_ip_sni | SNI が IP アドレスの TLS / TLS with an IP address as SNI | OK | - | - | - | - | - |  |
| attack_tls_oast | OAST サービス宛ての TLS / TLS to an OAST service | OK | - | - | - | - | - |  |
| attack_tls_tunnel | トンネルサービス宛ての TLS / TLS to a tunnel service | OK | - | - | - | - | - |  |
| attack_tls_bad_ja3 | 既知の悪性 JA3（テスト用に登録した指紋） / Known-bad JA3 (test fingerprint) | OK | - | - | - | - | - |  |
| benign_web | 普通の Web 閲覧（union/select という単語を含む URL・1 回のログイン失敗） / Normal browsing (URL with the words union/select, one failed login) | OK | OK | OK | OK | OK | - |  |
| benign_tls | 普通の TLS（SNI あり）と社内宛ての SNI なし / Normal TLS with SNI, internal TLS without SNI | OK | OK | OK | OK | OK | - |  |
| benign_dns | 普通の DNS（多数の送信元ポート） / Normal DNS (many source ports) | OK | OK | OK | OK | OK | - |  |
| benign_ntp_traceroute | NTP の定期通信と traceroute / Periodic NTP and traceroute | OK | OK | OK | OK | OK | - |  |
| benign_ping | 普通の ping（Linux と Windows） / Normal ping (Linux and Windows) | OK | OK | OK | OK | OK | - |  |
| benign_irregular | 不規則な間隔の HTTPS 接続 / HTTPS at irregular intervals | OK | OK | OK | OK | OK | - |  |
