# IPS signatures: what is built in and how to add more

[日本語](ips-signatures.ja.md)

Signature-based detection in pcap analysis combines two files.

```mermaid
flowchart LR
  A["ips_signatures.json<br/>built in, in the repository<br/>47 signatures"] --> M["pcap_analyzer.py<br/>merged at startup"]
  B["ips_signatures_imported.json<br/>made by ips_rule_import.py<br/>(git-ignored)"] -.if present.-> M
  R["Snort / Suricata rules<br/>(ET Open, Snort Community, ...)"] --> I["ips_rule_import.py"] --> B
  M --> S["Built-in: regex on each packet and on reassembled TCP data<br/>also matched after URL decoding"]
  M --> E["Imported rules: snort_rule_engine.py evaluates<br/>ports, direction, content positions, pcre and<br/>HTTP/DNS/TLS buffers as the rule says"]
```

## Built-in signatures (47)

| Group | Count | Main contents |
|---|---|---|
| Web attacks | 15 | SQLi, XSS, path traversal, command injection, SSRF, XXE, Log4Shell, Shellshock, ... |
| Old worms and known exploits | 11 | Code Red, Blaster, Slammer, EternalBlue, Mirai, EICAR, ... |
| Network devices and business servers | 14 | The table below, plus Citrix Bleed 2 and php2shell |
| Other | 7 | Reverse shells, scanner User-Agents, prompt injection, ransom notes |

### Network devices and business servers (12 added in December 2026)

| ID | Target | CVE |
|---|---|---|
| CVE-F5-ICONTROL-AUTHBYPASS | F5 BIG-IP iControl REST auth bypass | CVE-2022-1388 |
| CVE-F5-TMUI-RCE | F5 BIG-IP TMUI code execution | CVE-2020-5902 |
| CVE-FORTIOS-SSLVPN-TRAVERSAL | FortiOS SSL-VPN path traversal | CVE-2018-13379 |
| CVE-FORTIOS-AUTHBYPASS | FortiOS / FortiProxy admin API auth bypass | CVE-2022-40684 |
| CVE-PANOS-GP-SESSID | PAN-OS GlobalProtect command injection | CVE-2024-3400 |
| CVE-IOSXE-WEBUI | Cisco IOS XE Web UI privilege escalation | CVE-2023-20198 |
| CVE-CITRIX-ADC-TRAVERSAL | Citrix ADC / Gateway path traversal | CVE-2019-19781 |
| CVE-IVANTI-ICS | Ivanti Connect Secure auth bypass + command injection | CVE-2023-46805 / CVE-2024-21887 |
| CVE-CONFLUENCE-OGNL | Confluence OGNL injection | CVE-2022-26134 |
| CVE-SPRING4SHELL | Spring4Shell | CVE-2022-22965 |
| CVE-MOVEIT-SQLI | MOVEit Transfer SQL injection | CVE-2023-34362 |
| CVE-EXCHANGE-PROXYLOGON | Exchange ProxyLogon / ProxyShell | CVE-2021-26855 / CVE-2021-34473 |

- These patterns were written by hand from the publicly known shape of the attack requests (URL paths and headers). No text from external rule sets is used.
- **HTTPS payloads are not visible.** Admin portals and VPN gateways usually use HTTPS, so these only fire on plain HTTP or on captures that were already decrypted.
- Check them with `python3 test_ips_signatures.py` (each must fire on an attack-like request and stay quiet on a normal one). `python3 check_all.py` runs it too.

## Adding one yourself

Add an entry to `signatures` in `ips_signatures.json`. The `_schema` block in that file explains each field.

```json
{
  "id": "unique ID",
  "category": "attack name shown on screen",
  "severity": "critical | high | medium | low",
  "binary": false,
  "pattern": "(?i)a Python re pattern (matched against bytes)",
  "cve": "CVE-XXXX-XXXXX (optional)",
  "description": "description (optional)",
  "recommended_action": "recommended action (optional)",
  "reference": "reference URL (optional)",
  "source": "builtin"
}
```

Then run `python3 check_all.py` to make sure the pattern compiles, and add a pair to `CASES` in `test_ips_signatures.py`: one request that must match and one that must not. The app loads the file at startup.

## Importing Snort / Suricata rules (ET Open and others)

1. Get a rules file (for example an Emerging Threats Open `.rules` file). **Check the publisher's license and terms of use first.**
2. Import it. A URL works too.

   ```bash
   python3 ips_rule_import.py emerging-all.rules
   # or
   python3 ips_rule_import.py https://<publisher>/<file>.rules
   ```

3. This writes `ips_signatures_imported.json`, which is merged with the built-in set from the next start. The count depends on the rules you import and can reach several thousand.
4. Run `python3 check_all.py` to confirm the imported patterns load.

### How imported rules are matched

Imported rules are no longer turned into a regular expression. **The rule's own conditions are read and evaluated** (`snort_rule_engine.py`). At the end of an import, the importer prints how many rules were read in full and how many only in part.

What is evaluated:

| Kind | Options |
|---|---|
| Header | Protocol (`tcp`/`udp`/`http`/`tls`/`dns` and others), source and destination IPs and ports (variables such as `$HOME_NET` and `$HTTP_PORTS`, `!`, `[...]`, ranges), `->` / `<>` |
| Payload | Multiple `content` (hex `|00 01|`, `!` negation), `nocase`, `offset`, `depth`, `distance`, `within`, `startswith`, `endswith`, `pcre` (`i s m x R` and others) |
| Buffers | Suricata `http.uri`, `http.header`, `http.method`, `http.host`, `http.user_agent`, `http.cookie`, `http.request_body`, `dns.query`, `tls.sni` and others; Snort 2 modifiers such as `http_uri`; Snort 3 sticky `http_uri;` |
| Other | `flow:to_server` / `to_client`, `dsize`, `urilen`, `isdataat`, `flowbits:noalert` (these rules never alert on their own, so they are skipped) |

Limits:

- **Imported rules are matched per packet, and against reassembled data from the start of each connection (up to about 4 KB).** Content split across packets later in the stream is not matched. Rules with `dsize` are matched per packet only.
- Options that can't be evaluated, such as `flowbits:isset`, `byte_test`, `byte_jump` and `threshold`, are **ignored and the rest of the rule is still evaluated**. Alerts from these rules are marked "some conditions ignored" and list which ones. They may be false positives, so confirm them with an external IDS engine ([external-ids.en.md](external-ids.en.md)).
- `$EXTERNAL_NET` is treated as "any", so internal-to-internal traffic is still checked. `$HOME_NET` is the private ranges (10/8, 172.16/12, 192.168/16 and similar).
- Severity comes from `classtype` (for example `trojan-activity` → critical, `attempted-recon` → medium, unknown → medium).
- `ips_signatures_imported.json` is in `.gitignore`, so **it never reaches the repository**. Import again on each deployment.
- Imported rules see the first 64 KB of each packet; built-in signatures see the first 2000 bytes. For TCP, anything beyond that is matched in the reassembled data (built-in signatures only, up to 4 MB per direction).
- Speed: about 2 ms per packet with 3,000 test HTTP rules (measured in the development sandbox). Importing tens of thousands of rules makes analysis slow, so import only the categories you need.
- An `ips_signatures_imported.json` made by the old importer (regex conversion) still works as regexes. Import again to get condition-based matching.

