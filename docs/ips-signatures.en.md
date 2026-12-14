# IPS signatures: what is built in and how to add more

[日本語](ips-signatures.ja.md)

Signature-based detection in pcap analysis combines two files.

```mermaid
flowchart LR
  A["ips_signatures.json<br/>built in, in the repository<br/>46 signatures"] --> M["pcap_analyzer.py<br/>merged at startup"]
  B["ips_signatures_imported.json<br/>made by ips_rule_import.py<br/>(git-ignored)"] -.if present.-> M
  R["Snort / Suricata rules<br/>(ET Open, Snort Community, ...)"] --> I["ips_rule_import.py"] --> B
  M --> S["First 2000 bytes of each packet<br/>also matched after URL decoding"]
```

## Built-in signatures (46)

| Group | Count | Main contents |
|---|---|---|
| Web attacks | 15 | SQLi, XSS, path traversal, command injection, SSRF, XXE, Log4Shell, Shellshock, ... |
| Old worms and known exploits | 11 | Code Red, Blaster, Slammer, EternalBlue, Mirai, EICAR, ... |
| Network devices and business servers | 14 | The table below, plus Citrix Bleed 2 and php2shell |
| Other | 6 | Reverse shells, scanner User-Agents, prompt injection, ransom notes |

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

### Limits of the importer

- The conversion is **simplified**. It keeps only `msg`, `content`, `pcre`, `classtype`, `sid` and `reference`, and drops ports, direction, `flow`, `depth` / `offset` / `distance` and similar conditions. Multiple `content` values are chained in order, each within 300 bytes of the last. Expect **more false positives** than the original rules.
- Rules with neither `content` nor `pcre`, and patterns Python's `re` cannot compile, are skipped.
- Severity comes from `classtype` (for example `trojan-activity` → critical, `attempted-recon` → medium, unknown → medium).
- `ips_signatures_imported.json` is in `.gitignore`, so **it never reaches the repository**. Import again on each deployment.
- Only the first 2000 bytes of each packet are matched.

> The README's "1600+" may refer to the count after an import, but the code doesn't confirm it. The built-in set in the repository is 46 signatures.
