# IPS シグネチャの中身と増やし方

[English](ips-signatures.en.md)

pcap 解析の「シグネチャ型」検知は、2 つのファイルを合わせて使います。

```mermaid
flowchart LR
  A["ips_signatures.json<br/>リポジトリに入っている組み込み<br/>47 件"] --> M["pcap_analyzer.py<br/>起動時にマージ"]
  B["ips_signatures_imported.json<br/>ips_rule_import.py で作る<br/>（.gitignore 対象）"] -.あれば.-> M
  R["Snort / Suricata のルール<br/>（ET Open・Snort Community など）"] --> I["ips_rule_import.py"] --> B
  M --> S["組み込み: パケットと、つないだ TCP のデータを正規表現で照合<br/>URL デコード版でも照合"]
  M --> E["取り込んだルール: snort_rule_engine.py が<br/>ポート・向き・content の位置・pcre・HTTP/DNS/TLS の場所を<br/>ルールどおりに照合"]
```

## 組み込みシグネチャ（47 件）

| 分類 | 件数 | 主な中身 |
|---|---|---|
| Web 攻撃 | 15 | SQLi・XSS・パストラバーサル・コマンド注入・SSRF・XXE・Log4Shell・Shellshock など |
| 古いワーム・既知の攻撃 | 11 | Code Red・Blaster・Slammer・EternalBlue・Mirai・EICAR など |
| ネットワーク機器・業務サーバーの脆弱性 | 14 | 下の表のとおり（Citrix Bleed 2 と php2shell を含む） |
| その他 | 7 | リバースシェル・スキャナーの User-Agent・プロンプトインジェクション・ランサム要求文 |

### ネットワーク機器・業務サーバー向け（2026年12月に 12 件追加）

| ID | 対象 | CVE |
|---|---|---|
| CVE-F5-ICONTROL-AUTHBYPASS | F5 BIG-IP iControl REST 認証回避 | CVE-2022-1388 |
| CVE-F5-TMUI-RCE | F5 BIG-IP TMUI コード実行 | CVE-2020-5902 |
| CVE-FORTIOS-SSLVPN-TRAVERSAL | FortiOS SSL-VPN パストラバーサル | CVE-2018-13379 |
| CVE-FORTIOS-AUTHBYPASS | FortiOS / FortiProxy 管理 API 認証回避 | CVE-2022-40684 |
| CVE-PANOS-GP-SESSID | PAN-OS GlobalProtect コマンド注入 | CVE-2024-3400 |
| CVE-IOSXE-WEBUI | Cisco IOS XE Web UI 権限昇格 | CVE-2023-20198 |
| CVE-CITRIX-ADC-TRAVERSAL | Citrix ADC / Gateway パストラバーサル | CVE-2019-19781 |
| CVE-IVANTI-ICS | Ivanti Connect Secure 認証回避＋コマンド注入 | CVE-2023-46805 / CVE-2024-21887 |
| CVE-CONFLUENCE-OGNL | Confluence OGNL インジェクション | CVE-2022-26134 |
| CVE-SPRING4SHELL | Spring4Shell | CVE-2022-22965 |
| CVE-MOVEIT-SQLI | MOVEit Transfer SQL インジェクション | CVE-2023-34362 |
| CVE-EXCHANGE-PROXYLOGON | Exchange ProxyLogon / ProxyShell | CVE-2021-26855 / CVE-2021-34473 |

- 公開されている攻撃要求の特徴（URL のパス・ヘッダー）を見て、自分で書いたパターンです。外部ルールセットの文面は使っていません。
- **HTTPS の中は見えません。** 管理画面や VPN 入口は HTTPS のことが多いので、これらが当たるのは平文 HTTP の通信か、復号済みのキャプチャだけです。
- 動作確認は `python3 test_ips_signatures.py` です（攻撃らしい要求に当たり、普通の要求に当たらないことを確かめます）。`python3 check_all.py` からも呼ばれます。

## 自分で 1 件足す

`ips_signatures.json` の `signatures` に 1 件追加します。項目の意味はファイル内の `_schema` に書かれています。

```json
{
  "id": "一意な ID",
  "category": "画面に出す攻撃名",
  "severity": "critical | high | medium | low",
  "binary": false,
  "pattern": "(?i)Python の re のパターン（バイト列として照合）",
  "cve": "CVE-XXXX-XXXXX（任意）",
  "description": "説明（任意）",
  "recommended_action": "推奨対応（任意）",
  "reference": "参考 URL（任意）",
  "source": "builtin"
}
```

追加したら `python3 check_all.py` でパターンが壊れていないか確かめ、`test_ips_signatures.py` の `CASES` に「当たるべき要求」と「当たってはいけない要求」を 1 組足してください。アプリは起動時に読み込みます。

## Snort / Suricata のルールを取り込む（ET Open など）

1. ルールファイルを手元に用意します（例: Emerging Threats Open の `.rules`）。**配布元のライセンスと利用条件を先に確認してください。**
2. 取り込みます。URL を直接渡すこともできます。

   ```bash
   python3 ips_rule_import.py emerging-all.rules
   # または
   python3 ips_rule_import.py https://<配布元>/<ファイル>.rules
   ```

3. `ips_signatures_imported.json` ができ、次の起動から組み込みと合わせて使われます。件数は取り込んだルールしだいで、数千件になることもあります。
4. `python3 check_all.py` で、取り込んだパターンも含めて読み込めるか確かめます。

### 取り込んだルールの照合のしかた

取り込んだルールは、正規表現に変換するのではなく、**元のルールの条件をそのまま読んで照合します**（`snort_rule_engine.py`）。取り込みの最後に、条件をすべて読めた本数と一部読めなかった本数が表示されます。

読む条件:

| 種類 | 読むもの |
|---|---|
| ヘッダー | プロトコル（`tcp`/`udp`/`http`/`tls`/`dns` など）、送信元・宛先の IP とポート（`$HOME_NET`・`$HTTP_PORTS` などの変数、`!`・`[...]`・範囲）、`->` / `<>` |
| 中身 | 複数の `content`（`|00 01|` の 16 進、`!` の否定）、`nocase`・`offset`・`depth`・`distance`・`within`・`startswith`・`endswith`、`pcre`（`i s m x R` など） |
| 場所 | Suricata の `http.uri`・`http.header`・`http.method`・`http.host`・`http.user_agent`・`http.cookie`・`http.request_body`・`dns.query`・`tls.sni` など、Snort 2 の `http_uri` などの修飾子、Snort 3 の `http_uri;` の書き方 |
| その他 | `flow:to_server` / `to_client`、`dsize`、`urilen`、`isdataat`、`flowbits:noalert`（このルールは単独では知らせないので取り込まない） |

注意:

- **取り込んだルールは、パケットごとと、接続の先頭からつないだデータ（約 4KB まで）に照合します。** それより後ろで複数パケットに分かれた中身には当たりません。`dsize` のあるルールはパケットごとだけです。
- `flowbits:isset`・`byte_test`・`byte_jump`・`threshold` など、読めない条件は**無視して残りの条件で照合**します。こうしたルールの検知には「一部の条件を無視」と表示され、どの条件を無視したかも出ます。誤検知の可能性があるので、外部の IDS エンジン（[external-ids.ja.md](external-ids.ja.md)）での確認をおすすめします。
- `$EXTERNAL_NET` は「どこでも」として扱います（社内どうしの通信も見るため）。`$HOME_NET` はプライベートアドレス（10/8・172.16/12・192.168/16 など）です。
- 重大度は `classtype` から決めます（例: `trojan-activity` → critical、`attempted-recon` → medium、未知の値は medium）。
- `ips_signatures_imported.json` は `.gitignore` に入っているので、**リポジトリには入りません**。デプロイ先ごとに取り込みが必要です。
- 取り込んだルールは各パケットの先頭 64KB まで、組み込みのシグネチャは先頭 2000 バイトまでを見ます。TCP でそれより後ろの部分は、つないだデータで照合します（組み込みのみ、1 方向 4MB まで）。
- 速さの目安: テスト用の HTTP ルール 3,000 本で 1 パケットあたり約 2 ミリ秒（この開発環境での計測）。数万本を取り込むと解析に時間がかかるので、使う分類だけを取り込むのがおすすめです。
- 以前の取り込み（正規表現への変換）で作った `ips_signatures_imported.json` は、そのまま正規表現として使われます。条件どおりに照合するには取り込み直してください。

