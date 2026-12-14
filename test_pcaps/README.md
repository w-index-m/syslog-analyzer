# テスト用 pcap / Test pcaps

検知ごとに作ったテスト用の pcap（攻撃 35 個・普通の通信 6 個）と、それを確かめるスクリプトです。
syslog-analyzer・内蔵ルールエンジン・Suricata・Snort 2 で同じ pcap を読み、当たるべきものが当たり、
普通の通信で何も出ないかを確かめます。

Synthetic pcaps, one per detection (35 attack, 6 benign), checked against syslog-analyzer,
its built-in rule engine, Suricata and Snort 2.

## 安全のために / Safety

- `scenarios.py` が dpkt でファイルとして作るだけで、ネットワークには一切送りません。
  Built offline as files; nothing is ever sent on a network.
- アドレスは私用（10.0.0.0/8）と文書用（192.0.2.0/24・198.51.100.0/24・203.0.113.0/24）だけ。
  名前は example 系。OAST とトンネルサービスの 2 件だけ、検知が実在サービスの名前で判定するため
  名前を文字列として入れています。
  Private and documentation address ranges only; example domains, except two service names
  that the OAST/tunnel detection needs as strings.
- 攻撃の中身は検知の文字列を含む「形」だけで、動く攻撃コードではありません。
  Payloads only carry the strings the detections look for; they are not working exploits.

## 使い方 / Usage

```bash
python3 check_test_pcaps.py                 # 確認（Suricata/Snort があれば使う） / check
python3 check_test_pcaps.py --regen         # pcap を作り直してから確認 / rebuild first
python3 check_test_pcaps.py --no-external   # syslog-analyzer だけ / built-in only
python3 check_test_pcaps.py --markdown test_pcaps/RESULTS.md
```

`check_all.py` の 6 番目のチェックとしても動きます（`--no-external`）。
Also runs as step 6 of `check_all.py`.

- `scenarios.py` … pcap の作り方と、当たるべき検知（`SCENARIOS`）
- `test.rules` … Suricata・Snort 2・内蔵エンジンで共通に読めるテスト用ルール（sid 8000000 番台）
- `RESULTS.md` … 最新の結果表 / latest results table

## 結果（2026-12-14） / Results

Suricata 7.0.3・Snort 2.9.20（Ubuntu の公式パッケージ）で実行。詳しくは [RESULTS.md](RESULTS.md)。

| エンジン / Engine | 結果 / Result |
|---|---|
| syslog-analyzer | 41/41 期待どおり（修正後。修正前は 39/41） / 41/41 as expected (39/41 before the fixes) |
| 内蔵ルールエンジン / built-in rules | 17 本は 41/41 期待どおり。7 本は取り込めない（N/A） / 17 rules OK, 7 rules cannot be imported (N/A) |
| Suricata 7.0.3 | 41/41 期待どおり / as expected |
| Snort 2.9.20 | 41/41 期待どおり / as expected |

### 見つけて直したこと / Fixed

1. **Windows の ping を ICMP の持ち出しと誤判定**（`benign_ping`）。Windows の詰め物
   `abcdefghijklmnopqrstuvw…` が Base64 らしい文字列に見えていた。OS の ping の決まった詰め物は除外。
   Windows ping filler was flagged as ICMP exfiltration; standard ping fillers are now ignored.
2. **取り込んだルールの `threshold` / `detection_filter` が無視されていた**（`benign_web` で
   「401 が 5 回」のルールが 1 回の失敗で出た）。同じ相手で何秒に何回、を数えるようにした。
   Imported `threshold`/`detection_filter` were ignored; they are now counted per source/destination.
3. **TLS のポート（443 等）を流れる平文を IPS で見ていなかった**（`attack_cve_fortios`）。
   復号した通信のミラーなどで平文が 443 に流れることがあるため、TLS のレコードでなければ照合する。
   Cleartext on TLS ports (e.g. decrypted mirrors) is now checked; TLS records are still skipped.

### 残っていること / Known limitations

- 内蔵エンジンは content も pcre も無いルール（flags・itype・IP だけのもの）を取り込めない。
  スキャンや SYN フラッドは振る舞い検知（`scan_patterns`）では当たる。
  Header-only rules (flags/itype/IP only) cannot be imported; behaviour detection still covers scans.
- 付属の `sample_snort.rules` も「追加ルール」として毎回読む。普通の通信の pcap で 1 本でも当たれば失敗にする
  （sid 1000001 は普通の URL `/news/european-union-select-committee-report` で当たっていたので、
  UNION と SELECT の間が空白・`%20`・`+`・`/**/` のときだけ当たるように直した）。
  `sample_snort.rules` is always loaded as extra rules; any hit on a benign pcap fails the check
  (sid 1000001 used to fire on a benign URL and was tightened).
- 公開ルール ET Open と SSLBL の JA3 一覧は、この作業環境からは取得できない。
  GitHub Actions（`.github/workflows/test-pcaps.yml`）で取ってきて、同じ pcap で確かめる。
  結果は Actions の Summary に表として出る。
  ET Open and the SSLBL JA3 list are downloaded and checked in GitHub Actions (`test-pcaps.yml`).
- 内蔵エンジンは、読めない条件があるルールも「一部の条件を無視して照合（partial）」として当てる。
  追加ルールのこの当たりは、普通の通信で出ても失敗に数えず、ルール名と無視した条件をログに出す。
  Built-in partial matches (rules with ignored conditions) on benign pcaps are listed but not counted as failures.

```bash
python3 check_test_pcaps.py --extra-rules emerging-all.rules --ja3-list ja3_fingerprints.csv
```
