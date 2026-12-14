# Suricata and Snort integration

[日本語](external-ids.ja.md)

The pcap tab's "🛡️ IPS検査" (IPS check) matches the first 2,000 bytes of each packet against the built-in signatures ([ips-signatures.en.md](ips-signatures.en.md)). It is a lightweight check.
When you want a real IDS engine to look at the capture, run Suricata or Snort on the same pcap and show the result in this app.

```mermaid
flowchart LR
  P["pcap / pcapng"] --> A["syslog-analyzer<br/>built-in signatures"]
  P --> S["Suricata<br/>suricata -r"]
  P --> N["Snort 2 / 3<br/>snort -r"]
  S --> E["eve.json / fast.log"]
  N --> J["alert_json.txt / alert"]
  E --> V["pcap tab<br/>🧪 外部IDSエンジン"]
  J --> V
  A --> V
```

## Two ways to use it

| Mode | When | In the app |
|---|---|---|
| Run it here | suricata / snort is installed on the machine running the app | After loading a pcap, press "▶ Suricata で解析" or "▶ Snort で解析" |
| Import a result file | The IDS runs on another server, or you use the app on Streamlit Cloud | Upload eve.json etc. under "結果ファイルを取り込む" (works without a pcap) |

Supported formats. Each line is detected on its own, so a file that concatenates several engines' output also works.

| Format | Engine | Notes |
|---|---|---|
| eve.json | Suricata | Only lines with `event_type` = `alert` are used (flow, dns and other lines are just counted) |
| alert_json (alert_json.txt) | Snort 3 | Uses `msg` and similar fields when present; the default fields (`rule`, `src_ap`, `dst_ap`) alone also work |
| fast (fast.log, alert) | Suricata, Snort 2, Snort 3 | The one-line `[**] [gid:sid:rev] message [**] … {TCP} src -> dst` format |

What you see:

- An alert table (severity, engine, rule, message, classification, source/destination, count, CVE). The same rule on the same connection is counted once with a count
- Alert counts per rule
- A comparison with the built-in signatures, per source, destination and destination port: "both", "external engine only" or "built-in only"

Severity comes from priority (1 is the highest):

| priority | severity |
|---|---|
| 1 | high |
| 2 | medium |
| 3 or more | low |

When the classification is "Attempted / Successful Administrator Privilege Gain", "A Network Trojan was detected" or "Executable code was detected", severity is raised to critical, matching how `ips_rule_import.py` treats those classtypes.

## Suricata

### Install

| Platform | How |
|---|---|
| Ubuntu / Debian | `sudo apt install suricata` (7.0.3 on Ubuntu 24.04). Newer releases: OISF PPA `ppa:oisf/suricata-stable` |
| RHEL family | `dnf install suricata` from EPEL or the OISF COPR repository |
| macOS | `brew install suricata` |
| Windows | Installer from [suricata.io](https://suricata.io/download/) (needs Npcap) |

### Rules (ET Open)

```bash
sudo suricata-update                # fetches ET Open by default into /var/lib/suricata/rules/suricata.rules
sudo suricata-update list-sources   # other free rule sources
```

### Running it yourself

```bash
mkdir out
suricata -r capture.pcap -l out -k none
# → import out/eve.json into the app
```

`-k none` turns off checksum validation. Captures taken with checksum offload otherwise lose detections because the checksums don't match.

## Snort

### Install

| Version | How |
|---|---|
| Snort 3 (recommended) | macOS: `brew install snort`. Linux: build from source following [snort3](https://github.com/snort3/snort3) (libdaq first) |
| Snort 2.9 | Ubuntu / Debian: `sudo apt install snort` (this is 2.9). Windows: installer from snort.org |

The Ubuntu apt package is Snort 2.9. For Snort 3 and alert_json, build it or use Homebrew.

### Rules

| Rule set | Where | Terms |
|---|---|---|
| Community Rules | [snort.org/downloads](https://www.snort.org/downloads) (`snort3-community-rules.tar.gz` for Snort 3) | Free, no sign-up |
| Registered Rules | Free snort.org account, download with your Oinkcode | 30 days behind; no redistribution |
| Subscriber Rules | Paid | Current; no redistribution |

### Running it yourself

```bash
# Snort 3
mkdir out
snort -c /usr/local/etc/snort/snort.lua -R snort3-community.rules -r capture.pcap -l out -k none \
  -A alert_json --lua "alert_json = { file = true, fields = 'timestamp proto src_addr src_port dst_addr dst_port gid sid rev msg class priority action' }"
# → import out/alert_json.txt

# Snort 2.9
snort -c /etc/snort/snort.conf -r capture.pcap -l out -k none -A fast -K none
# → import out/alert
```

Snort 3's alert_json leaves out `msg` (the rule message) by default. Listing the fields as above makes the table much easier to read.

## Suricata comes installed in the published environments

Suricata is installed in the environments the app runs in, so "▶ Suricata で解析" works out of the box on both Streamlit Cloud and Docker.

| Environment | How | Where rules are kept |
|---|---|---|
| Streamlit Community Cloud | `packages.txt` lists `suricata` (installed with apt at deploy time) | `~/.cache/syslog-analyzer/ids-rules` (fetched again if a restart clears it) |
| Docker / docker-compose | `apt-get install suricata` in the `Dockerfile` | `/data/ids-rules` (kept in the `syslog-data` volume) |

### Rules are fetched when needed

Rules are not in the repository or the image. The first time you press "▶ Suricata で解析", the app downloads ET Open from its publisher (rules.emergingthreats.net) and caches it. After 24 hours it fetches again on the next run; if that fails, it keeps using the previous rules. "📥 取得" / "🔄 取得し直す" in the app fetch them by hand.

- Where Snort 3 is installed, Snort 3 Community Rules (snort.org) are fetched the same way
- If the download fails (for example on a network with no internet access), Suricata runs with the rules in its own config

### Memory

ET Open has tens of thousands of enabled rules, and Suricata needs several hundred MB to over 1 GB of memory to load them. Streamlit Cloud has limited memory, so the cloud version runs the detection engine in a low-memory setting (`detect.profile=low`, `detect.sgh-mpm-context=single`). Set `SURICATA_LOW_MEMORY=1` to use the same setting elsewhere.

### About Snort

The Streamlit Cloud version does not include Snort. Its Debian base has no Snort package, and Snort 3 has to be built from source, which `packages.txt` can't do.

The Docker image builds Snort 3 from source while the image is built (the `snort-build` stage in `Dockerfile`).

| Item | Details |
|---|---|
| Versions | libdaq 3.0.29 and Snort 3.13.3.0 (override with `docker build --build-arg SNORT_VERSION=… --build-arg LIBDAQ_VERSION=…`) |
| Location | `/opt/snort3` (`snort` is on `PATH`; `SNORT_CONFIG` is `/opt/snort3/etc/snort/snort.lua`) |
| Rules | Snort 3 Community Rules are fetched into `/data/ids-rules` the first time you press "▶ Snort で解析" |
| Build time | Building Snort 3 takes several minutes or more. For a quick build without Snort, use `docker build --target app-base .` |

The Snort 3 build in the Docker image has not been run yet. If the first build fails, fix it from that build log.

## Settings for running from the app

The app looks for `suricata` / `snort` on `PATH`. To change the binary or the rules, set environment variables, or use "⚙️ ルールと設定ファイルの場所" in the app.

| Variable | Meaning | When empty |
|---|---|---|
| `SURICATA_BIN` | suricata binary | Search `PATH` |
| `SURICATA_RULES` | Rule file passed with `-S` (only that file is used) | Fetched ET Open, else as set in suricata.yaml |
| `SURICATA_CONFIG` | suricata.yaml passed with `-c` | Default location |
| `SNORT_BIN` | snort binary | Search `PATH` |
| `SNORT_CONFIG` | snort.lua (Snort 3) / snort.conf (Snort 2) passed with `-c` | `/usr/local/etc/snort/` or `/etc/snort/` |
| `SNORT_RULES` | Rule file passed with `-R` (Snort 3 only; for Snort 2 use an include in snort.conf) | Fetched Community Rules, else as set in the config |
| `IDS_RULES_DIR` | Where fetched rules are kept | `~/.cache/syslog-analyzer/ids-rules` |
| `SURICATA_LOW_MEMORY` | `1` runs Suricata in the low-memory setting | Low-memory on the cloud version only |

- The pcap is written to a temporary folder for the run and deleted afterwards. A run is stopped after 5 minutes
- When the app is published on Streamlit Cloud, guests can't change paths in the app; only the environment variables apply
- Up to 200,000 alerts are read

## Licensing

- Suricata and Snort are both GPLv2. This app only calls them as external commands and doesn't bundle them
- No rule sets are included in this repository or the image. The running app downloads them from the publisher and uses them; it doesn't hand them out to users. Follow the license header in the ET Open rule files, and snort.org's licenses for Snort rules (Community: GPLv2; Registered / Subscriber: Snort Subscriber Rule License). Registered and Subscriber rules can't be redistributed, so don't commit them to a public repository

## Trying it

Samples are in `samples/external_ids/`.

```bash
python3 test_external_ids.py     # import tests, plus run tests when suricata / snort are installed
suricata -r scen_pcap_showcase.pcap -S samples/external_ids/demo.rules -l out -k none
```

Tested with: Suricata 7.0.3 and Snort 2.9.20 (both from Ubuntu 24.04 apt) run against a real pcap. Suricata also ran as a non-root user with the low-memory setting. Not tested: starting on Streamlit Cloud or from the Docker image, running with all of ET Open (including its memory use), and the Snort 3 build in Docker. Snort 3 was checked by importing a sample written in its documented alert_json layout only.
