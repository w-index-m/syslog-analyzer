# Suricata・Snort との連携

[English](external-ids.en.md)

pcap 解析の「🛡️ IPS検査」は、パケット先頭 2000 バイトを組み込みシグネチャ（[ips-signatures.ja.md](ips-signatures.ja.md)）と照合する簡易版です。
本物の IDS エンジンでしっかり見たいときは、Suricata か Snort に同じ pcap を読ませて、その結果をこのアプリで表示できます。

```mermaid
flowchart LR
  P["pcap / pcapng"] --> A["syslog-analyzer<br/>組み込みシグネチャ"]
  P --> S["Suricata<br/>suricata -r"]
  P --> N["Snort 2 / 3<br/>snort -r"]
  S --> E["eve.json / fast.log"]
  N --> J["alert_json.txt / alert"]
  E --> V["pcap タブ<br/>🧪 外部IDSエンジン"]
  J --> V
  A --> V
```

## 2 つの使い方

| 使い方 | 向いている場面 | 画面での操作 |
|---|---|---|
| その場で実行 | アプリを動かしている PC やサーバーに suricata / snort が入っている | pcap を読み込んだあと「▶ Suricata で解析」「▶ Snort で解析」 |
| 結果ファイルの取り込み | IDS は別のサーバーにある、Streamlit Cloud で使っている | 「結果ファイルを取り込む」に eve.json などをアップロード（pcap が無くても使えます） |

取り込める形式は次のとおりです。1 行ずつ判別するので、複数のエンジンの出力をつないだファイルでも読めます。

| 形式 | 出すエンジン | 中身 |
|---|---|---|
| eve.json | Suricata | `event_type` が `alert` の行だけ使います（flow・dns などの行は数えるだけ） |
| alert_json（alert_json.txt） | Snort 3 | `msg` などの列があれば使います。既定の列（`rule`・`src_ap`・`dst_ap`）だけでも読めます |
| fast 形式（fast.log・alert） | Suricata・Snort 2・Snort 3 | `[**] [gid:sid:rev] メッセージ [**] … {TCP} 送信元 -> 宛先` の 1 行形式 |

表示されるもの:

- アラートの一覧（重大度・エンジン・ルール・メッセージ・分類・送信元/宛先・回数・CVE）。同じ通信・同じルールはまとめて数えます
- ルール別の件数
- 組み込みシグネチャとの突き合わせ（送信元・宛先・宛先ポートの単位で「両方」「外部エンジンのみ」「組み込みのみ」）

重大度は priority（1 が最も高い）から決めます。

| priority | 重大度 |
|---|---|
| 1 | high |
| 2 | medium |
| 3 以上 | low |

ただし分類が「Attempted / Successful Administrator Privilege Gain」「A Network Trojan was detected」「Executable code was detected」のときは critical にします（`ips_rule_import.py` の classtype の扱いに合わせています）。

## Suricata

### 入れ方

| 環境 | 方法 |
|---|---|
| Ubuntu / Debian | `sudo apt install suricata`（Ubuntu 24.04 は 7.0.3）。新しい版は OISF の PPA `ppa:oisf/suricata-stable` |
| RHEL 系 | EPEL か OISF の COPR リポジトリから `dnf install suricata` |
| macOS | `brew install suricata` |
| Windows | [suricata.io](https://suricata.io/download/) のインストーラー（Npcap が必要） |

### ルール（ET Open）を入れる

```bash
sudo suricata-update            # 既定で ET Open を取得し /var/lib/suricata/rules/suricata.rules に書き出す
sudo suricata-update list-sources   # ほかの無料ルールセットの一覧
```

### 手で動かす場合

```bash
mkdir out
suricata -r capture.pcap -l out -k none
# → out/eve.json をアプリに取り込む
```

`-k none` はチェックサムの検査を止めるオプションです。オフロードされたキャプチャでは、チェックサムが合わずに検知を落とすことがあるため付けています。

## Snort

### 入れ方

| 版 | 方法 |
|---|---|
| Snort 3（おすすめ） | macOS は `brew install snort`。Linux は [snort3](https://github.com/snort3/snort3) の手順でソースからビルド（libdaq が先に必要） |
| Snort 2.9 | Ubuntu / Debian の `sudo apt install snort`（2.9 系です）。Windows は snort.org のインストーラー |

Ubuntu の apt で入るのは Snort 2.9 です。Snort 3 の alert_json を使いたいときはビルドするか Homebrew を使ってください。

### ルールを入れる

| ルールセット | 入手 | 条件 |
|---|---|---|
| Community Rules | [snort.org/downloads](https://www.snort.org/downloads)（Snort 3 用は `snort3-community-rules.tar.gz`）| 登録不要・無料 |
| Registered Rules | snort.org に無料登録して Oinkcode で取得 | 公開から 30 日遅れ。再配布不可 |
| Subscriber Rules | 有料 | 最新。再配布不可 |

### 手で動かす場合

```bash
# Snort 3
mkdir out
snort -c /usr/local/etc/snort/snort.lua -R snort3-community.rules -r capture.pcap -l out -k none \
  -A alert_json --lua "alert_json = { file = true, fields = 'timestamp proto src_addr src_port dst_addr dst_port gid sid rev msg class priority action' }"
# → out/alert_json.txt を取り込む

# Snort 2.9
snort -c /etc/snort/snort.conf -r capture.pcap -l out -k none -A fast -K none
# → out/alert を取り込む
```

Snort 3 の alert_json は、既定の列に `msg`（ルールのメッセージ）が入りません。上のように `fields` で指定すると一覧が読みやすくなります。

## 公開環境に Suricata を入れておく

アプリを動かす環境に Suricata をあらかじめ入れてあるので、Streamlit Cloud 版でも Docker 版でも「▶ Suricata で解析」がそのまま使えます。

| 環境 | 入れ方 | ルールの置き場所 |
|---|---|---|
| Streamlit Community Cloud | `packages.txt` に `suricata` を書いてある（デプロイ時に apt で入る） | `~/.cache/syslog-analyzer/ids-rules`（再起動で消えたら取り直す） |
| Docker / docker-compose | `Dockerfile` で `apt-get install suricata` | `/data/ids-rules`（`syslog-data` ボリュームに残る） |

### ルールは使うときに取得する

ルールはリポジトリにもイメージにも入れていません。初めて「▶ Suricata で解析」を押したときに、ET Open を配布元（rules.emergingthreats.net）から取得してキャッシュします。24 時間たつと次の解析のときに取り直し、取り直せなかったときは前回のルールを使います。画面の「📥 取得」「🔄 取得し直す」で手動でも取得できます。

- Snort 3 が入っている環境では、Snort 3 Community Rules（snort.org）も同じように取得します
- 取得できないとき（外に出られないネットワークなど）は、Suricata の設定ファイルどおりのルールで動きます

### メモリについて

ET Open は有効なルールだけで数万件あり、Suricata は読み込みに数百 MB から 1 GB 以上のメモリを使います。Streamlit Cloud では使えるメモリが限られるので、クラウド版では検知エンジンを省メモリ設定（`detect.profile=low`・`detect.sgh-mpm-context=single`）で動かします。ほかの環境でも `SURICATA_LOW_MEMORY=1` で同じ設定にできます。

### Snort について

Streamlit Cloud 版には Snort を入れていません。土台の Debian には Snort のパッケージが無く、Snort 3 はソースからのビルドが必要で、`packages.txt` では入れられないためです。

Docker 版は、イメージを作るときに Snort 3 をソースからビルドして入れます（`Dockerfile` の `snort-build` 段）。

| 項目 | 内容 |
|---|---|
| 版 | libdaq 3.0.29・Snort 3.13.3.0（`docker build --build-arg SNORT_VERSION=… --build-arg LIBDAQ_VERSION=…` で変えられます） |
| 入る場所 | `/opt/snort3`（`snort` は `PATH` に入り、`SNORT_CONFIG` は `/opt/snort3/etc/snort/snort.lua`） |
| ルール | Snort 3 Community Rules を、初めて「▶ Snort で解析」を押したときに `/data/ids-rules` へ取得 |
| ビルド時間 | Snort 3 のビルドに数分から十数分かかります。急ぐときは `docker build --target app-base .` で Snort 無しのイメージを作れます |

Docker 版での Snort 3 のビルドは、まだ一度も実際に通していません。最初のビルドで失敗したら、そのログを見て直してください。

## アプリからその場で動かすときの設定

アプリは `PATH` から `suricata` / `snort` を探します。場所やルールを変えたいときは環境変数か、画面の「⚙️ ルールと設定ファイルの場所」で指定します。

| 環境変数 | 意味 | 空のとき |
|---|---|---|
| `SURICATA_BIN` | suricata の実行ファイル | `PATH` から探す |
| `SURICATA_RULES` | `-S` で渡すルールファイル（そのファイルだけを使う） | 取得済みの ET Open、無ければ suricata.yaml の設定どおり |
| `SURICATA_CONFIG` | `-c` で渡す suricata.yaml | 既定の場所 |
| `SNORT_BIN` | snort の実行ファイル | `PATH` から探す |
| `SNORT_CONFIG` | `-c` で渡す snort.lua（Snort 3）/ snort.conf（Snort 2） | `/usr/local/etc/snort/` か `/etc/snort/` |
| `SNORT_RULES` | `-R` で渡すルールファイル（Snort 3 のみ。Snort 2 は snort.conf の include で指定） | 取得済みの Community Rules、無ければ設定ファイルの指定どおり |
| `IDS_RULES_DIR` | 取得したルールの置き場所 | `~/.cache/syslog-analyzer/ids-rules` |
| `SURICATA_LOW_MEMORY` | `1` で Suricata を省メモリ設定で動かす | クラウド版だけ省メモリ |

- 実行は pcap を一時フォルダに書き出して行い、終わったら消します。5 分で打ち切ります
- Streamlit Cloud で公開しているときは、ゲストは画面からパスを変えられません（環境変数の設定だけを使います）
- 読み込むアラートは 20 万件までです

## ライセンスについて

- Suricata と Snort はどちらも GPLv2 のソフトウェアです。このアプリは外部のコマンドとして呼び出すだけで、同梱はしていません
- ルールセットはこのリポジトリにもイメージにも入れていません。動いているアプリが配布元から取得して使うだけで、利用者に配ることはしません。ET Open はルールファイル冒頭のライセンス表記に、Snort のルールは snort.org の各ライセンス（Community は GPLv2、Registered / Subscriber は Snort Subscriber Rule License）に従ってください。Registered / Subscriber のルールは再配布できないので、公開リポジトリにコミットしないでください

## 試し方

`samples/external_ids/` にサンプルがあります。

```bash
python3 test_external_ids.py     # 取り込みのテスト。suricata / snort があれば実行のテストも
suricata -r scen_pcap_showcase.pcap -S samples/external_ids/demo.rules -l out -k none
```

確認した組み合わせ: Suricata 7.0.3 と Snort 2.9.20（どちらも Ubuntu 24.04 の apt）で実際に pcap を読ませています。Suricata は root 以外のユーザー・省メモリ設定でも動くことを確かめました。Streamlit Cloud と Docker イメージでの起動、ET Open 全体での実行とメモリ量、Docker での Snort 3 のビルドは確かめていません。Snort 3 は、ドキュメントどおりの alert_json の形で作ったサンプルで取り込みだけを確認しています。
