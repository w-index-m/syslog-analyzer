# ─────────────────────────────────────────────
# Snort 3 をソースからビルドする段（Debian には Snort のパッケージが無いため）
#   docs/external-ids.ja.md の「Docker に Snort 3 を入れる」を参照
#   Snort 無しで速くビルドしたいときは: docker build --target app-base .
# ─────────────────────────────────────────────
FROM python:3.11-slim AS snort-build

ARG LIBDAQ_VERSION=3.0.29
ARG SNORT_VERSION=3.13.3.0

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake pkg-config autoconf automake libtool \
    flex libfl-dev ca-certificates curl \
    libdumbnet-dev libhwloc-dev libluajit-5.1-dev libssl-dev \
    libpcap-dev libpcre2-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# DAQ（パケット入出力ライブラリ）
RUN curl -fsSL "https://github.com/snort3/libdaq/archive/refs/tags/v${LIBDAQ_VERSION}.tar.gz" | tar xz \
    && cd "libdaq-${LIBDAQ_VERSION}" \
    && ./bootstrap \
    && ./configure --prefix=/opt/snort3 \
    && make -j"$(nproc)" && make install

# Snort 3 本体
RUN curl -fsSL "https://github.com/snort3/snort3/archive/refs/tags/${SNORT_VERSION}.tar.gz" | tar xz \
    && cd "snort3-${SNORT_VERSION}" \
    && PKG_CONFIG_PATH=/opt/snort3/lib/pkgconfig ./configure_cmake.sh \
         --prefix=/opt/snort3 \
         --build-type=Release \
         --disable-docs \
         --with-daq-includes=/opt/snort3/include \
         --with-daq-libraries=/opt/snort3/lib \
    && cd build && make -j"$(nproc)" && make install \
    && /opt/snort3/bin/snort -V

# 実行に要る共有ライブラリ（glibc 以外）を /opt/snort3/lib/deps に集める。
# ビルドと実行が同じ土台のイメージなので、パッケージ名の違い（Debian の版ごとの改名）を気にせずに済む
RUN mkdir -p /opt/snort3/lib/deps \
    && ldd /opt/snort3/bin/snort | awk '/=> \//{print $3}' \
       | grep -v -E '/(libc|libm|libpthread|libdl|librt|ld-linux[^/]*)\.so' \
       | grep -v '^/opt/snort3/' \
       | xargs -r cp -L -t /opt/snort3/lib/deps/

# ─────────────────────────────────────────────
# アプリ本体（Suricata 入り、Snort 無し）
# ─────────────────────────────────────────────
FROM python:3.11-slim AS app-base

WORKDIR /app

# システム依存パッケージ（pysnmp が必要とする libffi 等）
# suricata: pcap タブの「外部IDSエンジン」で使う（docs/external-ids.ja.md）。
#           ルール（ET Open）はイメージに入れず、初めて解析するときに /data/ids-rules へ取得する
RUN apt-get update && apt-get install -y --no-install-recommends \
    libffi-dev \
    suricata \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# データ永続化用ディレクトリ
RUN mkdir -p /data
ENV DB_PATH=/data/syslog.db
ENV IDS_RULES_DIR=/data/ids-rules

EXPOSE 8501 8000 514/udp 162/udp

# デフォルトは Streamlit UI。docker-compose で api サービスは上書き
CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true"]

# ─────────────────────────────────────────────
# 既定のイメージ: アプリ本体 + Snort 3
#   ルール（Snort 3 Community Rules）はイメージに入れず、初めて解析するときに /data/ids-rules へ取得する
# ─────────────────────────────────────────────
FROM app-base AS app

COPY --from=snort-build /opt/snort3 /opt/snort3
RUN printf '/opt/snort3/lib\n/opt/snort3/lib/deps\n' > /etc/ld.so.conf.d/snort3.conf \
    && ldconfig \
    && /opt/snort3/bin/snort -V

ENV PATH=/opt/snort3/bin:$PATH
ENV SNORT_CONFIG=/opt/snort3/etc/snort/snort.lua
ENV SNORT_LUA_PATH=/opt/snort3/etc/snort
ENV LUA_PATH="/opt/snort3/include/snort/lua/?.lua;;"
