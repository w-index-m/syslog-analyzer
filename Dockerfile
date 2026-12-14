FROM python:3.11-slim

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
