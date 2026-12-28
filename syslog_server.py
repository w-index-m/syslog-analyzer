"""
syslog の受信サーバー（UDP）。

受信したログは、画面の表示や AI の解説を待たずに、裏のスレッドがまとめて DB に保存する。
ファイアウォールの通信ログのように件数が多くても取りこぼさず、画面を閉じていても記録が続く。
保存したログは ai_backlog にも控え、AI による解説は画面側（app.py）が少しずつ付ける。
"""
import collections
import queue
import socket
import socketserver
import threading
import time
from datetime import datetime

import db
from parsers import parse_syslog

# 受信スレッドから保存スレッドへログを渡すキュー
log_queue = queue.Queue(maxsize=20000)
# AI の解説を待つログ。通信ログは件数が多く 1 件ずつ解説する意味が薄いので入れない。
# 追いつかないときは古いものから外れる（ログ自体は保存済み）
ai_backlog = collections.deque(maxlen=200)

_BATCH = 500

# キューが満杯の間に破棄されたログの件数（UDPフラッド等の異常検知用）
_dropped_count = 0
_dropped_lock = threading.Lock()


def get_dropped_count() -> int:
    return _dropped_count


def _count_dropped(n: int) -> None:
    global _dropped_count
    with _dropped_lock:
        _dropped_count += n


def _store_forever():
    while True:
        batch = [log_queue.get()]
        try:
            while len(batch) < _BATCH:
                batch.append(log_queue.get_nowait())
        except queue.Empty:
            pass
        for attempt in range(5):
            try:
                ids = db.insert_logs(batch)
                break
            except Exception as e:      # 他の書き込みと重なったときなど。待ってやり直す
                print(f"[SyslogServer] 保存に失敗（{attempt + 1}回目）: {e}")
                time.sleep(0.5 * (attempt + 1))
        else:
            _count_dropped(len(batch))
            ids = []
        for log_id, item in zip(ids, batch):
            if "トラフィック" not in item["parsed"].get("tags", []):
                ai_backlog.append({**item, "id": log_id})
        for _ in batch:
            log_queue.task_done()


_store_thread = None
_store_lock = threading.Lock()


def _start_store_thread():
    global _store_thread
    with _store_lock:
        if _store_thread is None or not _store_thread.is_alive():
            _store_thread = threading.Thread(target=_store_forever, daemon=True)
            _store_thread.start()


class SyslogUDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, _ = self.request
        source_ip = self.client_address[0]
        raw = data.decode("utf-8", errors="replace").strip()
        if raw:
            parsed = parse_syslog(raw, source_ip)
            try:
                # put_nowait: キュー満杯時にここでブロックすると受信スレッドが
                # 停止し、以降の全パケットを受け付けなくなる（UDPフラッドに
                # よるDoSの温床になる）ため、満杯時は破棄してカウントする。
                log_queue.put_nowait({
                    "received_at": datetime.now().isoformat(),
                    "source_ip": source_ip,
                    "raw": raw,
                    "parsed": parsed
                })
            except queue.Full:
                _count_dropped(1)

class SyslogServer:
    def __init__(self, host="0.0.0.0", port=514):
        self.host = host
        self.port = port
        self._server = None
        self._thread = None
        self.running = False
        self.error = None

    def start(self):
        try:
            self._server = socketserver.UDPServer((self.host, self.port), SyslogUDPHandler)
            self._server.socket.settimeout(1.0)
            # 一度に大量に届いても OS 側であふれにくいよう、受信バッファを広げる
            self._server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            _start_store_thread()
            self.running = True   # スレッド開始前に立てる（開始直後のwhileチェックのレース回避）
            self._thread = threading.Thread(target=self._serve, daemon=True)
            self._thread.start()
            self.error = None
            print(f"[SyslogServer] Listening on UDP {self.host}:{self.port}")
        except PermissionError:
            self.error = f"ポート{self.port}のバインドに失敗しました。sudo で実行するか、ポート番号を5140などに変更してください。"
            self.running = False
        except OSError as e:
            self.error = f"サーバー起動エラー: {e}"
            self.running = False

    def _serve(self):
        while self.running:
            try:
                self._server.handle_request()
            except Exception:
                pass

    def stop(self):
        self.running = False
        if self._server:
            self._server.server_close()

# シングルトンサーバーインスタンス
_server_instance = None

def get_server(port=514) -> SyslogServer:
    global _server_instance
    if _server_instance is None:
        _server_instance = SyslogServer(port=port)
    return _server_instance


def main() -> int:
    """画面を使わず、受信と保存だけを続ける（docker-compose.yml の syslog サービス用）。"""
    import argparse
    import signal

    ap = argparse.ArgumentParser(description="syslog を UDP で受信して DB に保存する")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5140)
    args = ap.parse_args()

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    db.init_db()
    srv = SyslogServer(args.host, args.port)
    srv.start()
    if not srv.running:
        print(f"[SyslogServer] {srv.error}")
        return 1
    stop.wait()
    srv.stop()
    # 受信済みのログを保存しきってから終わる（docker stop は 10 秒で強制終了する）
    deadline = time.monotonic() + 8
    while log_queue.unfinished_tasks and time.monotonic() < deadline:
        time.sleep(0.05)
    print(f"[SyslogServer] 終了（保存できなかったログ: {log_queue.unfinished_tasks + get_dropped_count()}件）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
