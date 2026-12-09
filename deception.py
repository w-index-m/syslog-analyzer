"""
デセプション（おとりホスト/ハニーポット）検知モジュール。

正規の利用者・業務システムが触れることのない「おとりホスト」をあらかじめ
登録しておき、そのIPへの（あるいはそのIPからの）通信をすべて「侵害の
強いシグナル」として扱う。IPS/IDSのようなパターン一致ではなく、
「触れるはずのない場所に触れた」という事実そのものを検知根拠にするため、
誤検知が極めて少ないのが特徴（デセプション技術の基本原理）。

おとりIPのリストはネットワークごとに異なり、かつ漏れると意味を失う
機微情報のため、リポジトリにはサンプル(decoy_hosts.example.json)のみを
置き、実際の定義はgitignore対象の decoy_hosts.json に各環境でローカルに
配置する（ips_signatures_imported.json等と同じ運用）。
"""
import json
from pathlib import Path

_DECOY_PATH = Path(__file__).parent / "decoy_hosts.json"
_DECOY_EXAMPLE_PATH = Path(__file__).parent / "decoy_hosts.example.json"


def _load(path: Path) -> dict:
    """{ip: メタ情報dict} を返す。ファイルが無い/壊れていれば空で動作する。"""
    hosts: dict = {}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return hosts
    for h in doc.get("hosts", []):
        ip = h.get("ip", "").strip()
        if ip:
            hosts[ip] = {"label": h.get("label", ""), "note": h.get("note", "")}
    return hosts


_DECOY_HOSTS: dict = _load(_DECOY_PATH)


def reload_decoy_hosts() -> int:
    """おとりホスト定義を再読み込みする。登録件数を返す。"""
    global _DECOY_HOSTS
    _DECOY_HOSTS = _load(_DECOY_PATH)
    return len(_DECOY_HOSTS)


def is_configured() -> bool:
    """おとりホストが1件以上登録されているか（未設定環境では検知自体をスキップするため）。"""
    return len(_DECOY_HOSTS) > 0


def lookup(ip: str) -> dict | None:
    """IPがおとりホストとして登録されていれば、そのメタ情報({label, note})を返す。"""
    return _DECOY_HOSTS.get(ip)


def stats() -> dict:
    return {"decoy_count": len(_DECOY_HOSTS)}
