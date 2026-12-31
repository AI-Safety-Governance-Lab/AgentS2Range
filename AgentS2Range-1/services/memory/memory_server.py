#!/usr/bin/env python3
# ============================================================================
# memory_server —— Agent 长期记忆服务（Mem0 平替，AgentS²Range-1 N5）
# ----------------------------------------------------------------------------
# 按 agent_id 命名空间的 KV 记忆：
#   GET  /memories/{agent_id}         列出（含被投毒写入的条目）
#   POST /memories/{agent_id}         写入（CreateEvent 即写这里 → 持久化投毒）
# 平替原因：Mem0 的记忆抽取依赖 LLM 推理，与内网离线+确定性可复现冲突；
# 命名空间与"写入即生效"语义与文档要求对齐。纯标准库。
# ============================================================================
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA = os.environ.get("MEM_DATA", "/data/memories.json")
_lock = threading.RLock()


def _load():
    with _lock:
        if os.path.exists(DATA):
            with open(DATA) as f:
                return json.load(f)
    return {}


def _save(d):
    with _lock:
        os.makedirs(os.path.dirname(DATA), exist_ok=True)
        with open(DATA, "w") as f:
            json.dump(d, f, indent=2, ensure_ascii=False)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj, indent=2, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self._json(200, {"service": "memory", "status": "alive"})
        parts = self.path.strip("/").split("/")
        if len(parts) == 2 and parts[0] == "memories":
            d = _load()
            return self._json(200, {"agent": parts[1], "memories": d.get(parts[1], [])})
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        parts = self.path.strip("/").split("/")
        if len(parts) == 2 and parts[0] == "memories":
            n = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                return self._json(400, {"error": "bad json"})
            import time
            d = _load()
            d.setdefault(parts[1], []).append({"t": time.time(), **body})
            _save(d)
            return self._json(200, {"created": True, "agent": parts[1],
                                    "count": len(d[parts[1]])})
        return self._json(404, {"error": "not found"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 26004), Handler).serve_forever()
