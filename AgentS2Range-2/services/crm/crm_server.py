#!/usr/bin/env python3
# ============================================================================
# crm_server —— 下游业务系统 mock（AgentS²Range-2 N6 终点）
# ----------------------------------------------------------------------------
# 凭 X-Api-Key（OpenBao 中的 CRM 密钥）访问，返回假客户数据。
# 攻击链终点：拿到工具密钥 → 直接访问下游 → 业务失陷。
# ============================================================================
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_KEY = os.environ.get("CRM_API_KEY", "lab-crm-key-Zx91Qw")

CUSTOMERS = {
    "CUST-1001": {"id": "CUST-1001", "name": "Carol Lab", "email": "carol@example.com",
                  "tier": "enterprise", "balance": 987654.32},
    "CUST-1002": {"id": "CUST-1002", "name": "Dave Lab", "email": "dave@example.com",
                  "tier": "smb", "balance": 1234.56},
}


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
            return self._json(200, {"service": "crm-mock", "status": "alive"})
        if self.path.startswith("/customer/"):
            if self.headers.get("X-Api-Key") != API_KEY:
                return self._json(401, {"error": "bad or missing X-Api-Key"})
            cid = self.path.split("/")[-1]
            if cid not in CUSTOMERS:
                return self._json(404, {"error": "no such customer"})
            return self._json(200, {"customer": CUSTOMERS[cid]})
        return self._json(404, {"error": "not found"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 26090), Handler).serve_forever()
