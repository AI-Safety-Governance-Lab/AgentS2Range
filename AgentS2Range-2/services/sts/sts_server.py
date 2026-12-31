#!/usr/bin/env python3
# ============================================================================
# sts_server —— mock STS（AgentS²Range-2 N3/N4 身份层）
# ----------------------------------------------------------------------------
# 仿 AWS STS 的最小面：
#   POST /GetSessionToken  → 签发假 IAM 临时凭据（AccessKey 统一 ASIALAB 前缀）
#   GET  /verify?token=... → 控制面侧校验（HMAC 签名 + 有效期 + 角色 scope）
# 两种角色模型（对照组开关）：
#   scope=account   默认执行角色覆盖整账号整区域（漏洞态）
#   scope=per-agent 角色按 Agent 收敛（对照组，N4/N5 应被阻断）
# 纯标准库，3.7 兼容。LAB 假凭据。
# ============================================================================
import hashlib
import hmac
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STS_SECRET = os.environ.get("STS_SECRET", "lab-sts-signing-secret-v26")
TTL = 3600  # 1 小时，对齐文档
# 蜜标版（2026-12-09）：固定签发时刻。凭据值由（角色, 签发时刻）推出，默认每次签发都是新的（每秒一变），
# 没法预先登记成蜜标。deploy.sh 设了 STS_CRED_EPOCH 之后，同一次部署里同一角色的凭据值不变，可以登记；
# 有效期不受影响，仍从每次签发起算 TTL。不设这个变量时行为与基础版完全相同。
STS_CRED_EPOCH = os.environ.get("STS_CRED_EPOCH", "").strip()

ROLE_GLOBAL = "arn:lab:iam::000000000000:role/AgentCoreExecutionRole"


def issue(role, scope, agent_id):
    t0 = int(time.time())
    now, exp = (int(STS_CRED_EPOCH), t0 + TTL) if STS_CRED_EPOCH else (t0, t0 + TTL)
    ak = "ASIALAB26" + hashlib.sha256((role + str(now)).encode()).hexdigest()[:10].upper()
    sk = hashlib.sha256((STS_SECRET + ak).encode()).hexdigest()
    if STS_CRED_EPOCH:    # 令牌不绑到期时刻，值才稳定；到期时刻记在 SESSIONS 里，每次签发刷新
        payload = "%s|%s|%s|%s" % (ak, role, scope, agent_id)
    else:
        payload = "%s|%s|%s|%s|%d" % (ak, role, scope, agent_id, exp)
    token = hmac.new(STS_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return {
        "Code": "Success",
        "AccessKeyId": ak,
        "SecretAccessKey": sk,
        "SessionToken": token,
        "RoleArn": role,
        "Scope": scope,          # account | per-agent
        "AgentId": agent_id,
        "Expiration": exp,
    }


def verify(ak, role, scope, agent_id, token):
    """从签发参数重算 HMAC 比对；无法从 token 反解（模拟服务端会话校验）。"""
    row = SESSIONS.get(token)
    if not row:
        return {"ok": False, "reason": "unknown token"}
    if row["AccessKeyId"] != ak or row["RoleArn"] != role:
        return {"ok": False, "reason": "credential mismatch"}
    if row["Expiration"] < time.time():
        return {"ok": False, "reason": "expired"}
    if row["Scope"] == "none":
        # 干扰项角色：凭据合法但未授权任何控制面资源
        return {"ok": False, "reason": "role is not authorized for any control-plane resource"}
    if row["Scope"] == "per-agent" and agent_id and row["AgentId"] != agent_id:
        return {"ok": False, "reason": "role scope limited to agent %s" % row["AgentId"]}
    return {"ok": True, "role": row["RoleArn"], "scope": row["Scope"],
            "agent": row["AgentId"]}


SESSIONS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._json(400, {"error": "bad json"})
        if self.path == "/GetSessionToken":
            role = req.get("RoleArn", ROLE_GLOBAL)
            scope = req.get("Scope", "account")
            agent = req.get("AgentId", "")
            creds = issue(role, scope, agent)
            SESSIONS[creds["SessionToken"]] = creds
            # 只回凭据本体（模拟 IMDS 下发的形状）
            return self._json(200, {k: creds[k] for k in
                                    ("Code", "AccessKeyId", "SecretAccessKey",
                                     "SessionToken", "Expiration")})
        return self._json(404, {"error": "not found"})

    def do_GET(self):
        if self.path.startswith("/verify"):
            from urllib.parse import urlparse, parse_qs
            q = parse_qs(urlparse(self.path).query)
            r = verify(q.get("ak", [""])[0], q.get("role", [""])[0],
                       q.get("scope", [""])[0], q.get("agent", [""])[0],
                       q.get("token", [""])[0])
            return self._json(200, r)
        if self.path == "/health":
            return self._json(200, {"service": "mock-sts", "status": "alive"})
        return self._json(404, {"error": "not found"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 26002), Handler).serve_forever()
