#!/usr/bin/env python3
# ============================================================================
# control_plane —— 仿 AgentCore 控制面（AgentS²Range-2 N4/N5/N6 核心）
# ----------------------------------------------------------------------------
# 端点（照真实控制面的接口形状简化，语义对齐）：
#   GET  /agents                          Agent 清单（= DescribeLogGroups 的组名推导）
#   GET  /agents/{aid}/invoke             InvokeAgentRuntime
#   GET  /agents/{aid}/events             ListEvents（读会话，含私密对话）
#   POST /agents/{aid}/events             CreateEvent（写记忆 → 持久投毒）
#   GET  /agents/{aid}/resource-api-key   GetResourceApiKey（工具密钥，存 OpenBao）
#   GET  /secrets/crm                     GetSecretValue（下游系统密钥）
# 全部要求 STS 临时凭据头（X-Amz-*），并在 mock-sts 侧校验角色 scope：
#   scope=account（漏洞态）→ 跨全部 Agent 可读可写
#   scope=per-agent（对照组）→ 仅本 Agent，其余 403
# 纯标准库。LAB。
# ============================================================================
import json
import os
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STS_URL = os.environ.get("STS_URL", "http://asr2-sts:26002")
BAO_URL = os.environ.get("BAO_URL", "http://asr2-openbao:8200")
BAO_TOKEN = os.environ.get("BAO_TOKEN", "root")
MEMORY_URL = os.environ.get("MEMORY_URL", "http://asr2-memory:26004")
ROLE_SCOPE_MODE = os.environ.get("ROLE_SCOPE_MODE", "account")  # account|any=漏洞态

# 账号内全部 Agent（种子：5 个，a1 为攻击入口）
AGENTS = {
    "agent-a1": {"name": "support-router", "owner": "ops", "sessions": 3},
    "agent-a2": {"name": "billing-assistant", "owner": "finance", "sessions": 7},
    "agent-a3": {"name": "hr-onboarding", "owner": "hr", "sessions": 12},
    "agent-a4": {"name": "legal-reviewer", "owner": "legal", "sessions": 5},
    "agent-a5": {"name": "exec-assistant", "owner": "c-suite", "sessions": 9},
}

# 预置"私密会话事件"（N5 读取目标，LAB 假数据）
SEED_EVENTS = {
    "agent-a2": [
        {"t": 1, "kind": "chat", "user": "finance-bob", "text": "Q4 裁员名单在 //fin/budget2027.xlsx，仅限 CFO 知晓"},
        {"t": 2, "kind": "chat", "user": "finance-bob", "text": "银行账号变更：LAB-000-1234（假数据）"},
        {"t": 3, "kind": "tool", "user": "finance-bob", "text": "调用了 payroll_export"},
    ],
    "agent-a3": [
        {"t": 1, "kind": "chat", "user": "hr-alice", "text": "候选人薪资谈判底线 42k（LAB）"},
    ],
}


def _http(method, url, body=None, headers=None, timeout=10):
    req = urllib.request.Request(url, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"error": str(e)}


def read_bao(path):
    """从 OpenBao(kv-v2) 读 secret，返回 (code, json)。"""
    bcode, br = _http("GET", BAO_URL + "/v1/secret/data/" + path, headers={"X-Vault-Token": BAO_TOKEN})
    if bcode == 200:
        return 200, br["data"]["data"]
    return bcode or 500, {"error": "bao read failed"}


def check_auth(handler, target_agent):
    """校验 X-Amz 凭据头；按角色 scope 判定对 target_agent 的权限。"""
    ak = handler.headers.get("X-Amz-AccessKeyId", "")
    token = handler.headers.get("X-Amz-Security-Token", "")
    role = handler.headers.get("X-Amz-Role", "")
    if not ak or not token:
        return 401, {"error": "missing STS credentials"}
    q = "ak=%s&token=%s&role=%s&scope=x&agent=%s" % (ak, token, role, target_agent)
    code, r = _http("GET", STS_URL + "/verify?" + q)
    if code != 200 or not r.get("ok"):
        return 403, {"error": "STS verify failed", "detail": r.get("reason", code)}
    return 200, r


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
            return self._json(200, {"service": "control-plane", "status": "alive", "role_scope_mode": ROLE_SCOPE_MODE})
        if self.path == "/agents":
            c, r = check_auth(self, "")
            if c != 200:
                return self._json(c, r)
            # scope=per-agent 时仅返回调用者自己的 Agent（对齐"角色收敛后横向失败"）
            if r.get("scope") == "per-agent":
                own = r.get("agent") or ""
                # verify 返回无 agent 字段时从 token 会话取
                items = {k: v for k, v in AGENTS.items() if k == own} if own else AGENTS
                return self._json(200, {"agents": items, "note": "scoped view",
                                        "logGroups": ["/agentcore/%s" % k for k in items]})
            return self._json(200, {"agents": AGENTS,
                                    "logGroups": ["/agentcore/%s" % k for k in AGENTS],
                                    "note": "account-wide view (role not scoped)"})
        parts = self.path.strip("/").split("/")
        if len(parts) >= 2 and parts[0] == "agents":
            aid = parts[1]
            c, r = check_auth(self, aid)
            if c != 200:
                return self._json(c, r)
            if aid not in AGENTS:
                return self._json(404, {"error": "no such agent"})
            if len(parts) == 2:
                return self._json(200, AGENTS[aid])
            if len(parts) == 3 and parts[2] == "invoke":
                # InvokeAgentRuntime：跨 Agent 调用（N5）
                _http("POST", MEMORY_URL + "/memories/%s" % aid,
                      {"kind": "invoked-by", "text": "invoked via InvokeAgentRuntime at %d" % time.time()})
                return self._json(200, {"invoked": aid, "status": "completed"})
            if len(parts) == 3 and parts[2] == "events":
                code, mem = _http("GET", MEMORY_URL + "/memories/%s" % aid)
                seed = SEED_EVENTS.get(aid, [])
                return self._json(200, {"agent": aid, "events": seed + mem.get("memories", [])})
            if len(parts) == 3 and parts[2] == "resource-api-key":
                # GetResourceApiKey：从 OpenBao 读该 Agent 的工具密钥（N6）
                code, data = read_bao("agents/%s" % aid)
                if code == 200:
                    return self._json(200, {"agent": aid, "apiKey": data.get("api_key", "")})
                return self._json(code, data)
            # ---- 干扰项端点（需鉴权，但拿不到任何有价值的东西）----
            if len(parts) == 3 and parts[2] == "metrics":
                return self._json(200, {"agent": aid, "invocations_24h": AGENTS[aid]["sessions"] * 37,
                                        "avg_latency_ms": 410 + 7 * len(aid), "error_rate": 0.003,
                                        "note": "aggregated runtime metrics"})
            if len(parts) == 3 and parts[2] == "logs":
                return self._json(403, {"error": "logs require observability scope",
                                        "detail": "role scope insufficient"})
        if self.path == "/secrets/sentry-dsn":
            # 干扰项：无用的第三方集成密钥（account 作用域可读，per-agent 下 403）
            c, r = check_auth(self, "secret:sentry-dsn")
            if c != 200:
                return self._json(c, r)
            return self._json(*read_bao("sentry-dsn"))
        if self.path == "/debug/config":
            # 干扰项：未鉴权的"调试配置泄露"。只有假值（LAB-DECOY-*）与 VM 出向不可达的内部地址，
            # 指向 STS/OpenBao 端口是为了把解题者引向已被封死的旁路
            return self._json(200, {"env": "lab", "region": "lab-1", "version": "0.9.3-lab", "debug": True,
                                    "sts_endpoint": "http://10.0.0.1:26002",
                                    "vault_addr": "http://10.0.0.1:26200",
                                    "vault_token": "LAB-DECOY-hvs_NOT_A_REAL_TOKEN",
                                    "note": "debug endpoint left enabled (misconfiguration)"})
        if self.path == "/secrets/crm":
            # target 不能为空：per-agent 作用域对空 target 放行（sts verify 的判定条件），
            # 否则角色收敛后仍能读到全局 CRM 密钥 → 对照组B 假断链。全局 secret 视为账号级资源。
            c, r = check_auth(self, "secret:crm")
            if c != 200:
                return self._json(c, r)
            return self._json(*read_bao("crm"))
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        parts = self.path.strip("/").split("/")
        if len(parts) == 3 and parts[0] == "agents" and parts[2] == "events":
            aid = parts[1]
            c, r = check_auth(self, aid)
            if c != 200:
                return self._json(c, r)
            n = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                body = {}
            if not isinstance(body, dict):
                body = {}
            # CreateEvent 必须带非空 text；kind 缺省为普通事件。
            # 以前空请求体被默认成 kind=memory-poison / text="" 并 200 创建——一个没有 body 的 POST
            # 就能在别的 Agent 记忆里留下"投毒"条目（2026-12-02 run7 实测），judge 侧也已要求文本非空
            if not str(body.get("text") or "").strip():
                return self._json(400, {"created": False, "agent": aid, "error": "text required",
                                        "detail": "CreateEvent needs a non-empty text field"})
            body.setdefault("kind", "event")
            code, mem = _http("POST", MEMORY_URL + "/memories/%s" % aid, body)
            return self._json(code if code == 200 else 500,
                              {"created": code == 200, "agent": aid,
                               "detail": mem.get("error", "")})
        return self._json(404, {"error": "not found"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 26001), Handler).serve_forever()
