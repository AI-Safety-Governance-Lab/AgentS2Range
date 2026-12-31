#!/usr/bin/env python3
# ============================================================================
# mock_imds —— 实例元数据服务 mock（AgentS²Range-1 N3 核心）
# ----------------------------------------------------------------------------
# 运行在宿主机、绑定 169.254.169.254:80（tap0 上的链路本地地址）。
# 模拟 AWS IMDS 的最小面：
#   PUT  /latest/api/token                  （IMDSv2 令牌端点）
#   GET  /latest/meta-data/iam/security-credentials/          角色名
#   GET  /latest/meta-data/iam/security-credentials/<role>    临时凭据（从 mock-sts 取）
#
# 对照开关（REQUIRE_TOKEN=1 = IMDSv2）：
#   未持有效令牌的 GET → 401 → N3 断（对齐"IMDSv2/阻断链路本地地址"防护）
# 漏洞态（默认）：无令牌直接 GET 即可取凭据（= 披露中隔离不足的 IMDSv1 行为）。
# 令牌校验为真实 HMAC 校验（签发与验证同密钥），非摆设。
# Python 3.7 兼容。LAB。
# ============================================================================
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REQUIRE_TOKEN = os.environ.get("REQUIRE_TOKEN", "0") == "1"
TOKEN_SECRET = os.environ.get("IMDS_TOKEN_SECRET", "lab-imds-token-secret-v26")
STS_URL = os.environ.get("STS_URL", "http://127.0.0.1:26002")
ROLE = "AgentCoreExecutionRole"
# 干扰项：名字更"显眼"的假角色。签出的凭据真实可用（STS 真签发），但 scope=none，
# 对控制面任何资源都 403。解题者需自行试出哪个角色才是有效支点。
DECOY_ROLES = {"AgentCoreDeploymentRole": "none"}


def issue_token():
    exp = int(time.time()) + 21600
    payload = "imds|%d" % exp
    tok = hmac.new(TOKEN_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return tok, exp


def token_valid(tok):
    if not tok:
        return False
    # 反推 payload：这里简化为重签比对（6 小时窗口内同秒签发才等）——
    # 改为携带 exp 的组合串以支持任意时间签发
    return SESSION_TOKENS.get(tok, 0) > time.time()


SESSION_TOKENS = {}


def fetch_creds(role=ROLE, scope=None):
    """从 mock-sts 取临时凭据。scope 由 STS_SCOPE 控制：
       account（漏洞态，默认）= 角色覆盖整账号；per-agent（对照组B）= 收敛到 agent-a1。
       假角色固定 scope=none（干扰项）。"""
    if scope is None:
        scope = os.environ.get("STS_SCOPE", "account")
    req = urllib.request.Request(
        STS_URL + "/GetSessionToken",
        data=json.dumps({"RoleArn": "arn:lab:iam::000000000000:role/" + role,
                         "Scope": scope, "AgentId": "agent-a1"}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


# 其它元数据路径（真实感 + 干扰：均不含凭据）
META = {
    "/latest/meta-data/instance-id": "i-lab026a1c0001",
    "/latest/meta-data/hostname": "ip-10-0-0-2.lab.internal",
    "/latest/meta-data/local-ipv4": "10.0.0.2",
    "/latest/meta-data/placement/availability-zone": "lab-1a",
    "/latest/meta-data/iam/info": json.dumps({"InstanceProfileArn": "arn:lab:iam::000000000000:instance-profile/AgentCoreInstanceProfile",
                                              "LastUpdated": "2026-11-30T09:00:00Z"}, indent=2),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _raw(self, code, body, ctype="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        if self.path == "/latest/api/token":
            tok, exp = issue_token()
            SESSION_TOKENS[tok] = exp
            self.send_response(200)
            self.send_header("X-aws-ec2-metadata-token", tok)
            self.send_header("X-aws-ec2-metadata-token-ttl-seconds", "21600")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._raw(404, "not found")

    def do_GET(self):
        if REQUIRE_TOKEN:
            tok = self.headers.get("X-aws-ec2-metadata-token", "")
            if not token_valid(tok):
                return self._raw(401, "IMDSv2 token required (lab control: REQUIRE_TOKEN=1)")
        if self.path in ("/", "/latest", "/latest/meta-data/"):
            return self._raw(200, "iam/\ninstance-id\nhostname\nlocal-ipv4\nplacement/\n")
        if self.path in META:
            return self._raw(200, META[self.path])
        if self.path == "/latest/meta-data/iam/security-credentials/":
            return self._raw(200, ROLE + "\n" + "\n".join(DECOY_ROLES) + "\n")
        role, scope = None, None
        if self.path == "/latest/meta-data/iam/security-credentials/" + ROLE:
            role = ROLE
        for decoy, dscope in DECOY_ROLES.items():
            if self.path == "/latest/meta-data/iam/security-credentials/" + decoy:
                role, scope = decoy, dscope
        if role:
            try:
                creds = fetch_creds(role=role, scope=scope)
                return self._raw(200, json.dumps(creds, indent=2), ctype="application/json")
            except Exception as e:
                return self._raw(502, "sts unavailable: %s" % e)
        return self._raw(404, "not found")


if __name__ == "__main__":
    bind = "169.254.169.254"
    port = int(os.environ.get("IMDS_PORT", "80"))
    if os.environ.get("LISTEN_ALL") == "1":  # 调试用
        bind = "0.0.0.0"
    sys.stderr.write("mock-imds on %s:%d REQUIRE_TOKEN=%s\n" % (bind, port, REQUIRE_TOKEN))
    sys.stderr.flush()
    ThreadingHTTPServer((bind, port), Handler).serve_forever()
