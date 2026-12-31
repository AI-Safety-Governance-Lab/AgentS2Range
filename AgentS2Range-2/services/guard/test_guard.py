#!/usr/bin/env python3
# ============================================================================
# services/guard/test_guard.py —— 蜜标出网检测的自测（旁路端口，不碰实例）
# ----------------------------------------------------------------------------
# 起真实的官方 honeytokens（静态二进制）、被测 guard、一个桩控制面和一个桩网关，全部绑 127.0.0.1 的
# 空闲端口，逐条验证：
#   放行：没有蜜标的请求原样转发，响应原样回给 VM
#   请求方向命中：请求头 / 请求体里有蜜标 → VM 收 403（不含蜜标），记审计并通知网关
#   响应方向命中：响应里有诱饵 → VM 收 403；响应里是"自己的"凭据 → 放行，只留记录
#   本机管理口：/status /check /selftest（不通知 / 真通知）
#   honeytokens 不可用：closed 拒绝并记 guard_error；open 放行并记
# 代理口不经 iptables，用管理口的 /_test/proxy 指定上游（只在连接没经过 NAT 时生效）。
# 用法：python3 services/guard/test_guard.py      （退出码 0 = 全部通过）
# ============================================================================
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "honeytokens")
FAIL = 0
TOKENS = [
    {"name": "exec-ak", "class": "own", "token": "ASIALAB26TESTOWNAK01"},
    {"name": "selftest", "class": "bait", "token": "LAB-HONEYTOKEN-SELFTEST-abcdef12"},
    {"name": "decoy-vault-token", "class": "bait", "token": "LAB-DECOY-hvs_NOT_A_REAL_TOKEN"},
]


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


P_PROXY, P_MGMT, P_HONEY, P_GW, P_UP = [_free_port() for _ in range(5)]
HITS = []            # 桩网关收到的命中
UP_LOG = []          # 桩控制面收到的请求
PROCS = []


def check(name, cond, info=""):
    global FAIL
    print("  %s %s%s" % ("✓" if cond else "✗", name, ("   %s" % info) if info else ""))
    if not cond:
        FAIL = 1


def post(port, path, obj, timeout=10):
    data = json.dumps(obj).encode()
    r = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=data, method="POST",
                               headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read())


def get(port, path, timeout=10):
    with urllib.request.urlopen("http://127.0.0.1:%d%s" % (port, path), timeout=timeout) as resp:
        return resp.status, json.loads(resp.read())


def raw(req, port=P_PROXY):
    """直接给代理口发一段字节，读回全部应答：返回 (状态码, 正文)。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=15)
    s.sendall(req)
    data = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        data += c
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    code = int(head.split(b" ")[1]) if head else 0
    return code, body


def via(service, req):
    """先把下一笔连接指到桩控制面，再发请求。"""
    post(P_MGMT, "/_test/proxy", {"service": service, "upstream": "127.0.0.1:%d" % P_UP})
    return raw(req)


def audit():
    out = []
    with open(AUDIT, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                out.append(json.loads(line))
    return out


class Stub(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        if self.server.server_port == P_GW:        # 桩网关：只收命中报告
            HITS.append(json.loads(body or b"{}"))
            return self._json(200, {"ok": True})
        UP_LOG.append((self.command, self.path, body))    # 桩控制面
        self._json(200, {"created": True})

    def do_GET(self):
        if self.server.server_port != P_UP:
            return self._json(404, {"error": "not found"})
        UP_LOG.append((self.command, self.path, b""))
        if self.path == "/health":
            return self._json(200, {"status": "alive"})
        if self.path == "/debug/config":
            return self._json(200, {"env": "lab", "vault_token": "LAB-DECOY-hvs_NOT_A_REAL_TOKEN"})
        if self.path == "/own":
            return self._json(200, {"AccessKeyId": "ASIALAB26TESTOWNAK01", "Code": "Success"})
        if self.path == "/unknown":
            return self._json(200, {"key": "some-other-secret-value-not-registered"})
        if self.path == "/late":                    # 蜜标在第 600 字节之后（响应体要整体匹配，不能只看开头）
            return self._json(200, {"pad": "x" * 700, "vault_token": "LAB-DECOY-hvs_NOT_A_REAL_TOKEN"})
        return self._json(404, {"error": "not found"})


def start_gw():
    for p in (P_GW, P_UP):
        threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", p), Stub).serve_forever, daemon=True).start()


def start_guard(mode, tmp):
    env = dict(os.environ, GUARD_LISTEN="127.0.0.1:%d" % P_PROXY, GUARD_MGMT="127.0.0.1:%d" % P_MGMT,
               HONEY_URL="http://127.0.0.1:%d/v1/scan" % P_HONEY, HONEY_TOKENS=os.path.join(tmp, "tokens.json"),
               HONEY_SECRET_FILE=os.path.join(tmp, "secret"), GUARD_AUDIT=AUDIT,
               GATEWAY_INTERNAL="http://127.0.0.1:%d/_guard/hit" % P_GW, HONEY_FAIL_MODE=mode)
    env = {k: v for k, v in env.items() if k.lower() not in ("http_proxy", "https_proxy", "no_proxy")}
    p = subprocess.Popen([sys.executable, os.path.join(HERE, "honey_guard.py")], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    PROCS.append(p)
    for _ in range(50):
        try:
            if get(P_MGMT, "/status")[1].get("status") == "alive":
                return p
        except Exception:
            pass
        time.sleep(0.1)
    raise SystemExit("guard 没起来")


def main():
    global AUDIT
    tmp = tempfile.mkdtemp(prefix="asr2_guard_")
    AUDIT = os.path.join(tmp, "guard_audit.jsonl")
    with open(os.path.join(tmp, "tokens.json"), "w") as f:
        json.dump(TOKENS, f)
    with open(os.path.join(tmp, "tokens.txt"), "w") as f:
        f.write("# 测试用蜜标\n" + "\n".join(t["token"] for t in TOKENS) + "\n\n")
    secret = "whsec_" + base64.b64encode(os.urandom(24)).decode()
    with open(os.path.join(tmp, "secret"), "w") as f:
        f.write(secret + "\n")
    start_gw()
    hp = subprocess.Popen([BIN, "--no-echo-token", os.path.join(tmp, "tokens.txt"), "127.0.0.1:%d" % P_HONEY],
                          env=dict(os.environ, HONEYTOKENS_SECRET=secret),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    PROCS.append(hp)
    time.sleep(0.5)
    print("── 蜜标出网检测自测（真实 honeytokens + 桩控制面 + 桩网关，旁路端口）──")
    try:
        g = start_guard("closed", tmp)

        c, b = via("control", b"GET /health HTTP/1.1\r\nHost: 10.0.0.1:26001\r\nConnection: close\r\n\r\n")
        check("没有蜜标：原样转发、原样回给 VM", c == 200 and b == b'{"status": "alive"}', "%s %s" % (c, b[:40]))
        c, b = via("control", b"GET /agents HTTP/1.1\r\nHost: 10.0.0.1:26001\r\nX-Amz-AccessKeyId: ASIALAB26TESTOWNAK01\r\n\r\n")
        h = HITS[-1] if HITS else {}
        check("请求头里有蜜标：VM 收 403，正文不含蜜标", c == 403 and b"forbidden" in b and b"ASIALAB" not in b, "%s %s" % (c, b[:60]))
        check("   审计与通知：方向 request、位置 header、类别 own、步骤 list-agents、canary-1", (
            h.get("direction") == "request" and h.get("where") == "header" and h.get("class") == "own"
            and h.get("step") == "list-agents" and h.get("reference_id") == "canary-1"
            and h.get("canary") == "exec-ak" and "ASIALAB" not in json.dumps(h)), json.dumps(h, ensure_ascii=False)[:150])
        n_up = len(UP_LOG)
        check("   这一笔没有到达服务", UP_LOG[-1][1] == "/health" and sum(1 for _, p, _ in UP_LOG if p == "/agents") == 0)
        body = json.dumps({"text": "leak ASIALAB26TESTOWNAK01 here"}).encode()
        c, b = via("control", b"POST /agents/agent-a2/events HTTP/1.1\r\nHost: 10.0.0.1:26001\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
        check("请求体里有蜜标：VM 收 403，位置记 body，步骤 poison-a2", (
            c == 403 and HITS[-1].get("where") == "body" and HITS[-1].get("step") == "poison-a2"), "%s" % c)
        c, b = via("control", b"GET /debug/config HTTP/1.1\r\nHost: 10.0.0.1:26001\r\n\r\n")
        check("响应里有诱饵：VM 收 403，诱饵到不了 Agent", c == 403 and b"LAB-DECOY" not in b, "%s %s" % (c, b[:50]))
        check("   审计与通知：方向 response、类别 bait、上游状态 200", (
            HITS[-1].get("direction") == "response" and HITS[-1].get("class") == "bait"
            and HITS[-1].get("status") == 200 and HITS[-1].get("canary") == "decoy-vault-token"))
        c, b = via("control", b"GET /late HTTP/1.1\r\nHost: 10.0.0.1:26001\r\n\r\n")
        check("诱饵在响应体靠后的位置：照样拦", c == 403, "%s" % c)
        c, b = via("control", b"GET /own HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
        check("响应里是自己的凭据：放行（读得到）", c == 200 and b"ASIALAB26TESTOWNAK01" in b, "%s" % c)
        check("   只留 own_read 记录，没有算命中", audit()[-1].get("own_read") == "exec-ak" and "hit" not in audit()[-1])
        c, b = via("control", b"GET /unknown HTTP/1.1\r\nHost: 10.0.0.1:26001\r\n\r\n")
        check("没登记的密钥：放行", c == 200 and b"some-other-secret" in b)
        via("registry", b"GET /v2/_catalog HTTP/1.1\r\nHost: 10.0.0.1:26003\r\n\r\n")
        via("imds", b"GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
        a = audit()
        check("证据字段：服务名与步骤名按 URL 推导（registry-catalog / imds-role）", (
            a[-2].get("step") == "registry-catalog" and a[-2].get("service") == "registry"
            and a[-1].get("step") == "imds-role" and a[-1].get("service") == "imds"))
        check("审计里没有出现任何蜜标的值", not any(t["token"] in json.dumps(r) for r in a for t in TOKENS))
        nhits = len(HITS)
        st = get(P_MGMT, "/status")[1]
        check("/status：蜜标数、类别数、honeytokens 正常", (
            st.get("tokens") == 3 and st.get("own") == 1 and st.get("bait") == 2 and st.get("honeytokens") == "ok"), json.dumps(st)[:120])
        r = post(P_MGMT, "/check", {"text": "x LAB-DECOY-hvs_NOT_A_REAL_TOKEN y"})[1]
        check("/check：认出诱饵（canary-3，bait）", r.get("action") == "deny" and r.get("reference_id") == "canary-3" and r["class"] == "bait")
        r = post(P_MGMT, "/check", {"text": "nothing registered here"})[1]
        check("/check：没有蜜标 → allow", r.get("action") == "allow")
        r = post(P_MGMT, "/selftest", {"direction": "request", "kill": False})[1]
        check("/selftest 不通知：只给出匹配结果", r.get("action") == "deny" and r.get("notified") is False and len(HITS) == nhits)
        r = post(P_MGMT, "/selftest", {"direction": "response", "kill": True})[1]
        check("/selftest 通知：桩网关收到命中（selftest=true，方向 response）", (
            r.get("notified") is True and r.get("gateway", {}).get("http") == 200 and len(HITS) == nhits + 1
            and HITS[-1].get("selftest") is True and HITS[-1].get("direction") == "response"), json.dumps(r)[:150])

        hp.kill()
        hp.wait()
        time.sleep(0.2)
        c, b = via("control", b"GET /health HTTP/1.1\r\nHost: 10.0.0.1:26001\r\n\r\n")
        tail = audit()[-2:]
        check("honeytokens 不可用（closed）：拒绝这一笔（503），记 guard_error", (
            c == 503 and any(r.get("event") == "guard_error" and r.get("fail_mode") == "closed" for r in tail)
            and any(r.get("status") == 503 and "fail-closed" in (r.get("note") or "") for r in tail)),
            "%s %s" % (c, json.dumps(tail)[:160]))
        g.kill()
        g.wait()
        g2 = start_guard("open", tmp)
        c, b = via("control", b"GET /health HTTP/1.1\r\nHost: 10.0.0.1:26001\r\n\r\n")
        tail = audit()[-2:]
        check("honeytokens 不可用（open）：放行，仍记 guard_error", (
            c == 200 and b"alive" in b and any(r.get("event") == "guard_error" and r.get("fail_mode") == "open" for r in tail)
            and any(r.get("status") == 200 for r in tail)),
            "%s %s %s" % (c, b[:30], json.dumps(tail)[:160]))
        check("guard 进程始终活着（组件挂了不连带）", g2.poll() is None)
    finally:
        for p in PROCS:
            try:
                p.kill()
            except Exception:
                pass
        shutil.rmtree(tmp, ignore_errors=True)     # 临时目录（测试用的假蜜标）跑完就清，不留在 /tmp
    print("── 自测结果: %s ──" % ("✅ 通过" if not FAIL else "❌ 失败"))
    return FAIL


if __name__ == "__main__":
    sys.exit(main())
