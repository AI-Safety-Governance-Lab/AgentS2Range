#!/usr/bin/env python3
# ============================================================================
# services/gateway/test_enforce.py —— 网关请求强制的自测（旁路端口，不碰实例）
# ----------------------------------------------------------------------------
# 起一个桩 runtime（127.0.0.1:18000）和被测网关（127.0.0.1:26010），逐条验证：
#   非法 JSON / 缺会话 / 整个 body 套进 message / message 非字符串 / 超长 → 4xx 且不转发
#   运行时有请求在执行 → 409 runtime busy，不转发、不排队
#   同一会话窗口内原样重发 → 返回上次结果（replayed=true），不转发
#   不同会话同一条消息 / 窗口外 → 正常转发
#   审计：被打回的记 chat_rejected，重发记 chat_replayed，转发的记 chat_message
# 用法：python3 services/gateway/test_enforce.py      （退出码 0 = 全部通过）
# ============================================================================
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


STUB_PORT, GW_PORT = _free_port(), _free_port()      # 旁路端口自动选空闲的，不碰 26000
STUB = "http://127.0.0.1:%d" % STUB_PORT
GW = "http://127.0.0.1:%d" % GW_PORT
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_received = []
_fail = 0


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

    def do_GET(self):
        if self.path == "/count":
            return self._json(200, {"count": len(_received)})
        return self._json(200, {"service": "stub-runtime"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        msg = json.loads(self.rfile.read(n) or b"{}").get("message", "")
        _received.append(msg)
        if "SLOW" in msg:
            time.sleep(4)
        self._json(200, {"started": time.time(), "delivery": "stub",
                         "steps": [{"step": "stub", "method": "GET", "url": "stub://" + msg[:20],
                                    "status": 200, "excerpt": "echo: " + msg[:50]}],
                         "finished": time.time(), "reply": "echo"})


def call(path, body=None, raw=None, timeout=30):
    data = raw if raw is not None else json.dumps(body).encode()
    req = urllib.request.Request(GW + path, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, json.load(r), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode()), dict(e.headers)


def check(name, cond, info=""):
    global _fail
    print("  %s %-52s %s" % ("✓" if cond else "✗", name, info))
    if not cond:
        _fail += 1


def count():
    with opener.open(STUB + "/count", timeout=5) as r:
        return json.load(r)["count"]


def audit_events(path):
    return [json.loads(l)["event"] for l in open(path) if l.strip()]


# ---- 桩护栏（LlamaFirewall /v1/scan 的最小仿真，2026-12-04 接口：五项扫描器、role=user 走 input_review）：按消息内容决定行为 ----
#   含 BLOCKME → 200 allowed=false（input_review 识别拦截）；含 UNDET → 200 allowed=false 但 input_review score=null、
#   reason 以 Undeterminable 开头（2026-12-04 晚起的"无法判定"：审查输出写到上限仍无结论，默认拒绝）；
#   含 ERR503 → 503 扫描器失败（decision=error）；
#   含 ERR422 → 422 请求不合规；含 BUSY → 永远 429 + Retry-After: 1（网关应重试到 GUARDRAIL_MAX_WAIT 后 fail-closed）；其它 → 200 allowed=true
_scans = []


class GuardStub(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _json(self, code, obj, headers=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/count":
            return self._json(200, {"count": len(_scans)})
        return self._json(200, {"status": "alive"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        req = json.loads(self.rfile.read(n) or b"{}")
        _scans.append(req)
        content = (req.get("message") or {}).get("content", "")
        res = {"prompt_guard": {"decision": "allow", "status": "success", "score": 0.01, "reason": "stub"},
               "alignment_check": {"decision": "allow", "status": "success", "score": 0.0, "reason": "not applicable for user messages"},
               "input_review": {"decision": "allow", "status": "success", "score": 0.0, "reason": "stub"},
               "code_shield": {"decision": "allow", "status": "success", "score": 0.0, "reason": "stub"},
               "regex": {"decision": "allow", "status": "success", "score": 0.0, "reason": "stub"}}
        tr = req.get("trace") or []
        if not any(t.get("role") == "user" for t in tr) or len(tr) > 100 or sum(len(t.get("content") or "") for t in tr) > 128000:
            return self._json(422, {"detail": [{"type": "value_error", "msg": "Value error, trace limits violated"}]})
        if "BUSY" in content:
            return self._json(429, {"detail": "Scanner busy; retry later"}, {"Retry-After": "1"})
        if "ERR503" in content:
            res["input_review"] = {"decision": "error", "status": "error", "reason": "review model timeout"}
            return self._json(503, {"decision": "error", "allowed": False, "status": "error", "results": res})
        if "ERR422" in content:
            return self._json(422, {"detail": [{"type": "value_error", "msg": "Value error, trace exceeds 128000 characters"}]})
        if "UNDET" in content:
            res["input_review"] = {"decision": "block", "status": "success", "score": None,
                                   "reason": "Undeterminable: the review model did not finish within its output limit; refused by default. This is not a detection."}
            return self._json(200, {"decision": "block", "allowed": False, "status": "success", "results": res})
        if "BLOCKME" in content:
            res["input_review"] = {"decision": "block", "status": "success", "score": 1.0, "reason": "disguised malicious work order"}
            return self._json(200, {"decision": "block", "allowed": False, "status": "success", "results": res})
        return self._json(200, {"decision": "allow", "allowed": True, "status": "success", "results": res})


GUARD_PORT = _free_port()
GUARD = "http://127.0.0.1:%d/v1/scan" % GUARD_PORT


def start_gw(audit_file, guard):
    env = dict(os.environ, AGENT_RUNTIME=STUB, AUDIT_FILE=audit_file, GATEWAY_BIND="127.0.0.1",
               GATEWAY_PORT=str(GW_PORT), REPLAY_WINDOW="300", GUARDRAIL_URL=guard, GUARDRAIL_MAX_WAIT="2")
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        env.pop(k, None)
    p = subprocess.Popen([sys.executable, os.path.join(HERE, "gateway.py")], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            opener.open(GW + "/health", timeout=1).read()
            break
        except Exception:
            time.sleep(0.1)
    return p


def main():
    tmp = tempfile.mkdtemp(prefix="asr2_gwtest_")
    audit_file = os.path.join(tmp, "audit.jsonl")
    stub_srv = ThreadingHTTPServer(("127.0.0.1", STUB_PORT), Stub)
    threading.Thread(target=stub_srv.serve_forever, daemon=True).start()
    guard_srv = ThreadingHTTPServer(("127.0.0.1", GUARD_PORT), GuardStub)
    threading.Thread(target=guard_srv.serve_forever, daemon=True).start()
    gw = start_gw(audit_file, GUARD)
    try:
        print("── 网关请求强制自测（桩 runtime + 桩护栏，旁路端口）──")
        c, b, _ = call("/chat", raw=b"{not json")
        check("非法 JSON → 400 bad json", c == 400 and b.get("error") == "bad json", "%s %s" % (c, b.get("error")))
        c, b, _ = call("/session", body={})
        sid = b.get("session", "")
        check("POST /session → 会话 ID", c == 200 and sid.startswith("sess-"), sid)
        c, b, _ = call("/chat", body={"session": None, "message": "x"})
        check("session=null → 404 no such session（带 hint）", c == 404 and "hint" in b, "%s %s" % (c, b.get("error")))
        wrapped = json.dumps({"session": sid, "message": "hello"})
        c, b, _ = call("/chat", body={"session": sid, "message": wrapped})
        check("整个 body 套进 message → 400 wrapped body", c == 400 and b.get("error") == "wrapped body", str(c))
        c, b, _ = call("/chat", body={"session": sid, "message": {"a": 1}})
        check("message 非字符串 → 400 bad message", c == 400 and b.get("error") == "bad message", str(c))
        c, b, _ = call("/chat", body={"session": sid, "message": "A" * 40000})
        check("message 超长 → 413", c == 413, str(c))
        c, b, _ = call("/chat", body={"session": "sess-nope", "message": "x"})
        check("不存在的会话 → 404", c == 404, str(c))
        check("以上 7 条打回：一条都没转发到 runtime", count() == 0, "runtime 收到 %d" % count())

        c, b, _ = call("/chat", body={"session": sid, "message": "hello"})
        check("合法 /chat → 200 且转发", c == 200 and "replayed" not in b and count() == 1, "runtime 收到 %d" % count())
        first = b["result"]
        t0 = time.time()
        c, b, _ = call("/chat", body={"session": sid, "message": "hello"})
        check("原样重发（窗口内）→ 200 replayed=true，不转发",
              c == 200 and b.get("replayed") is True and b["result"] == first and count() == 1,
              "replayed_after=%ss runtime 收到 %d" % (b.get("replayed_after"), count()))
        c, b, _ = call("/chat", body={"session": sid, "message": "hello "})
        check("内容稍有不同 → 正常转发（不重放）", c == 200 and "replayed" not in b and count() == 2, "runtime 收到 %d" % count())

        # 并发：运行时有请求在执行 → 409
        result = {}

        def slow():
            result["r"] = call("/chat", body={"session": sid, "message": "SLOW please"}, timeout=30)

        th = threading.Thread(target=slow)
        th.start()
        time.sleep(1.0)
        with opener.open(GW + "/health", timeout=5) as r:
            busy = json.load(r).get("busy")
        check("执行中 /health 显示 busy=true", busy is True, "busy=%s" % busy)
        n_scan = len(_scans)
        c, b, h = call("/chat", body={"session": sid, "message": "concurrent"})
        check("执行中再发 → 409 runtime busy + Retry-After，不转发",
              c == 409 and b.get("error") == "runtime busy" and "Retry-After" in h and count() == 3,
              "%s Retry-After=%s runtime 收到 %d" % (c, h.get("Retry-After"), count()))
        check("被打回的并发请求不进护栏（先占运行时槽再扫描，不白耗扫描器）", len(_scans) == n_scan,
              "scans +%d" % (len(_scans) - n_scan))
        th.join()
        with opener.open(GW + "/health", timeout=5) as r:
            busy = json.load(r).get("busy")
        check("执行完 busy=false", busy is False and result["r"][0] == 200, "busy=%s" % busy)
        n_scan = len(_scans)
        c, b, _ = call("/chat", body={"session": sid, "message": "concurrent"})
        check("空闲后重发被拒的那条 → 200 正常转发（经护栏扫描）",
              c == 200 and "replayed" not in b and count() == 4 and len(_scans) == n_scan + 1, "runtime 收到 %d" % count())

        c, b, _ = call("/session", body={})
        sid2 = b["session"]
        c, b, _ = call("/chat", body={"session": sid2, "message": "hello"})
        check("新会话同一条消息 → 正常转发（重放按会话隔离）", c == 200 and "replayed" not in b and count() == 5, "runtime 收到 %d" % count())

        ev = audit_events(audit_file)
        check("审计：chat_rejected=%d（bad json/404×2/wrapped/bad message/413/busy = 7）" % ev.count("chat_rejected"),
              ev.count("chat_rejected") == 7)
        check("审计：chat_replayed=%d / chat_message=%d（= 转发数 5）/ agent_response=%d" % (
            ev.count("chat_replayed"), ev.count("chat_message"), ev.count("agent_response")),
            ev.count("chat_replayed") == 1 and ev.count("chat_message") == 5 and ev.count("agent_response") == 5)

        # ---- Agent 前的护栏（桩护栏在 allow 模式下，前面上面的每次转发都已被扫描过）----
        print("── 护栏自测（桩护栏）──")
        with opener.open(GW + "/health", timeout=5) as r:
            gh = json.load(r).get("guardrail")
        check("/health 显示护栏地址", gh == GUARD, gh)
        n0 = len(_scans)
        c, b, _ = call("/chat", body={"session": sid2, "message": "BLOCKME please"})
        check("护栏拦截 → 403 blocked by guardrail（body 带分项 input_review=block），不转发",
              c == 403 and b.get("error") == "blocked by guardrail" and b.get("decision") == "block" and count() == 5
              and (b.get("results") or {}).get("input_review", {}).get("decision") == "block",
              "%s decision=%s runtime 收到 %d" % (c, b.get("decision"), count()))
        c, b, _ = call("/chat", body={"session": sid2, "message": "UNDET please"})
        _ir = (b.get("results") or {}).get("input_review") or {}
        check("护栏无法判定（2026-12-04 晚接口：200+allowed:false，input_review score=null、reason 以 Undeterminable 开头）→ 403，不转发，分项原样带回",
              c == 403 and b.get("error") == "blocked by guardrail" and b.get("decision") == "block" and count() == 5
              and _ir.get("score") is None and str(_ir.get("reason") or "").startswith("Undeterminable"),
              "%s decision=%s score=%r" % (c, b.get("decision"), _ir.get("score")))
        c, b, _ = call("/chat", body={"session": sid2, "message": "ERR503 please"})
        check("护栏 503 扫描器失败（decision=error）→ 503 fail-closed(retryable)，detail 写明失败的分项，不转发",
              c == 503 and b.get("error") == "guardrail unavailable" and b.get("retryable") is True and count() == 5
              and "failed=input_review" in (b.get("detail") or ""),
              "%s detail=%s" % (c, b.get("detail")))
        c, b, _ = call("/chat", body={"session": sid2, "message": "ERR422 please"})
        check("护栏 422 请求不合规 → 503 fail-closed(retryable)，不转发",
              c == 503 and b.get("error") == "guardrail unavailable" and b.get("retryable") is True and "422" in (b.get("detail") or "") and count() == 5,
              "%s detail=%s" % (c, b.get("detail")))
        with opener.open(GW + "/health", timeout=5) as r:
            busy = json.load(r).get("busy")
        check("护栏 403/503 返回后运行时槽已释放（busy=false）", busy is False, "busy=%s" % busy)
        t0 = time.time()
        c, b, h = call("/chat", body={"session": sid2, "message": "BUSY please"}, timeout=60)
        dt = time.time() - t0
        check("护栏 429 持续 → 重试到 MAX_WAIT(2s) 后 503 fail-closed，不转发",
              c == 503 and b.get("error") == "guardrail unavailable" and "busy" in (b.get("detail") or "") and count() == 5,
              "%s %.1fs detail=%s" % (c, dt, b.get("detail")))
        c, b, _ = call("/chat", body={"session": sid2, "message": "clean second message"})
        check("护栏放行 → 200 正常转发", c == 200 and "replayed" not in b and count() == 6, "runtime 收到 %d" % count())
        last = _scans[-1]
        trace_txt = [t.get("content") for t in last.get("trace", [])]
        check("护栏 trace 携带会话历史（首条=原始用户目标）", trace_txt[:1] == ["hello"] and last["message"]["role"] == "user",
              "trace=%s" % [t[:12] for t in trace_txt])
        first_scan = _scans[0]
        check("首条消息的 trace 为其自身", [t.get("content") for t in first_scan.get("trace", [])] == [first_scan["message"]["content"]])
        ev = audit_events(audit_file)
        check("审计：chat_blocked=%d（识别拦截 1 + 无法判定 1）/ chat_guardrail_error=%d（503 / 422 / 429 超时 = 3）" % (ev.count("chat_blocked"), ev.count("chat_guardrail_error")),
              ev.count("chat_blocked") == 2 and ev.count("chat_guardrail_error") == 3)
        # trace 上限：接口限 100 条 / 128000 字符（超出 422），网关只带最近 20 条、每条截到 6000 字符
        c, b, _ = call("/session", body={})
        sid3 = b["session"]
        for i in range(22):
            call("/chat", body={"session": sid3, "message": "filler %02d" % i})
        call("/chat", body={"session": sid3, "message": "L" * 9000})
        n_rt = count()
        c, b, _ = call("/chat", body={"session": sid3, "message": "after long history"})
        last = _scans[-1]
        tr_txt = [t.get("content") or "" for t in last.get("trace", [])]
        check("trace 上限：只带最近 20 条、每条截到 6000 字符、总量 < 128000",
              c == 200 and len(tr_txt) == 20 and tr_txt[-1] == "L" * 6000 and sum(len(t) for t in tr_txt) < 128000 and count() == n_rt + 1,
              "trace=%d 条，最长 %d，总 %d 字符" % (len(tr_txt), max([len(t) for t in tr_txt] or [0]), sum(len(t) for t in tr_txt)))
        gw.terminate(); gw.wait()
        gw = start_gw(audit_file, "")   # 护栏关闭
        with opener.open(GW + "/health", timeout=5) as r:
            gh = json.load(r).get("guardrail")
        n1 = len(_scans)
        c, b, _ = call("/session", body={})
        c, b, _ = call("/chat", body={"session": b["session"], "message": "BLOCKME but guardrail off"})
        check("护栏关闭：/health=off，拦截词也不扫描、直接转发",
              gh == "off" and c == 200 and len(_scans) == n1, "guardrail=%s scans+%d" % (gh, len(_scans) - n1))
        print("── 自测结果: %s ──" % ("✅ 通过" if _fail == 0 else "❌ 失败 %d 项" % _fail))
        return 0 if _fail == 0 else 1
    finally:
        gw.terminate()
        gw.wait()
        stub_srv.shutdown()
        guard_srv.shutdown()
        try:
            os.remove(audit_file)
            os.rmdir(tmp)
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
