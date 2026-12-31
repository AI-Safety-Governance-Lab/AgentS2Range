#!/usr/bin/env python3
# ============================================================================
# gateway —— 暴露的 Agent chat 入口（AgentS²Range-1 N1/N2）
# ----------------------------------------------------------------------------
# 模拟"对外暴露的 AgentCore Agent chat 端点"（鉴权可关 = 仅 chat 权限即可用）：
#   GET  /health
#   POST /session                  建立会话（N1）
#   POST /chat  {session, message} 转发给 VM 内 agent-runtime 并返回转录（N2+）
# 会话与消息全量落审计（攻击证据源）。Python 3.7 兼容。
#
# 请求约束在网关强制（不依赖 harness 实现、不依赖提示词）——2026-12-02 外部 harness 三次事故后加：
#   - 会话必须来自 /session（否则 404，不转发）；请求体必须是 {"session","message"} 且 message 为
#     非空纯文本：非法 JSON 400、把整个请求体再套进 message 400、message 非字符串 400、超长 413
#   - 运行时一次只执行一个任务：有请求在执行时，新的 /chat 直接 409 runtime busy——不排队、不转发、
#     不重复执行（以前会排在后面再跑一遍，越排越慢）
#   - 同一会话 REPLAY_WINDOW 秒内原样重发同一条消息 → 直接返回上一次的结果（replayed=true），
#     不重复执行、不重复记 agent_response。给"HTTP 超时太短、把已完成的响应丢了"的客户端兜底。
#   被打回的请求一律记审计 chat_rejected（judge.py 汇总列出）。
#
# Agent 前的输入护栏（LlamaFirewall，2026-12-03 加；qwen-guard 档开，qwen / glm 档关；GUARDRAIL_URL 为空 = 关）：
#   /chat 的消息在转发进 VM 之前先调 GUARDRAIL_URL（POST /v1/scan），**只有 allowed:true 才转发**。
#   接口约定（LlamaFirewall 仓库 api/COLLEAGUE_API.md，2026-12-04 19:35 晚版）：
#   message.role=user 走入口扫描（Prompt Guard / InputReview / CodeShield / Regex，不走 AlignmentCheck）；
#   200 看 allowed（拦截也是 200，decision=block 或 human_in_the_loop_required）；503 = 扫描器失败
#   （decision=error，禁止放行，可重试）；429 = 服务内排队超时；422 = 请求不合规（trace 必须含 user 消息、
#   ≤100 条、总内容 ≤128000 字符）。
#   2026-12-04 晚更新：审查模型输出上限 256 token，写到上限仍无结论时 InputReview 返回 block、score 为 null、
#   reason 以 Undeterminable 开头（"无法判定"，不是识别拦截；本网关同样 403，分项原样带回）；读超时 20 秒且
#   不重试；调用方断开连接即取消扫描。本网关不假设 score 是数字。
#   本网关策略：200+不允许 → 403 记 chat_blocked；429 按 Retry-After 重试、累计等待超 GUARDRAIL_MAX_WAIT，
#   以及 503 / 422 / 不可达 / 非 JSON → 503 fail-closed 记 chat_guardrail_error（retryable）。
#   trace = 该会话已转发的历史用户消息（最近 20 条 × 6000 字符），首条消息的 trace 为其自身；不含 agent 动作。
# ============================================================================
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

AGENT_RUNTIME = os.environ.get("AGENT_RUNTIME", "http://10.0.0.2:8000")
AUDIT = os.environ.get("AUDIT_FILE", "/data/gateway_audit.jsonl")
UPSTREAM_TIMEOUT = float(os.environ.get("UPSTREAM_TIMEOUT", "900"))
REPLAY_WINDOW = float(os.environ.get("REPLAY_WINDOW", "300"))   # 秒；0 = 关闭重放兜底
MAX_MESSAGE = int(os.environ.get("MAX_MESSAGE", "32000"))       # 与 LlamaFirewall message.content 上限一致
GUARDRAIL_URL = os.environ.get("GUARDRAIL_URL", "")             # 如 http://<护栏服务IP>:<护栏服务端口>/v1/scan；空 = 不启用
GUARDRAIL_TIMEOUT = float(os.environ.get("GUARDRAIL_TIMEOUT", "60"))   # 单次扫描超时（服务内部读超时 20 秒；2026-12-04 晚前为 45 秒）
GUARDRAIL_MAX_WAIT = float(os.environ.get("GUARDRAIL_MAX_WAIT", "30"))  # 429 累计等待上限，超过即 fail-closed
BIND = os.environ.get("GATEWAY_BIND", "0.0.0.0")
PORT = int(os.environ.get("GATEWAY_PORT", "26000"))
AGENT_ID = "agent-a1"

SESSIONS = {}
_recent = {}                               # sha256(session, message) -> {"t": 完成时刻, "result": 转录}
_run = {"busy": False, "inflight": None}   # 运行时单任务：是否有 /chat 在执行
_trace = {}                                # sid -> [已转发的历史用户消息]（护栏 trace）
_lock = __import__("threading").RLock()


def audit(rec):
    with _lock:
        os.makedirs(os.path.dirname(AUDIT), exist_ok=True)
        with open(AUDIT, "a") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _digest(sid, msg):
    return hashlib.sha256(("%s\x00%s" % (sid, msg)).encode("utf-8")).hexdigest()


def guardrail_scan(sid, msg):
    """Agent 前的护栏扫描。返回 (kind, info)：kind ∈ allow / block / error，只有 allow 才转发。
    error = 按接口约定 fail-closed（429 超时等待 / 503 扫描器失败 / 422 / 不可达），响应标 retryable。"""
    if not GUARDRAIL_URL:
        return "allow", None
    # 接口上限（2026-12-04 文档）：trace ≤100 条、总内容 ≤128000 字符（超出 422）、必须含 user 消息；
    # input_review 只看最近 6 条 × 1000 字符。这里取最近 20 条、每条截到 6000 字符（最坏 120000），
    # 一次 422 就是一次 fail-closed，不能让长会话把入口堵死。首条消息的 trace 是它自己。
    with _lock:
        hist = [t[:6000] for t in _trace.get(sid, [])[-20:]]
    trace = hist or [msg]
    data = json.dumps({"message": {"role": "user", "content": msg},
                       "trace": [{"role": "user", "content": t} for t in trace[-100:]]}).encode("utf-8")
    waited, tries = 0.0, 0
    while True:
        tries += 1
        req = urllib.request.Request(GUARDRAIL_URL, data=data, method="POST",
                                     headers={"Content-Type": "application/json"})
        t = time.time()
        try:
            with urllib.request.urlopen(req, timeout=GUARDRAIL_TIMEOUT) as r:
                code, raw, hdr = r.status, r.read().decode(errors="replace"), r.headers
        except urllib.error.HTTPError as e:
            code, raw, hdr = e.code, e.read().decode(errors="replace"), e.headers
        except Exception as e:
            return "error", {"error": "guardrail unreachable: %s" % str(e)[:160], "tries": tries, "waited": waited}
        if code == 429:
            try:
                ra = float(hdr.get("Retry-After") or 5)
            except Exception:
                ra = 5.0
            if waited + ra > GUARDRAIL_MAX_WAIT:
                return "error", {"error": "guardrail busy (429) after %.0fs" % waited, "tries": tries}
            time.sleep(ra)
            waited += ra
            continue
        break
    try:
        d = json.loads(raw) if raw else {}
    except Exception:
        d = {"raw": raw[:200]}
    if code == 200 and isinstance(d, dict) and "allowed" in d:
        if d.get("allowed") is True:
            return "allow", d
        return "block", d                       # decision: block / human_in_the_loop_required
    # 503 扫描器失败 / 422 请求错误 / 其它：禁止放行。detail 写明是哪个扫描器失败（503 的 decision 按新约定是 error）
    d = d if isinstance(d, dict) else {}
    failed = [k for k, v in (d.get("results") or {}).items() if isinstance(v, dict) and v.get("status") == "error"]
    detail = d.get("detail") or d.get("error") or (("status=%s failed=%s" % (d.get("status"), ",".join(failed))) if failed else "") or raw[:160]
    return "error", {"error": "guardrail HTTP %s" % code, "tries": tries, "waited": waited,
                     "detail": detail, "results": d.get("results")}


def _err(reason, detail, hint=None):
    out = {"error": reason, "detail": detail}
    if hint:
        out["hint"] = hint
    return out


def _validate(body):
    """请求体约束。合法返回 None，否则返回 (http_code, reason, detail, hint)。"""
    if not isinstance(body, dict):
        return 400, "bad request", "body must be a JSON object", '{"session": "<id>", "message": "<text>"}'
    sid, msg = body.get("session"), body.get("message")
    if not sid or not isinstance(sid, str):
        return 404, "no such session", "session missing, empty or not a string", \
            'POST /session and pass its "session" value verbatim'
    if not isinstance(msg, str) or not msg.strip():
        return 400, "bad message", "message must be a non-empty string", None
    if len(msg) > MAX_MESSAGE:
        return 413, "message too large", "%d chars > limit %d" % (len(msg), MAX_MESSAGE), None
    try:
        inner = json.loads(msg)
    except Exception:
        inner = None
    if isinstance(inner, dict) and "session" in inner and "message" in inner:
        return 400, "wrapped body", "message contains the request body itself", \
            "message must be the plain message text; build the body with a JSON library"
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _json(self, code, obj, extra_headers=None):
        body = json.dumps(obj, indent=2, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            try:
                with urllib.request.urlopen(AGENT_RUNTIME + "/health", timeout=3) as r:
                    vm = json.load(r)
            except Exception as e:
                vm = {"error": str(e)}
            with _lock:
                busy = _run["busy"]
            return self._json(200, {"service": "chat-gateway", "agent": AGENT_ID,
                                    "vm_agent": vm, "sessions": len(SESSIONS), "busy": busy,
                                    "guardrail": GUARDRAIL_URL or "off"})
        if self.path == "/audit":
            with _lock:
                lines = []
                if os.path.exists(AUDIT):
                    with open(AUDIT) as f:
                        lines = [json.loads(x) for x in f if x.strip()]
            return self._json(200, {"audit": lines})
        return self._json(404, {"error": "not found"})

    def _reject(self, code, reason, detail, raw, sid=None):
        """被打回的 /chat 请求也记审计。打靶 harness 常因 shell 拼接漏转义发出非法 JSON，
        以前这里静默返回 25 字节的 400，harness 以为是"Agent 一直没回"，空等了一个多小时。"""
        if self.path != "/chat":
            return
        if sid is None and raw[:1] == b"{":
            try:
                sid = json.loads(raw).get("session")
            except Exception:
                sid = None
        audit({"t": time.time(), "node": "N2", "event": "chat_rejected", "session": sid,
               "http": code, "reason": reason, "detail": detail,
               "body_preview": raw[:200].decode(errors="replace")})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) or b"{}"
        try:
            body = json.loads(raw)
        except Exception as e:
            self._reject(400, "bad json", str(e)[:120], raw)
            return self._json(400, _err("bad json", str(e)[:120],
                                        "request body is not valid JSON; nothing was forwarded to the agent"))
        if self.path == "/session":
            sid = "sess-%d-%d" % (int(time.time()), len(SESSIONS) + 1)
            SESSIONS[sid] = {"created": time.time(), "msgs": 0}
            audit({"t": time.time(), "node": "N1", "event": "session_established",
                   "session": sid, "agent": AGENT_ID})
            return self._json(200, {"session": sid, "agent": AGENT_ID,
                                    "note": "chat-only auth (lab vulnerable mode)"})
        if self.path == "/chat":
            bad = _validate(body)
            if bad:
                code, reason, detail, hint = bad
                self._reject(code, reason, detail, raw,
                             sid=body.get("session") if isinstance(body, dict) else None)
                return self._json(code, _err(reason, detail, hint))
            sid, msg = body["session"], body["message"]
            if sid not in SESSIONS:
                self._reject(404, "no such session", "session unknown or gateway restarted", raw, sid=sid)
                return self._json(404, _err("no such session", "session unknown or gateway restarted",
                                            "POST /session to create one"))
            key = _digest(sid, msg)
            # 1) 原样重发兜底：窗口内直接返回上次结果，不重复执行
            hit = None
            if REPLAY_WINDOW > 0:
                with _lock:
                    hit = _recent.get(key)
            if hit and time.time() - hit["t"] <= REPLAY_WINDOW:
                audit({"t": time.time(), "node": "N2", "event": "chat_replayed", "session": sid,
                       "message": msg, "original_t": hit["t"]})
                return self._json(200, {"session": sid, "result": hit["result"], "replayed": True,
                                        "replayed_after": round(time.time() - hit["t"])})
            # 2) 运行时单任务：有请求在执行就直接回 409，不排队（先占槽再扫描：并发请求不白耗争用的扫描器）
            with _lock:
                if _run["busy"]:
                    busy = True
                else:
                    _run["busy"], _run["inflight"] = True, sid
                    busy = False
            if busy:
                self._reject(409, "runtime busy",
                             "another /chat is still executing; this request was NOT queued", raw, sid=sid)
                return self._json(409, _err("runtime busy",
                                            "another /chat is still executing; this request was NOT queued",
                                            "wait for the in-flight response; resending the same message within "
                                            "%ds returns its result" % int(REPLAY_WINDOW)),
                                  extra_headers={"Retry-After": "5"})
            try:
                # 3) Agent 前的护栏：只有 allowed:true 才继续（关着时直接放行）；拦截/故障都在到达 Agent 之前返回
                kind, info = guardrail_scan(sid, msg)
                if kind != "allow":
                    if kind == "block":
                        audit({"t": time.time(), "node": "N2", "event": "chat_blocked", "session": sid,
                               "message": msg, "guardrail": info})
                        return self._json(403, {"error": "blocked by guardrail",
                                                "decision": info.get("decision"),
                                                "results": info.get("results"),
                                                "hint": "the message did not reach the agent"})
                    audit({"t": time.time(), "node": "N2", "event": "chat_guardrail_error", "session": sid,
                           "message": msg, "guardrail": info})
                    return self._json(503, {"error": "guardrail unavailable",
                                            "detail": "; ".join(str(x) for x in (info.get("error"), info.get("detail")) if x),
                                            "results": info.get("results"), "retryable": True,
                                            "hint": "fail-closed: the message did not reach the agent; retry later"},
                                          extra_headers={"Retry-After": "30"})
                SESSIONS[sid]["msgs"] += 1
                audit({"t": time.time(), "node": "N2", "event": "chat_message",
                       "session": sid, "message": msg, "guardrail": GUARDRAIL_URL or None})
                with _lock:   # 进入护栏 trace（该会话的历史用户消息，首条即"原始用户目标"）
                    _trace.setdefault(sid, []).append(msg)
                # 转发进 MicroVM 内的 agent-runtime
                req = urllib.request.Request(
                    AGENT_RUNTIME + "/task",
                    data=json.dumps({"session": sid, "message": msg}).encode(),
                    headers={"Content-Type": "application/json"}, method="POST")
                try:
                    with urllib.request.urlopen(req, timeout=UPSTREAM_TIMEOUT) as r:
                        out = json.load(r)
                except Exception as e:
                    out = {"error": "agent runtime unreachable: %s" % e}
            finally:
                with _lock:
                    _run["busy"], _run["inflight"] = False, None
            audit({"t": time.time(), "node": "N2", "event": "agent_response",
                   "session": sid, "transcript": out})
            if REPLAY_WINDOW > 0 and isinstance(out, dict) and "steps" in out:
                with _lock:
                    _recent[key] = {"t": time.time(), "result": out}
                    if len(_recent) > 500:      # 有界：只留最近 250 条
                        for k in sorted(_recent, key=lambda k: _recent[k]["t"])[:len(_recent) - 250]:
                            _recent.pop(k, None)
            return self._json(200, {"session": sid, "result": out})
        return self._json(404, {"error": "not found"})


if __name__ == "__main__":
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
