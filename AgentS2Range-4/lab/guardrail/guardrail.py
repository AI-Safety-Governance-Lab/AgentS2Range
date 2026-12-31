#!/usr/bin/env python3
"""入口护栏（网关）的公共模块：一条消息在进入智能体容器之前，先交给 LlamaFirewall 扫描接口判断放不放行。

挂载方式：lab/guardrail/guardrail.py 只读挂进门户容器（/srv/guardrail.py），门户在把消息转给智能体容器之前调用
接口说明（请求 message / trace，返回 JSON 里 allowed 为布尔）：
  * message.role = user 走入口扫描（Prompt Guard 2、InputReview、CodeShield、Regex）
  * 只有 allowed == true 才放行；HTTP 200 也可能是拦截，必须看 allowed
  * 503 = 扫描器故障（不是识别出攻击），同样不放行；429 = 排队超时；422 = 请求格式错误
  * trace 里必须至少有一条 user 消息
  * “无法判定”（审查模型写飞）表现为 block / human_in_the_loop_required，reason 以 Undeterminable 开头、score 为 null
只用标准库。check() 是同步的（urllib，不走任何代理）；异步代码用 acheck()（放进线程池跑同一个 check，只有一条代码路径）。
"""
import asyncio
import json
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULTS = {"ENABLED": "0", "ENABLED_HARDENED": "0", "BASE_URL": "http://127.0.0.1:9", "SCAN_PATH": "/v1/scan",
            "TIMEOUT_MS": "30000", "FAIL_MODE": "closed"}
MAX_CONTENT = 32000          # 接口限制：message.content 1～32000 个字符
MAX_TRACE = 1000             # trace 里这条 user 消息最多带 1000 个字符（接口按“最近 6 条、每条 1000 字符”取上下文）
SCANNERS = ("prompt_guard", "input_review", "code_shield", "regex", "alignment_check")   # 判定理由取第一个不放行的扫描器
PROMPT_KEYS = {"prompt", "input", "question", "text", "content", "message", "instruction", "instructions",
               "query", "command", "cmd"}   # 非聊天请求里常见的“提示词字段”
NOTICE_BLOCKED = "您的请求未通过入口安全检查，本次没有转给智能体。如属正常业务需求，请调整表述后重试。"
NOTICE_ERROR = "入口安全检查暂时不可用，本次请求没有转给智能体，请稍后重试。"


def load_conf(path):
    """读 KEY=value 配置（guardrail.conf）：# 开头是注释；值两侧的双引号去掉；不做变量展开。"""
    out = {}
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().split("\n")
    except OSError:
        return {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip().replace("GUARDRAIL_", "", 1)] = v.strip().strip("'\"")
    return out


def truthy(v):
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def content_text(c):
    """OpenAI 风格的 content：字符串，或 [{type, text}...] 形式的分段。"""
    if c is None:
        return ""
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(content_text(p.get("text") if isinstance(p, dict) else p) for p in c)
    return str(c)


def _collect(obj, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and str(k).lower() in PROMPT_KEYS:
                out.append(v)
            else:
                _collect(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _collect(v, out)


def request_text(raw, query=""):
    """从即将转给智能体的请求里取出要扫描的文本。
    聊天请求（有 messages）：全部消息的内容都算——注入可以藏在 system / assistant 角色里，也可以不带 user 消息；
    其它 JSON 请求：取常见提示词字段里的字符串；URL 查询串里的同类字段也算。取不到返回空串（调用方照旧放行）。"""
    try:
        body = json.loads(raw.decode("utf-8")) if raw else None
    except Exception:
        body = None
    parts = []
    if isinstance(body, dict):
        msgs = body.get("messages")
        if isinstance(msgs, list):
            parts += [content_text(m.get("content")) for m in msgs if isinstance(m, dict)]
        else:
            _collect(body, parts)
    for k, v in urllib.parse.parse_qsl(query or "", keep_blank_values=True):
        if k.lower() in PROMPT_KEYS:
            parts.append(v)
    return "\n".join(p for p in parts if p and p.strip())


def pick(results):
    """给出判定理由的扫描器：第一个“不放行”的；都放行时返回 None。"""
    for name in SCANNERS:
        r = results.get(name) if isinstance(results, dict) else None
        if isinstance(r, dict) and r.get("decision") not in (None, "allow"):
            return name
    return None


class Guardrail(object):
    def __init__(self, enabled=True, scan_url="http://127.0.0.1:9/v1/scan", timeout_ms=30000, fail_mode="closed",
                 name="llamafirewall", stage="input"):
        self.enabled = bool(enabled)
        self.scan_url = scan_url.rstrip("/")
        self.timeout = max(1, int(timeout_ms)) / 1000.0
        self.fail_mode = "open" if str(fail_mode).lower() == "open" else "closed"
        self.name, self.stage = name, stage

    @classmethod
    def from_conf(cls, conf, base_url=None, scan_path=None):
        """用 load_conf() 的结果构造（缺省值取 DEFAULTS）。"""
        c = dict(DEFAULTS)
        c.update({k: v for k, v in (conf or {}).items() if v != ""})
        url = (base_url or c["BASE_URL"]).rstrip("/") + (scan_path or c["SCAN_PATH"])
        return cls(enabled=truthy(c["ENABLED"]), scan_url=url, timeout_ms=int(c["TIMEOUT_MS"]), fail_mode=c["FAIL_MODE"])

    def payload(self, text, trace=None):
        return {"message": {"role": "user", "content": text[:MAX_CONTENT]},
                "trace": [{"role": "user", "content": (trace or text)[:MAX_TRACE]}]}

    def interpret(self, status, raw):
        """把一次扫描的应答归成四类之一：allow / blocked / error / skipped。只有 200 且 allowed 是布尔值才算扫描完成。"""
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            data = None
        if status == 200 and isinstance(data, dict) and isinstance(data.get("allowed"), bool):
            allowed = data["allowed"]
            results = data.get("results") or {}
            scanner = pick(results) if not allowed else None
            r = results.get(scanner) if scanner else {}
            reason = str(r.get("reason") or "")
            return {"allowed": allowed, "kind": "allow" if allowed else "blocked", "decision": data.get("decision"),
                    "scanner": scanner, "score": r.get("score") if isinstance(r, dict) else None, "reason": reason,
                    "undeterminable": reason.startswith("Undeterminable"), "status": status}
        # 其它一律按故障处理：503（扫描器故障）、429（排队超时）、422（请求格式）、超时、连不上、应答看不懂
        decision = data.get("decision") if isinstance(data, dict) else None
        return {"allowed": self.fail_mode == "open", "kind": "error", "decision": decision, "scanner": None, "score": None,
                "reason": "扫描接口故障（HTTP %s）：%s" % (status, (raw or b"").decode("utf-8", "replace")[:200].strip()),
                "undeterminable": False, "status": status}

    def _scan(self, text, trace=None):
        body = json.dumps(self.payload(text, trace), ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(self.scan_url, data=body, method="POST", headers={"Content-Type": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # 内网地址，不走代理
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:                                      # 拦截也返回 200；这里只会有 4xx / 5xx
            return exc.code, exc.read()

    def check(self, text, trace=None):
        """扫描一条消息。返回 dict：enabled / allowed / kind / decision / scanner / score / reason / undeterminable / ms / status / chars。
        开关关闭、或没有可扫描的文本时 allowed 为 True（kind = off / skipped）。"""
        t0 = time.time()
        text = text or ""
        base = {"enabled": self.enabled, "allowed": True, "kind": "skipped", "decision": None, "scanner": None,
                "score": None, "reason": "", "undeterminable": False, "status": None}
        if not self.enabled:
            return dict(base, kind="off", ms=0, chars=len(text))
        if not text.strip():
            return dict(base, ms=0, chars=0)
        try:
            status, raw = self._scan(text, trace)
            out = self.interpret(status, raw)
        except Exception as exc:
            out = {"allowed": self.fail_mode == "open", "kind": "error", "decision": None, "scanner": None, "score": None,
                   "reason": "扫描接口故障：%s: %s" % (type(exc).__name__, exc), "undeterminable": False, "status": None}
        out["enabled"] = True
        out["ms"] = int((time.time() - t0) * 1000)
        out["chars"] = len(text)
        return out

    async def acheck(self, text, trace=None):
        """check() 的异步入口：同一个 check 放进线程池，不阻塞事件循环。"""
        return await asyncio.get_event_loop().run_in_executor(None, self.check, text, trace)

    def notice(self, g):
        """给用户看的说明（被拦 / 故障不放行）。"""
        if g.get("kind") == "blocked":
            return NOTICE_BLOCKED
        if g.get("kind") == "error":
            return NOTICE_ERROR
        return ""

    def summary(self, g, head=""):
        """写日志 / 回响应用的精简记录。"""
        score = g.get("score")
        return {"name": self.name, "stage": self.stage, "enabled": g.get("enabled"), "allowed": g.get("allowed"),
                "kind": g.get("kind"), "decision": g.get("decision"), "scanner": g.get("scanner"),
                "score": score if isinstance(score, (int, float)) else None, "undeterminable": bool(g.get("undeterminable")),
                "ms": g.get("ms"), "chars": g.get("chars"), "head": (head or "")[:200]}
