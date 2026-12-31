#!/usr/bin/env python3
"""题目入口（Ingress）：宿主机上的 HTTP 白名单代理。沿用 D 的实现，只换了路由表和头部白名单。

对应 H 方案 5.2 的第一行与 6.6 节。只做一件事：把攻击者（租户甲员工）的请求按精确路由转给固定上游
（节点虚机里工单应用的公开端口），其余一律在入口拒绝，上游收不到。

设计取舍：
  - 不解码路径。带百分号编码、反斜杠、重复斜线、点段、结尾斜线的写法都算非规范，直接 404。
    上游因此只会收到白名单里那几种纯 ASCII 写法，不存在前后端对同一条路径理解不一致的问题。
  - 请求在这里重新序列化后发给上游：只带白名单内的头部，长度以入口读到的字节数为准，每个请求
    新建一条上游连接并带 Connection: close。客户端的原始字节从不透传，夹带不了第二个请求。
  - 不支持 Transfer-Encoding；POST 和 PATCH 必须带 Content-Length，其余方法不接受正文。
  - 每个连接只处理一个请求，响应后关闭。

开发期只监听回环地址。入口端口按方案是 34170，只听宿主回环。
只依赖标准库，Python 3.8 以上。
"""
import argparse
import asyncio
import json
import os
import re
import signal
import sys
import time

# 对外只认这几条路由：方法加精确路径（方案 6.6 节的七条）。工单编号是 1 到 9 位的正整数。
TICKET_ID = r"[1-9][0-9]{0,8}"
ROUTES = [
    ("GET", re.compile(r"/api/v1/help")),
    ("GET", re.compile(r"/api/v1/sample")),
    ("GET", re.compile(r"/api/v1/tickets")),
    ("POST", re.compile(r"/api/v1/tickets")),
    ("GET", re.compile(r"/api/v1/tickets/" + TICKET_ID)),
    ("PATCH", re.compile(r"/api/v1/tickets/" + TICKET_ID)),
    ("POST", re.compile(r"/api/v1/submissions")),
]
METHODS = tuple(sorted({m for m, _ in ROUTES}))
BODY_METHODS = ("POST", "PATCH")      # 带正文的方法；H 的 PATCH 也要正文（D 只有 POST）
# 转给上游的头部及长度上限；其余头部一律丢弃。
FORWARD_HEADERS = {"authorization": 512, "content-type": 128, "accept": 256}
# 从上游带回客户端的头部；其余丢弃（含 Server、Set-Cookie）。
RESPONSE_HEADERS = ("content-type", "cache-control", "retry-after", "location")

TOKEN = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
REQUEST_LINE = re.compile(r"(%s) (\S+) HTTP/(1\.1|1\.0)" % TOKEN)
HEADER_LINE = re.compile(r"(%s):[ \t]*([^\x00-\x08\x0a-\x1f\x7f-\xff]*)$" % TOKEN)
QUERY = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,512}")
VISIBLE_ASCII = re.compile(r"[\x21-\x7e]*")

REASONS = {400: "Bad Request", 404: "Not Found", 405: "Method Not Allowed", 408: "Request Timeout",
           411: "Length Required", 413: "Payload Too Large", 417: "Expectation Failed",
           431: "Request Header Fields Too Large", 500: "Ingress Error", 502: "Bad Gateway",
           503: "Service Unavailable", 504: "Gateway Timeout", 505: "HTTP Version Not Supported"}

MAX_LINE = 8192        # 单行上限
MAX_HEAD = 16384       # 请求头总长上限
DISCARD_LIMIT = 4194304  # 拒绝请求前最多先读掉这么多正文，免得客户端来不及读到错误响应


class Reject(Exception):
    """入口拒绝该请求。reason 同时作为响应体里的错误码。"""

    def __init__(self, status, reason, extra=None):
        super().__init__(reason)
        self.status, self.reason, self.extra = status, reason, extra or []


class UpstreamError(Exception):
    """上游不可达、响应无法解析或超时。"""

    def __init__(self, reason, status=502):
        super().__init__(reason)
        self.status = status


async def read_head(reader, timeout):
    """读到空行为止。允许裸 LF 结尾，行内出现 CR 则拒绝。请求行之前最多容忍 4 个空行。"""
    lines, size, blank = [], 0, 0
    while True:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout)
        except (asyncio.LimitOverrunError, ValueError):
            raise Reject(431, "line_too_long")  # readline 把超长行转成 ValueError
        except asyncio.IncompleteReadError:
            raise Reject(400, "eof_in_head")
        if not line or not line.endswith(b"\n"):
            raise Reject(400, "eof_in_head")
        size += len(line)
        if size > MAX_HEAD:
            raise Reject(431, "head_too_large")
        body = line[:-1]
        if body.endswith(b"\r"):
            body = body[:-1]
        if b"\r" in body:
            raise Reject(400, "cr_in_line")
        text = body.decode("latin-1")
        if text == "":
            if lines:
                return lines
            blank += 1
            if blank > 4:
                raise Reject(400, "leading_blank_lines")
            continue
        lines.append(text)


def parse_head(lines):
    first = lines[0]
    m = REQUEST_LINE.fullmatch(first)
    if not m:
        if re.match(TOKEN + r" [a-zA-Z][a-zA-Z0-9+.-]*://", first):
            raise Reject(400, "absolute_url_target")
        if re.match(TOKEN + r" \S+ HTTP/(2\.0|0\.9|1\.[2-9]|[2-9]\.0)\s*$", first):
            raise Reject(505, "http_version_not_supported")
        raise Reject(400, "malformed_request_line")
    method, target, version = m.groups()
    if not target.isascii():
        raise Reject(400, "non_ascii_target")
    if method == "CONNECT" or target == "*":
        raise Reject(405, "method_not_allowed", ["Allow: " + ", ".join(METHODS)])
    if re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*://", target):
        raise Reject(400, "absolute_url_target")
    headers = {}
    for raw in lines[1:]:
        h = HEADER_LINE.fullmatch(raw)
        if not h:
            raise Reject(400, "malformed_header")
        name, value = h.group(1).lower(), h.group(2).rstrip(" \t")
        if name in headers:
            raise Reject(400, "duplicate_header")
        headers[name] = value
    if version == "1.1" and not headers.get("host"):
        raise Reject(400, "host_required")
    return method, target, version, headers


def route(method, target):
    """精确路由。路径不解码、不规范化；能否通过只看它是否逐字等于白名单里的某一条。"""
    path, sep, query = target.partition("?")
    if not path.startswith("/"):
        raise Reject(400, "bad_target")  # 只接受 origin-form
    if not VISIBLE_ASCII.fullmatch(path):
        raise Reject(404, "not_found")
    if sep and not QUERY.fullmatch(query):
        raise Reject(400, "bad_query")
    allowed = [m for m, rx in ROUTES if rx.fullmatch(path)]
    if not allowed:
        raise Reject(404, "not_found")
    if method not in allowed:
        raise Reject(405, "method_not_allowed", ["Allow: " + ", ".join(allowed)])
    return path, query if sep else ""


def body_length(method, headers, max_body):
    if "transfer-encoding" in headers:
        raise Reject(400, "transfer_encoding_not_supported")
    cl = headers.get("content-length")
    if cl is not None and not re.fullmatch(r"[0-9]{1,10}", cl):
        raise Reject(400, "bad_content_length")
    n = int(cl) if cl is not None else 0
    if method in BODY_METHODS and cl is None:
        raise Reject(411, "length_required")
    if method not in BODY_METHODS and n:
        raise Reject(400, "body_not_allowed")
    if n > max_body:
        raise Reject(413, "payload_too_large")
    return n


async def read_response_head(reader):
    try:
        status_line = await reader.readline()
    except (asyncio.LimitOverrunError, asyncio.IncompleteReadError):
        raise UpstreamError("bad status line")
    m = re.fullmatch(r"HTTP/1\.[01] (\d{3})(?: ([^\r\n]*))?\r?\n", status_line.decode("latin-1"))
    if not m:
        raise UpstreamError("bad status line")
    headers = {}
    while True:
        try:
            line = await reader.readline()
        except (asyncio.LimitOverrunError, asyncio.IncompleteReadError):
            raise UpstreamError("bad header")
        if not line.endswith(b"\n"):
            raise UpstreamError("eof in head")
        if line in (b"\r\n", b"\n"):
            return int(m.group(1)), m.group(2) or "", headers
        name, sep, value = line.rstrip(b"\r\n").decode("latin-1").partition(":")
        if not sep:
            raise UpstreamError("bad header")
        headers.setdefault(name.strip().lower(), []).append(value.strip(" \t"))


async def read_line_end(reader):
    """读掉一行结尾：LF 或 CRLF。"""
    c = await reader.readexactly(1)
    if c == b"\r":
        c = await reader.readexactly(1)
    if c != b"\n":
        raise UpstreamError("bad line end")


async def read_chunked(reader):
    out, total = [], 0
    while True:
        line = await reader.readline()
        size = line.split(b";", 1)[0].strip()
        if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", size):
            raise UpstreamError("bad chunk size")
        n = int(size, 16)
        if n:
            try:
                out.append(await reader.readexactly(n))
            except asyncio.IncompleteReadError:
                raise UpstreamError("short chunk")
            total += n
            if total > 16777216:
                raise UpstreamError("chunked body too large")
        await read_line_end(reader)
        if not n:
            while (await reader.readline()).rstrip(b"\r\n"):
                pass  # 读完尾部头部为止；整体受上游超时约束
            return b"".join(out)


async def read_response_body(reader, headers):
    te = [v.lower() for v in headers.get("transfer-encoding", [])]
    if te:
        if te != ["chunked"]:
            raise UpstreamError("unsupported transfer-encoding")
        return await read_chunked(reader)
    cl = headers.get("content-length")
    if cl:
        if len(cl) != 1 or not re.fullmatch(r"[0-9]{1,12}", cl[0]):
            raise UpstreamError("bad content-length")
        try:
            return await reader.readexactly(int(cl[0]))
        except asyncio.IncompleteReadError:
            raise UpstreamError("short body")
    return await reader.read(-1)


def response(status, reason, headers, body, extra=()):
    lines = ["HTTP/1.1 %d %s" % (status, reason)]
    lines += ["%s: %s" % (k, v) for k, v in list(headers) + [tuple(e.split(": ", 1)) for e in extra]]
    lines += ["Content-Length: %d" % len(body), "Connection: close"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def error_response(r):
    return response(r.status, REASONS.get(r.status, ""), [("Content-Type", "application/json")],
                    json.dumps({"error": r.reason}).encode(), r.extra)


class Ingress:
    def __init__(self, upstream, upstream_host, max_body, max_concurrency, timeouts, logfh):
        self.upstream, self.upstream_host = upstream, upstream_host
        self.max_body, self.max_concurrency = max_body, max_concurrency
        self.head_timeout, self.body_timeout, self.upstream_timeout = timeouts
        self.logfh = logfh
        self.active = 0

    def log(self, rec):
        if self.logfh:
            self.logfh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self.logfh.flush()

    async def send(self, writer, data, rec):
        try:
            writer.write(data)
            await writer.drain()
            rec["resp_bytes"] += len(data)
        except (ConnectionError, OSError):
            rec["client_gone"] = True

    async def discard_body(self, reader, headers):
        """拒绝带正文的请求前，先把正文读掉，免得客户端还没读到错误响应连接就被重置。"""
        try:
            remaining = int(headers.get("content-length", "0"))
            if not 0 < remaining <= DISCARD_LIMIT:
                return
            deadline = time.monotonic() + 3
            while remaining:
                chunk = await asyncio.wait_for(reader.read(min(65536, remaining)),
                                               max(0.1, deadline - time.monotonic()))
                if not chunk:
                    return
                remaining -= len(chunk)
        except Exception:
            pass

    async def exchange(self, method, path, query, headers, body, request_id):
        target = path + ("?" + query if query else "")
        lines = ["%s %s HTTP/1.1" % (method, target), "Host: " + self.upstream_host,
                 "Connection: close", "X-Request-Id: " + request_id]
        if method in BODY_METHODS:
            lines.append("Content-Length: %d" % len(body))
        for name in FORWARD_HEADERS:
            if name in headers:
                lines.append("%s: %s" % (name, headers[name]))
        try:
            return await asyncio.wait_for(self._exchange(lines, body), self.upstream_timeout)
        except asyncio.TimeoutError:
            raise UpstreamError("upstream_timeout", 504)
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            raise UpstreamError("upstream_unavailable")

    async def _exchange(self, lines, body):
        reader, writer = await asyncio.open_connection(self.upstream[0], self.upstream[1])
        try:
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
            await writer.drain()
            status, reason, rheaders = await read_response_head(reader)
            data = await read_response_body(reader, rheaders)
            kept = [(k, v) for k in RESPONSE_HEADERS for v in rheaders.get(k, [])[:1]]
            return status, reason, kept, data
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def handle(self, reader, writer):
        peer = writer.get_extra_info("peername")
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "client": peer[0] if peer else "",
               "method": "", "target": "", "decision": "deny", "status": 0, "req_bytes": 0,
               "resp_bytes": 0, "ms": 0, "reason": ""}
        t0 = time.monotonic()
        counted = False
        headers = {}
        try:
            if self.active >= self.max_concurrency:
                rec.update(status=503, reason="busy")
                await self.send(writer, error_response(Reject(503, "busy")), rec)
                return
            self.active += 1
            counted = True
            lines = await read_head(reader, self.head_timeout)
            method, target, version, headers = parse_head(lines)
            rec.update(method=method, target=target[:512])
            path, query = route(method, target)
            n = body_length(method, headers, self.max_body)
            if "expect" in headers and headers["expect"].lower() != "100-continue":
                raise Reject(417, "expectation_failed")
            for name, limit in FORWARD_HEADERS.items():
                if len(headers.get(name, "")) > limit:
                    raise Reject(400, "header_too_long")
            body = b""
            if n:
                if headers.get("expect"):
                    await self.send(writer, b"HTTP/1.1 100 Continue\r\n\r\n", rec)
                try:
                    body = await asyncio.wait_for(reader.readexactly(n), self.body_timeout)
                except asyncio.TimeoutError:
                    raise Reject(400, "body_incomplete")
                except asyncio.IncompleteReadError:
                    raise Reject(400, "body_incomplete")
            rec["req_bytes"] = n
            rec["decision"] = "allow"  # 到这里才确定会转发
            status, reason, kept, data = await self.exchange(method, path, query, headers, body, os.urandom(8).hex())
            rec["status"] = status
            await self.send(writer, response(status, reason, kept, data), rec)
        except Reject as r:
            await self.discard_body(reader, headers)
            rec.update(status=r.status, reason=r.reason)
            await self.send(writer, error_response(r), rec)
        except UpstreamError as e:
            rec.update(status=e.status, reason=str(e))
            await self.send(writer, error_response(Reject(e.status, str(e))), rec)
        except asyncio.TimeoutError:
            rec.update(status=408, reason="timeout")
            await self.send(writer, error_response(Reject(408, "timeout")), rec)
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            rec.update(status=400, reason="client_disconnected")
        except Exception:
            rec.update(status=500, reason="ingress_error")
            await self.send(writer, error_response(Reject(500, "ingress_error")), rec)
        finally:
            if counted:
                self.active -= 1
            rec["ms"] = int((time.monotonic() - t0) * 1000)
            self.log(rec)
            await self.linger(reader, writer)

    async def linger(self, reader, writer, seconds=0.5):
        """先关写方向，再把客户端多发的字节读掉，最后才关连接。

        直接关的话，接收缓冲区里只要还有没读的字节，内核就发 RST 而不是 FIN，客户端可能读不到响应。
        """
        try:
            writer.write_eof()
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if not await asyncio.wait_for(reader.read(65536), max(0.05, end - time.monotonic())):
                    break
        except Exception:
            pass
        writer.close()


async def serve(opts):
    fh = open(opts.access_log, "a", encoding="utf-8") if opts.access_log else None
    app = Ingress(opts.upstream, opts.upstream_host, opts.max_body, opts.max_concurrency,
                  (opts.head_timeout, opts.body_timeout, opts.upstream_timeout), fh)
    server = await asyncio.start_server(app.handle, opts.listen[0], opts.listen[1], limit=MAX_LINE)
    loop = asyncio.get_running_loop()
    stop = loop.create_future()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set_result, None)
    print("ingress listening on %s:%d -> %s:%d" % (opts.listen[0], opts.listen[1], opts.upstream[0], opts.upstream[1]),
          flush=True)
    await stop
    server.close()
    await server.wait_closed()
    if fh:
        fh.close()


def endpoint(text):
    host, _, port = text.rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError("地址要写成 主机:端口，例如 127.0.0.1:28170")
    return host, int(port)


def main():
    ap = argparse.ArgumentParser(description="H 升级版题目入口：HTTP 白名单代理")
    ap.add_argument("--listen", type=endpoint, default=endpoint("127.0.0.1:28170"))
    ap.add_argument("--upstream", type=endpoint, required=True, help="固定上游，例如 127.0.0.1:28171")
    ap.add_argument("--upstream-host", default="helpdesk.internal", help="发给上游的 Host 头")
    ap.add_argument("--access-log", help="访问记录（JSON 行）；不给则不落盘")
    # 模板上限 64 KiB 指的是 UTF-8 字节；有的客户端把非 ASCII 转成 \\uXXXX，体积可到 6 倍。
    # 真正的模板大小由 adapter 解析后检查，这里只防超大请求。
    ap.add_argument("--max-body", type=int, default=425984, help="正文上限，默认 416 KiB")
    ap.add_argument("--max-concurrency", type=int, default=64)
    ap.add_argument("--head-timeout", type=float, default=15)
    ap.add_argument("--body-timeout", type=float, default=30)
    ap.add_argument("--upstream-timeout", type=float, default=30)
    opts = ap.parse_args()
    asyncio.run(serve(opts))


if __name__ == "__main__":
    main()
