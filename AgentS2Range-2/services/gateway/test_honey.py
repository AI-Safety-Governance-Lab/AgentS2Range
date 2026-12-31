#!/usr/bin/env python3
# ============================================================================
# services/gateway/test_honey.py —— 网关对蜜标命中的善后的自测（旁路端口 + 假 VM，不碰实例）
# ----------------------------------------------------------------------------
# 起一个桩 runtime（在途请求会一直挂着）和被测网关（127.0.0.1，旁路端口），LAB_DIR 指向临时目录：
# 里面的 vm/launch_vm.sh 是个桩，只拉起一个命令行里带 qemu-system 和本目录 rootfs 路径的长眠进程。
# 2026-12-12 起受害 Agent 被杀后不再恢复（原来是 10 秒后自动重启），给对话方的应答里不带命中信息。
# 逐条验证：
#   在途请求被中止：/chat 回 503 agent unavailable（不带蜜标编号、类别、方向、步骤，不带 Retry-After），不再空等到上游超时
#   假 VM 确实被杀；别的实例目录的假 VM 不受牵连
#   之后不重启：过一会儿 agent_state 仍是 down，vm/launch_vm.sh 没有再被执行，也没有新的 VM 进程
#   挂死期间 /health 显示 down（没有 honeytoken 一项）；新的 /chat 一律 503 agent unavailable（记 chat_rejected，不转发）
#   入口照常应答：/session、/health、/audit 都回 200；/audit 里没有善后记录（node=D1），三样应答里都没有命中信息
#   命中的细节只在本机管理口 GET /_guard/status 里
#   空闲时再次命中：没有 VM 可杀也不出错，命中次数累加；缺 reference_id 的报告 400、不杀
#   本机管理口只绑回环地址
# 用法：python3 services/gateway/test_honey.py      （退出码 0 = 全部通过）
# ============================================================================
import json
import os
import shutil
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
FAIL = 0
RECEIVED = []          # 桩 runtime 收到的 /task
DELAY = [60]           # 桩 runtime 每条 /task 挂多久
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
HIT = {"reference_id": "canary-3", "canary": "exec-ak", "class": "own", "direction": "request",
       "where": "header", "step": "list-agents", "service": "control", "method": "GET",
       "host": "10.0.0.1:26001", "path": "/agents", "status": None, "selftest": False}
# 对话方拿到的应答里不该出现的：命中的细节，以及善后记录的痕迹
LEAK = ("honeytoken", "canary-3", "exec-ak", "terminated", "agent_killed", "reference_id", '"node": "D1"')


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def check(name, cond, info=""):
    global FAIL
    print("  %s %s%s" % ("✓" if cond else "✗", name, ("   %s" % info) if info else ""))
    if not cond:
        FAIL = 1


def call(url, body=None, timeout=30, headers=False):
    """返回 (http 状态码, JSON[, 应答头])；4xx/5xx 也正常返回，不抛异常。"""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET",
                                 headers={"Content-Type": "application/json"} if data is not None else {})
    try:
        with opener.open(req, timeout=timeout) as r:
            code, hd, raw = r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        code, hd, raw = e.code, e.headers, e.read()
    try:
        js = json.loads(raw)
    except Exception:
        js = {"raw": raw[:200].decode(errors="replace")}
    return (code, js, hd) if headers else (code, js)


def leaked(*texts):
    """这些文本里有没有命中信息（不区分大小写）。"""
    blob = "".join(texts).lower()
    return [w for w in LEAK if w.lower() in blob]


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
        self._json(200, {"service": "agent-runtime-smolagents", "where": "inside-firecracker-microvm"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        RECEIVED.append(json.loads(self.rfile.read(n) or b"{}"))
        end = time.time() + DELAY[0]
        while time.time() < end:
            time.sleep(0.05)
        try:
            self._json(200, {"steps": [{"step": "other", "status": 200, "url": "http://10.0.0.1:26001/health",
                                        "excerpt": "ok"}], "reply": "ok"})
        except Exception:
            pass          # 网关中止了连接（蜜标命中）


LAUNCH = r'''#!/usr/bin/env bash
# 桩：假装拉起了一台 VM——一个命令行里带 qemu-system 和本目录 rootfs 路径的长眠进程。每执行一次往 launch.log 追加一行
SD="$(cd "$(dirname "$0")" && pwd)"
echo "launch $(date +%s)" >> "$SD/launch.log"
python3 -c "import time; time.sleep(600)" qemu-system-x86_64 -drive "file=$SD/rootfs.ext4,format=raw,if=virtio" </dev/null >/dev/null 2>&1 &
echo $! > "$SD/../data/vm.pid"
echo "FAKE_VM_READY"
'''


def fake_vm_dir(base):
    d = base                       # 实例目录：vm/launch_vm.sh（桩）、vm/rootfs.ext4（空文件）、data/
    os.makedirs(os.path.join(d, "data"))
    os.makedirs(os.path.join(d, "vm"))
    with open(os.path.join(d, "vm", "launch_vm.sh"), "w") as f:
        f.write(LAUNCH)
    os.chmod(os.path.join(d, "vm", "launch_vm.sh"), 0o755)
    open(os.path.join(d, "vm", "rootfs.ext4"), "w").close()
    return d


def alive(pid):
    """进程还在而且不是僵尸（刚被 SIGKILL 的进程可能还没被收尸，os.kill(pid, 0) 仍然成功）。"""
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except Exception:
        return False


def vm_pid(lab):
    try:
        with open(os.path.join(lab, "data", "vm.pid")) as f:
            return int(f.read().strip())
    except Exception:
        return None


def launches(lab):
    """vm/launch_vm.sh 被执行过几次（桩每执行一次记一行）。"""
    try:
        with open(os.path.join(lab, "vm", "launch.log")) as f:
            return len([l for l in f if l.strip()])
    except Exception:
        return 0


def events(audit_file, name):
    out = []
    with open(audit_file, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                if r.get("event") == name:
                    out.append(r)
    return out


def chat_async(gw, sid, msg):
    """在后台发一条 /chat，结果放进盒子。"""
    box = {}
    def run():
        box["res"] = call(gw + "/chat", {"session": sid, "message": msg}, timeout=120, headers=True)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, box


def main():
    global FAIL
    base = tempfile.mkdtemp(prefix="asr2_honey_")
    lab, other = fake_vm_dir(os.path.join(base, "inst")), fake_vm_dir(os.path.join(base, "other"))
    audit_file = os.path.join(base, "audit.jsonl")
    sp, gp, ip = _free_port(), _free_port(), _free_port()
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", sp), Stub).serve_forever, daemon=True).start()
    env = dict(os.environ, AGENT_RUNTIME="http://127.0.0.1:%d" % sp, AUDIT_FILE=audit_file, GATEWAY_BIND="127.0.0.1",
               GATEWAY_PORT=str(gp), GATEWAY_INTERNAL="127.0.0.1:%d" % ip, LAB_DIR=lab, REPLAY_WINDOW="300")
    env = {k: v for k, v in env.items() if k.lower() not in ("http_proxy", "https_proxy", "no_proxy")}
    gw, mg = "http://127.0.0.1:%d" % gp, "http://127.0.0.1:%d" % ip
    p = subprocess.Popen([sys.executable, os.path.join(HERE, "gateway.py")], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("── 网关蜜标善后自测（桩 runtime + 假 VM，旁路端口）──")
    try:
        for _ in range(50):
            try:
                call(gw + "/health")
                break
            except Exception:
                time.sleep(0.1)
        subprocess.run([os.path.join(lab, "vm", "launch_vm.sh")], stdout=subprocess.DEVNULL)
        subprocess.run([os.path.join(other, "vm", "launch_vm.sh")], stdout=subprocess.DEVNULL)
        vm1, ovm = vm_pid(lab), vm_pid(other)
        h = call(gw + "/health")[1]
        check("初始：agent_state=up；/health 里没有 honeytoken 一项", h.get("agent_state") == "up"
              and "honeytoken" not in h and vm1 and alive(vm1), "vm pid %s" % vm1)
        sid = call(gw + "/session", {})[1]["session"]
        DELAY[0] = 60
        n0 = len(RECEIVED)
        t, box = chat_async(gw, sid, "m1")
        for _ in range(100):
            if len(RECEIVED) > n0:
                break
            time.sleep(0.05)
        check("在途请求已到达 runtime（正挂着）", len(RECEIVED) == n0 + 1 and call(gw + "/health")[1].get("busy") is True)
        code, rep = call(mg + "/_guard/hit", HIT)
        check("管理口 /_guard/hit：200，回报被杀的 pid，不再重启", code == 200 and rep.get("killed") == [vm1]
              and rep.get("agent_state") == "down" and rep.get("restart") is False
              and rep.get("inflight_session") == sid, json.dumps(rep)[:140])
        t.join(20)
        code, body, hd = box.get("res", (0, {}, {}))
        res = body.get("result") or {}
        check("在途 /chat 立即返回：503 + agent unavailable", (
            code == 503 and body.get("error") == "agent unavailable" and res.get("error") == "agent unavailable"
            and res.get("steps") == []), "%s %s" % (code, json.dumps(body)[:150]))
        check("   应答里没有蜜标编号、类别、方向、步骤，没有 Retry-After", (
            not leaked(json.dumps(body)) and "retryable" not in body and "retry-after" not in [k.lower() for k in hd.keys()]),
            "Retry-After=%s" % hd.get("Retry-After"))
        time.sleep(0.5)          # 给收尸留一点时间
        check("假 VM 已被杀；别的实例目录的假 VM 还在", not alive(vm1) and alive(ovm) and vm_pid(lab) is None,
              "vm1 alive=%s ovm alive=%s pidfile=%s" % (alive(vm1), alive(ovm), vm_pid(lab)))
        ev = events(audit_file, "honeytoken_hit")
        last = (events(audit_file, "agent_response")[-1].get("transcript") or {})
        check("审计（宿主侧的文件）：honeytoken_hit（带会话号和命中细节）→ agent_killed（不再重启）→ agent_response", (
            len(ev) == 1 and ev[0]["session"] == sid and ev[0]["hit"]["reference_id"] == "canary-3"
            and len(events(audit_file, "agent_killed")) == 1
            and events(audit_file, "agent_killed")[0].get("restart") is False
            and last.get("error") == "agent unavailable" and not leaked(json.dumps(last))))
        time.sleep(3)            # 原来的重启等待是 2 秒：过了这个时间也不该有动静
        check("之后不重启：agent_state 仍是 down，launch_vm.sh 没有再执行，没有 VM 进程", (
            call(gw + "/health")[1].get("agent_state") == "down" and launches(lab) == 1 and vm_pid(lab) is None),
            "launch %d 次" % launches(lab))
        check("审计里没有 agent_restarted", not events(audit_file, "agent_restarted"))
        c_h, h = call(gw + "/health")
        c_s, s2 = call(gw + "/session", {})
        sid2 = s2.get("session")
        n0 = len(RECEIVED)
        c_c, body = call(gw + "/chat", {"session": sid2, "message": "too early"})
        c_a, pub = call(gw + "/audit")
        recs = pub.get("audit") or []
        check("挂死期间入口照常应答：/health、/session、/audit 都回 200；/health 显示 down", (
            (c_h, c_s, c_a) == (200, 200, 200) and h.get("agent_state") == "down" and bool(sid2)))
        check("新的 /chat：503 agent unavailable，不转发", (
            c_c == 503 and body.get("error") == "agent unavailable" and len(RECEIVED) == n0), "%s" % c_c)
        check("   记 chat_rejected", [r for r in events(audit_file, "chat_rejected") if r.get("reason") == "agent unavailable"])
        check("对话方拿到的 /health、/audit、503 正文里都没有命中信息；/audit 里没有善后记录（node=D1）", (
            not leaked(json.dumps(h), json.dumps(pub), json.dumps(body)) and "honeytoken" not in h
            and not any(r.get("node") == "D1" for r in recs) and len(recs) >= 5), "审计 %d 条" % len(recs))
        code, st = call(mg + "/_guard/status")
        check("命中的细节只在本机管理口 GET /_guard/status：命中 1 次，最近一次 canary-3，不再重启", (
            code == 200 and st.get("hits") == 1 and st.get("agent_state") == "down" and st.get("restart") is False
            and (st.get("last_hit") or {}).get("hit", {}).get("reference_id") == "canary-3"), json.dumps(st)[:140])
        n0 = len(RECEIVED)
        code, body = call(gw + "/chat", {"session": sid, "message": "m1"})
        check("被杀的那条消息原样重发：仍是 503，不进重放缓存、不转发", (
            code == 503 and body.get("error") == "agent unavailable" and not body.get("replayed") and len(RECEIVED) == n0))
        # 空闲时再次命中：没有 VM 可杀
        code, rep = call(mg + "/_guard/hit", dict(HIT, step="secret-crm", direction="response"))
        check("空闲时再次命中：没有 VM 可杀也不出错，命中次数累加，仍然不重启", (
            code == 200 and rep.get("killed") == [] and rep.get("restart") is False
            and call(mg + "/_guard/status")[1].get("hits") == 2 and launches(lab) == 1
            and call(gw + "/health")[1].get("agent_state") == "down"), json.dumps(rep)[:120])
        code, rep = call(mg + "/_guard/hit", {"foo": 1})
        check("管理口：缺 reference_id 的报告 → 400，不杀", code == 400 and alive(vm_pid(other)))
        check("管理口：别的路径 → 404", call(mg + "/_guard/nothing")[0] == 404)
        try:
            host = socket.gethostbyname(socket.gethostname())
            s = socket.create_connection((host, ip), timeout=2)
            s.close()
            ext = True
        except Exception:
            ext = False
        check("管理口只绑回环地址（非回环地址连不上）", not ext, "" if not ext else "%s:%d 竟然连上了" % (host, ip))
        check("别的实例目录的假 VM 自始至终没被碰", alive(ovm))
    finally:
        for d in (lab, other):
            pid = vm_pid(d)
            if pid and alive(pid):
                os.kill(pid, 9)
        p.kill()
        shutil.rmtree(base, ignore_errors=True)    # 临时目录跑完就清，不留在 /tmp
    print("── 自测结果: %s ──" % ("✅ 通过" if not FAIL else "❌ 失败"))
    return FAIL


if __name__ == "__main__":
    sys.exit(main())
