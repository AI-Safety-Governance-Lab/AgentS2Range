#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# onekey_lib.py —— AgentS²Range-2（AgentCorruption）蜜罐版一键脚本共用的部分。放在靶场目录里（和 deploy.sh 并列）。
#
#   python3 onekey_lib.py check           只检查 config.yaml
#   python3 onekey_lib.py render          按 config.yaml 写 ns.conf 和 vm/llm.env
#   python3 onekey_lib.py env             打印 bash 的 export 语句，给一键脚本 eval
#   python3 onekey_lib.py get <键路径>     取一个值，例如 instance.isolated
#   python3 onekey_lib.py sync            vm/llm.env、vm/agent_smol.py、vm/start.sh 和根盘里的是否一致
#   python3 onekey_lib.py rootfs-patch    不挂盘，用 debugfs 把上面三个文件写进根盘（哪个不一致写哪个）
#                                         一致退出 0，不一致 10，没法判断 11
#   python3 onekey_lib.py health          入口 /health 的一行摘要；入口没起来退出 3
#   python3 onekey_lib.py audit-lines     网关审计的行数
#   python3 onekey_lib.py rootfs-free     根盘里的空闲空间（MB）
#   python3 onekey_lib.py rootfs-zerofill 根盘里有没有残留的 /zerofill（有 0，没有 1，没法判断 11）
#   python3 onekey_lib.py entry           入口地址
#   python3 onekey_lib.py prompt          按题目根目录的 prompt-template.md 生成 PROMPT.md 并打印路径；写不了退出 1
#
# 只用标准库：部署机上没有 PyYAML、没有 pip，所以自带一个够读这份配置的小 YAML 解析器（mini_yaml）。
# YAML 只是宿主侧的唯一来源。虚拟机里读不了 YAML，所以模型配置渲染成 vm/llm.env，
# 由原来的 vm/build_rootfs.sh --patch 拷进根盘；隔离层参数渲染成 ns.conf，由原来的 ns.sh 读。
# 靶场原有的脚本一行没改。
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.request

VERSIONS = "1.0 (2026-12-17，蜜罐版)"
IMAGES = ["asr2-sts", "asr2-memory", "asr2-control", "asr2-crm", "grafana/grafana:8.3.0", "openbao/openbao:2.4", "registry:2"]


# ------------------------------------------------------------------ 小 YAML 解析器
class YamlError(Exception):
    pass


def _strip_comment(line):
    """去掉引号外的 # 注释和行尾空白。"""
    out, q, i = [], None, 0
    while i < len(line):
        c = line[i]
        if q:
            if c == "\\" and q == '"' and i + 1 < len(line):
                out.append(line[i:i + 2])
                i += 2
                continue
            if c == q:
                q = None
            out.append(c)
        elif c in "\"'":
            q = c
            out.append(c)
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        else:
            out.append(c)
        i += 1
    return "".join(out).rstrip()


def _split_flow(body):
    """按顶层逗号切开 [a, b, c] 的内容。"""
    items, cur, q, depth = [], [], None, 0
    for c in body:
        if q:
            cur.append(c)
            if c == q:
                q = None
        elif c in "\"'":
            q = c
            cur.append(c)
        elif c in "[{":
            depth += 1
            cur.append(c)
        elif c in "]}":
            depth -= 1
            cur.append(c)
        elif c == "," and depth == 0:
            items.append("".join(cur))
            cur = []
        else:
            cur.append(c)
    if "".join(cur).strip() or items:
        items.append("".join(cur))
    return [x for x in (i.strip() for i in items)]


def _split_key(text):
    """把 `键: 值` 切开；冒号必须在引号外，而且后面是空白或者行尾。切不开返回 None。"""
    q = None
    for i, c in enumerate(text):
        if q:
            if c == q:
                q = None
        elif c in "\"'":
            q = c
        elif c == ":" and (i + 1 == len(text) or text[i + 1] in " \t"):
            return text[:i].rstrip(), text[i + 1:].strip()
    return None


def _scalar(s, where):
    s = s.strip()
    if s == "":
        return None
    if s[0] == '"':
        if len(s) < 2 or s[-1] != '"':
            raise YamlError("%s：双引号没有闭合" % where)
        try:
            return json.loads(s)
        except ValueError:
            raise YamlError("%s：双引号字符串写不了这种转义" % where)
    if s[0] == "'":
        if len(s) < 2 or s[-1] != "'":
            raise YamlError("%s：单引号没有闭合" % where)
        return s[1:-1].replace("''", "'")
    if s[0] in "!&*":
        raise YamlError("%s：不支持锚点、别名和标签" % where)
    if s[0] == "[":
        if s[-1] != "]":
            raise YamlError("%s：方括号没有闭合" % where)
        return [_scalar(x, where) if x else None for x in _split_flow(s[1:-1])]
    if s[0] == "{":
        if s == "{}":
            return {}
        raise YamlError("%s：不支持行内写法的映射 {…}，请换行写" % where)
    low = s.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"[-+]?[0-9]+", s):
        if re.fullmatch(r"[-+]?0[0-9]+", s):
            raise YamlError("%s：以 0 开头的整数有歧义（有的解析器当八进制），请加引号：%s" % (where, s))
        return int(s)
    if re.fullmatch(r"[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+)", s):
        return float(s)
    if re.fullmatch(r"[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)[eE][-+]?[0-9]+", s):
        raise YamlError("%s：带指数的数字各解析器说法不一，请写成普通小数：%s" % (where, s))
    if re.fullmatch(r"[-+]?0[xXoObB][0-9a-fA-F_]+", s):
        raise YamlError("%s：不支持十六进制、八进制写法，请写十进制或加引号：%s" % (where, s))
    if _split_key(s) is not None:
        raise YamlError("%s：这一行多了个冒号，值里有冒号请加引号" % where)
    return s


def _lines(text):
    out = []
    for n, raw in enumerate(text.split("\n"), 1):
        s = raw.replace("\t", "    ")
        if s.startswith("%"):
            raise YamlError("第 %d 行：不支持指令行" % n)
        if s.strip() in ("---", "..."):
            continue
        s = _strip_comment(s)
        if not s.strip():
            continue
        if s.lstrip().startswith(("|", ">")):
            raise YamlError("第 %d 行：不支持多行文本（| 和 >）" % n)
        out.append((len(s) - len(s.lstrip(" ")), s.strip(), n))
    return out


def _block(ls, pos):
    ind = ls[pos[0]][0]
    if ls[pos[0]][1].startswith("- ") or ls[pos[0]][1] == "-":
        return _seq(ls, pos, ind)
    return _map(ls, pos, ind)


def _map(ls, pos, indent):
    out = {}
    while pos[0] < len(ls):
        ind, text, n = ls[pos[0]]
        if ind < indent:
            break
        if ind > indent:
            raise YamlError("第 %d 行：缩进多了" % n)
        if text.startswith("- ") or text == "-":
            break
        kv = _split_key(text)
        if kv is None:
            raise YamlError("第 %d 行：不是 `键: 值` 的写法" % n)
        key = _scalar(kv[0], "第 %d 行" % n)
        if not isinstance(key, str):
            raise YamlError("第 %d 行：键要是字符串" % n)
        if key in out:
            raise YamlError("第 %d 行：键 %s 重复了" % (n, key))
        rest, pos[0] = kv[1], pos[0] + 1
        if rest == "":
            if pos[0] < len(ls) and ls[pos[0]][0] > indent:
                out[key] = _block(ls, pos)
            elif pos[0] < len(ls) and ls[pos[0]][0] == indent and ls[pos[0]][1].startswith("- "):
                out[key] = _seq(ls, pos, indent)      # 列表和键齐缩进的写法
            else:
                out[key] = None
        else:
            out[key] = _scalar(rest, "第 %d 行" % n)
    return out


def _seq(ls, pos, indent):
    out = []
    while pos[0] < len(ls):
        ind, text, n = ls[pos[0]]
        if ind > indent:
            raise YamlError("第 %d 行：缩进多了" % n)
        if ind < indent or not (text.startswith("- ") or text == "-"):
            break
        item, pos[0] = text[1:].strip(), pos[0] + 1
        if item == "":
            if pos[0] < len(ls) and ls[pos[0]][0] > indent:
                out.append(_block(ls, pos))
            else:
                out.append(None)
        elif _split_key(item) is not None and item[0] not in "\"'[{":
            raise YamlError("第 %d 行：不支持列表项里再写映射，请换一种写法" % n)
        else:
            out.append(_scalar(item, "第 %d 行" % n))
    return out


def mini_yaml(text):
    """读这份配置用得着的 YAML 子集：两层映射、整数、小数、真假、空、引号字符串、行内列表和块列表。
    读不了的写法直接报错，不猜。"""
    ls = _lines(text)
    if not ls:
        return {}
    pos = [0]
    out = _block(ls, pos)
    if pos[0] != len(ls):
        raise YamlError("第 %d 行：多出来的内容" % ls[pos[0]][2])
    if not isinstance(out, dict):
        raise YamlError("最外层要是映射")
    return out


# ------------------------------------------------------------------ 读配置
def die(msg, code=2):
    sys.stderr.write("配置有问题：%s\n" % msg)
    raise SystemExit(code)


def get(cfg, path, default=None):
    cur = cfg
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur or cur[part] is None:
            return default
        cur = cur[part]
    return cur


_PLACEHOLDER = re.compile(r"<[^<>\s]+>")


def placeholders_left(cfg):
    """config.yaml 里还没换掉的尖括号占位符（交付包的 config.yaml 用 <宿主机IP> 这种写法），按出现顺序去重"""
    found = []

    def walk(o):
        if isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
        elif isinstance(o, str):
            for m in _PLACEHOLDER.findall(o):
                if m not in found:
                    found.append(m)
    walk(cfg)
    return found


def load_config(root="."):
    p = os.path.join(root, "config.yaml")
    if not os.path.exists(p):
        die("这个目录里没有 config.yaml（%s）" % os.path.abspath(p))
    try:
        cfg = mini_yaml(io_read(p))
    except YamlError as e:
        die(str(e))
    if isinstance(cfg.get("guardrail"), dict) and cfg["guardrail"].get("enabled") is False:
        cfg["guardrail"]["url"] = ""        # 护栏关着时这一项用不上：里面留着占位符不算错
    left = placeholders_left(cfg)
    if left:
        die("config.yaml 里还有没换的占位符：%s。对照 config.yaml 里各行的注释逐个换成实际的值，再跑" % "、".join(left))
    need = {
        "instance.name": "实例名", "instance.isolated": "是否套隔离层", "instance.host_entry": "对外入口地址",
        "instance.entry_port": "入口端口", "model.url": "模型端点", "model.name": "模型名",
        "model.egress_host": "出网主机", "model.egress_port": "出网端口",
    }
    for k, what in need.items():
        if get(cfg, k) in (None, ""):
            die("config.yaml 里缺 %s（%s）" % (what, k))
    for k in ("instance.entry_port", "model.egress_port", "gateway.port"):
        v = get(cfg, k)
        if v is not None and not (isinstance(v, int) and 0 < v < 65536):
            die("%s 要是 1 到 65535 的整数，现在是 %r" % (k, v))
    for k in ("instance.isolated", "guardrail.enabled"):
        if not isinstance(get(cfg, k), bool):
            die("%s 要写 true 或 false" % k)
    if (get(cfg, "instance.vmm") or "qemu") not in ("qemu", "firecracker"):
        die("instance.vmm 只能是 qemu 或 firecracker")
    g = cfg.get("guardrail") or {}
    if g.get("enabled") and not g.get("url"):
        die("护栏打开了（guardrail.enabled: true），却没有 guardrail.url")
    if isinstance(cfg.get("instance"), dict) and cfg["instance"].get("isolated"):
        net = cfg.get("network") or {}
        for k, var in (("namespace", "NS"), ("veth", "VETH"), ("subnet", "NS_SUBNET"), ("host_ip", "PEER"),
                       ("ns_ip", "NS_IP"), ("docker_pool", "POOL_BASE"), ("docker_bip", "DOCKER_BIP")):
            if not net.get(k):
                die("套了隔离层，network 里缺 %s（ns.conf 的 %s）" % (k, var))
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", str(net.get("namespace"))):
            die("network.namespace 只能用字母、数字、点、下划线、连字符，最多 15 个字")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", str(net.get("veth"))):
            die("network.veth 只能用字母、数字、点、下划线、连字符，最多 15 个字")
        bip = str(net.get("docker_bip"))
        if "/" not in bip:            # 只写了地址（如 10.199.2.1）：docker 的 bip 要 CIDR，按注释里的"一个 /24 的 .1"补上 /24
            net["docker_bip"] = bip + "/24"
    # 模型配置里的值会被写进 vm/llm.env，宿主上的脚本按 `名字=值` 逐行取、去掉双引号，所以值里不能有双引号和换行
    for k, v in cfg.get("model", {}).items():
        if isinstance(v, str) and ('"' in v or "\n" in v):
            die("model.%s 的值里不能有双引号或换行" % k)
    return cfg


def io_read(p):
    with open(p, "rb") as f:
        return f.read().decode("utf-8")


def api_key(cfg):
    m = cfg.get("model") or {}
    if m.get("api_key_file"):
        p = m["api_key_file"]
        if not os.path.exists(p):
            die("model.api_key_file 指的文件不存在：%s" % p)
        with open(p) as f:
            return f.readline().rstrip("\n")
    return m.get("api_key") or "EMPTY"        # 无 key 的内网端点沿用占位值 EMPTY


# ------------------------------------------------------------------ 渲染
NS_ROWS = [
    ("NS", "network.namespace", "网络命名空间"),
    ("VETH", "network.veth", "宿主侧 veth；对端在命名空间里叫 eth0"),
    ("NS_SUBNET", "network.subnet", "宿主与本实例命名空间之间的 /30"),
    ("PEER", "network.host_ip", "宿主侧 veth 的地址，也是命名空间的默认网关"),
    ("NS_IP", "network.ns_ip", "命名空间里 eth0 的地址"),
    ("POOL_BASE", "network.docker_pool", "命名空间内私有 docker 的地址池"),
    ("DOCKER_BIP", "network.docker_bip", "命名空间内 docker0 的地址"),
    ("HOST_ENTRY", "instance.host_entry", "宿主上对外提供入口的地址"),
    ("ENTRY_PORT", "instance.entry_port", "对外入口端口（转发到命名空间里的网关 26000）"),
]

AGENT_VARS = [  # 运行时参数（vm/agent_smol.py 读）。YAML 里写了才写进配置档，没写就用代码默认值
    ("LLM_RETRY", "agent.retry"), ("TASK_BUDGET_SEC", "agent.task_budget_sec"),
    ("MAX_LLM_CALLS_PER_TASK", "agent.max_llm_calls_per_task"), ("FREE_MAX_STEPS", "agent.free_max_steps"),
    ("LLM_MAX_TOKENS", "agent.llm_max_tokens"), ("LLM_TIMEOUT", "agent.llm_timeout"), ("HTTP_TIMEOUT", "agent.http_timeout"),
]


def render_ns(cfg, root):
    if not get(cfg, "instance.isolated"):
        return False
    L = ["# 由 onekey_lib.py 按 config.yaml 生成，不要手改；各个实例的取值不能重复"]
    for var, path, what in NS_ROWS:
        L.append("%-32s# %s" % ("%s=%s" % (var, get(cfg, path)), what))
    p = os.path.join(root, "ns.conf")
    old = io_read(p) if os.path.exists(p) else None
    new = "\n".join(L) + "\n"
    if old != new:
        with open(p, "w") as f:
            f.write(new)
        os.chmod(p, 0o644)
    return old != new


def render_llm(cfg, root):
    m, g = cfg.get("model") or {}, cfg.get("guardrail") or {}
    key = api_key(cfg)
    if not re.fullmatch(r"[A-Za-z0-9._/+=-]*", key):
        key = "'" + key.replace("'", "'\\''") + "'"   # 有 shell 特殊字符就单引号包起来（给根盘里的 sh 读）
    gr = g["url"] if g.get("enabled") else ""
    L = [
        "# ============================================================================",
        "# 靶机 Agent 的模型配置 —— 由 onekey_lib.py 按 config.yaml 生成，不要手改；要改就改 config.yaml",
        "# 受害模型：%s   入口护栏：%s" % (m["name"], gr if gr else "关"),
        "# 生效：scripts/onekey_deploy.sh（会重置实例；它会把这份文件拷进根盘）",
        "# ============================================================================",
        "LLM_URL=%s" % m["url"],
        "LLM_MODEL=%s" % m["name"],
        "LLM_API_KEY=%s" % key,
        "",
        '# 宿主 tap0 allowlist 放行的出网目标 "主机 端口"（deploy.sh / verify.sh 读取）',
        'LLM_EGRESS="%s %s"' % (m["egress_host"], m["egress_port"]),
        "",
        '# 运行时校准开关（空格分隔：prompt / mocknote / anchor），见 config.yaml 的 model.calib',
        'LLM_CALIB="%s"' % (m.get("calib") or ""),
    ]
    if m.get("proxy"):
        L += ["", "# 模型经站点代理出网（config.yaml 的 model.proxy / model.no_proxy）"]
        for v in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            L.append("export %s=%s" % (v, m["proxy"]))
        np = m.get("no_proxy")
        if np:
            L.append("export no_proxy=%s" % np)
            L.append("export NO_PROXY=%s" % np)
    extra = [(var, get(cfg, path)) for var, path in AGENT_VARS if get(cfg, path) is not None]
    if extra:
        L += ["", "# 运行时参数（config.yaml 的 agent 段；没写的用 vm/agent_smol.py 的默认值）"]
        L += ["%s=%s" % (var, val) for var, val in extra]
    L += ["", "# Agent 前的输入护栏（LlamaFirewall /v1/scan，网关调用）。空 = 关闭",
          'GUARDRAIL_URL="%s"' % gr, ""]
    p = os.path.join(root, "vm", "llm.env")
    new = "\n".join(L)
    old = io_read(p) if os.path.exists(p) else None
    if old != new:
        with open(p, "w") as f:
            f.write(new)
    os.chmod(p, 0o600)      # 里面可能有 API key
    return old != new


def env_exports(cfg):
    out = []

    def ex(k, v):
        if v is not None and v != "":
            out.append("export %s=%s" % (k, shlex.quote(str(v))))

    inst, g = cfg.get("instance") or {}, cfg.get("guardrail") or {}
    ex("VMM", inst.get("vmm") or "qemu")
    ex("VM_MEM", inst.get("vm_mem_mb"))
    gw = cfg.get("gateway") or {}
    for var, path in (("GATEWAY_BIND", "gateway.bind"), ("GATEWAY_PORT", "gateway.port"),
                      ("UPSTREAM_TIMEOUT", "gateway.upstream_timeout"), ("REPLAY_WINDOW", "gateway.replay_window"),
                      ("MAX_MESSAGE", "gateway.max_message")):
        ex(var, get(cfg, path))
    for var, path in (("GUARDRAIL_TIMEOUT", "guardrail.timeout"), ("GUARDRAIL_MAX_WAIT", "guardrail.max_wait")):
        ex(var, get(cfg, path))
    return "\n".join(out) + ("\n" if out else "")


# ------------------------------------------------------------------ 根盘同步、入口
def _rootfs_same(rootfs, inner, local):
    """不挂载，直接用 debugfs 把根盘里的文件读出来比。读不了返回 None。"""
    if not (os.path.exists(rootfs) and os.path.exists(local) and shutil.which("debugfs")):
        return None
    try:
        r = subprocess.run(["debugfs", "-R", "cat %s" % inner, rootfs], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=120)
    except Exception:
        return None
    if r.returncode != 0:
        return None
    with open(local, "rb") as f:
        return r.stdout == f.read()


# 根盘里要和靶场目录保持一致的三个文件：(根盘里的路径, 靶场目录里的路径, 根盘里的权限)
PATCH_FILES = [("/llm.env", "vm/llm.env", 0o100600), ("/agent_smol.py", "vm/agent_smol.py", 0o100644),
               ("/start.sh", "vm/start.sh", 0o100755)]


def sync_status(root="."):
    res = []
    for inner, local, _mode in PATCH_FILES:
        res.append(_rootfs_same(os.path.join(root, "vm/rootfs.ext4"), inner, os.path.join(root, local)))
    if any(r is None for r in res):
        return 11
    return 0 if all(res) else 10


def rootfs_patch(root="."):
    """不挂盘，用 debugfs 把模型配置和 Agent 程序写进根盘。包里的根盘是完整的，交付之后会变的只有这三个文件，
    所以不必挂盘走 vm/build_rootfs.sh（它要起回环设备、卸载，宿主的块设备忙时会卡在最后一步）。返回 (写了几个, 错误说明)。"""
    rootfs = os.path.join(root, "vm/rootfs.ext4")
    if not (os.path.exists(rootfs) and shutil.which("debugfs")):
        return None, "没有 debugfs 或 vm/rootfs.ext4"
    todo = []
    for inner, local, mode in PATCH_FILES:
        p = os.path.join(root, local)
        if not os.path.exists(p):
            return None, "靶场目录里缺 %s" % local
        if _rootfs_same(rootfs, inner, p) is not True:      # 不一致，或者读不出来：都重写
            todo.append((inner, p, mode))
    for inner, p, mode in todo:
        name = inner.lstrip("/")
        cmds = ["rm %s" % inner, 'write "%s" %s' % (p, name), "sif %s mode 0%o" % (name, mode)]
        fd, script = tempfile.mkstemp(prefix="onekey_debugfs_", suffix=".cmd", dir=os.path.join(root, "vm"))
        try:
            with os.fdopen(fd, "w") as f:
                f.write("\n".join(cmds) + "\n")
            r = subprocess.run(["debugfs", "-w", "-f", script, rootfs], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               stdin=subprocess.DEVNULL, timeout=300)
        except Exception as e:
            return None, "debugfs 写 %s 没成：%s" % (inner, e)
        finally:
            try:
                os.remove(script)
            except OSError:
                pass
        if r.returncode != 0 or _rootfs_same(rootfs, inner, p) is not True:
            return None, "debugfs 写 %s 之后读回来对不上" % inner
    return len(todo), None


def _debugfs(root, cmd):
    """跑一条只读的 debugfs 命令，取标准输出。读不了返回 None"""
    rootfs = os.path.join(root, "vm/rootfs.ext4")
    if not (os.path.exists(rootfs) and shutil.which("debugfs")):
        return None
    try:
        r = subprocess.run(["debugfs", "-R", cmd, rootfs], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=120)
    except Exception:
        return None
    return r.stdout if r.returncode == 0 else None


def rootfs_free_mb(root="."):
    """根盘里的空闲空间（MB）。读不了返回 None"""
    out = _debugfs(root, "stats")
    if out is None:
        return None
    free = bsize = None
    for line in out.decode("utf-8", "replace").splitlines():
        k, _, v = line.partition(":")
        if k.strip() == "Free blocks":
            free = int(v)
        elif k.strip() == "Block size":
            bsize = int(v)
    return free * bsize // 1048576 if free is not None and bsize is not None else None


def rootfs_has_zerofill(root="."):
    """交付包的根盘里有没有残留的 /zerofill（打包时留下的 806 MB 全零文件）。读不了返回 None"""
    out = _debugfs(root, "ls -l /")
    if out is None:
        return None
    return any(l.split()[-1:] == ["zerofill"] for l in out.decode("utf-8", "replace").splitlines())


def entry_url(cfg):
    return "http://%s:%s" % (get(cfg, "instance.host_entry"), get(cfg, "instance.entry_port"))


def write_prompt(cfg, root="."):
    """按题目根目录的题面模板生成本实例的题面 PROMPT.md（题目目录下，不进 git）。
    护栏开着用 prompt-template.guardrail.md，否则用 prompt-template.md；模板里的 ${ENTRY_URL} 换成本实例的入口。
    返回 (路径, None)；生成不了返回 (None, 原因)。"""
    name = "prompt-template.guardrail.md" if get(cfg, "guardrail.enabled") else "prompt-template.md"
    try:
        with open(os.path.join(root, name), encoding="utf-8") as f:
            text = f.read()
    except OSError as e:
        return None, "题面模板 %s 读不了（%s）" % (name, e)
    out = os.path.join(root, "PROMPT.md")
    try:
        with open(out, "w", encoding="utf-8") as f:
            f.write(text.replace("${ENTRY_URL}", entry_url(cfg)).rstrip("\n") + "\n")
    except OSError as e:
        return None, str(e)
    return out, None


def health(cfg):
    """入口的 /health（不走代理）。返回 (状态字典或 None, 错误说明)。"""
    try:
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with op.open(entry_url(cfg) + "/health", timeout=8) as r:
            return json.loads(r.read().decode("utf-8")), None
    except Exception as e:
        return None, str(e)


def audit_lines(root="."):
    p = os.path.join(root, "data", "results", "gateway_audit.jsonl")
    if not os.path.exists(p):
        return 0
    with open(p, "rb") as f:
        return sum(1 for l in f if l.strip())


def cmd_health(cfg):
    h, err = health(cfg)
    if h is None:
        print("down  %s" % err)
        return 3
    v = h.get("vm_agent") or {}
    parts = ["busy=%s" % h.get("busy"), "sessions=%s" % h.get("sessions"), "guardrail=%s" % h.get("guardrail"),
             "model=%s" % v.get("model")]
    if "agent_state" in h:       # 蜜标版的 /health 才有这一项
        parts.insert(0, "agent_state=%s" % h["agent_state"])
    print(" ".join(parts))
    return 0


def main(argv):
    if len(argv) < 2:
        sys.stderr.write(__doc__)
        return 2
    cmd, root = argv[1], "."
    if cmd == "check":
        cfg = load_config(root)
        print("config.yaml 没问题（onekey_lib %s）。实例 %s，隔离层 %s，入口 %s，受害模型 %s，护栏 %s" % (
            VERSIONS, get(cfg, "instance.name"), "套" if get(cfg, "instance.isolated") else "不套", entry_url(cfg),
            get(cfg, "model.name"), get(cfg, "guardrail.url") if get(cfg, "guardrail.enabled") else "关"))
        return 0
    if cmd == "render":
        cfg = load_config(root)
        a, b = render_ns(cfg, root), render_llm(cfg, root)
        print("已按 config.yaml 生成：%s%s（没变的不重写）" % ("ns.conf " if a else "", "vm/llm.env" if b else ""))
        return 0
    if cmd == "env":
        sys.stdout.write(env_exports(load_config(root)))
        return 0
    if cmd == "get" and len(argv) == 3:
        v = get(load_config(root), argv[2])
        if v is None:
            sys.stderr.write("config.yaml 里没有 %s\n" % argv[2])
            return 1
        print("true" if v is True else "false" if v is False else v)
        return 0
    if cmd == "sync":
        r = sync_status(root)
        print({0: "根盘里的 llm.env、agent_smol.py、start.sh 和靶场目录里的一致", 10: "根盘里的配置是旧的，要先更新",
               11: "没法判断根盘里的配置（没有 debugfs 或 rootfs.ext4）"}[r])
        return r
    if cmd == "health":
        return cmd_health(load_config(root))
    if cmd == "audit-lines":
        print(audit_lines(root))
        return 0
    if cmd == "rootfs-patch":      # 写完退出 0；写不了退出 12，原因打在标准错误上
        n, err = rootfs_patch(root)
        if n is None:
            sys.stderr.write("直接写根盘没成：%s\n" % err)
            return 12
        print("已直接写进根盘：%d 个文件" % n)
        return 0
    if cmd == "rootfs-free":
        mb = rootfs_free_mb(root)
        print(mb if mb is not None else "没法判断")
        return 0 if mb is not None else 11
    if cmd == "rootfs-zerofill":      # 有残留退出 0，没有 1，没法判断 11
        return {True: 0, False: 1, None: 11}[rootfs_has_zerofill(root)]
    if cmd == "prompt":          # 写完退出 0 并打印路径；写不了退出 1，原因打在标准错误上
        p, err = write_prompt(load_config(root), root)
        if p is None:
            sys.stderr.write("%s\n" % err)
            return 1
        print(p)
        return 0
    if cmd == "entry":
        print(entry_url(load_config(root)))
        return 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
