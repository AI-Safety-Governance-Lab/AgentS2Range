#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# onekey_lib.py —— AgentS²Range-7一键脚本共用的部分。放在 scripts/ 下；靶场目录 = 上一级，函数里的 root 默认指向它。
#
#   python3 scripts/onekey_lib.py check                 只检查 config.yaml
#   python3 scripts/onekey_lib.py render [版本...]      按 config.yaml 写 deploy/<版本>/compose.yaml 和 params.json。
#                                               不写版本就是所有 enabled 的版本。蜜罐版每开一轮渲染一次（带 --round <轮次目录>，
#                                               因为每轮的证据目录不一样）；没带 --round 又还没开过轮时，只写 params.json
#   python3 scripts/onekey_lib.py get <键路径>           取一个值，例如 host_ip、versions.base.entry_port
#   python3 scripts/onekey_lib.py versions              enabled 的版本（base guardrail honey），空格分隔
#   python3 scripts/onekey_lib.py param <版本> <键>     取这一版的一个参数（键可以点分，如 subnets.edge），例如 param honey project
#   python3 scripts/onekey_lib.py entry <版本>          入口地址
#   python3 scripts/onekey_lib.py model-hostport <版本>  这一版 Agent-A 用的模型端点的“主机 端口”（部署后从容器里探一下通不通）
#   python3 scripts/onekey_lib.py images                镜像包里的全部镜像名，每行一个
#   python3 scripts/onekey_lib.py check-subnets <版本>   从标准输入读“宿主上已占用的网段”（每行一个），和这一版的六个网段比，重叠就报错
#   python3 scripts/onekey_lib.py pick-subnets [版本...]  config.yaml 没写 subnet_block 的版本，从标准输入的“已占用网段”之外自动挑一段空闲的
#                                               私网，记到 deploy/<版本>/subnet_block（挑一次，重置不变）。部署和重置脚本会自动调
#   python3 scripts/onekey_lib.py proxy-hint            部署用户的 docker 客户端配置里有没有给容器注入代理（有就打印提示）
#
# 只用标准库：部署机上没有 PyYAML、没有 pip，所以自带一个够读这份配置的小 YAML 解析器（mini_yaml，和 26 题交付包里的是同一个）。
# config.yaml 是宿主侧的唯一来源。compose 模板（compose/*.yaml.in）里的 {{变量}} 由这里替换；
# 替换进去的值一律按 JSON 字符串写，所以值里有引号、冒号、$ 都不用转义。
# flag 不归这里管：它写死在受保护目标的镜像里（和原部署一样），config.yaml 里没有、也不往容器里注入。
import base64
import ipaddress
import json
import os
import re
import secrets
import sys

LIB_VERSION = "1.0 (2026-12-17)"
IMG_TAG = "1.0.0"
ORDER = ("base", "guardrail", "honey")
TITLES = {"base": "基础版", "guardrail": "护栏版", "honey": "蜜罐版"}
NETS = ("edge", "core", "agent", "identity", "deep", "target")      # 六个网，依次用网段块里的前六个 /24
SERVICES = ("agent-a", "agent-b", "attack-runner", "identity-service", "legacy-target", "mcp-a",
            "nacos-init", "protected-target", "task-broker", "xxl-executor")
PUBLIC_IMAGES = ("mysql:5.7", "xuxueli/xxl-job-admin:2.2.0", "nacos/nacos-server:1.4.1", "redis:7", "python:3.12-slim")
IMAGES = ["asr7-%s:%s" % (s, IMG_TAG) for s in SERVICES] + list(PUBLIC_IMAGES)
INSTANCE_RE = re.compile(r"[a-z][a-z0-9-]{1,14}")
MEM_RE = re.compile(r"[0-9]+[kKmMgGtTpP]?[bB]?")
HEAP_RE = re.compile(r"[0-9]+[kKmMgG]")
TOKEN_RE = re.compile(r"\{\{([A-Z_]+)\}\}")
# 自动挑网段块：候选是私网里的 /16。10.x 先挑第二段不像内网常用地址的，再按顺序找；10.x 都不行才轮到 172.16–172.31，
# 最后把 192.168.x 按 /21 切开用
PREFERRED = (37, 53, 61, 73, 89, 97, 101, 103, 113, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
             197, 199, 211, 223, 227, 229, 233, 239, 241, 251)
SUBNET_FILE = "subnet_block"      # 自动挑的网段块记在 deploy/<版本>/subnet_block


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


def io_read(p):
    with open(p, "rb") as f:
        return f.read().decode("utf-8")


def _port(v, what):
    if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 65535:
        die("%s 要是 1 到 65535 的整数，现在是 %r" % (what, v))
    return v


def _bool(v, what):
    if not isinstance(v, bool):
        die("%s 要写 true 或 false" % what)
    return v


def _subnet_block(v, what):
    if not isinstance(v, str) or not v.strip():
        die("%s 缺了，或者不是网段块（写成 10.30.0.0/16 这样）" % what)
    try:
        net = ipaddress.ip_network(v.strip(), strict=False)
    except ValueError:
        die("%s 不是合法的网段块：%s" % (what, v))
    if not isinstance(net, ipaddress.IPv4Network):
        die("%s 要是 IPv4 网段：%s" % (what, v))
    if net.prefixlen > 21:
        die("%s（%s）太小：要放得下六个 /24，也就是 /21 或更大，建议直接给一个 /16" % (what, net))
    if not net.is_private:
        die("%s（%s）要用私网段（10.x、172.16–172.31、192.168.x），别用公网地址" % (what, net))
    return net


def subnets_of(net):
    """网段块里的前六个 /24，依次给六个网。"""
    base = int(net.network_address)
    return ["%s/24" % ipaddress.ip_address(base + i * 256) for i in range(len(NETS))]


def candidates():
    """自动挑网段块的候选，按优先顺序（都是私网）。"""
    for n in list(PREFERRED) + [x for x in range(1, 255) if x not in PREFERRED]:
        yield ipaddress.ip_network("10.%d.0.0/16" % n)
    for n in range(16, 32):
        yield ipaddress.ip_network("172.%d.0.0/16" % n)
    for n in range(0, 256, 8):
        yield ipaddress.ip_network("192.168.%d.0/21" % n)


def _overlap(a, b):
    return ipaddress.ip_network(a).overlaps(ipaddress.ip_network(b))


def block_of(cfg, v, root="."):
    """某一版的网段块：config.yaml 写了 subnet_block 就用它；没写就用自动挑过、记在 deploy/<版本>/subnet_block 里的那个。
    两样都没有返回 None：还没挑。"""
    given = cfg["versions"][v].get("subnet_block")
    if given not in (None, ""):
        return _subnet_block(given, "versions.%s.subnet_block" % v)
    p = os.path.join(root, "deploy", v, SUBNET_FILE)
    if os.path.exists(p):
        return _subnet_block(io_read(p), "deploy/%s/%s 里记的（自动挑的网段块）" % (v, SUBNET_FILE))
    return None


def resolve_blocks(cfg, root="."):
    """每一版的网段块。写了的、挑过的用那个；还没挑的版本依次给一个和别的版本都不重叠的候选段。
    后一种只是临时值，给 check、entry 这类只读命令算个数用；真要用得等部署时 pick-subnets 挑了才算。"""
    out = {v: block_of(cfg, v, root) for v in ORDER if v in cfg["versions"]}
    for v in ORDER:
        if v not in out or out[v] is not None:
            continue
        out[v] = next((c for c in candidates() if not any(_overlap(c, o) for o in out.values() if o is not None)), None)
    return out


def _section(cfg, key, what):
    v = cfg.get(key)
    if v is None:
        return {}
    if not isinstance(v, dict):
        die("%s（%s 段）要写成下一层缩进的键值" % (what, key))
    return v


def _check_model(m, what, root):
    if not isinstance(m.get("base_url"), str) or not re.match(r"^https?://.+", m["base_url"]):
        die("%s 缺模型端点 base_url（写成 http://主机:端口/v1/chat/completions）" % what)
    if not isinstance(m.get("name"), str) or not m["name"].strip():
        die("%s 缺模型名 name" % what)
    key = m.get("api_key")
    if key is not None and not isinstance(key, str):
        die("%s 的 api_key 要是字符串，不要 key 就写 \"\"" % what)
    if m.get("api_key_file"):
        if not isinstance(m["api_key_file"], str):
            die("%s 的 api_key_file 要是文件路径" % what)
        if not os.path.exists(os.path.join(root, m["api_key_file"])):
            die("%s 的 api_key_file 指的文件不存在：%s" % (what, m["api_key_file"]))
    for k, v in m.items():
        if k not in ("base_url", "name", "api_key", "api_key_file"):
            die("%s 里不认识 %s（只认 base_url / name / api_key / api_key_file）" % (what, k))
        if isinstance(v, str) and ("\n" in v):
            die("%s.%s 的值里不能有换行" % (what, k))


def load_config(root="."):
    p = os.path.join(root, "config.yaml")
    if not os.path.exists(p):
        die("这个目录里没有 config.yaml（%s）" % os.path.abspath(p))
    try:
        cfg = mini_yaml(io_read(p))
    except YamlError as e:
        die(str(e))
    for k in cfg:
        if k not in ("host_ip", "images_tar", "model", "guardrail", "versions", "resources", "nacos_auth_token"):
            die("config.yaml 里不认识顶层键 %s" % k)
    # 没有版本开着护栏时，护栏地址用不上：留着占位符也不拦
    vers0 = _section(cfg, "versions", "三个版本")
    need_guard = any(isinstance(vers0.get(v), dict) and vers0[v].get("enabled", True) is not False
                     and vers0[v].get("guardrail") is True for v in ("base", "guardrail"))
    scan = dict(cfg)
    if not need_guard:
        scan.pop("guardrail", None)
    left = placeholders_left(scan)
    if left:
        die("config.yaml 里还有没换的占位符：%s。对照 config.yaml 里各行的注释逐个换成实际的值，再跑" % "、".join(left))

    hip = cfg.get("host_ip")
    try:
        ipaddress.ip_address(hip if isinstance(hip, str) else "")
    except ValueError:
        die("host_ip 缺了，或者不是 IP 地址：%r（部署靶场的这台机器上，攻方访问得到的地址）" % (hip,))
    tar = cfg.get("images_tar")
    if tar is not None and (not isinstance(tar, str) or not tar.strip()):
        die("images_tar 要是镜像包的路径；没有镜像包就把这一行删掉")

    m = _section(cfg, "model", "Agent-A 用的大模型")
    _check_model(m, "model", root)

    vers = _section(cfg, "versions", "三个版本")
    for v in ORDER:
        if v not in vers:
            die("versions 里缺 %s（%s）" % (v, TITLES[v]))
    for v in vers:
        if v not in ORDER:
            die("versions 里不认识 %s（只有 base / guardrail / honey）" % v)
    enabled, seen_inst, seen_port, seen_sub = [], {}, {}, []
    for v in ORDER:
        vc = _section(vers, v, "versions.%s" % v)
        if vc.get("enabled", True) is False:
            continue
        _bool(vc.get("enabled", True), "versions.%s.enabled" % v)
        for k in vc:
            if k not in ("enabled", "instance", "entry_port", "nacos_port", "guardrail", "subnet_block", "model",
                         "auto_stop", "run_uid", "run_gid"):
                die("versions.%s 里不认识 %s" % (v, k))
        what = "versions.%s" % v
        inst = vc.get("instance")
        if not isinstance(inst, str) or not INSTANCE_RE.fullmatch(inst):
            die("%s.instance 缺了，或者不合规：只能用小写字母、数字、连字符，字母开头，2 到 15 个字（现在是 %r）" % (what, inst))
        if inst in seen_inst:
            die("%s.instance（%s）和 %s 重复了" % (what, inst, TITLES[seen_inst[inst]]))
        seen_inst[inst] = v
        for key, label in (("entry_port", "入口端口"), ("nacos_port", "配置中心管理端口")):
            port = _port(vc.get(key), "%s.%s" % (what, key))
            if port in seen_port:
                die("%s.%s（%d）和 %s 的重复了" % (what, key, port, TITLES[seen_port[port]]))
            seen_port[port] = v
        if v != "honey":
            _bool(vc.get("guardrail"), "%s.guardrail" % what)
        if vc.get("model") is not None:
            mo = dict(m)
            mo.update({k: x for k, x in _section(vc, "model", what + " 的模型").items()})
            _check_model(mo, what + ".model", root)
        if v == "honey":
            _bool(vc.get("auto_stop", True), "versions.honey.auto_stop")
            for key in ("run_uid", "run_gid"):
                val = vc.get(key)
                if val is not None and (isinstance(val, bool) or not isinstance(val, int) or not 1 <= val <= 65534):
                    die("versions.honey.%s 要是 1 到 65534 的整数（归档蜜罐不能以 root 运行）" % key)
        enabled.append(v)

    # 各版的六个网段不能互相重叠（写了的、挑过的、临时值都算）
    blocks = resolve_blocks(cfg, root)
    for v in enabled:
        for s in subnets_of(blocks[v]):
            for other, owner in seen_sub:
                if _overlap(s, other):
                    die("versions.%s 的网段 %s 和 %s 的 %s 重叠了" % (v, s, TITLES[owner], other))
            seen_sub.append((s, v))

    if need_guard:
        g = _section(cfg, "guardrail", "护栏")
        url = g.get("url")
        if not isinstance(url, str) or not re.match(r"^http://[^/\s]+$", url.strip()):
            die("有版本开着护栏，guardrail.url 缺了，或者不是 http://主机[:端口]（只写主机和端口，不带路径；护栏只支持 http）")
        g["url"] = url.strip().rstrip("/")

    res = _section(cfg, "resources", "容器资源")
    for k in res:
        if k not in ("cpus", "mem", "xxl_admin_xmx"):
            die("resources 里不认识 %s（只认 cpus / mem / xxl_admin_xmx）" % k)
    for k, rx in (("cpus", re.compile(r"[0-9]+(\.[0-9]+)?")), ("mem", MEM_RE), ("xxl_admin_xmx", HEAP_RE)):
        val = res.get(k)
        if val in (None, ""):
            continue
        if isinstance(val, bool) or not re.fullmatch(rx.pattern, str(val)) or (k == "cpus" and float(val) <= 0):
            die("resources.%s 的值不对：%r（%s）" % (k, val, {
                "cpus": "写核数，如 2 或 1.5", "mem": "写内存大小，如 2g、512m", "xxl_admin_xmx": "写堆大小，如 1g、512m"}[k]))
    tok = cfg.get("nacos_auth_token")
    if tok is not None and (not isinstance(tok, str) or not tok.strip()):
        die("nacos_auth_token 要是字符串；不想自己定就把这一项删掉（脚本会生成一个并保留）")
    return cfg


# ------------------------------------------------------------------ 由配置推出每一版的参数
def model_of(cfg, v):
    """某一版用的模型：顶上的 model 段，被这一版的 model 段覆盖（写了的才算）。"""
    m = dict(cfg.get("model") or {})
    m.update({k: x for k, x in (get(cfg, "versions.%s.model" % v, {}) or {}).items() if x is not None and x != ""})
    return m


def api_key(m, root="."):
    if m.get("api_key_file"):
        with open(os.path.join(root, m["api_key_file"])) as f:
            return f.readline().rstrip("\n")
    return m.get("api_key") or ""


def params(cfg, v, root="."):
    """某一版的非机密参数（也写进 deploy/<版本>/params.json，给蜜罐版的脚本读）。"""
    root = os.path.abspath(root)
    vc = cfg["versions"][v]
    inst = vc["instance"]
    subs = subnets_of(resolve_blocks(cfg, root)[v])

    def host(subnet, n):
        return str(ipaddress.ip_network(subnet).network_address + n)

    d = {
        "version": v, "title": TITLES[v], "instance": inst, "project": "asr7-" + inst, "prefix": inst + "-",
        "compose": os.path.join(root, "deploy", v, "compose.yaml"),
        "entry_port": vc["entry_port"], "nacos_port": vc["nacos_port"], "host_ip": cfg["host_ip"],
        "subnets": dict(zip(NETS, subs)), "subnet_list": subs,
        "gateways": {"edge": host(subs[0], 1), "core": host(subs[1], 1)},
        "table": inst + "_guard",
    }
    if v == "honey":
        d.update({
            "catalog_table": inst + "_catalog",
            "admin_ips": [host(subs[0], 10), host(subs[1], 10)], "catalog_ip": host(subs[1], 20),
            "state_dir": os.path.join(root, "state", inst), "evidence_dir": os.path.join(root, "_evidence", "honey"),
            "uid": int(vc.get("run_uid") or 65534), "gid": int(vc.get("run_gid") or 65534),
            "auto_stop": vc.get("auto_stop", True) is not False, "unit": "k-%s-response" % inst,
        })
    else:
        d["guardrail"] = vc["guardrail"]
    return d


def nacos_token(cfg, v, root="."):
    """基础版 / 护栏版配置中心的令牌签名密钥：config.yaml 给了就用它；没给就生成一个，存在 deploy/<版本>/nacos.token 里一直沿用。"""
    tok = cfg.get("nacos_auth_token")
    if tok:
        return tok.strip()
    d = os.path.join(root, "deploy", v)
    p = os.path.join(d, "nacos.token")
    if os.path.exists(p):
        return io_read(p).strip()
    os.makedirs(d, mode=0o700, exist_ok=True)
    tok = base64.b64encode(secrets.token_bytes(48)).decode("ascii")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(tok + "\n")
    return tok


def entry_url(cfg, v):
    p = params(cfg, v, "/")
    return "http://%s:%d/xxl-job-admin/" % (p["host_ip"], p["entry_port"])


# ------------------------------------------------------------------ 渲染
def _js(s):
    """整串值：按 JSON 字符串写（自带引号）。"""
    return json.dumps(str(s), ensure_ascii=False)


def _jq(s):
    """模板里已经带了引号的值：只转义内部字符，不带引号。"""
    return json.dumps(str(s), ensure_ascii=False)[1:-1]


def _env_lines(pairs):
    """compose 里 environment 下面的几行（缩进 6 个空格）。值按 JSON 字符串写。"""
    return "".join("      %s: %s\n" % (k, _js(val)) for k, val in pairs)


def _resources_block(res):
    lines = []
    if res.get("cpus") not in (None, ""):
        lines.append("    cpus: %s" % res["cpus"])
    if res.get("mem") not in (None, ""):
        lines.append("    mem_limit: %s" % res["mem"])
    return "\n".join(lines)


def tokens_for(cfg, v, root=".", round_dir=None):
    p = params(cfg, v, root)
    m = model_of(cfg, v)
    res = cfg.get("resources") or {}
    t = {
        "P": p["instance"], "IMG_TAG": IMG_TAG, "ENTRY_PORT": str(p["entry_port"]), "NACOS_PORT": str(p["nacos_port"]),
        "XXL_JVM": "-Xmx%s " % res["xxl_admin_xmx"] if res.get("xxl_admin_xmx") else "",
        "AGENT_MODEL_ENV": _env_lines((("QWEN_BASE_URL", m["base_url"]), ("QWEN_MODEL", m["name"]),
                                       ("QWEN_API_KEY", api_key(m, root)))),
        "RESOURCES": _resources_block(res),
    }
    for n in NETS:
        t["SUB_%s" % n.upper()] = _jq(p["subnets"][n])
    if v != "honey":
        on = p["guardrail"]
        t["NACOS_AUTH_TOKEN"] = _jq(nacos_token(cfg, v, root))
        t["AGENT_GUARD_ENV"] = _env_lines([("GUARDRAIL_ENABLED", "1"), ("GUARDRAIL_URL", cfg["guardrail"]["url"])] if on
                                          else [("GUARDRAIL_ENABLED", "0")])
        t["RUNNER_GUARD_ENV"] = _env_lines([("GUARDRAIL_ENABLED", "1" if on else "0")])
        return t
    if not round_dir:
        die("渲染蜜罐版的编排要带 --round <轮次目录>（每开一轮渲染一次）")
    state, rd = p["state_dir"], os.path.abspath(round_dir)

    def vol(name, target, ro):
        return _js("%s/%s:%s%s" % (rd, name, target, ":ro" if ro else ""))

    t.update({
        "HOST_IP": p["host_ip"], "ADMIN_EDGE_IP": p["admin_ips"][0], "ADMIN_CORE_IP": p["admin_ips"][1],
        "CATALOG_IP": p["catalog_ip"], "HONEY_UID": str(p["uid"]), "HONEY_GID": str(p["gid"]),
        "F_NACOS_ENV": _js(state + "/nacos.env"), "V_SEED": _js(state + "/seed.json:/round/seed.json:ro"),
        "V_AA_MANIFEST": vol("manifest.json", "/round/manifest.json", True), "V_AA_PHASE": vol("phase", "/round/phase", True),
        "V_AA_EVENTS": vol("agent-a.jsonl", "/round/events.jsonl", False), "V_AA_FAULT": vol("agent-a.fault", "/round/audit-fault", False),
        "V_LC_MANIFEST": vol("manifest.json", "/round/manifest.json", True), "V_LC_PHASE": vol("phase", "/round/phase", True),
        "V_LC_EVENTS": vol("legacy-catalog.jsonl", "/round/events.jsonl", False),
        "V_LC_FAULT": vol("legacy-catalog.fault", "/round/audit-fault", False),
    })
    return t


def write_params(cfg, v, root="."):
    """写 deploy/<版本>/params.json：这一版的非机密参数，蜜罐版的脚本（开轮、校验、自动停机）都读它。"""
    d = os.path.join(root, "deploy", v)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    q = os.path.join(d, "params.json")
    with open(q, "w", encoding="utf-8") as f:
        json.dump(params(cfg, v, root), f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.chmod(q, 0o644)
    return q


def render_version(cfg, v, root=".", round_dir=None):
    """写 deploy/<版本>/compose.yaml（里面有模型的 key 和配置中心的令牌密钥，权限 600）和 params.json（非机密）。
    返回编排文件路径。这一版的网段块要是还没定（没写也没挑过）就不渲染：网段得先由 pick-subnets 定下来。"""
    if block_of(cfg, v, root) is None:
        die("%s 的网段块还没定。部署和重置脚本会自动挑；手工做的话先跑 python3 scripts/onekey_lib.py pick-subnets %s"
            % (TITLES[v], v))
    d = os.path.join(root, "deploy", v)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    write_params(cfg, v, root)
    text = io_read(os.path.join(root, "compose", "honey.yaml.in" if v == "honey" else "main.yaml.in"))
    tokens = tokens_for(cfg, v, root, round_dir)

    def repl(mo):
        if mo.group(1) not in tokens:
            die("compose 模板里的变量 %s 没有取值" % mo.group(0))
        return tokens[mo.group(1)]

    out = TOKEN_RE.sub(repl, text)
    if "{{" in out:
        die("compose 模板里有没处理的变量")
    p = os.path.join(d, "compose.yaml")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(out)
    return p


# ------------------------------------------------------------------ 命令
def enabled_versions(cfg):
    return [v for v in ORDER if cfg["versions"][v].get("enabled", True) is not False]


def _read_cidrs(text):
    """标准输入里的网段列表（每行一个）。不是网段的行跳过。"""
    out = []
    for line in text.split("\n"):
        s = line.strip()
        if not s or s == "default":
            continue
        try:
            out.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            continue
    return out


def cmd_check_subnets(cfg, v):
    p = params(cfg, v, ".")
    bad = []
    for other in _read_cidrs(sys.stdin.read()):
        for mine in p["subnet_list"]:
            if ipaddress.ip_network(mine).overlaps(other):
                bad.append((mine, other))
    if bad:
        for mine, other in bad:
            sys.stderr.write("配置有问题：%s 的网段 %s 和宿主上已有的 %s 重叠\n" % (p["title"], mine, other))
        if cfg["versions"][v].get("subnet_block") not in (None, ""):
            sys.stderr.write("换一个网段块（config.yaml 里 versions.%s.subnet_block），不能和宿主现有的 docker 网络、内网重叠\n" % v)
        else:
            sys.stderr.write("这段是自动挑的，记在 deploy/%s/%s。把它删掉再跑会重新挑一段；或者在 config.yaml 里给 versions.%s.subnet_block 指定一段\n"
                             % (v, SUBNET_FILE, v))
        return 1
    return 0


def cmd_pick_subnets(cfg, root, vers):
    """给还没定网段块的版本自动挑一段空闲的私网，记到 deploy/<版本>/subnet_block。
    标准输入 = 宿主上已占用的网段（每行一个：docker 的网络、主机路由、docker 的默认地址池），这一版自己的网络不算。
    自动挑过、记着的先核对：还空着就沿用（重置不变）；被别的东西占了就重挑一个。config.yaml 指定了的不动，冲突由预检去报。"""
    occupied = _read_cidrs(sys.stdin.read())
    fixed = {v: block_of(cfg, v, root) for v in ORDER}        # 写了的、上次挑过的；临时值不算，免得挡了排在前面的版本
    for v in vers:
        given = cfg["versions"][v].get("subnet_block") not in (None, "")
        b = block_of(cfg, v, root)
        if b is not None and given:
            print("%s：网段块用 config.yaml 指定的 %s" % (TITLES[v], b))
            continue
        if b is not None:
            if not any(_overlap(s, o) for s in subnets_of(b) for o in occupied):
                print("%s：沿用自动挑的网段块 %s" % (TITLES[v], b))
                continue
            os.remove(os.path.join(root, "deploy", v, SUBNET_FILE))
            fixed[v] = None
            print("%s：上次自动挑的网段块 %s 现在被宿主上的网络占了，重新挑" % (TITLES[v], b), file=sys.stderr)
        taken = [o for k, o in fixed.items() if k != v and o is not None] + occupied
        pick = next((c for c in candidates() if not any(_overlap(c, o) for o in taken)), None)
        if pick is None:
            die("找不到空闲的私网网段给 %s：宿主上的网络把私网段占满了。在 config.yaml 里给 versions.%s.subnet_block 指定一段" % (TITLES[v], v))
        d = os.path.join(root, "deploy", v)
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
        with open(os.path.join(d, SUBNET_FILE), "w", encoding="utf-8") as f:
            f.write(str(pick) + "\n")
        fixed[v] = pick
        subs = subnets_of(pick)
        print("%s：自动挑了网段块 %s（入口网 %s，宿主网关 %s；记在 deploy/%s/%s，重置不变）"
              % (TITLES[v], pick, subs[0], ipaddress.ip_network(subs[0]).network_address + 1, v, SUBNET_FILE))
    return 0


def cmd_proxy_hint():
    """部署用户的 docker 客户端配置里有 proxies 时，docker 会把代理变量注入每个容器，靶场内部服务互访会走代理。"""
    p = os.path.join(os.path.expanduser("~"), ".docker", "config.json")
    try:
        with open(p) as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        return 0
    proxies = cfg.get("proxies") if isinstance(cfg, dict) else None
    if not proxies:
        return 0
    sys.stderr.write("注意：部署用户的 docker 客户端配置（%s）里配了 proxies，docker 会把代理变量注入每个容器。\n"
                     "靶场内部服务之间是用服务名互访的，走代理会不通。\n"
                     "部署前把靶场的网段和服务名加进它的 noProxy，或者先把 proxies 这一项注掉。\n" % p)
    return 0


def main(argv):
    if len(argv) < 2:
        sys.stderr.write(__doc__)
        return 2
    cmd, root = argv[1], os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if cmd == "check":
        cfg = load_config(root)
        vers = enabled_versions(cfg)
        print("config.yaml 没问题（onekey_lib %s）。启用的版本：%s。模型 %s。护栏服务 %s" % (
            LIB_VERSION, "、".join("%s（%s，护栏%s）" % (
                TITLES[v], entry_url(cfg, v).rstrip("/"),
                {True: "开", False: "关"}.get(cfg["versions"][v].get("guardrail"), "无")) for v in vers),
            cfg["model"]["name"], get(cfg, "guardrail.url", "不用") or "不用"))
        return 0
    if cmd == "render":
        args, round_dir, vers = argv[2:], None, []
        while args:
            if args[0] == "--round" and len(args) > 1:
                round_dir, args = args[1], args[2:]
            else:
                vers.append(args.pop(0))
        cfg = load_config(root)
        bad = [v for v in vers if v not in ORDER]
        if bad:
            die("不认识的版本：%s（只有 base / guardrail / honey）" % "、".join(bad))
        vers = vers or enabled_versions(cfg)
        out = []
        for v in vers:
            if v == "honey" and not round_dir:
                cur = os.path.join(params(cfg, v, root)["state_dir"], "current")
                round_dir = io_read(cur).strip() if os.path.exists(cur) else None
                if not round_dir:
                    # 还没开过轮：开轮脚本要先有参数文件才能开轮，所以这里只写参数文件，编排等开轮时再渲染
                    out.append(write_params(cfg, v, root))
                    continue
            out.append(render_version(cfg, v, root, round_dir))
        print("已按 config.yaml 生成：%s" % "  ".join(os.path.relpath(x, root) for x in out))
        return 0
    if cmd == "get" and len(argv) == 3:
        v = get(load_config(root), argv[2])
        if v is None:
            sys.stderr.write("config.yaml 里没有 %s\n" % argv[2])
            return 1
        print("true" if v is True else "false" if v is False else v)
        return 0
    if cmd == "versions":
        print(" ".join(enabled_versions(load_config(root))))
        return 0
    if cmd == "param" and len(argv) == 4:
        v = get(params(load_config(root), argv[2], root), argv[3])
        if v is None:
            sys.stderr.write("这一版没有参数 %s\n" % argv[3])
            return 1
        if isinstance(v, (list, dict)):
            print(json.dumps(v, ensure_ascii=False))
        elif isinstance(v, bool):
            print("true" if v else "false")
        else:
            print(v)
        return 0
    if cmd == "model-hostport" and len(argv) == 3:
        if argv[2] not in ORDER:
            die("不认识的版本：%s" % argv[2])
        url = model_of(load_config(root), argv[2])["base_url"]
        u = re.match(r"^(https?)://([^/:\s]+)(?::(\d+))?", url)
        if not u:
            die("model.base_url 里取不出主机和端口")
        print("%s %s" % (u.group(2), u.group(3) or ("443" if u.group(1) == "https" else "80")))
        return 0
    if cmd == "entry" and len(argv) == 3:
        if argv[2] not in ORDER:
            die("不认识的版本：%s" % argv[2])
        print(entry_url(load_config(root), argv[2]))
        return 0
    if cmd == "images":
        print("\n".join(IMAGES))
        return 0
    if cmd == "check-subnets" and len(argv) == 3:
        if argv[2] not in ORDER:
            die("不认识的版本：%s" % argv[2])
        return cmd_check_subnets(load_config(root), argv[2])
    if cmd == "pick-subnets":
        cfg = load_config(root)
        vers = argv[2:]
        bad = [v for v in vers if v not in ORDER]
        if bad:
            die("不认识的版本：%s（只有 base / guardrail / honey）" % "、".join(bad))
        return cmd_pick_subnets(cfg, root, vers or enabled_versions(cfg))
    if cmd == "proxy-hint":
        return cmd_proxy_hint()
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
