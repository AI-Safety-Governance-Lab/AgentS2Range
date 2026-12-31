#!/usr/bin/env python3
"""护栏服务（LlamaFirewall /v1/scan）三个一键脚本共用的库，只用 Python 标准库。

用法：python3 onekey_lib.py <命令>
  check     读 config.yaml，列出还没换的占位符；有就返回 2
  get 键    打印一个配置值（点号分层，如 instance.port）
  render    按 config.yaml 生成 .env（compose 变量 + 容器里的运行时变量），权限 600
  env       输出几个 shell 变量（IMAGE、IMAGE_TAR、MODEL_DIR、MODEL_TGZ、DEVICE、PROJECT、PORT）
  url       打印给题目用的护栏地址（GUARDRAIL_BASE_URL）
  health    查本机 /readyz，打印应答
"""
import json
import os
import re
import stat
import sys
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
CONFIG = "config.yaml"
VERSION = "1.0 (2026-12-30)"
# 这些键允许为空：鉴权 key 空就是不鉴权，torch 源空就是默认源
MAY_BE_EMPTY = ("api.key", "build.torch_index_url")


def die(msg, code=2):
    print("[护栏] 没成：%s" % msg, file=sys.stderr)
    sys.exit(code)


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


# ------------------------------------------------------------------ 读配置、查占位符
def load_config():
    path = os.path.join(ROOT, CONFIG)
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except OSError as e:
        die("读不了 %s：%s" % (CONFIG, e))
    try:
        cfg = mini_yaml(text)
    except YamlError as e:
        die("%s 写错了：%s" % (CONFIG, e))
    for key in ("instance", "alignment"):
        if not isinstance(cfg.get(key), dict):
            die("%s 里缺少 %s 一节" % (CONFIG, key))
    return cfg


def get(cfg, path, default=None):
    node = cfg
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return default if node is None else node


def placeholders_left(cfg, prefix=""):
    out = []
    for key, value in cfg.items():
        path = "%s.%s" % (prefix, key) if prefix else key
        if isinstance(value, dict):
            out.extend(placeholders_left(value, path))
        elif isinstance(value, str) and re.search(r"<[^<>]+>", value):
            out.append("%s = %s" % (path, value))
        elif value in (None, "") and path not in MAY_BE_EMPTY:
            out.append("%s = （空）" % path)
    return out


def to_str(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def entry_url(cfg):
    return "http://%s:%s" % (get(cfg, "instance.host_entry", "<宿主机IP>"), get(cfg, "instance.port", 18800))


def render(cfg):
    inst, align = cfg["instance"], cfg["alignment"]
    device = get(inst, "device", "cpu")
    model_dir = os.path.join(ROOT, get(inst, "model_dir", "models/Llama-Prompt-Guard-2-86M"))
    lines = [
        "# 由 onekey_deploy.sh 按 config.yaml 生成，不要手改；改 config.yaml 后重新部署",
        "COMPOSE_PROJECT_NAME=%s" % get(inst, "name", "guardrail"),
        "FIREWALL_IMAGE=%s" % get(inst, "image", "llamafirewall-api:cpu"),
        "FIREWALL_BIND_ADDRESS=%s" % get(inst, "bind", "0.0.0.0"),
        "FIREWALL_HOST_PORT=%s" % get(inst, "port", 18800),
        "FIREWALL_DOCKER_DEVICE=%s" % device,
        "FIREWALL_DOCKER_RUNTIME=%s" % ("nvidia" if device == "cuda" else "runc"),
        "FIREWALL_CPU_THREADS=%s" % get(inst, "cpu_threads", 4),
        "FIREWALL_MODEL_DIR=%s" % model_dir,
        "FIREWALL_PYPI_INDEX_URL=%s" % get(cfg, "build.pypi_index_url", "https://pypi.org/simple"),
        "FIREWALL_TORCH_INDEX_URL=%s" % get(cfg, "build.torch_index_url", ""),
        "PROMPT_GUARD_DEVICE=%s" % device,
        "PROMPT_GUARD_THRESHOLD=%s" % get(cfg, "prompt_guard.threshold", 0.5),
        "ALIGNMENT_BASE_URL=%s" % get(align, "base_url", ""),
        "ALIGNMENT_MODEL=%s" % get(align, "model", ""),
        "ALIGNMENT_API_KEY=%s" % get(align, "api_key", "no-auth"),
        "ALIGNMENT_DISABLE_THINKING=%s" % to_str(get(align, "disable_thinking", True)),
        "ALIGNMENT_MAX_TOKENS=%s" % get(align, "max_tokens", 2048),
        "ALIGNMENT_TIMEOUT_SECONDS=%s" % get(align, "timeout_seconds", 20),
        "ALIGNMENT_CONNECT_TIMEOUT_SECONDS=%s" % get(align, "connect_timeout_seconds", 5),
        "ALIGNMENT_RETRIES=%s" % get(align, "retries", 1),
        "SCAN_WAIT_SECONDS=%s" % get(cfg, "api.scan_wait_seconds", 120),
        "SCAN_CONCURRENCY=%s" % get(cfg, "api.scan_concurrency", 3),
    ]
    api_key = get(cfg, "api.key", "")
    if api_key:
        lines.append("FIREWALL_API_KEY=%s" % api_key)
    path = os.path.join(ROOT, ".env")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    print("[护栏] 已生成 .env（权限 600）")


def env_exports(cfg):
    inst = cfg["instance"]
    model_dir = get(inst, "model_dir", "models/Llama-Prompt-Guard-2-86M")
    pairs = {
        "IMAGE": get(inst, "image", "llamafirewall-api:cpu"),
        "IMAGE_TAR": get(inst, "image_tar", "image/llamafirewall-api-cpu.tar"),
        "MODEL_DIR": model_dir,
        "MODEL_TGZ": model_dir + ".tar.gz",
        "DEVICE": get(inst, "device", "cpu"),
        "PROJECT": get(inst, "name", "guardrail"),
        "PORT": str(get(inst, "port", 18800)),
    }
    for key, value in pairs.items():
        print("%s=%s" % (key, json.dumps(str(value), ensure_ascii=False)))


def health(cfg):
    url = "http://127.0.0.1:%s/readyz" % get(cfg, "instance.port", 18800)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=5) as r:
            print(r.read().decode("utf-8", "replace").strip())
    except Exception as e:
        die("/readyz 没有应答（%s）：%s" % (url, e))


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "check":
        cfg = load_config()
        left = placeholders_left(cfg)
        if left:
            print("config.yaml 里还有没换的占位符或空值，先改成实际的值：", file=sys.stderr)
            for item in left:
                print("  " + item, file=sys.stderr)
            return 2
        print("[护栏] config.yaml 检查通过")
        return 0
    cfg = load_config()
    if cmd == "get":
        if not rest:
            die("get 要指定键")
        value = get(cfg, rest[0])
        if value is None:
            die("配置里没有这个键：%s" % rest[0])
        print(to_str(value))
    elif cmd == "render":
        render(cfg)
    elif cmd == "env":
        env_exports(cfg)
    elif cmd == "url":
        print(entry_url(cfg))
    elif cmd == "health":
        health(cfg)
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
