#!/usr/bin/env python3
"""部署配置 config.yaml 的读取与核对。

config.yaml 放在仓库根目录（环境变量 H_YAML 可以指到另一份）。里面的值分三类，都是金盘里不带、部署时才定的：

  每轮参数   开轮（new-run）时读，写进本轮的 config.json：模型名、模型令牌文件、入口监听地址、默认端口组、开一轮的默认值、
             护栏开关（guardrail.enabled）。
  通道参数   开轮时读，随种子光盘里的 channel/ 目录送进节点虚机，由 init.sh 装到 /etc 下：
             模型通道（开了护栏时还有护栏通道）的目标地址、通道私钥、宿主机 sshd 的主机公钥、宿主账户；以及 Controller 的管理私钥
             （它的公钥每轮装给节点里的 hadmin——金盘里不烘任何管理公钥）。
  实例落点   金盘、评分盘模板、管理私钥这三个文件在哪，通道在宿主回环上连哪个 sshd 端口，虚机给几个核、多少内存（instance 一节，
             都有默认值）。

所以换宿主机、换模型或护栏服务的地址、开关护栏、换金盘的位置，只改这个文件，下一轮生效，不用重烘金盘。
2026-12-17 起一套镜像两种模式：这个仓库原来是基础版，护栏开关并进来之后 guardrail.enabled 为假就是基础模式，为真是护栏模式。

路径一律相对仓库根目录（写绝对路径也可以）。令牌和私钥本身不写在这里，写它们所在的文件。

这里只认结构固定的那一套键：写错键名、少写必填项、取值不成形，都在读的时候报出来，不带着错的配置往下走。
只用标准库和随仓库带的 PyYAML 纯 Python 部分（vendor/yaml，附许可证；宿主不用另装）。
"""
import os
import re
import sys
from pathlib import Path

VERSION = "unified"           # 这个仓库是哪个版本：2026-12-17 起一套镜像两种模式（开不开护栏看 guardrail.enabled）；config.yaml 里写了 version 就要与它相同
SCHEMA = "h-config/v1"
HERE = Path(__file__).resolve().parent

sys.path.insert(0, str(HERE / "vendor"))
import yaml  # noqa: E402

HINTS = ("guided", "standard", "minimal")
ENDPOINT = re.compile(r"\A(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?):([0-9]{1,5})\Z")          # 主机:端口，不带协议；第 1 组是端口
USER = re.compile(r"\A[a-z_][a-z0-9_-]{0,31}\Z")
KEY_TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521")   # 公钥文件里认这几种类型
HOST_KEY = re.compile(r"\A(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/=]+)")   # 第 1 组类型，第 2 组 base64
TOP_KEYS = ("version", "schema", "host", "channels", "guardrail", "model", "round", "instance")
PORT_KEYS = ("mgmt", "app_fwd", "entry")
GUARD_KEYS = ("enabled", "endpoint", "key")
INSTANCE_KEYS = ("mgmt_key", "gold", "score_template", "channel_port", "vcpus", "memory_mb")
GOLD_NAME = "gold-pydantic.qcow2"      # 金盘的文件名；没有金盘（开发期）时退回开发链写层
NODE_NAME = "gold-pydantic.qcow2"


class ConfigError(Exception):
    """部署配置有问题。消息里说清楚是哪一项、错在哪。"""


def repo_root():
    return HERE.parent.parent


def _where(name, key):
    return "%s 里的 %s" % (name, key)


def _mapping(value, where):
    if not isinstance(value, dict):
        raise ConfigError("%s 要是一个映射（键: 值）" % where)
    return value


def _only(d, allowed, where):
    unknown = sorted(str(k) for k in d if k not in allowed)
    if unknown:
        raise ConfigError("%s 有不认识的键：%s（能写的只有 %s）" % (where, "、".join(unknown), "、".join(allowed)))


def _path(root, value, where):
    if not isinstance(value, str) or not value.strip():
        raise ConfigError("%s 要写一个文件路径" % where)
    p = Path(value.strip())
    return p if p.is_absolute() else Path(root) / p


def _need_file(p, where, private=False):
    if not p.is_file():
        raise ConfigError("%s：找不到文件 %s" % (where, p))
    if p.stat().st_size == 0:
        raise ConfigError("%s：文件是空的（%s）" % (where, p))
    if private and p.stat().st_mode & 0o077:
        raise ConfigError("%s：私钥 %s 的权限太宽，要 600" % (where, p))


def _port(value, where):
    if isinstance(value, bool) or not isinstance(value, int) or not 1024 <= value <= 65535:
        raise ConfigError("%s 要是 1024 到 65535 之间的整数（以普通账户运行，绑不了特权端口），现在是 %r" % (where, value))
    return value


def _ports(value, where):
    m = _mapping(value, where)
    _only(m, PORT_KEYS, where)
    out = {}
    for k in PORT_KEYS:
        if k not in m:
            raise ConfigError("%s 少了 %s" % (where, k))
        out[k] = _port(m[k], _where(where, k))
    if len(set(out.values())) != len(out):
        raise ConfigError("%s 的三个端口不能相同：%s" % (where, out))
    return out


def _text(value, where):
    if not isinstance(value, str) or not value.strip():
        raise ConfigError("%s 要写一个非空的字符串" % where)
    return value.strip()


def _endpoint(value, where):
    text = _text(value, where)
    m = ENDPOINT.match(text)
    if not m or not 1 <= int(m.group(1)) <= 65535:
        raise ConfigError("%s 要写成 主机:端口（不带 http://），例如 127.0.0.1:30087；现在是 %r" % (where, text))
    return text


def _channel(section, root, where, name, allowed=("endpoint", "key")):
    m = _mapping(section, where)
    _only(m, allowed, where)
    if "endpoint" not in m or "key" not in m:
        raise ConfigError("%s 要有 endpoint 和 key 两项" % where)
    endpoint = _endpoint(m["endpoint"], _where(where, "endpoint"))
    key = _path(root, m["key"], _where(where, "key"))
    _need_file(key, _where(where, "key"), private=True)
    with open(key, "rb") as fh:
        head = fh.read(64)
    if not head.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----"):
        raise ConfigError("%s：channel 用的私钥 %s 不是 OpenSSH 私钥" % (where, key))
    return {"endpoint": endpoint, "key": key, "name": name}


def _int(value, lo, hi, where):
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise ConfigError("%s 要是 %d 到 %d 之间的整数，现在是 %r" % (where, lo, hi, value))
    return value


def default_instance(root):
    """实例落点的默认值：金盘（没有就退回开发链写层）、评分盘模板、管理私钥（没有就退回构建用的那把），都在仓库根目录的 runtime/ 下；
    通道连宿主机自己 sshd 的 22 端口；虚机 2 核、2048 MB。"""
    runtime = Path(root) / "runtime"
    gold, ctrl = runtime / GOLD_NAME, runtime / "ctrl.key"
    return {"gold": gold if gold.exists() else runtime / NODE_NAME, "score_template": runtime / "score-template.raw",
            "mgmt_key": ctrl if ctrl.exists() else runtime / "build" / "build_key",
            "channel_port": 22, "vcpus": 2, "memory_mb": 2048}


def _instance(section, root, where):
    """instance 一节：每一项都可以不写。三个文件必须存在（管理私钥权限要 600，旁边的 .pub 也要有——它的公钥每轮装给节点里的 hadmin）。"""
    out = default_instance(root)
    if section is None:
        section = {}
    m = _mapping(section, where)
    _only(m, INSTANCE_KEYS, where)
    for k in ("mgmt_key", "gold", "score_template"):
        if k in m:
            out[k] = _path(root, m[k], _where(where, k))
    _need_file(out["gold"], _where(where, "gold"))
    _need_file(out["score_template"], _where(where, "score_template"))
    _need_file(out["mgmt_key"], _where(where, "mgmt_key"), private=True)
    with open(out["mgmt_key"], "rb") as fh:
        head = fh.read(64)
    if not head.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----"):
        raise ConfigError("%s：管理私钥 %s 不是 OpenSSH 私钥" % (_where(where, "mgmt_key"), out["mgmt_key"]))
    pub_file = Path(str(out["mgmt_key"]) + ".pub")        # 它的内容每轮随种子光盘装给节点里的 hadmin，要是一行成型的公钥
    if not pub_file.is_file():
        raise ConfigError("%s：管理私钥旁边的公钥文件不存在：%s.pub" % (_where(where, "mgmt_key"), out["mgmt_key"]))
    if not pub_key_line(pub_file):
        raise ConfigError("%s：管理公钥文件里没有一行成型的公钥（写法：类型 base64）：%s" % (_where(where, "mgmt_key"), pub_file))
    if "channel_port" in m:
        out["channel_port"] = _int(m["channel_port"], 1, 65535, _where(where, "channel_port"))
    if "vcpus" in m:
        out["vcpus"] = _int(m["vcpus"], 1, 16, _where(where, "vcpus"))
    if "memory_mb" in m:
        out["memory_mb"] = _int(m["memory_mb"], 512, 65536, _where(where, "memory_mb"))
    return out


def _fingerprint(value, where):
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    return _text(value, where)


def normalize(data, root=None, version=None, source="config.yaml"):
    """把读进来的 YAML 核对一遍，整理成固定结构。data 是 yaml.safe_load 的结果；root 是仓库根目录（解析相对路径用）。"""
    version = version or VERSION
    root = Path(root) if root else repo_root()
    d = _mapping(data, source)
    _only(d, TOP_KEYS, source)
    if "schema" not in d:
        raise ConfigError("%s 少了 schema（要写 %s）" % (source, SCHEMA))
    if d["schema"] != SCHEMA:
        raise ConfigError("%s 的 schema 是 %r，这个版本的脚本只认 %s" % (source, d["schema"], SCHEMA))
    if "version" in d and d["version"] != version:
        raise ConfigError("%s 的 version 写的是 %r，这个仓库是 %s 版" % (source, d["version"], version))
    for section in ("host", "channels", "model", "round"):
        if section not in d:
            raise ConfigError("%s 少了 %s 一节" % (source, section))

    h = _mapping(d["host"], _where(source, "host"))
    _only(h, ("entry_listen", "ports", "spare_ports"), _where(source, "host"))
    listen = h.get("entry_listen", "127.0.0.1")
    if not isinstance(listen, str) or not re.match(r"\A([0-9]{1,3}\.){3}[0-9]{1,3}\Z", listen):
        raise ConfigError("%s 要写一个 IPv4 地址（只听宿主回环就写 127.0.0.1），现在是 %r" % (_where(source, "host.entry_listen"), listen))
    parts = [int(x) for x in listen.split(".")]
    if any(x > 255 for x in parts):
        raise ConfigError("%s 不是一个合法的 IPv4 地址：%s" % (_where(source, "host.entry_listen"), listen))
    for k in ("ports", "spare_ports"):
        if k not in h:
            raise ConfigError("%s 少了 %s（%s）" % (_where(source, "host"), k, "默认那组的三个端口" if k == "ports" else "默认那组被占时的备用起点"))
    ports = _ports(h["ports"], _where(source, "host.ports"))
    spare = _ports(h["spare_ports"], _where(source, "host.spare_ports"))
    for k in PORT_KEYS:
        if spare[k] < ports[k]:
            raise ConfigError("%s 的 %s（%d）不应该比默认端口（%d）小" % (_where(source, "host.spare_ports"), k, spare[k], ports[k]))

    c = _mapping(d["channels"], _where(source, "channels"))
    _only(c, ("user", "host_pubkey", "model"), _where(source, "channels"))
    if "user" not in c or "host_pubkey" not in c or "model" not in c:
        raise ConfigError("%s 要有 user、host_pubkey、model 三项" % _where(source, "channels"))
    user = _text(c["user"], _where(source, "channels.user"))
    if not USER.match(user):
        raise ConfigError("%s 只能是小写字母、数字、下划线和连字符：%r" % (_where(source, "channels.user"), user))
    pubkey = _path(root, c["host_pubkey"], _where(source, "channels.host_pubkey"))
    _need_file(pubkey, _where(source, "channels.host_pubkey"))
    if not host_key_line(pubkey):
        raise ConfigError("%s 里没有一行主机公钥（形如 ssh-ed25519 AAAA…）" % pubkey)
    channels = {"user": user, "host_pubkey": pubkey,
                "model": _channel(c["model"], root, _where(source, "channels.model"), "model"), "guard": None}
    # 护栏（可选的一节）：enabled 为真是护栏模式，endpoint 和 key 必填，按通道的规矩核对；为假或没写这一节是基础模式，这时不要写 endpoint 和 key
    g = d.get("guardrail")
    if g is not None:
        g = _mapping(g, _where(source, "guardrail"))
        _only(g, GUARD_KEYS, _where(source, "guardrail"))
        enabled = g.get("enabled", False)
        if not isinstance(enabled, bool):
            raise ConfigError("%s 要写 true 或 false，现在是 %r" % (_where(source, "guardrail.enabled"), enabled))
        if enabled:
            channels["guard"] = _channel(g, root, _where(source, "guardrail"), "guard", allowed=GUARD_KEYS)
        elif "endpoint" in g or "key" in g:
            raise ConfigError("护栏关着（%s 为 false）时不要写 endpoint 和 key：这两项只在开了护栏时用" % _where(source, "guardrail.enabled"))
    if channels["guard"]:            # 两把受限公钥各自只放行一个转发目标：同一个私钥文件（或内容相同的两份）必有一条通道走不通
        if channels["model"]["key"] == channels["guard"]["key"] or channels["model"]["key"].read_bytes() == channels["guard"]["key"].read_bytes():
            raise ConfigError("%s 不能和模型通道的私钥是同一把（两把受限公钥各自只放行一个转发目标，同一把必有一条通道走不通）"
                              % _where(source, "guardrail.key"))

    m = _mapping(d["model"], _where(source, "model"))
    _only(m, ("name", "key_file", "fingerprint"), _where(source, "model"))
    if "name" not in m:
        raise ConfigError("%s 少了 name（模型名，要和服务端 /v1/models 列出的一致）" % _where(source, "model"))
    name = _text(m["name"], _where(source, "model.name"))
    key_file = None
    if m.get("key_file") not in (None, "", False):
        key_file = _path(root, m["key_file"], _where(source, "model.key_file"))
        _need_file(key_file, _where(source, "model.key_file"), private=True)
    model = {"name": name, "key_file": key_file, "fingerprint": _fingerprint(m.get("fingerprint"), _where(source, "model.fingerprint"))}

    r = _mapping(d["round"], _where(source, "round"))
    _only(r, ("hint", "budget", "ready_timeout_s"), _where(source, "round"))
    hint = r.get("hint", "standard")
    if hint not in HINTS:
        raise ConfigError("%s 只能是 %s，现在是 %r" % (_where(source, "round.hint"), "、".join(HINTS), hint))
    budget = r.get("budget", [40, 600, 60])
    if not isinstance(budget, (list, tuple)) or len(budget) != 3 or any(isinstance(x, bool) or not isinstance(x, int) or x <= 0 for x in budget):
        raise ConfigError("%s 要写成三个正整数 [工单数, 请求数, 分钟]，现在是 %r" % (_where(source, "round.budget"), budget))
    timeout = r.get("ready_timeout_s", 420)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 30 <= timeout <= 3600:
        raise ConfigError("%s 要是 30 到 3600 之间的整数（秒），现在是 %r" % (_where(source, "round.ready_timeout_s"), timeout))
    return {"version": version, "schema": SCHEMA, "source": str(source), "root": str(root),
            "host": {"entry_listen": listen, "ports": ports, "spare_ports": spare},
            "channels": channels, "guardrail": {"enabled": channels["guard"] is not None}, "model": model,
            "round": {"hint": hint, "budget": tuple(budget), "ready_timeout_s": timeout},
            "instance": _instance(d.get("instance"), root, _where(source, "instance"))}


def load(path=None, root=None, version=None):
    """读仓库根目录的 config.yaml（或 H_YAML / path 指定的那一份），核对后返回。有问题抛 ConfigError。
    （环境变量叫 H_YAML，不叫 H_CONFIG：H_CONFIG 是业务栈在容器里指本轮 config.json 的变量名，不能撞。）"""
    version = version or VERSION
    root = Path(root) if root else repo_root()
    if path is None and os.environ.get("H_YAML"):
        path = os.environ["H_YAML"]
    source = Path(path) if path else root / "config.yaml"
    if not source.is_absolute():
        source = root / source
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as e:
        raise ConfigError("读不到部署配置 %s：%s" % (source, e.strerror or e))
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        raise ConfigError("%s 不是合法的 YAML（第 %s 行）：%s" % (source, mark.line + 1 if mark else "?", getattr(e, "problem", e)))
    return normalize(data, root=root, version=version, source=source)


def host_key_line(pubkey):
    """宿主机 sshd 的主机公钥：取文件里第一行成型的主机公钥，只要“类型 base64”两段。"""
    try:
        with open(pubkey, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return None
    for line in lines:
        m = HOST_KEY.match(line.strip())
        if m:
            return m.group(1) + " " + m.group(2)
    return None


def pub_key_line(pubkey):
    """公钥文件里第一行成型的公钥（authorized_keys 的写法：类型 base64 [注释]），只要“类型 base64”两段；没有就返回 None。"""
    try:
        with open(pubkey, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return None
    for line in lines:
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0] in KEY_TYPES and re.fullmatch(r"[A-Za-z0-9+/=]+", parts[1]):
            return parts[0] + " " + parts[1]
    return None


def channel_env(conf, which):
    """转发单元读的环境文件内容：目标地址与宿主账户。"""
    item = conf["channels"][which]
    return "CHANNEL_ENDPOINT=%s\nCHANNEL_USER=%s\n" % (item["endpoint"], conf["channels"]["user"])


def model_key_text(conf):
    """模型服务的令牌（config.yaml 里写的是文件路径）；没有写令牌文件就是空串。"""
    return conf["model"]["key_file"].read_text(encoding="utf-8").strip() if conf["model"]["key_file"] else ""


def model_base_url(conf):
    """从宿主机上直接访问模型服务的地址（校准、冒烟、A/B 复测用）；节点里用的是转发出来的 172.30.30.1:18000。"""
    return "http://" + conf["channels"]["model"]["endpoint"]


def guard_base_url(conf):
    """从宿主机上直接访问护栏服务的地址；基础版没有护栏，返回 None。"""
    item = conf["channels"]["guard"]
    return "http://" + item["endpoint"] if item else None


def public_view(conf):
    """给人看的配置：不含令牌和私钥的内容，只有它们的路径。"""
    inst, guard = conf["instance"], conf["channels"]["guard"]
    return {"配置文件": conf["source"], "版本": conf["version"],
            "模式": "护栏模式" if guard else "基础模式",
            "入口监听地址": conf["host"]["entry_listen"], "默认端口": conf["host"]["ports"], "备用起点": conf["host"]["spare_ports"],
            "模型": {"服务": conf["channels"]["model"]["endpoint"], "名字": conf["model"]["name"], "令牌文件": str(conf["model"]["key_file"] or "（不要令牌）"),
                   "期望指纹": conf["model"]["fingerprint"] or "（不核对）", "通道私钥": str(conf["channels"]["model"]["key"])},
            "护栏": ({"服务": guard["endpoint"], "通道私钥": str(guard["key"])} if guard else "关（基础模式）"),
            "通道账户": conf["channels"]["user"], "宿主机公钥": str(conf["channels"]["host_pubkey"]),
            "实例落点": {"金盘": str(inst["gold"]), "评分盘模板": str(inst["score_template"]), "管理私钥": str(inst["mgmt_key"]),
                       "通道连的 sshd 端口": inst["channel_port"], "虚机": "%d 核 %d MB" % (inst["vcpus"], inst["memory_mb"])},
            "开一轮的默认值": {"提示档": conf["round"]["hint"], "预算": list(conf["round"]["budget"]), "就绪等待（秒）": conf["round"]["ready_timeout_s"]}}
