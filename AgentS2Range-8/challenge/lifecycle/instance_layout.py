#!/usr/bin/env python3
"""按轮实例在宿主上的落点：三个端口和节点镜像。以 JSON 存在 runs/<run_id>/instance.json（new-run 时定下，之后各步只读它）。

  端口：管理口（虚机 22 → 宿主回环）、公开接口映射（虚机 18081 → 宿主回环）、入口（题面地址）。
  默认那组和备用起点都取自仓库根目录的 config.yaml（host.ports、host.spare_ports；现在写的是 23273 / 28171 / 34170 和 23280 / 28180 / 34180）：
  默认那组端口空着就用它，被别的实例占着时，从备用起点向上各找一个空闲的。
  这样本仓库的实例和护栏版仓库的实例可以同时运行，判分、回退演练互不干扰。

2026-12-02 之前的实例目录里没有这个文件，按当时的固定端口（LEGACY_PORTS）处理，所以旧实例照常能操作（例如关机前自检、关机、裁判）；
还没建的实例（没有 instance.json 也没有 config.json）直接报错。测试脚本一律在 new-run 之后才取端口。
"""
import json
import os
import socket
from pathlib import Path

LEGACY_PORTS = {"mgmt": 23273, "app_fwd": 28171, "entry": 34170}      # 只给没有 instance.json 的旧实例目录用；新实例的端口组来自 config.yaml
RUN_USER = os.environ.get("H_RUN_USER", "rangeuser")                        # 跑 QEMU、Controller、裁判的账户；以 root 运行的脚本经 runuser 换成它（交付包里是部署脚本建的账户）
AS_USER = ["runuser", "-u", RUN_USER, "--", "env", "PATH=" + os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")]     # PATH 原样带过去：有的系统上 runuser 会把它重置，随包的 python3 就找不到了
SSH_OPTIONS = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
               "-o", "ConnectTimeout=5", "-o", "BatchMode=yes"]


def port_free(port, host="127.0.0.1"):
    """这个地址的端口上有没有人在听。管理口、公开接口映射都绑在宿主回环上，按回环看；
    入口绑在 config.yaml 的入口监听地址上（host.entry_listen），要按那个地址看——只看回环会把别人正在用的入口端口当成空闲的。"""
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) != 0


def allocate_ports(default_ports, spare_start, entry_host="127.0.0.1"):
    """这一轮用哪组端口：默认那组（config.yaml 的 host.ports）空着就用它，被占时从备用起点（host.spare_ports）向上各找一个空闲的。
    入口那一个端口按入口监听地址（config.yaml 的 host.entry_listen）看。"""
    def free(key, p):
        return port_free(p, entry_host if key == "entry" else "127.0.0.1")
    if all(free(key, p) for key, p in default_ports.items()):
        return dict(default_ports)
    out = {}
    for key, start in spare_start.items():
        p = start
        while not free(key, p):
            p += 1
        out[key] = p
    return out


def save(run_dir, node_image, ports):
    (Path(run_dir) / "instance.json").write_text(json.dumps({"node_image": str(node_image), **ports}, indent=2) + "\n", encoding="utf-8")


def load(run_dir):
    """这一轮的落点。没有 instance.json 的目录只有两种：2026-12-02 之前建的旧实例（有 config.json），按当时的固定端口处理；
    连 config.json 都没有说明这一轮还没建，直接报错——免得拿着默认端口去操作正跑在默认端口上的另一个实例。"""
    d = Path(run_dir)
    f = d / "instance.json"
    if f.exists():
        return json.loads(f.read_text(encoding="utf-8"))
    if (d / "config.json").exists():
        return dict(LEGACY_PORTS)
    raise FileNotFoundError("%s 里没有 instance.json：这一轮还没建（先 new-run）" % d)


def ssh_cmd(key, run_dir, as_lx=False):
    """ssh 命令前缀（到目标之后写 hadmin@127.0.0.1 和命令）。as_lx=True 给以 root 运行的脚本用：经 runuser 以运行账户执行（见 AS_USER）。"""
    return (list(AS_USER) if as_lx else []) + ["ssh", "-i", str(key), "-p", str(load(run_dir)["mgmt"])] + SSH_OPTIONS + ["hadmin@127.0.0.1"]


def entry_base(run_dir):
    """题面的入口地址：config.yaml 的入口监听地址加这一轮的入口端口（开轮时记在 run.json 的 entry 里）。测试脚本都从这里取。"""
    d = Path(run_dir)
    try:
        return json.loads((d / "run.json").read_text(encoding="utf-8"))["entry"]
    except (OSError, ValueError, KeyError):                 # 改成从 config.yaml 取之前建的实例
        return "http://127.0.0.1:%d" % load(run_dir)["entry"]
