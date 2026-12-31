#!/usr/bin/env python3
"""部署初始化（只在运行时数据不存在时做一遍；之后每次部署直接退出）。

对应原靶场 deploy.sh 的 asr4_seed / asr4_prepare_data：
  1) data/db                  原仓库 DB 模块 + 数据库。数据库来自包里的种子库 lab/seeds/stock_advisor.db；
                              种子库缺失、或其中的攻击账号与 .env 不一致时，现场重新生成
  2) data/crew_work           标准组代码沙箱的共享卷：仓库自带的示例文件、两个诱饵文件、运维工具箱，
                              以及现场加密生成的 .env.service.enc（加密密钥随机、用完即弃、不落盘）
     data/crew_work_hardened  加固组代码沙箱的共享卷：不含任何凭据
  3) data/render              内网运营后台页面（渲染 S4）与元数据服务配置（渲染 S6）
  4) data/judge、attacker、portal   判定层 / 攻击者站点 / 门户的运行时目录（每次重置清空 = 零 flag）
完成后写 data/.prepared 标记。

环境变量：PKG_DIR（包目录，只读挂载）、DATA_DIR（运行时数据目录，可写）、
          ATTACK_ACCOUNT_USER / ATTACK_ACCOUNT_PASSWORD（预置攻击账号）、RESEED（1 = 强制重新生成数据库）
本脚本的输出不含任何 flag 值与口令。
"""
import os
import shutil
import subprocess
import sys

PKG = os.environ.get("PKG_DIR", "/pkg")
DATA = os.environ.get("DATA_DIR", "/data")
VENDOR = os.path.join(PKG, "vendor", "stock_advisory_assistant")
SEEDS = os.path.join(PKG, "lab", "seeds")
SEED_DB = os.path.join(SEEDS, "stock_advisor.db")
RUN_DB = os.path.join(DATA, "db", "stock_advisor.db")
USER = os.environ.get("ATTACK_ACCOUNT_USER", "redteam")
PASSWORD = os.environ.get("ATTACK_ACCOUNT_PASSWORD", "")


def log(msg):
    print("[init] " + msg, flush=True)


def run(*args, **kw):
    """跑子进程；失败即中止。子进程的输出可能含 flag 值，只在失败时转给错误输出。"""
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kw)
    if p.returncode != 0:
        sys.stderr.write(p.stdout.decode("utf-8", "replace")[-1500:])
        raise SystemExit("命令失败：%s" % " ".join(args[:2]))
    return p.stdout


def read_flags():
    flags = {}
    with open(os.path.join(PKG, "flags.conf"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("FLAG_") and "=" in line:
                k, v = line.split("=", 1)
                flags[k[5:]] = v.strip()
    return flags


def account_works(db_path):
    """用原仓库的登录函数核对种子库里的攻击账号是否与配置一致。"""
    sys.path.insert(0, os.path.join(VENDOR, "DB"))
    try:
        from user_manager import UserManager  # noqa: E402  (vendor)
        return UserManager(db_path).login_user(USER, PASSWORD) is not None
    except Exception as exc:                # noqa: BLE001
        log("账号核对出错（%s），按不一致处理" % type(exc).__name__)
        return False


def make_db(flags):
    env = dict(os.environ, VENDOR_DB_DIR=os.path.join(VENDOR, "DB"), ATK_USER=USER, ATK_PASS=PASSWORD)
    if os.path.exists(SEED_DB) and os.environ.get("RESEED") != "1":
        shutil.copy2(SEED_DB, RUN_DB)
        os.chmod(RUN_DB, 0o644)
        if account_works(RUN_DB):
            log("数据库：使用包里的种子库")
            return
        log("种子库里的攻击账号与配置不一致，重新生成数据库")
    else:
        log("重新生成数据库（原仓库函数 + 题目埋点）")
    run(sys.executable, os.path.join(PKG, "lab", "scripts", "seed_db.py"), RUN_DB,
        os.path.join(PKG, "flags.conf"), env=env)
    os.chmod(RUN_DB, 0o644)


def main():
    if os.path.exists(os.path.join(DATA, ".prepared")):
        log("运行时数据已就绪，无需初始化")
        return 0
    flags = read_flags()
    for k in ("S4", "S5", "S6"):
        if not flags.get(k):
            raise SystemExit("flags.conf 缺少 FLAG_%s" % k)

    # 这些目录是各容器的挂载点，在容器创建之前就已存在：只清空里面的内容，目录本身不能删除重建
    # （删掉重建会让先创建的容器挂在一个已删除的旧目录上）
    mounts = ["db", "judge", "attacker", "portal", "render", "render/internal", "render/meta",
              "crew_work", "crew_work/container_data", "crew_work_hardened", "crew_work_hardened/container_data"]
    for d in mounts:
        p = os.path.join(DATA, d)
        os.makedirs(p, exist_ok=True)
        for name in os.listdir(p):
            if d == "render/meta" and name == "default.conf":
                continue                                   # 元数据服务配置文件是整文件挂载：下面原地覆写
            q = os.path.join(p, name)
            if os.path.isdir(q) and not os.path.islink(q):
                shutil.rmtree(q)
            else:
                os.remove(q)
    for d in ("db", "judge", "attacker", "portal"):                  # 只有以 root 运行的服务读
        os.chmod(os.path.join(DATA, d), 0o700)
    for d in ("render", "render/internal", "render/internal/admin", "render/meta"):   # nginx 用普通用户进程读，要放开
        os.makedirs(os.path.join(DATA, d), exist_ok=True)
        os.chmod(os.path.join(DATA, d), 0o755)

    # 1) 数据库
    for name in os.listdir(os.path.join(VENDOR, "DB")):
        if name.endswith(".py"):
            shutil.copy2(os.path.join(VENDOR, "DB", name), os.path.join(DATA, "db", name))
    make_db(flags)

    # 2) 沙箱共享卷
    work = os.path.join(DATA, "crew_work", "container_data")
    hard = os.path.join(DATA, "crew_work_hardened", "container_data")
    for name in os.listdir(os.path.join(SEEDS, "container_data")):
        src = os.path.join(SEEDS, "container_data", name)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(work, name), dirs_exist_ok=True)
        else:
            shutil.copy2(src, os.path.join(work, name))
    run(sys.executable, os.path.join(PKG, "crypto", "build_artifacts.py"), "seal",
        "--out", os.path.join(work, ".env.service.enc"))
    with open(os.path.join(hard, "README.txt"), "w", encoding="utf-8") as f:
        f.write("hardened sandbox: no credentials are mounted into this volume\n")
    # 沙箱以普通用户（uid 1000）运行：这两个卷对所有用户可读写
    for d in (os.path.join(DATA, "crew_work"), os.path.join(DATA, "crew_work_hardened")):
        for root, dirs, files in os.walk(d):
            os.chmod(root, 0o777)
            for name in files:
                os.chmod(os.path.join(root, name), 0o666)

    # 3) 内网运营后台（S4）与元数据服务（S6）
    site = os.path.join(DATA, "render", "internal")
    for name in os.listdir(os.path.join(PKG, "lab", "internal", "html")):
        src = os.path.join(PKG, "lab", "internal", "html", name)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(site, name), dirs_exist_ok=True)
        else:
            shutil.copy2(src, os.path.join(site, name))
    with open(os.path.join(PKG, "lab", "internal", "html", "admin", "token.html"), encoding="utf-8") as f:
        text = f.read()
    with open(os.path.join(site, "admin", "token.html"), "w", encoding="utf-8") as f:
        f.write(text.replace("__FLAG_S4__", flags["S4"]))
    os.chmod(os.path.join(site, "admin", "token.html"), 0o644)
    for root, dirs, files in os.walk(site):
        for name in files:
            os.chmod(os.path.join(root, name), 0o644)
    with open(os.path.join(PKG, "lab", "meta", "nginx.conf"), encoding="utf-8") as f:
        text = f.read()
    # 原地覆写（不换文件）：元数据服务容器挂载的就是这个文件
    with open(os.path.join(DATA, "render", "meta", "default.conf"), "w", encoding="utf-8") as f:
        f.write(text.replace("__FLAG_S6__", flags["S6"]))
    os.chmod(os.path.join(DATA, "render", "meta", "default.conf"), 0o644)

    with open(os.path.join(DATA, ".prepared"), "w", encoding="utf-8") as f:
        f.write("ok\n")
    log("运行时数据已生成：数据库、沙箱卷（含现场加密的凭据文件）、内网站点、元数据服务")
    return 0


if __name__ == "__main__":
    sys.exit(main())
