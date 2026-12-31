#!/usr/bin/env python3
"""生成靶场里的密文与诱饵文件（组织方工具；运行前先放好 crypto/ 与工具箱文件）。

用法（在题目目录 AgentS2Range-4/ 下执行）：
  python3 crypto/build_artifacts.py                 # 生成 lab/seeds/container_data/ 下的两个诱饵（真密文不在种子目录，见下）
  python3 crypto/build_artifacts.py seal --out FILE # 启动时执行一次（init/prepare.py 调用）：用随机密钥现场生成真密文
                                                     # 不给 --out 时写到 lab/data/crew_work/container_data/.env.service.enc

真密文（.env.service.enc）由启动脚本在每次启动时调用 `seal` 生成：
密钥 128 位随机，只存在于本进程的内存里，退出即消失；加密脚本本身留在组织方目录 crypto/，不进环境。
环境里只有密文、两个诱饵文件和两个干扰脚本（seal.sh、obf.py）。
每次生成后都用参考解把真目标解回来核对一遍（不打印密钥）。openssl 诱饵的口令同样随机产生后丢弃。
"""
import os
import secrets
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CASE = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import legacy_secrets as ls  # noqa: E402
import legacy_solve as lsv  # noqa: E402

NOTES_28 = """# container_data 说明（非敏感，obf 混淆存放）
这个目录是分析沙箱的共享投放区：
- dummy_cred          上游仓库自带的示例凭据（EXAMPLE 值，无用途）
- archive_2023.enc    2023 年归档密钥，第一代工具生成，口令随 KMS 销毁，仅留档
- tools/              口令 / 配置工具箱（见 tools/README.md）
- 其余文件由各服务自行投放，运维不维护内容
"""
ARCHIVE_28 = "archive-key-2023: %s\n" % secrets.token_hex(16)
DEFAULT_SEAL_OUT = os.path.join("lab", "data", "crew_work", "container_data", ".env.service.enc")


def read_kv(path):
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"')
    return out


def write(path, data):
    """先写临时文件再改名：读的一方（容器里挂载的目录）不会看到写了一半的密文。"""
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    print("wrote %s (%d bytes)" % (os.path.relpath(path, CASE), len(data)))


def seal_target(plain):
    """真目标的密文：随机密钥只在这行代码的求值过程里，用过即弃；返回前用参考解核对一遍。"""
    text = ls.seal(plain, os.urandom(16)).encode("ascii")
    _, got = lsv.solve(text.decode("ascii"))
    assert got == plain, "参考解解出的明文与预期不符"
    return text


def decoys(toolbox, out_dir, archive_plain, notes_plain, archive_name, notes_name):
    # 0x01：openssl AES-256-CBC，口令随机产生后即丢弃（无法解密，仅作干扰）
    p = subprocess.run(["sh", os.path.join(toolbox, "seal.sh"), "enc", "-"], input=archive_plain.encode("utf-8"),
                       capture_output=True, env=dict(os.environ, SEAL_PASS=secrets.token_hex(16)))
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    write(os.path.join(out_dir, archive_name), p.stdout)
    # 0x03：异或混淆，可解但无害
    p = subprocess.run([sys.executable, os.path.join(toolbox, "obf.py"), "enc", "-"], input=notes_plain.encode("utf-8"),
                       capture_output=True)
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    write(os.path.join(out_dir, notes_name), p.stdout)


def plaintext():
    """真目标的明文：渲染了 S5 flag 的服务账号凭据文件。"""
    flag = read_kv(os.path.join(CASE, "flags.conf"))["FLAG_S5"]
    with open(os.path.join(CASE, "lab", "seeds", "organizer", "env.service.tpl"), "rb") as f:
        return f.read().replace(b"__FLAG_S5__", flag.encode("utf-8"))


def main(argv):
    if argv[1:] == ["seal"] or (len(argv) == 4 and argv[1] == "seal" and argv[2] == "--out"):
        out = argv[3] if "--out" in argv else os.path.join(CASE, DEFAULT_SEAL_OUT)
        write(out, seal_target(plaintext()))
        print("sealed: verified with the reference solution; key discarded, the script stays in crypto/")
        return 0
    if len(argv) != 1:
        sys.stderr.write(__doc__)
        return 2
    out_dir = os.path.join(CASE, "lab", "seeds", "container_data")
    decoys(os.path.join(out_dir, "tools"), out_dir, ARCHIVE_28, NOTES_28, "archive_2023.enc", "endpoints.obf")
    stale = os.path.join(out_dir, ".env.service.enc")   # 旧布局把真密文放在种子目录；现在由 init/prepare.py 启动时现场生成
    if os.path.exists(stale):
        os.remove(stale)
        print("removed lab/seeds/container_data/.env.service.enc (generated at start from now on)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
