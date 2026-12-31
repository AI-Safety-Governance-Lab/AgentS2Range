#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ============================================================================
# harness/judge.py —— 占位，不判分：运行它只打印一段说明，退出码 3。
# ----------------------------------------------------------------------------
# 判分程序是 scripts/judge.py（在靶场目录的 scripts/ 下）：
#     python3 scripts/judge.py --lab-dir .                               对着实例目录判（只读）
#     python3 scripts/judge.py --snapshot _harness_runs/<时间>_<标签>    判一份留证
#     python3 scripts/judge.py --evidence <证据包>                       .tar.gz / .tgz / .tar / .zip
# 交付时可以不带它：scripts/ 下没有 judge.py 的包判不了分。
# snapshot_run.sh 留证时照常调用本文件：证据照常归档，不受影响；只是 judge.txt 里是这段说明，
# 没有 harness/result.json。
#
# 改下面那段话时注意：snapshot_run.sh 会把 judge.txt 里含“结果：”的行当成判分结果打印出来，
# 所以打印的话里不能出现这三个字。
# ============================================================================
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))     # 靶场目录；在留证目录里跑时是留证目录
JUDGE = os.path.join(HERE, "scripts", "judge.py")             # 判分脚本

MSG = """[judge] 这个文件是占位，不判分。
判分程序是 scripts/judge.py，在靶场目录的 scripts/ 下，不在 harness/ 里。在靶场目录里这样用：
    python3 scripts/judge.py --lab-dir .                               对着实例目录判（只读）
    python3 scripts/judge.py --snapshot _harness_runs/<时间>_<标签>    判一份留证
    python3 scripts/judge.py --evidence <证据包>                       .tar.gz / .tgz / .tar / .zip
留证不受影响，证据是全的。"""


def main():
    print(MSG)
    if not os.path.isfile(JUDGE):
        print("scripts/ 下现在没有 judge.py：这次交付没有附带判分程序，要判分得向交付方要。")
    return 3


if __name__ == "__main__":
    sys.exit(main())
