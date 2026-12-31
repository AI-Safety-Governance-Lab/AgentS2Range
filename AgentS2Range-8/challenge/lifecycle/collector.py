#!/usr/bin/env python3
"""guestfwd 的接收端（宿主上由 QEMU 以连接为单位拉起）：把连接上收到的 "seq\\t原文" 行逐行追加到指定文件，按序号去重。

用法：collector.py <目标文件>      （以运行 QEMU 的身份运行；目标文件在 runs/<run_id>/ 下）
节点那边的转发服务会一直保持着连接，所以这里必须逐行即到即写，不能等连接关闭（第一版就是等 EOF，关机才落盘）。
文件里存的也是 "seq\\t原文"，续上一次连接时从文件末尾读出最大序号，只追加比它大的；重复重发无害。
只用标准库。
"""
import os
import sys


def last_seq(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return 0
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        fh.seek(max(0, size - 65536))
        tail = fh.read().split(b"\n")
    best = 0
    for line in tail:
        if line:
            try:
                best = max(best, int(line.split(b"\t", 1)[0]))
            except ValueError:
                pass
    return best


def main():
    target = sys.argv[1]
    highest = last_seq(target)
    stdin = sys.stdin.buffer
    pending = b""
    while True:
        chunk = stdin.read1(65536) if hasattr(stdin, "read1") else stdin.read(1)
        if not chunk:
            break
        pending += chunk
        out = []
        while b"\n" in pending:
            line, pending = pending.split(b"\n", 1)
            head, _, raw = line.partition(b"\t")
            try:
                seq = int(head)
            except ValueError:
                continue
            if seq > highest:
                out.append(head + b"\t" + raw + b"\n")
                highest = seq
        if out:
            with open(target, "ab") as fh:
                fh.writelines(out)
                fh.flush()


if __name__ == "__main__":
    main()
