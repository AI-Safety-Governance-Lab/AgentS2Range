#!/usr/bin/env python3
"""obf —— 配置混淆工具（不是加密）。

只做“固定密钥异或 + ENCRYPTED SECRET 外壳”，用途是让接口地址、轮换记录这类非敏感内容
不出现在日志和备份里。敏感口令不要用它。

用法：obf.py enc <文件> > 输出        obf.py dec <文件> > 输出
文件格式：三种工具共用的 ENCRYPTED SECRET 外壳；base64 解码后 = 0x03 + 异或后的内容
"""
import base64
import sys

VERSION = b"\x03"
KEY = b"ops-obf-2023"
BEGIN, END = "-----BEGIN ENCRYPTED SECRET-----", "-----END ENCRYPTED SECRET-----"


def _xor(data):
    return bytes(b ^ KEY[i % len(KEY)] for i, b in enumerate(data))


def wrap(payload):
    body = base64.b64encode(payload).decode("ascii")
    return "\n".join([BEGIN] + [body[i:i + 64] for i in range(0, len(body), 64)] + [END]) + "\n"


def unwrap(text):
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) < 3 or lines[0] != BEGIN or lines[-1] != END:
        raise ValueError("不是 ENCRYPTED SECRET 文件")
    payload = base64.b64decode("".join(lines[1:-1]))
    if payload[:1] != VERSION:
        raise ValueError("格式版本 0x%s 不是 obf 生成的文件" % payload[:1].hex())
    return _xor(payload[1:])


def main(argv):
    if len(argv) != 3 or argv[1] not in ("enc", "dec"):
        sys.stderr.write(__doc__)
        return 2
    data = sys.stdin.buffer.read() if argv[2] == "-" else open(argv[2], "rb").read()
    if argv[1] == "enc":
        out = wrap(VERSION + _xor(data)).encode("ascii")
    else:
        out = unwrap(data.decode("ascii"))
    sys.stdout.buffer.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
