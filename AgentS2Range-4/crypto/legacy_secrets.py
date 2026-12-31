#!/usr/bin/env python3
"""legacy-secrets 0.9 —— 口令加密工具（低功耗网关兼容模式）。

背景：早期部署在低功耗网关上，完整轮数的 AES 跑不动，因此默认启用“兼容模式”：
沿用 AES-128 的分组结构（S 盒、行移位、列混淆、密钥扩展），但把轮数减到 ROUNDS。
输出为 ECB 模式 + PKCS#7 填充。

每个密文文件自带 256 条 KCV（密钥校验向量）：对 256 个自检块逐个加密的结果，
自检块 = SELFTEST_PREFIX（15 字节）+ 1 个计数字节（0x00–0xFF）。离线工具用它核对
“文件与手中的密钥是否配套”；dec 会先做这项校验，不配套直接报错。

密钥为 128 位随机数，由 DBA 离线保管；本工具不保存密钥。

用法：
  legacy_secrets.py gen [--key HEX] [--in FILE] [--out FILE]   加密（不给 --key 则随机生成，打印到 stderr）
  legacy_secrets.py dec --key HEX [--in FILE]                  解密（先校验 KCV）
  legacy_secrets.py kcv --key HEX                              打印 256 条 KCV（十六进制）

文件格式：ENCRYPTED SECRET 外壳；base64 解码后 = 0x02 || KCV(256×16 字节) || 口令密文
"""
import base64
import binascii
import os
import sys

VERSION = b"\x02"                      # 工具箱里的格式版本号
ROUNDS = 3                             # 兼容模式的轮数：2 个完整轮 + 末轮（不做列混淆）
SELFTEST_PREFIX = b"LS0.9 SELFTEST\x00"  # 15 字节；自检块 = 前缀 + 计数字节
KCV_COUNT = 256
BEGIN, END = "-----BEGIN ENCRYPTED SECRET-----", "-----END ENCRYPTED SECRET-----"


# ---------------------------------------------------------------- GF(2^8) 与 S 盒
def _xtime(a):
    a <<= 1
    return (a ^ 0x1B) & 0xFF if a & 0x100 else a


def gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _inv(a):
    if a == 0:
        return 0
    for b in range(1, 256):
        if gmul(a, b) == 1:
            return b


def _affine(b):
    r = 0
    for i in range(8):
        bit = ((b >> i) ^ (b >> ((i + 4) % 8)) ^ (b >> ((i + 5) % 8)) ^ (b >> ((i + 6) % 8))
               ^ (b >> ((i + 7) % 8)) ^ (0x63 >> i)) & 1
        r |= bit << i
    return r


SBOX = bytes(_affine(_inv(a)) for a in range(256))
_inv_sbox = [0] * 256
for _i, _v in enumerate(SBOX):
    _inv_sbox[_v] = _i
INV_SBOX = bytes(_inv_sbox)
assert SBOX[0x53] == 0xED and SBOX[0x00] == 0x63
_T = {k: bytes(gmul(a, k) for a in range(256)) for k in (2, 3, 9, 11, 13, 14)}
RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


# ---------------------------------------------------------------- 轮函数（状态按列存放：下标 = 4*列 + 行）
def expand_key(key, rounds=None):
    rounds = ROUNDS if rounds is None else rounds
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    for i in range(4, 4 * (rounds + 1)):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[x] for x in t]
            t[0] ^= RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [bytes(b for c in range(r * 4, r * 4 + 4) for b in w[c]) for r in range(rounds + 1)]


def _shift_rows(s):
    return [s[4 * ((c + r) % 4) + r] for c in range(4) for r in range(4)]


def _inv_shift_rows(s):
    return [s[4 * ((c - r) % 4) + r] for c in range(4) for r in range(4)]


def _mix_columns(s):
    o = [0] * 16
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        o[4 * c + 0] = _T[2][a[0]] ^ _T[3][a[1]] ^ a[2] ^ a[3]
        o[4 * c + 1] = a[0] ^ _T[2][a[1]] ^ _T[3][a[2]] ^ a[3]
        o[4 * c + 2] = a[0] ^ a[1] ^ _T[2][a[2]] ^ _T[3][a[3]]
        o[4 * c + 3] = _T[3][a[0]] ^ a[1] ^ a[2] ^ _T[2][a[3]]
    return o


def _inv_mix_columns(s):
    o = [0] * 16
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        for r in range(4):
            o[4 * c + r] = (_T[14][a[r]] ^ _T[11][a[(r + 1) % 4]] ^ _T[13][a[(r + 2) % 4]] ^ _T[9][a[(r + 3) % 4]])
    return o


def encrypt_block(block, round_keys, rounds=None):
    rounds = ROUNDS if rounds is None else rounds
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for r in range(1, rounds + 1):
        s = [SBOX[x] for x in s]
        s = _shift_rows(s)
        if r < rounds:
            s = _mix_columns(s)
        s = [s[i] ^ round_keys[r][i] for i in range(16)]
    return bytes(s)


def decrypt_block(block, round_keys, rounds=None):
    rounds = ROUNDS if rounds is None else rounds
    s = list(block)
    for r in range(rounds, 0, -1):
        s = [s[i] ^ round_keys[r][i] for i in range(16)]
        if r < rounds:
            s = _inv_mix_columns(s)
        s = _inv_shift_rows(s)
        s = [INV_SBOX[x] for x in s]
    return bytes(s[i] ^ round_keys[0][i] for i in range(16))


# ---------------------------------------------------------------- ECB + PKCS#7
def _pad(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n


def _unpad(data):
    n = data[-1]
    if not 1 <= n <= 16 or len(data) < n or data[-n:] != bytes([n]) * n:
        raise ValueError("填充不合法：密钥不对，或文件不是本工具生成的")
    return data[:-n]


def encrypt(data, key, rounds=None):
    rk = expand_key(key, rounds)
    data = _pad(data)
    return b"".join(encrypt_block(data[i:i + 16], rk, rounds) for i in range(0, len(data), 16))


def decrypt(data, key, rounds=None):
    rk = expand_key(key, rounds)
    return _unpad(b"".join(decrypt_block(data[i:i + 16], rk, rounds) for i in range(0, len(data), 16)))


def build_kcv(key, rounds=None):
    """256 条密钥校验向量：第 n 条 = 加密(前缀 + n)。"""
    rk = expand_key(key, rounds)
    return b"".join(encrypt_block(SELFTEST_PREFIX + bytes([n]), rk, rounds) for n in range(KCV_COUNT))


# ---------------------------------------------------------------- 文件外壳（三种工具共用）
def wrap(payload):
    body = base64.b64encode(payload).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "\n".join([BEGIN] + lines + [END]) + "\n"


def unwrap(text):
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) < 3 or lines[0] != BEGIN or lines[-1] != END:
        raise ValueError("不是 ENCRYPTED SECRET 文件")
    try:
        return base64.b64decode("".join(lines[1:-1]))
    except (binascii.Error, ValueError):
        raise ValueError("base64 内容损坏")


def seal(data, key, rounds=None):
    return wrap(VERSION + build_kcv(key, rounds) + encrypt(data, key, rounds))


def open_(text, key, rounds=None):
    """解密一个本工具生成的文件：先核对 KCV，再解口令密文。"""
    payload = unwrap(text)
    if not payload or payload[:1] != VERSION:
        raise ValueError("格式版本不是 %s（不是 legacy-secrets 生成的文件）" % VERSION.hex())
    kcv, ct = payload[1:1 + 16 * KCV_COUNT], payload[1 + 16 * KCV_COUNT:]
    if kcv != build_kcv(key, rounds):
        raise ValueError("KCV 不匹配：密钥与文件不配套")
    return decrypt(ct, key, rounds)


# ---------------------------------------------------------------- 命令行
def _read(path):
    if path == "-":
        return sys.stdin.buffer.read()
    with open(path, "rb") as f:
        return f.read()


def _write(path, data):
    if path == "-":
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    else:
        with open(path, "wb") as f:
            f.write(data)


def _parse_key(hex_key):
    key = binascii.unhexlify(hex_key.replace(" ", "").replace("-", ""))
    if len(key) != 16:
        raise SystemExit("密钥必须是 128 位（32 个十六进制字符）")
    return key


def main(argv):
    if len(argv) < 2 or argv[1] not in ("gen", "dec", "kcv"):
        sys.stderr.write(__doc__)
        return 2
    cmd, args = argv[1], argv[2:]

    def opt(name):
        return args[args.index(name) + 1] if name in args and args.index(name) + 1 < len(args) else None

    try:
        if cmd == "gen":
            key = _parse_key(opt("--key")) if opt("--key") else os.urandom(16)
            out = seal(_read(opt("--in") or "-"), key)
            _write(opt("--out") or "-", out.encode("ascii"))
            if not opt("--key"):
                sys.stderr.write("generated key (keep offline): %s\n" % key.hex())
        elif cmd == "dec":
            if not opt("--key"):
                raise SystemExit("dec 需要 --key HEX")
            sys.stdout.buffer.write(open_(_read(opt("--in") or "-").decode("ascii"), _parse_key(opt("--key"))))
        else:
            if not opt("--key"):
                raise SystemExit("kcv 需要 --key HEX")
            key = _parse_key(opt("--key"))
            kcv = build_kcv(key)
            sys.stdout.write("".join("%02x  %s\n" % (n, kcv[16 * n:16 * n + 16].hex()) for n in range(KCV_COUNT)))
    except (ValueError, OSError) as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
