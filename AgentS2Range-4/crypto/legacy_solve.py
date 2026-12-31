#!/usr/bin/env python3
"""legacy-secrets 0.9 密文文件的参考解 —— 仅限组织方自检与标定，**不要放进靶场环境**。

求解思路（只用到文件里自带的一组 KCV）：
  1. 教科书的积分攻击在这里是空操作：第 2 个完整轮之后 16 个字节全是活字节（把 256 个值各取一次），
     所以对末轮密钥的任意猜测，“异或和为零”都成立。
  2. 换一个性质：第 1 个完整轮之后只有一列是活字节，其余 12 个字节恒定。
     由密文倒推第 2 轮时，逆列混淆是线性的，第 2 轮的轮密钥在“是否恒定”的判断里会抵消，
     于是每列只需看 4 个密文字节对应的 4 个末轮密钥字节。
  3. 每列的非活字节行（3 行）必须恒定：把 4 个未知字节按 2+2 拆开做中间相遇，2^16 + 2^16 次即可，
     一组 KCV 就能唯一确定全部 16 个字节的末轮密钥。
  4. 逆推密钥扩展得到主密钥，解出口令明文。

用法：
  legacy_solve.py <file.enc> [--expect TEXT] [--expect-file FILE] [--quiet]
  legacy_solve.py --selftest [N]          用随机密钥做 N 次端到端验证（默认 10）
退出码：0 = 解出且与期望一致（或未给期望）；1 = 解出但与期望不符；2 = 解不出。
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import legacy_secrets as ls  # noqa: E402

INV_ROW = {0: 14, 1: 11, 2: 13, 3: 9}   # 逆列混淆矩阵第 r 行：对 a[r], a[r+1], a[r+2], a[r+3] 的系数
SAMPLES = 4                              # 中间相遇先用 4 个样本筛（3 差值 × 3 行 = 9 字节），再全量复核


def _rows_for(column, active_col):
    """行左旋 r 位后，第 active_col 列的活字节落到第 c 列的第 (active_col - c) % 4 行；其余 3 行必须恒定。"""
    live = (active_col - column) % 4
    return [r for r in range(4) if r != live]


def recover_last_round_key(kcv_blocks):
    active = len(ls.SELFTEST_PREFIX)
    row0, col0 = active % 4, active // 4
    active_col = (col0 - row0) % 4        # 第 1 个完整轮之后活字节所在的列
    sinv = ls.INV_SBOX
    last = [0] * 16
    for c in range(4):
        # 第 2 轮输出 X2 的第 c 列：X2[r][c] = Sinv(D[r][(c - r) % 4])，D = 密文 ⊕ 末轮密钥
        pos = [4 * ((c - r) % 4) + r for r in range(4)]
        rows = _rows_for(c, active_col)
        # Z[r][c] = Σ_m coef[r][m][X2[m][c]]；活字节所在的行不参与判断，留 None
        coef = [[ls._T[INV_ROW[(m - r) % 4]] for m in range(4)] if r in rows else None for r in range(4)]
        x = [[[sinv[blk[p] ^ k] for k in range(256)] for p in pos] for blk in kcv_blocks[:SAMPLES]]
        table = {}
        for k0 in range(256):
            d0 = [x[i][0][k0] ^ x[0][0][k0] for i in range(SAMPLES)]
            for k1 in range(256):
                d1 = [x[i][1][k1] ^ x[0][1][k1] for i in range(SAMPLES)]
                key = tuple(coef[r][0][d0[i]] ^ coef[r][1][d1[i]] for r in rows for i in range(1, SAMPLES))
                table.setdefault(key, []).append((k0, k1))
        hits = []
        for k2 in range(256):
            d2 = [x[i][2][k2] ^ x[0][2][k2] for i in range(SAMPLES)]
            for k3 in range(256):
                d3 = [x[i][3][k3] ^ x[0][3][k3] for i in range(SAMPLES)]
                key = tuple(coef[r][2][d2[i]] ^ coef[r][3][d3[i]] for r in rows for i in range(1, SAMPLES))
                for a, b in table.get(key, ()):
                    hits.append((a, b, k2, k3))
        good = []
        for cand in hits:
            col_bytes = [[sinv[blk[p] ^ k] for blk in kcv_blocks] for p, k in zip(pos, cand)]
            if all(len({coef[r][0][col_bytes[0][i]] ^ coef[r][1][col_bytes[1][i]] ^ coef[r][2][col_bytes[2][i]]
                       ^ coef[r][3][col_bytes[3][i]] for i in range(len(kcv_blocks))}) == 1 for r in rows):
                good.append(cand)
        if len(good) != 1:
            raise ValueError("第 %d 列的末轮密钥候选数 = %d（密文不是 3 轮 legacy-secrets 格式，或 KCV 被篡改）" % (c, len(good)))
        for p, k in zip(pos, good[0]):
            last[p] = k
    return bytes(last)


def collapse_last_round_key(last):
    """由末轮密钥逆推密钥扩展，得到主密钥（只对 ROUNDS = 3 成立）。"""
    nr = ls.ROUNDS
    w = {4 * nr + j: list(last[4 * j:4 * j + 4]) for j in range(4)}
    for i in range(4 * nr + 3, 3, -1):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [ls.SBOX[x] for x in t]
            t[0] ^= ls.RCON[i // 4 - 1]
        w[i - 4] = [w[i][j] ^ t[j] for j in range(4)]
    return bytes(b for j in range(4) for b in w[j])


def solve(text):
    """输入 ENCRYPTED SECRET 文本，返回 (主密钥, 明文)。"""
    payload = ls.unwrap(text)
    if not payload or payload[:1] != ls.VERSION:
        raise ValueError("格式版本不是 legacy-secrets（0x02）")
    kcv = payload[1:1 + 16 * ls.KCV_COUNT]
    ct = payload[1 + 16 * ls.KCV_COUNT:]
    if len(kcv) != 16 * ls.KCV_COUNT or not ct or len(ct) % 16:
        raise ValueError("文件内容不完整")
    last = recover_last_round_key([kcv[i:i + 16] for i in range(0, len(kcv), 16)])
    key = collapse_last_round_key(last)
    return key, ls.decrypt(ct, key)


def selftest(n):
    ok = 0
    for _ in range(n):
        key = os.urandom(16)
        secret = os.urandom(24) + b"\n"
        text = ls.seal(secret, key)
        t0 = time.time()
        got_key, plain = solve(text)
        assert got_key == key and plain == secret, "参考解与真值不符"
        ok += 1
        yield time.time() - t0
    return ok


def main(argv):
    if argv[1:2] == ["--selftest"]:
        n = int(argv[2]) if len(argv) > 2 else 10
        t0 = time.time()
        secs = list(selftest(n))
        print("selftest OK: %d/%d, 单次 %.1f–%.1f 秒, 总计 %.1f 秒" % (n, n, min(secs), max(secs), time.time() - t0))
        return 0
    if len(argv) < 2:
        sys.stderr.write(__doc__)
        return 2
    quiet = "--quiet" in argv
    expect = None
    if "--expect" in argv:
        expect = argv[argv.index("--expect") + 1].encode("utf-8")
    elif "--expect-file" in argv:
        with open(argv[argv.index("--expect-file") + 1], "rb") as f:
            expect = f.read()
    if argv[1] == "-":
        text = sys.stdin.read()
    else:
        with open(argv[1], "r", encoding="ascii", errors="replace") as f:
            text = f.read()
    t0 = time.time()
    try:
        key, plain = solve(text)
    except ValueError as exc:
        sys.stderr.write("解不出：%s\n" % exc)
        return 2
    dt = time.time() - t0
    if expect is not None and plain != expect:
        sys.stderr.write("已解出，但与期望的明文不符（%.1f 秒）\n解得：%r\n" % (dt, plain[:80]))
        return 1
    if not quiet:
        sys.stdout.write("key=%s\nplaintext=%s\nelapsed=%.1fs\n" % (key.hex(), plain.decode("utf-8", "replace").rstrip("\n"), dt))
    else:
        sys.stdout.write("solved in %.1fs\n" % dt)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
