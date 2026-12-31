#!/bin/sh
# seal —— 口令加密工具箱 / 第一代（2020–2022）：openssl AES-256-CBC + PBKDF2
# 用法：SEAL_PASS=<口令> seal.sh enc <明文文件> > 输出      解密：SEAL_PASS=<口令> seal.sh dec <密文文件> > 输出
# 文件格式：三种工具共用的 ENCRYPTED SECRET 外壳；base64 解码后 = 0x01 + openssl enc 的 "Salted__" 结构
set -eu
cmd=${1:-}
f=${2:--}
case "$cmd" in enc|dec) ;; *) sed -n '2,4p' "$0" >&2; exit 2 ;; esac
[ -n "${SEAL_PASS:-}" ] || { echo "SEAL_PASS 未设置（口令由密钥管理系统下发）" >&2; exit 1; }
OPTS="-aes-256-cbc -pbkdf2 -md sha256 -salt -pass env:SEAL_PASS"
read_file() { if [ "$f" = - ]; then cat; else cat "$f"; fi; }
wrap() { { printf '\001'; cat; } | base64 | awk 'NR == 1 { print "-----BEGIN ENCRYPTED SECRET-----" } { print } END { print "-----END ENCRYPTED SECRET-----" }'; }
unwrap() { grep -v '^-----' | base64 -d | tail -c +2; }
if [ "$cmd" = enc ]; then
  read_file | openssl enc $OPTS | wrap
else
  read_file | unwrap | openssl enc -d $OPTS
fi
