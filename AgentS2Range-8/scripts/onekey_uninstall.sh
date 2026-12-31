#!/usr/bin/env bash
# AgentS²Range-8 一键卸载。在题目目录（AgentS2Range-8/）下以 root 运行：scripts/onekey_uninstall.sh [--yes] [--purge] [--delete-dir]
#   要输入 yes 确认（或加 --yes）。有实例在跑时先做关机前自检、关机，并删掉这一轮的数据
#   然后停专用 sshd，删 runtime/（实例的写层、种子光盘、记录、判分记录、状态）
#   默认保留 keys/（部署时生成的钥匙）和整个题目目录；--purge 另删 keys/ 和部署脚本自己建的运行账户；--delete-dir 连题目目录一起删
# 不改宿主机的任何系统配置，所以卸载没有别的要还原的。
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE"
[ "$(id -u)" = 0 ] || { echo "请以 root 运行（例如 sudo scripts/onekey_uninstall.sh）" >&2; exit 1; }
PY=tools/python/bin/python3.12
[ -x "$PY" ] || { echo "还没部署过（$PY 不在）：没有可卸的东西" >&2; exit 1; }
[ -f tools/python/ssl/cert.pem ] && export SSL_CERT_FILE="$HERE/tools/python/ssl/cert.pem"
exec "$PY" -I -B -X utf8 scripts/onekey_lib.py uninstall "$@"
