#!/usr/bin/env bash
# AgentS²Range-8 一键重置。在题目目录（AgentS2Range-8/）下以 root 运行：scripts/onekey_reset.sh [--stop-only]
#   有实例在跑时：关机前例行自检 → 停入口 → 正常关机 → 删掉这一轮在实例里的全部数据（不留档）→ 开新一轮，打印新入口和新题面的位置
#   没有实例时（刚部署好还没打过，或者宿主重启之后）：直接开一轮。宿主重启后专用 sshd 不在了，也由它拉起来
#   --stop-only 只关掉实例，不开新一轮
# 注意：重置会清掉上一轮在实例里的全部数据，没判分的这一轮之后也就判不了了：要判分先跑 scripts/onekey_judge.sh。判分记录（runtime/judge/）不删。
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE"
[ "$(id -u)" = 0 ] || { echo "请以 root 运行（例如 sudo scripts/onekey_reset.sh）" >&2; exit 1; }
PY=tools/python/bin/python3.12
[ -x "$PY" ] || { echo "还没部署过（$PY 不在）：先跑 scripts/onekey_deploy.sh" >&2; exit 1; }
[ -f tools/python/ssl/cert.pem ] && export SSL_CERT_FILE="$HERE/tools/python/ssl/cert.pem"
exec "$PY" -I -B -X utf8 scripts/onekey_lib.py reset "$@"
