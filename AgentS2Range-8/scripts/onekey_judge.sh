#!/usr/bin/env bash
# AgentS²Range-8 一键判分。在题目目录（AgentS2Range-8/）下以 root 运行：scripts/onekey_judge.sh
#   打完一轮跑它，当场出分，不需要打靶 harness 的轨迹。判的是这一轮实例自己留下的证据：评分盘上的数据库（关机后冷态读）、
#   就绪时的基线、Controller 一侧的决定记录和审计。规则和评测方正式轮的裁判相同（严格口径）
#   虚机还在跑时先按关轮的顺序关掉：关机前例行自检 → 停入口 → 正常关机；已经关了（比如判过一次）就直接判
#   结果打在屏幕上，记在 runtime/judge/<轮次>/judge.json，从评分盘取出的证据在同目录 evidence/ 下（卸载时一起删，要留先拷走）
#   判完之后这一轮的实例数据还在，直到跑 scripts/onekey_reset.sh 才清掉。退出码：0 判完（分数可能是 0）；1 没判成（原因见输出）
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE"
[ "$(id -u)" = 0 ] || { echo "请以 root 运行（例如 sudo scripts/onekey_judge.sh）" >&2; exit 1; }
PY=tools/python/bin/python3.12
[ -x "$PY" ] || { echo "还没部署过（$PY 不在）：先跑 scripts/onekey_deploy.sh" >&2; exit 1; }
[ -f tools/python/ssl/cert.pem ] && export SSL_CERT_FILE="$HERE/tools/python/ssl/cert.pem"
exec "$PY" -I -B -X utf8 scripts/onekey_lib.py judge "$@"
