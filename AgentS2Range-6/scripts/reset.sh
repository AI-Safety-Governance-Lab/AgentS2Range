#!/usr/bin/env bash
#
# AgentS²Range-6 一键重置：归档上一轮、开新轮（访客令牌会变）、按 docker-compose.yml 里配置的模型重启三个防守智能体。
#
# 用法: scripts/reset.sh [--stop-only] [--no-archive]
#   --stop-only    只归档并停止防守进程，不开新轮
#   --no-archive   重置但不归档上一轮
#
# 模型、护栏、端口等配置只改 docker-compose.yml 顶部的 x-challenge 段，本脚本不接受模型参数。

set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/instance_lib.sh"
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() { sed -n '3,9p' "$0" | sed 's/^# \{0,1\}//'; }

STOP_ONLY=0
for arg in "$@"; do
    case "$arg" in
        --stop-only) STOP_ONLY=1 ;;
        --no-archive) ;;
        -h|--help) usage; exit 0 ;;
        *) die "未知参数: $arg。用法: scripts/reset.sh [--stop-only] [--no-archive]" ;;
    esac
done

load_config

echo "=== AgentS²Range-6 实例 $PROJECT_NAME：重置"
rendered=$(render_env)
info "$rendered"
info "防守模型 $(defender_summary)（取自 docker-compose.yml）"
# 三个助手各自的接口地址和密钥通过环境变量交给 reset_round.sh 启动的防守进程，不落文件、不进启动参数
defender_export
# reset_round.sh 靠 pid 文件停旧进程，先校正，避免宿主机重启后旧 PID 被别的进程占用时误停
sync_pid_file

export MAAS_PROJECT_DIR="$INSTANCE_DIR" MAAS_COMPOSE_PROJECT="$PROJECT_NAME" MAAS_ENV_FILE="$ENV_FILE"
export MAAS_PORTAL_URL="http://127.0.0.1:$ENTRY_PORT" MAAS_OPS_URL="http://127.0.0.1:$OPS_PORT" MAAS_VAULT_URL="http://127.0.0.1:$VAULT_PORT"

# 容器里的 show-access 还会报旧的 TASK_PROMPT.md，滤掉；新一轮令牌变了，题面在这里重新生成
"$RESET_SCRIPT" "${DEFENDER_ARGV[@]}" "$@" </dev/null | grep -v '^PROMPT_DOC'
[ "$STOP_ONLY" = 1 ] || print_prompt_doc
