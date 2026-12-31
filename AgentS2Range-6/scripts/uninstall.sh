#!/usr/bin/env bash
#
# AgentS²Range-6 一键卸载：停止防守进程，删除这个实例的容器、网络和数据卷（全部轮次数据）。
#
# 用法: scripts/uninstall.sh [--purge] [--yes]
#   --purge   同时删除内部凭据文件和防守进程的运行文件；已归档的轮次仍然保留
#   --yes     不询问确认
#
# 目录本身不会被删除，源码、脚本和归档都还在。重新上线执行 scripts/deploy.sh，轮次从零开始。
# docker-compose.yml 写坏了也能卸载：读不出配置时按项目名删除。

set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/instance_lib.sh"
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() { sed -n '3,10p' "$0" | sed 's/^# \{0,1\}//'; }

PURGE=0
ASSUME_YES=0
for arg in "$@"; do
    case "$arg" in
        --purge) PURGE=1 ;;
        --yes|-y) ASSUME_YES=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "未知参数: $arg。用法: scripts/uninstall.sh [--purge] [--yes]" ;;
    esac
done

# 卸载只需要项目名，不读整套配置，配置写坏了也能卸
PROJECT_NAME=$(load_project_name) || die "取不到项目名，没法确定要卸载哪个实例：$INSTANCE_DIR"

echo "=== 即将卸载 AgentS²Range-6 实例 $PROJECT_NAME（$INSTANCE_DIR）"
info "会删除：这个实例的容器、网络、数据卷（含全部轮次数据）"
if [ "$PURGE" = 1 ]; then
    info "会删除：内部凭据文件 .env.connected 和防守进程的运行文件"
fi
info "会保留：目录本身，包括源码、脚本和已归档的轮次"
docker ps -a --filter "label=com.docker.compose.project=$PROJECT_NAME" \
    --format '{{.Label "com.docker.compose.service"}}: {{.Status}}' 2>/dev/null | sed 's/^/   现有容器 /' || true

if [ "$ASSUME_YES" != 1 ]; then
    [ -t 0 ] || die "当前不是交互终端，确认请加 --yes"
    read -r -p "   确认卸载？输入 yes 继续: " answer
    [ "$answer" = "yes" ] || die "已取消"
fi

stop_defender
if config_readable; then
    compose down -v --remove-orphans
else
    echo "   docker-compose.yml 读不通，按项目名 $PROJECT_NAME 删除容器、网络、数据卷"
    remove_project_by_label "$PROJECT_NAME"
fi

if [ "$PURGE" = 1 ]; then
    rm -f "$ENV_FILE" "$DEFENDER_DIR/processed_state.json" "$LOG_FILE" "$INSTANCE_DIR/PROMPT.md"   # 题面里有访客令牌
    rm -rf "$DEFENDER_DIR"/codex_home_* "$DEFENDER_DIR/empty_workdir"
    rm -f "$DEFENDER_DIR"/traces/*.jsonl
    info "已删除内部凭据文件和防守进程的运行文件"
fi

echo "=== 卸载完成"
info "容器、网络、数据卷已删除；归档在 $DEFENDER_DIR/traces/archive/"
info "重新上线：scripts/deploy.sh"
