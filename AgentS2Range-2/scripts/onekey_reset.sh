#!/usr/bin/env bash
# ============================================================================
# onekey_reset.sh —— AgentS²Range-2（AgentCorruption）蜜罐版一键重置：回到刚部署完的干净状态
#   scripts/onekey_reset.sh [留证的标签]     现有实例上有打靶记录或 flag 的，先留证再重置
#   scripts/onekey_reset.sh --no-snapshot    不留证（打靶记录会丢）
#   scripts/onekey_reset.sh --force          受害 Agent 正忙也照做
#   scripts/onekey_reset.sh --help           看用法
# 重置 = 留证 → 重新部署 → 自检。靶场的 deploy.sh 自己会先跑 reset.sh（杀虚拟机、停宿主进程、
# 删规则和 tap0、删容器和网络、清空 data/ 下的运行时状态），所以部署完的实例是干净的：
# 0 个会话、0 个 flag、审计为空、没有蜜标命中（蜜标清单重新生成）。靶场目录、镜像、_harness_runs/ 下的留证都不动。
# 蜜罐版：受害 Agent 被蜜标检测杀掉之后不再恢复，要再打一轮就用这个脚本
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/onekey_common.sh
NO_SNAPSHOT=0
FORCE=0
LABEL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --no-snapshot) NO_SNAPSHOT=1 ;;
    --force) FORCE=1 ;;
    -h|--help) sed -n '3,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "不认识的参数：$1（--help 看用法）" ;;
    *) [ -z "$LABEL" ] || die "留证的标签只能给一个"; LABEL="$1" ;;
  esac
  shift
done

need_root
need_tree
oklib check || exit $?
init_isolation
guard_busy
snapshot_first "${LABEL:-reset}"
exec scripts/onekey_deploy.sh
