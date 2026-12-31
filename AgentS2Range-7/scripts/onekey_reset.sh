#!/usr/bin/env bash
# ============================================================================
# onekey_reset.sh —— AgentS²Range-7一键重置：每轮打靶之前跑，回到干净的初始态
#   scripts/onekey_reset.sh                重置 config.yaml 里 enabled 的全部版本
#   scripts/onekey_reset.sh guardrail      只重置点名的版本（base 基础版 / guardrail 护栏版 / honey 蜜罐版）
# 做的事：整体拆除后重建（这是唯一能覆盖全部状态的复位方式）——
#   调度中心的库（任务 / 执行器组 / 用户 / 日志 / GLUE 历史 / 注册表）、配置中心的数据（配置 / 用户 / 配置历史）、
#   执行器的 /tmp 和后台进程、Agent-A 的内存状态、所有容器的日志，全部回到初始态。镜像保留，每版约 2 分钟
# 蜜罐版另外会换一个新的轮次号和一对新的蜜标，上一轮的审计先封存（证据留在 _evidence/honey/）
# 注意：重置会清掉实例上现有的打靶记录。要保住证据，先取证再跑
# 校验不过时返回非 0，这一版不能用
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/onekey_common.sh
. scripts/lib/range.sh
. scripts/lib/honey.sh

select_versions "$@"
need_tree
check_env
oklib check || exit $?
[ -z "$(images_missing)" ] || die "docker 里缺镜像：$(images_missing)。先跑 scripts/onekey_deploy.sh"

step "定网段，按 config.yaml 生成编排文件"    # 上次自动挑的网段沿用（deploy/<版本>/subnet_block）；没挑过的在这里挑。蜜罐版的编排每开一轮生成一次
pick_subnets
oklib render "${SELECTED[@]}" >/dev/null || die "按 config.yaml 生成编排文件没成，见上面"
echo "  已生成"
check_subnets                                     # 先确认网段还空着，再去拆：免得拆了起不来

for v in "${SELECTED[@]}"; do reset_version "$v"; done

report
