#!/usr/bin/env bash
# ============================================================================
# onekey_deploy.sh —— AgentS²Range-7一键部署
#   scripts/onekey_deploy.sh                部署 config.yaml 里 enabled 的全部版本
#   scripts/onekey_deploy.sh base honey     只部署点名的版本（base 基础版 / guardrail 护栏版 / honey 蜜罐版）
# 做的事（按顺序）：
#   1. 检查 config.yaml 和这台机器的环境（root、docker、compose、nft、python3、systemd）
#   2. 定网段：config.yaml 里写了 subnet_block 的版本用写的；没写的从私网里自动挑一段空闲的（挑一次，重置不变）
#   3. 预检：端口有没有被占、网段和宿主现有网络冲不冲突、docker 的代理配置
#   4. docker 里缺镜像就从镜像包导入
#   5. 逐版部署。和重置是同一套流程：拆除 → 创建 → 挂宿主防护 → 启动 → 等就绪 → 校验
#   6. 报出入口地址
# 注意：部署会清掉实例上现有的打靶记录。要保住证据，先取证再跑
# 配置都在 config.yaml 里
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

step "定网段，按 config.yaml 生成编排文件"    # 蜜罐版的编排每开一轮生成一次，这里先生成它的参数文件
pick_subnets
oklib render "${SELECTED[@]}" >/dev/null || die "按 config.yaml 生成编排文件没成，见上面"
echo "  已生成"

preflight
load_images

for v in "${SELECTED[@]}"; do reset_version "$v"; done

report
