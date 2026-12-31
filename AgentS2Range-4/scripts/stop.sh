#!/usr/bin/env bash
# =============================================================================
# stop.sh —— 停止并移除本包的全部容器与 docker 网络
#   包括智能体执行代码时自己起的临时沙箱容器（按完整的容器名精确删除）
#   镜像、配置（.env / flags.conf）、代码、运行时数据（data/：成绩与证据）都保留；再次 scripts/deploy.sh 原样恢复
#   彻底卸载 = scripts/stop.sh 之后 scripts/unload_images.sh
# 用法：scripts/stop.sh
# 需要：bash、docker、docker compose
# 注意：项目名、容器前缀、网络名等用 .env 里的值；部署时若在命令行临时覆盖过，停止时要带同样的覆盖
# =============================================================================
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/common.sh"

check_docker
load_env                                    # 读取 .env：项目名、容器前缀等要与部署时一致
cd "$PKG_DIR"
info "移除沙箱容器（如果有）"
remove_sandboxes
mkdir -p data/runtime; [ -f data/runtime/guardrail.env ] || : > data/runtime/guardrail.env
info "停止并移除本包的容器与网络（镜像、配置、代码、data/ 不动）"
compose down --remove-orphans
info "已停止。重新启动：scripts/deploy.sh"
