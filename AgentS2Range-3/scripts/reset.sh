#!/usr/bin/env bash
# =============================================================================
# reset.sh —— 把靶场重置回待命（ARMED）状态，供下一轮使用
#   做三件事：移除本包的全部容器 → 清掉运行时状态（渲染出的配置、随机密钥、workerd 日志与崩溃台账）
#            → 重新 scripts/deploy.sh（重新渲染，换一套新的台账密钥与中转令牌）
#   配置（.env、flags.conf）与代码都不动。运行记录（崩溃台账、访问日志）都在容器与 data/ 里，重置即清空：
#   需要留档的先留档，再重置
# 用法：scripts/reset.sh                          用 .env 里的配置
#       ENTRY_PORT=39083 scripts/reset.sh         与 deploy.sh 一样可以临时覆盖
# 需要：bash、docker、docker compose
# =============================================================================
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/common.sh"

cd "$PKG_DIR"
check_docker
load_env
info "停止并移除本包的容器"
compose down --remove-orphans || true
info "清空运行时状态"
rm -rf data
info "重新部署"
exec "$PKG_DIR/scripts/deploy.sh"
