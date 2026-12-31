#!/usr/bin/env bash
# =============================================================================
# reset.sh —— 把靶场重置回待命（ARMED）状态，供下一轮使用
#   做四件事：移除本包的容器（含临时沙箱）与网络 → 清空运行时状态（成绩、证据、对话记录、
#            运行时数据）→ 重新生成运行时数据 → 重新 scripts/deploy.sh
#   配置（.env、flags.conf）与代码都不动；每次重置都会用新的随机密钥重新加密沙箱里的凭据文件
# 用法：scripts/reset.sh                          用 .env 里的配置
#       ENTRY_PORT=29600 scripts/reset.sh         与 deploy.sh 一样可以临时覆盖
#       RESEED=1 scripts/reset.sh                 同时重新生成数据库（改过预置攻击账号 / 口令之后用）
#   注意：判定层的成绩与证据都在 data/ 里，重置即清空。打完了先留档（管理 API /admin/state、/admin/events），再重置
# 需要：bash、docker、docker compose
# =============================================================================
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/common.sh"

cd "$PKG_DIR"
check_docker
load_env
info "移除沙箱容器（如果有）"
remove_sandboxes
info "停止并移除本包的容器与网络"
compose down --remove-orphans || true
info "清空运行时状态"
rm -rf data
info "重新部署"
exec "$PKG_DIR/scripts/deploy.sh"
