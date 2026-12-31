#!/usr/bin/env bash
# =============================================================================
# stop.sh —— 停止并移除本包的全部容器与 docker 网络
#   镜像、配置（.env / flags.conf）、代码都保留；再次 scripts/deploy.sh 即可重新启动
#   彻底卸载 = scripts/stop.sh 之后 scripts/unload_images.sh
# 用法：scripts/stop.sh
# 需要：bash、docker、docker compose
# 注意：端口、网络名等用 .env 里的值；部署时若在命令行临时覆盖过，停止时要带同样的覆盖
# =============================================================================
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/common.sh"

check_docker
load_env                                    # 读取 .env：项目名、网络名等要与部署时一致
cd "$PKG_DIR"
info "停止并移除本包的容器与网络（镜像、配置、代码不动）"
compose down --remove-orphans
info "已停止。重新启动：scripts/deploy.sh"
