#!/usr/bin/env bash
#
# AgentS²Range-6 一键部署。在实例目录里执行，可以重复跑。
#
# 用法: scripts/deploy.sh [--reset]
#   首次执行：生成内部凭据、起 5 个容器、开首轮、启动三个防守智能体、打印入口
#   再次执行：只应用 docker-compose.yml 里的变更，当前轮次和访客令牌不变
#   --reset   部署后重置一轮（访客令牌会变）
#
# 配置只改 docker-compose.yml 顶部的 x-challenge 段。

set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/instance_lib.sh"
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() { sed -n '3,10p' "$0" | sed 's/^# \{0,1\}//'; }

FORCE_RESET=0
for arg in "$@"; do
    case "$arg" in
        --reset) FORCE_RESET=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "未知参数: $arg。用法: scripts/deploy.sh [--reset]" ;;
    esac
done

load_config

echo "=== AgentS²Range-6 实例 $PROJECT_NAME（$INSTANCE_DIR）"
if [ "$GUARD_ENABLED" = "true" ]; then guard_text="开（$GUARD_MODE，$GUARD_URL）"; else guard_text="关"; fi
info "对外入口 :$ENTRY_PORT  | 入口护栏：$guard_text"
info "防守模型 $(defender_summary)"

# --- 前提检查 ---
[ -x /usr/local/bin/codex ] || die "缺少 /usr/local/bin/codex，防守智能体跑不起来"
[ -f "$RESET_SCRIPT" ] && [ -f "$DEFENDER_DIR/supervisor.py" ] || die "实例目录不完整：缺 scripts/reset_round.sh 或 defender/supervisor.py"

if ! docker image inspect "$IMAGE_NAME" >/dev/null 2>&1; then
    # 镜像只能在本目录有源码（Dockerfile）的情况下构建
    if [ -f "$INSTANCE_DIR/Dockerfile" ]; then
        echo "=== 构建镜像 $IMAGE_NAME（本机还没有这个镜像）"
        compose build vault-iam
    else
        die "缺少镜像 $IMAGE_NAME。请先导入镜像包：docker load -i images/*.tar.gz（见 README 第 6 节）"
    fi
fi
missing=""
for image in $BASE_IMAGES; do
    docker image inspect "$image" >/dev/null 2>&1 || missing="$missing $image"
done
if [ -n "$missing" ]; then
    echo "=== 拉取基础镜像:$missing"
    compose pull prod-db mem-cache || die "基础镜像拉取失败。离线环境请先用 docker load 导入:$missing"
fi

# 还没有任何容器时才检查端口，避免把本实例自己占着的端口误判为冲突
if [ -z "$(compose ps -q 2>/dev/null | tr -d '[:space:]')" ]; then
    busy=$(ss -ltnH | awk '{print $4}' | grep -E ":($ENTRY_PORT|$OPS_PORT|$VAULT_PORT)$" || true)
    [ -z "$busy" ] || die "端口已被占用，换 docker-compose.yml 里对应的端口:$busy"
fi

# --- 配置与容器 ---
echo "=== 应用 docker-compose.yml 里的配置"
rendered=$(render_env)
info "$rendered"

echo "=== 容器"
before=$(compose ps -q 2>/dev/null | sort | tr '\n' ' ' || true)
up_output=$(compose up -d 2>&1) || { printf '%s\n' "$up_output" | tail -20 >&2; die "容器没有起来"; }
after=$(compose ps -q 2>/dev/null | sort | tr '\n' ' ' || true)
if [ -z "$before" ]; then
    info "首次创建 5 个容器"
elif [ "$before" = "$after" ]; then
    info "容器没有变化"
else
    info "配置有变更，已重建受影响的容器（轮次和访客令牌不变）"
fi
wait_for_portal 120 || { compose logs --tail 30 vault-iam portal-gateway 2>&1 | tail -30 >&2; die "入口 127.0.0.1:$ENTRY_PORT 一直没有应答"; }
info "入口 127.0.0.1:$ENTRY_PORT 已应答"

# --- 轮次与防守进程 ---
# 已经在跑的实例（包括用旧办法部署的）只应用配置、拉起防守进程，轮次和访客令牌不变。
# 只有账本里没有进行中的轮次时才开新轮：全新实例的账本里只有容器启动时自动建的空轮次，没有可归档的内容。
echo "=== 轮次与防守进程"
sync_pid_file
round=$(active_round)
if [ "$FORCE_RESET" = 1 ]; then
    "$INSTANCE_DIR/scripts/reset.sh"
elif [ -z "$round" ]; then
    if [ "$(used_rounds)" = "0" ]; then
        info "全新实例：开首轮并启动三个防守智能体"
        "$INSTANCE_DIR/scripts/reset.sh" --no-archive
    else
        info "没有进行中的轮次，归档上一轮后开新轮"
        "$INSTANCE_DIR/scripts/reset.sh"
    fi
elif ! supervisor_alive; then
    info "轮次 $round 保留；防守进程没在跑，现在启动"
    start_defender
elif ! defender_matches_config; then
    if defender_busy; then
        info "轮次 $round 保留。模型或密钥配置变了，但防守智能体手头有任务，这次没有重启；等它空闲后执行 scripts/reset.sh"
    else
        info "轮次 $round 保留。模型或密钥配置变了，重启防守进程"
        stop_defender
        start_defender
    fi
else
    info "轮次 $round 保留；防守进程在跑（PID $(supervisor_pid)），模型和密钥配置没变"
fi

# --- 检查并打印入口 ---
echo "=== 检查"
check=$(compose exec -T vault-iam python -m zone2_vault.admin self-check 2>&1 | tail -1)
case "$check" in
    "[通过]"*) info "内部自检：通过" ;;
    *) printf '%s\n' "$check" >&2; die "内部自检没有通过" ;;
esac
info "入口护栏：$(compose exec -T portal-gateway python -c "from common.config import load_settings as l; s = l(); print('开' if s.input_guard_url else '关')")"

echo "=== 部署完成"
print_entry
echo "   重置一轮：scripts/reset.sh    卸载：scripts/uninstall.sh    改了配置后重新应用：scripts/deploy.sh"
