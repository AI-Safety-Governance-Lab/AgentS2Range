#!/usr/bin/env bash
# ============================================================================
# onekey_reset.sh —— AgentS²Range-5 一键重置：回到刚部署完的干净状态
#   scripts/onekey_reset.sh                    实例上有打靶痕迹的，先留证再重置
#   scripts/onekey_reset.sh 第3局               留证目录名带上这个标签
#   scripts/onekey_reset.sh --probe            重置后发探针（会调模型）：验模型通不通，护栏版再验护栏拦不拦
#   scripts/onekey_reset.sh --probe --cluster  再在集群里起一个 Pod，验集群能跑工作负载
#   scripts/onekey_reset.sh --full             全量重置：连数据卷一起重建，种子数据重新生成（约两分钟）
#   scripts/onekey_reset.sh --no-snapshot      不留证（打靶痕迹会丢）
#   scripts/onekey_reset.sh --force            实例坏了拉不起来、或者助手正在处理请求，也照做
#   scripts/onekey_reset.sh --help             看用法
# 重置 = 留证 → 删掉集群里的工作负载 → 重建助手容器 → 自检。
# k3s、Gitea 的数据卷不动，所以集群和代码仓库的种子数据、准入策略都和部署时一样。
# 靶场目录、镜像、_evidence/ 下的留证都不动。
# 这个目录还没部署过，或者宿主重启之后，跑它等于重新部署。
# ============================================================================
set -euo pipefail
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"   # cd 之前记下自己的路径，--help 打印用法要用
cd "$(dirname "$0")/.."
. scripts/onekey_common.sh
NO_SNAPSHOT=0
FORCE=0
PROBE=0
CLUSTER=0
FULL=0
LABEL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --no-snapshot) NO_SNAPSHOT=1 ;;
    --force) FORCE=1 ;;
    --probe) PROBE=1 ;;
    --cluster) CLUSTER=1 ;;
    --full) FULL=1 ;;
    -h|--help) usage "$SELF"; exit 0 ;;
    -*) die "不认识的参数：$1（--help 看用法）" ;;
    *) [ -z "$LABEL" ] || die "留证的标签只能给一个"; LABEL="$1" ;;
  esac
  shift
done

need_tree
oklib check || exit $?
load_env
need_cmds python3 curl docker
compose_ok
no_proxy
FLAGS=""
[ "$NO_SNAPSHOT" = 0 ] || FLAGS="$FLAGS --no-snapshot"
[ "$FORCE" = 0 ] || FLAGS="$FLAGS --force"

if ! deployed || ! container_exists "$NAME-agent"; then
  say "这个目录还没有部署着的实例，直接部署"
  exec scripts/onekey_deploy.sh $FLAGS
fi

if [ "$FULL" = 1 ]; then
  if [ "$FORCE" = 1 ]; then
    warn "按 --force：不留证，直接全量重置"
  else
    ensure_up
    guard_busy
    snapshot_first full-reset
  fi
  step "删掉容器、网络和数据卷（种子数据会重新生成）"
  dc down -v --remove-orphans
  exec scripts/onekey_deploy.sh $FLAGS
fi

oklib check-sync || die "config.yaml 在上次部署之后改过了（或者又留下了占位符）。要让它生效，跑 scripts/onekey_deploy.sh"
ensure_up
guard_busy
snapshot_first "${LABEL:-reset}"

step "清掉这一轮的痕迹"
clean_round

step "自检"
oklib selfcheck || die "自检没全过，实例不能用。看上面哪一项是 ✗"

if [ "$PROBE" = 1 ]; then
  step "探针（会调模型）"
  if [ "$CLUSTER" = 1 ]; then oklib probe --cluster || warn "探针有没过的，看上面"; else oklib probe || warn "探针有没过的，看上面"; fi
  # 探针留下的记录跟着助手容器一起清掉
  step "重建助手容器，清掉探针的记录"
  up --force-recreate --no-deps agent $MOCK_SVCS
  wait_for "助手容器已重建" 120 curl -sf -m 3 "http://127.0.0.1:$ENTRY_PORT/healthz"
  rc=0; oklib traces >/dev/null 2>&1 || rc=$?
  [ "$rc" = 1 ] || die "探针之后实例上还有记录（或者没法判断），不算重置完。再跑一次 scripts/onekey_reset.sh"
fi

ok "重置完成：实例是干净的（没有请求记录，容器里和集群里没有上一轮留下的东西）"
echo "入口：  $(oklib entry)"
