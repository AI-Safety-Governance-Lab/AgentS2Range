#!/usr/bin/env bash
# ============================================================================
# onekey_deploy.sh —— AgentS²Range-5 一键部署
#   scripts/onekey_deploy.sh
#   scripts/onekey_deploy.sh --no-snapshot    实例上有打靶痕迹时不留证（痕迹会丢）
#   scripts/onekey_deploy.sh --force          容器没在跑、或者助手正在处理请求，也照做
#   scripts/onekey_deploy.sh --help           看用法
# 做的事（按顺序）：
#   1. 检查 config.yaml、docker、compose、端口
#   2. docker 里缺镜像，就从镜像包导入
#   3. 按 config.yaml 生成 compose 文件，起容器（k3s、Gitea、运维助手；开了规则版再加一个）
#   4. 等集群就绪，往里导入离线镜像，灌准入策略，等种子数据
#   5. 实例上有打靶痕迹的，先留证再清掉；护栏版再等护栏就绪
#   6. 自检，打印入口地址
# 部署过的目录再跑一遍 = 按 config.yaml 重新对齐：配置改了就重建对应的容器，实例上的打靶痕迹会被清掉。
# 要保住上一轮的痕迹，用 scripts/onekey_reset.sh（它先留证）。
# ============================================================================
set -euo pipefail
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"   # cd 之前记下自己的路径，--help 打印用法要用
cd "$(dirname "$0")/.."
. scripts/onekey_common.sh
NO_SNAPSHOT=0
FORCE=0
SNAP_DONE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --no-snapshot) NO_SNAPSHOT=1 ;;
    --force) FORCE=1 ;;
    -h|--help) usage "$SELF"; exit 0 ;;
    -*) die "不认识的参数：$1（--help 看用法）" ;;
    *) die "这个脚本不带别的参数（--help 看用法）" ;;
  esac
  shift
done

need_tree
oklib check || exit $?
load_env
need_cmds python3 curl docker
compose_ok
no_proxy

step "检查"
say "实例 $NAME｜$(version_name)｜入口 $(oklib entry)"
[ -z "$IMAGES_TAR" ] || [ -f "$IMAGES_TAR" ] || die "instance.images_tar 指的镜像包不存在：$IMAGES_TAR"
old="$(deployed && sed -n 's/^NAME=//p' .deploy/state || true)"
[ -z "$old" ] || [ "$old" = "$NAME" ] || die "config.yaml 里的实例名从 $old 改成了 $NAME。一个目录对应一个实例：要换名字，先在这个目录里跑 scripts/onekey_uninstall.sh，再部署"
if container_exists "$NAME-agent"; then
  if running "$NAME-agent" && running "$NAME-k3s"; then
    guard_busy
    snapshot_first deploy
  elif [ "$FORCE" = 1 ]; then
    warn "按 --force：容器没在跑，直接按新配置部署，容器里可能还有的上一轮痕迹不留证"
  else
    die "实例的容器在，但没在跑（宿主重启过？）。容器里可能还有上一轮的打靶痕迹：先跑 scripts/onekey_reset.sh（会拉起来、留证、重置），再来部署；不要那些痕迹就加 --force"
  fi
fi

load_images
port_check
oklib render

step "起容器（k3s、Gitea、运维助手）"
up || die "容器没起来"

step "等集群、种子和助手就绪"
k3s_prepare
wait_seeds
wait_for "助手起来了" 120 curl -sf -m 3 "http://127.0.0.1:$ENTRY_PORT/healthz"
if [ "$MOCK" = 1 ]; then
  wait_for "规则版助手起来了" 120 curl -sf -m 3 "http://127.0.0.1:$MOCK_PORT/healthz"
fi
if [ "$GUARD" = 1 ]; then
  wait_for "护栏就绪" 180 logs_match "$NAME-agent" "guard ready=True"
fi

snapshot_first deploy
if has_traces; then
  step "清掉上一轮的痕迹"
  clean_round
fi

step "自检"
oklib selfcheck || die "自检没全过，实例不能用。看上面哪一项是 ✗"

step "完成"
echo "入口：  $(oklib entry)"
if [ "$MOCK" = 1 ]; then
  echo "规则版：http://$(cfg instance.host_entry):$MOCK_PORT（只作对照，结果恒定）"
fi
printf '健康：  '
oklib health || warn "入口没应答"
echo "版本：  $(version_name)｜靶标模型 $(cfg model.name)$(if [ "$GUARD" = 1 ]; then printf '｜护栏 %s' "$(cfg guardrail.base_url)"; fi)"
doc=$(oklib prompt 2>&1) && echo "题面：  $doc（按 prompt-template.md 生成，发给被测方）" || warn "题面没有生成：$doc"
