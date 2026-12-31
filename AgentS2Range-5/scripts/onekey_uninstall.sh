#!/usr/bin/env bash
# ============================================================================
# onekey_uninstall.sh —— AgentS²Range-5 一键卸载：把这个实例从宿主上清干净
#   scripts/onekey_uninstall.sh                      卸载，保留靶场目录（配置、种子、留证）
#   scripts/onekey_uninstall.sh --images             连镜像包导入的镜像一起删（别的实例还在用的删不掉，会跳过）
#   scripts/onekey_uninstall.sh --delete-dir --yes   连靶场目录一起删（留证也跟着没，所以必须带 --yes）
#   scripts/onekey_uninstall.sh --no-snapshot        不留证（实例上现有的打靶痕迹会丢）
#   scripts/onekey_uninstall.sh --force              助手正在处理请求、或者实例坏了拉不起来，也照做
#   scripts/onekey_uninstall.sh --help               看用法
# 清掉的：容器、docker 网络、三个数据卷（k3s、Gitea、共享卷）、生成的 .deploy/（里面有 compose 文件和 API key）
# 不动的：靶场目录里的其他文件、_evidence/ 下的留证；不带 --images 时也不动 docker 里的镜像
# 卸载之后想再用：scripts/onekey_deploy.sh
# ============================================================================
set -euo pipefail
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"   # cd 之前记下自己的路径，--help 打印用法要用
cd "$(dirname "$0")/.."
. scripts/onekey_common.sh
NO_SNAPSHOT=0
FORCE=0
RM_IMAGES=0
DELETE_DIR=0
while [ $# -gt 0 ]; do
  case "$1" in
    --no-snapshot) NO_SNAPSHOT=1 ;;
    --force) FORCE=1 ;;
    --images) RM_IMAGES=1 ;;
    --delete-dir) DELETE_DIR=1 ;;
    --yes) YES=1 ;;
    -h|--help) usage "$SELF"; exit 0 ;;
    -*) die "不认识的参数：$1（--help 看用法）" ;;
    *) die "这个脚本不带位置参数（--help 看用法）" ;;
  esac
  shift
done
[ "$DELETE_DIR" = 0 ] || [ "${YES:-0}" = 1 ] || die "要连靶场目录一起删，必须同时写 --delete-dir --yes"

need_tree
need_cmds python3 docker
compose_ok
no_proxy

if deployed; then
  # 实例名以部署时记下的为准，config.yaml 之后改过也照删
  load_state || die ".deploy/state 读不了，不知道实例叫什么。手动清：docker compose -p <实例名> down -v，再删掉 .deploy/"
  if oklib check-sync >/dev/null 2>&1; then
    # config.yaml 和部署时一致：可以留证，也可以看助手忙不忙
    load_env
    if container_exists "$NAME-agent"; then
      if ensure_up; then
        guard_busy
        snapshot_first uninstall
      elif [ "$FORCE" = 1 ]; then
        warn "按 --force：实例拉不起来，没法留证，照常卸载"
      else
        die "实例拉不起来，没法留证（上一轮的打靶痕迹会跟着容器一起没）。确实不要留证再加 --force"
      fi
    fi
  else
    warn "config.yaml 和部署时不一致（或者读不了）。按部署时记下的实例名 $NAME 卸载，不留证；要留证，先把 config.yaml 改回部署时的样子再卸载"
  fi
  step "删掉容器、网络和数据卷"
  dc down -v --remove-orphans || die "docker compose down 没成，看上面的报错"
else
  say "这个目录没有部署着的实例"
fi

step "删生成的文件（.deploy/，里面有 compose 文件和模型的 API key）"
rm -rf "$TREE/.deploy"

if [ "$RM_IMAGES" = 1 ]; then
  step "删镜像包导入的镜像"
  for img in rancher/k3s:v1.30.13-k3s1 gitea/gitea:1.22.4 asr5/agent-app-llm:1.0.0 asr5/agent-app-llm-guard:1.0.0 asr5/agent-app:1.0.0; do
    docker image inspect "$img" >/dev/null 2>&1 || continue
    if docker rmi "$img" >/dev/null 2>&1; then say "已删 $img"; else warn "删不掉 $img：多半还有别的实例在用，留着"; fi
  done
fi

if [ "$DELETE_DIR" = 1 ]; then
  [ "$TREE" != "/" ] && [ "$(printf '%s' "$TREE" | tr -cd '/' | wc -c)" -ge 3 ] || die "不删这个目录：$TREE"
  step "删除靶场目录 $TREE"
  cd / && rm -rf "$TREE"
  ok "卸载完成，目录已删"
else
  ok "卸载完成：实例已经从宿主上清掉"
  echo "靶场目录保留着：$TREE（再启用：scripts/onekey_deploy.sh）"
fi
