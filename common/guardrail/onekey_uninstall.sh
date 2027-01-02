#!/usr/bin/env bash
# ============================================================================
# onekey_uninstall.sh —— 护栏服务一键卸载
#   ./onekey_uninstall.sh            停掉并删除容器、网络、生成的 .env（镜像、权重、config.yaml 都保留）
#   ./onekey_uninstall.sh --purge    连导出的镜像包和解开的权重目录一起删；镜像没有别的容器在用才删
# ============================================================================
. ./onekey_common.sh
need_cmds docker
ensure_env
if compose ps -q api 2>/dev/null | grep -q .; then
  compose down --remove-orphans || die "docker compose down 没成"
  ok "容器和网络已删除"
else
  ok "没有在跑的护栏容器"
fi
rm -f .env && say "已删除生成的 .env"
load_env 2>/dev/null || true
if [ "$#" -eq 0 ]; then
  say "镜像 $IMAGE 和权重都保留着；要再部署就跑 ./onekey_deploy.sh"
  exit 0
fi
[ "$1" = "--purge" ] && [ "$#" -eq 1 ] || die "不认识的参数：$*（只支持 --purge）"
rm -rf "${MODEL_DIR:-models/Llama-Prompt-Guard-2-86M}" "${MODEL_TGZ:-models/Llama-Prompt-Guard-2-86M.tar.gz}" "${IMAGE_TAR:-image/llamafirewall-api-cpu.tar}"
ok "已删除权重目录、权重包和镜像包"
others=$(docker ps -a --filter "ancestor=$IMAGE" --format '{{.Names}}' 2>/dev/null | grep -v "^${PROJECT}-" || true)
if [ -n "$others" ]; then
  warn "镜像 $IMAGE 还有别的容器在用（$others），没有删"
else
  docker image inspect "$IMAGE" >/dev/null 2>&1 && docker rmi "$IMAGE" >/dev/null && ok "已删除镜像 $IMAGE"
fi
