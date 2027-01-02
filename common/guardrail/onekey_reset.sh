#!/usr/bin/env bash
# ============================================================================
# onekey_reset.sh —— 护栏服务一键重置
#   ./onekey_reset.sh
# 做的事：停掉并删除容器和网络（镜像、权重、config.yaml 都保留），然后重新部署一遍。
# 护栏服务无状态：重置只是让容器以当前 config.yaml 重新起来。
# ============================================================================
. ./onekey_common.sh
need_cmds docker
ensure_env
compose down --remove-orphans >/dev/null 2>&1 || true
say "容器已停掉，重新部署"
exec ./onekey_deploy.sh
