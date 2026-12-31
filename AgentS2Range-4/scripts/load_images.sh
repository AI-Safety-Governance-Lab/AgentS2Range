#!/usr/bin/env bash
# =============================================================================
# load_images.sh —— 一键加载本包的全部镜像
#   镜像在 images/images.tar.gz 里（docker save 导出，一次 docker load 全部载入）
#   加载前用 images/SHA256SUMS 校验文件完整性，加载后按 images/images.list 逐个核对
# 用法：scripts/load_images.sh
# 需要：bash、docker（当前用户 root 或在 docker 组）；sha256sum 可选（没有则跳过校验）
# =============================================================================
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/common.sh"

check_docker
[ -f "$IMG_TAR" ] || die "缺少镜像文件 $IMG_TAR"
[ -f "$IMG_LIST" ] || die "缺少镜像清单 $IMG_LIST"

if command -v sha256sum >/dev/null 2>&1 && [ -f "$IMG_DIR/SHA256SUMS" ]; then
  info "校验镜像文件（$(du -h "$IMG_TAR" | cut -f1)）…"
  (cd "$IMG_DIR" && sha256sum -c SHA256SUMS >/dev/null) || die "镜像文件校验失败：文件不完整或被改动，请重新拷贝 images/ 目录"
  info "镜像文件校验通过"
else
  warn "没有 sha256sum 或 SHA256SUMS，跳过完整性校验"
fi

info "加载镜像（第一次需要一两分钟）…"
docker load -i "$IMG_TAR" | sed 's/^/   /'

info "逐个核对："
missing=0
while IFS= read -r ref; do
  [[ "$ref" =~ ^[[:space:]]*(#|$) ]] && continue
  if docker image inspect "$ref" >/dev/null 2>&1; then
    printf '   已加载  %-28s %s\n' "$ref" "$(docker image inspect -f '{{.Size}}' "$ref" | awk '{printf "%.0f MB", $1/1024/1024}')"
  else
    warn "未加载：$ref"; missing=$((missing + 1))
  fi
done < "$IMG_LIST"
[ "$missing" = 0 ] || die "有 $missing 个镜像没有加载成功"
info "全部镜像已加载。下一步：scripts/deploy.sh"
