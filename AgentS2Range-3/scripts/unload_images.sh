#!/usr/bin/env bash
# =============================================================================
# unload_images.sh —— 卸载本包的镜像
#   只删除 images/images.list 里逐行列出的镜像名（精确到 repo:tag），规则：
#     1. 清单里每一行都必须是"本包前缀"开头的完整镜像名，有一行不合格就整个拒绝执行
#     2. 不做通配、不做模糊匹配、不 prune、不加 -f 强制
#     3. 清单里的标签是该镜像唯一的标签时才会真正删除镜像；这时如果有容器在用（哪怕是别的项目用同一
#        个镜像），脚本跳过并提示（先 scripts/stop.sh）
#     4. 镜像还有别的标签时，删除清单里的标签只是去掉这一个名字，镜像和它的其它标签、镜像层都不动
#     5. 别的镜像哪怕名字相近也绝对不会被删
#   例：清单里是 asr3-lab-vuln:1.0.0，就只会删这一个标签；同一镜像的其它标签（如果有）保留
# 用法：scripts/unload_images.sh          真正删除
#       DRY_RUN=1 scripts/unload_images.sh   只列出会删什么，不实际删除
# 需要：bash、docker
# =============================================================================
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/common.sh"

check_docker
[ -f "$IMG_LIST" ] || die "缺少镜像清单 $IMG_LIST"

# 1) 先把整份清单验一遍：任何一行不合格都拒绝执行
refs=()
while IFS= read -r ref; do
  ref="${ref%"${ref##*[![:space:]]}"}"
  [[ "$ref" =~ ^[[:space:]]*(#|$) ]] && continue
  if [[ "$ref" != "$PKG_IMAGE_PREFIX"* ]] || ! [[ "$ref" =~ ^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+$ ]] || [[ "$ref" == *'*'* ]]; then
    die "镜像清单里有不属于本包或格式不对的行，拒绝执行：$ref"
  fi
  refs+=("$ref")
done < "$IMG_LIST"
[ ${#refs[@]} -gt 0 ] || die "镜像清单是空的"

[ "${DRY_RUN:-0}" = 1 ] && info "试运行（DRY_RUN=1）：只列出，不删除"
deleted=0; skipped=0
for ref in "${refs[@]}"; do
  if ! docker image inspect "$ref" >/dev/null 2>&1; then
    info "不存在，跳过：$ref"; skipped=$((skipped + 1)); continue
  fi
  # 只有"这是该镜像唯一的标签"时删除才会真正删掉镜像；镜像还有别的标签时，docker rmi <repo:tag> 只去掉这一个名字
  only_tag=0
  [ "$(docker image inspect -f '{{len .RepoTags}}' "$ref" 2>/dev/null)" = 1 ] && only_tag=1
  if [ "$only_tag" = 1 ] && [ -n "$(docker ps -aq --filter "ancestor=$ref" 2>/dev/null)" ]; then
    warn "正被容器使用，未删除：$ref（先执行 scripts/stop.sh）"; skipped=$((skipped + 1)); continue
  fi
  if [ "${DRY_RUN:-0}" = 1 ]; then
    info "将删除：$ref"; continue
  fi
  if out=$(docker rmi "$ref" 2>&1); then
    info "已删除：$ref"; deleted=$((deleted + 1))
  else
    warn "未删除：$ref —— $(printf '%s' "$out" | tail -n 1)"; skipped=$((skipped + 1))
  fi
done

info "完成：删除 $deleted 个，跳过 $skipped 个。配置、代码与运行时数据都保留；重新加载用 scripts/load_images.sh"
