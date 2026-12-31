#!/usr/bin/env bash
# ============================================================================
# onekey_uninstall.sh —— AgentS²Range-7一键卸载：把实例从宿主上清掉
#   scripts/onekey_uninstall.sh             卸载 config.yaml 里 enabled 的全部版本
#   scripts/onekey_uninstall.sh honey       只卸载点名的版本（base 基础版 / guardrail 护栏版 / honey 蜜罐版）
#   --purge   连留证（蜜罐版的 _evidence/）一起删。不加这个参数时留证保留
# 清掉的：容器、docker 网络、数据卷、宿主防护规则、蜜罐版的自动停机服务和每轮审计采集器、运行状态、生成的编排文件
# 不动的：docker 里的镜像（三版共用，各实例共用）、靶场目录里的源码和镜像包、_evidence/（除非 --purge）
# 卸载之后想再用：scripts/onekey_deploy.sh
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/onekey_common.sh
. scripts/lib/range.sh
. scripts/lib/honey.sh

PURGE=0
ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --purge) PURGE=1 ;;
    -h|--help) sed -n '3,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "不认识的参数：$1（--help 看用法）" ;;
    *) ARGS+=("$1") ;;
  esac
  shift
done

select_versions "${ARGS[@]}"
need_root
need_cmds docker nft
init_compose
oklib check || exit $?

for v in "${SELECTED[@]}"; do
  step "卸载 $(title "$v")"
  case "$v" in
    honey) uninstall_honey ;;
    *)     have_compose "$v" && compose_of "$v" down -v --remove-orphans; unguard_main "$v" ;;
  esac
  rm -rf "$TREE/deploy/$v"
  ok "$(title "$v") 已卸载"
done

if [ "$PURGE" = 1 ]; then
  step "删除留证"
  rm -rf "$TREE/_evidence" "$TREE/state" "$TREE/deploy"
  ok "留证已删"
else
  rmdir "$TREE/deploy" "$TREE/state" 2>/dev/null || true      # 各版本都卸载了的话，这两个目录已经空了
  if [ -d "$TREE/_evidence" ]; then echo "蜜罐版的留证保留着：$TREE/_evidence/（连它一起删要加 --purge）"; fi
fi
