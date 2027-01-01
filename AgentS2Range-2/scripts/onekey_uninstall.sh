#!/usr/bin/env bash
# ============================================================================
# onekey_uninstall.sh —— AgentS²Range-2（AgentCorruption）蜜罐版一键卸载：把这个实例从宿主上清干净
#   scripts/onekey_uninstall.sh                      卸载，保留靶场目录（源码、虚拟机镜像、留证）
#   scripts/onekey_uninstall.sh --delete-dir --yes   连靶场目录一起删（留证也跟着没，所以必须带 --yes）
#   --no-snapshot   不留证        --force   受害 Agent 正忙也照做        --help   看用法
# 清掉的：受害 Agent 的虚拟机、网关、元数据服务、蜜标匹配组件和出网检测代理、七个容器和 docker 网络、
#         tap0 和它的防火墙规则（含三条出网改道规则）、隔离层（网络命名空间、veth、私有 docker 和它的数据 .ns/、
#         宿主侧规则）、data/ 下的运行时状态（含蜜标清单和签名密钥）
# 不动的：宿主 docker 里的镜像（所有实例共用）、vm/ 下的虚拟机镜像和内核、_harness_runs/（留证）
# 卸载之后想再用：scripts/onekey_deploy.sh
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/onekey_common.sh
NO_SNAPSHOT=0
FORCE=0
DELETE_DIR=0
YES=0
while [ $# -gt 0 ]; do
  case "$1" in
    --no-snapshot) NO_SNAPSHOT=1 ;;
    --force) FORCE=1 ;;
    --delete-dir) DELETE_DIR=1 ;;
    --yes) YES=1 ;;
    -h|--help) sed -n '3,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "不认识的参数：$1（--help 看用法）" ;;
  esac
  shift
done
[ "$DELETE_DIR" = 0 ] || [ "$YES" = 1 ] || die "要连靶场目录一起删，必须同时写 --delete-dir --yes"

need_root
need_tree
oklib check || exit $?
init_isolation
guard_busy
snapshot_first uninstall

if [ "$ISOLATED" = 1 ]; then
  step "拆隔离层（ns.sh down：先在命名空间里 reset，再停私有 docker、删命名空间和宿主侧规则）"
  scripts/ns.sh down || warn "ns.sh down 返回了非 0，接着清剩下的"
else
  step "宿主网络上的实例：靶场自己的 reset.sh"
  scripts/reset.sh
fi

step "清掉孤儿进程"
kill_orphans

if [ "$ISOLATED" = 1 ]; then
  # 孤儿进程退出之后命名空间才会真正释放；再拆一遍，把残留的命名空间和规则收走
  scripts/ns.sh down >/dev/null 2>&1 || true
  step "删私有 docker 的数据和隔离层的残留"
  NS="$(ns_name)"
  rm -rf "$TREE/.ns" "$TREE/.netns" "/run/$NS"
fi

step "删运行时状态"
rm -rf "$TREE/data" "$TREE/vm/vm_serial.log"
ok "卸载完成：实例已经从宿主上清掉"

if [ "$DELETE_DIR" = 1 ]; then
  [ "$TREE" != "/" ] && [ "$(printf '%s' "$TREE" | tr -cd '/' | wc -c)" -ge 3 ] || die "不删这个目录：$TREE"
  step "删除靶场目录 $TREE"
  cd / && rm -rf "$TREE"
  ok "目录已删"
else
  echo "靶场目录保留着：$TREE（再启用：scripts/onekey_deploy.sh）"
fi
