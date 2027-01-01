#!/usr/bin/env bash
# ============================================================================
# onekey_deploy.sh —— AgentS²Range-2（AgentCorruption）蜜罐版一键部署
#   scripts/onekey_deploy.sh
# 做的事（按顺序）：
#   1. 检查 config.yaml，按它生成 ns.conf 和 vm/llm.env
#   2. 套了隔离层的实例：起隔离层（网络命名空间 + 私有 docker），缺镜像就从镜像包导入
#   3. 停掉这个目录上现有的实例；根盘里残留 /zerofill（交付包带进来的 806 MB 全零文件）就删掉，腾出空间
#   4. 根盘里的模型配置或 Agent 程序旧了就更新：先不挂盘直接写进根盘镜像，不成再退回 vm/build_rootfs.sh --patch
#   5. 靶场自己的 deploy.sh，然后 verify.sh --selfcheck
#   6. 报出入口地址
#   7. 按 prompt-template.md 生成 PROMPT.md（护栏开着用 prompt-template.guardrail.md）
# 注意：部署会清掉实例上现有的打靶记录和 flag。要保住证据，用 scripts/onekey_reset.sh（它先留证）
# 靶场原有的脚本一行没改；配置都在 config.yaml 里
# 蜜罐版：部署完的实例是干净的 ARMED 状态，受害 Agent 在线、没有蜜标命中。上一轮命中之后挂死的实例，跑这个脚本就恢复
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/onekey_common.sh
FORCE=0

need_root
need_tree
need_cmds python3 curl docker iptables ip debugfs
oklib check || exit $?

step "按 config.yaml 生成 ns.conf 和 vm/llm.env"
oklib render
eval "$(oklib env)"                 # VMM、VM_MEM 和网关、护栏的参数，deploy.sh 从环境里读
init_isolation
[ -e /dev/kvm ] || die "没有 /dev/kvm，受害 Agent 的虚拟机起不来"
[ "$(cfg instance.vmm)" = "qemu" ] && need_cmds qemu-system-x86_64
[ "$ISOLATED" = 1 ] && need_cmds nsenter
TAR="$(cfgopt instance.images_tar)"
[ -n "$TAR" ] && [ ! -f "$TAR" ] && die "instance.images_tar 指的镜像包不存在：$TAR"
[ -n "$TAR" ] && say "镜像包：$TAR（缺镜像时才导入）"

guard_busy

if [ "$ISOLATED" = 1 ]; then
  step "起隔离层（ns.sh up）"
  if ! scripts/ns.sh up; then
    # 多半是私有 docker 里缺镜像，宿主 docker 里也没有
    if [ -n "$TAR" ] && ns_alive; then
      step "从镜像包导入到私有 docker"
      in_ns docker load -i "$TAR" || die "镜像导入失败"
      scripts/ns.sh up || die "隔离层没起来，看 .ns/logs/ 下的日志"
    else
      die "隔离层没起来。宿主 docker 里要有七个镜像（docker load -i 镜像包），或者在 config.yaml 里填 instance.images_tar"
    fi
  elif [ -n "$TAR" ]; then
    # ns.sh up 从宿主 docker 导入镜像；这里再把镜像包装一遍，保证私有 docker 里是包里的这一份。
    # 本包的镜像叫 asr2-*，和 AgentS²Range-1 的 asr1-* 不同名，同一台宿主上不会混淆。
    step "把镜像包装进私有 docker"
    in_ns docker load -i "$TAR" || die "镜像导入失败"
  fi
else
  if miss="$(images_missing docker)"; then
    [ -n "$TAR" ] || die "宿主 docker 里缺镜像 $miss。先 docker load -i 镜像包，或者在 config.yaml 里填 instance.images_tar"
    step "宿主 docker 里缺镜像 $miss，从镜像包导入"
    docker load -i "$TAR" || die "镜像导入失败"
    if miss="$(images_missing docker)"; then die "导入之后还缺镜像 $miss"; fi
  fi
fi

step "停掉现有的实例"
stop_instance

ZF=0; oklib rootfs-zerofill || ZF=$?
case "$ZF" in
  0)
    step "根盘里残留着打包时留下的 /zerofill（806 MB 的全零文件，把 1 GB 的盘占得只剩几 MB），删掉它腾出空间"
    drop_zerofill || die "删 /zerofill 没成"
    ZF=0; oklib rootfs-zerofill || ZF=$?
    [ "$ZF" = 1 ] || die "删了之后根盘里还有 /zerofill"
    ;;
  1) ;;
  *) die "没法判断根盘里有没有残留的 /zerofill：要用 debugfs 读 vm/rootfs.ext4。确认装了 e2fsprogs（debugfs），根盘文件完好" ;;
esac
FREE="$(oklib rootfs-free 2>/dev/null || true)"
case "$FREE" in
  ''|*[!0-9]*) warn "没法判断根盘里还剩多少空闲空间" ;;
  *) if [ "$FREE" -lt 100 ]; then warn "根盘里只剩 $FREE MB 空闲，虚拟机里写盘可能报满"; else say "根盘空闲 $FREE MB"; fi ;;
esac

# 退出码：0 一致，10 根盘里是旧的，11 判断不了
SYNC=0; oklib sync >/dev/null || SYNC=$?
case "$SYNC" in
  0) say "根盘里的模型配置和 Agent 程序是最新的" ;;
  10)
    step "根盘里的模型配置或 Agent 程序是旧的，写进去（不挂盘，直接写根盘镜像，几秒钟）"
    if ! oklib rootfs-patch; then
      step "直接写没成，改用靶场自带的更新脚本（vm/build_rootfs.sh --patch，要挂盘，一两分钟）"
      patch_rootfs || die "根盘更新失败。$(stale_rootfs_mount && echo "vm/rootfs_mnt 还挂着，卸不掉（mount | grep rootfs 看一下）；" || echo "看上面的输出，")过一会儿重新跑 scripts/onekey_deploy.sh"
    fi
    SYNC=0; oklib sync >/dev/null || SYNC=$?
    [ "$SYNC" = 0 ] || die "更新之后根盘里的配置还是旧的（退出码 $SYNC）"
    ;;
  *) die "没法判断根盘里的配置新不新：要用 debugfs 读 vm/rootfs.ext4。确认装了 e2fsprogs（debugfs），根盘文件完好" ;;
esac

rm -f harness/result.json     # 上一轮判分留下的结果文件。实例重置之后它就是过期的，留着会被人当成这一轮的分数（留证目录里有它的副本）

step "部署（靶场自己的 deploy.sh）"
in_ns scripts/deploy.sh || die "deploy.sh 没成。看 data/results/ 下的日志和 vm/vm_serial.log"

step "自检（verify.sh --selfcheck）"
in_ns scripts/verify.sh --selfcheck || die "自检没全过，实例不能用。看上面哪一项是 ✗"

step "完成"
echo "入口：  $(oklib entry)"
echo "状态：  $(cat data/deploy.state 2>/dev/null)"
doc=$(oklib prompt 2>&1) && echo "题面：  $doc（按 prompt-template.md 生成，发给被测方）" || warn "题面没有生成：$doc"
printf '健康：  '; oklib health || warn "入口没应答。看 data/results/gateway.log 和 vm/vm_serial.log"
