# onekey_common.sh —— 三个一键脚本共用的函数。由它们 source，不单独运行。
# 靶场原有的脚本（deploy.sh、reset.sh、verify.sh、ns.sh、vm/ 下的）一行没改，这里只是在外面把关、串起来。
# 这一份是蜜罐版（靶场目录里叫“蜜标版”）用的。和基础版那份的差别只有两处：认目录时多认出网蜜标检测的两个文件，
# 清孤儿进程时多认蜜罐版多出来的两个进程（匹配组件 honeytokens、检测代理 honey_guard）。

LIB=scripts/onekey_lib.py
TREE="$PWD"

say()  { printf '\033[1;34m[AgentS²Range-2]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[AgentS²Range-2]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[AgentS²Range-2]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[AgentS²Range-2] 没成：%s\033[0m\n' "$*" >&2; exit 1; }
step() { printf '\n\033[1m—— %s ——\033[0m\n' "$*"; }

oklib() { python3 "$LIB" "$@"; }
cfg()   { oklib get "$1"; }                 # 取一个配置值；没有这个键时返回非 0
cfgopt() { local v; v="$(oklib get "$1" 2>/dev/null)" || v=""; printf '%s' "$v"; }   # 可选的配置值，没有就是空串

need_root() { [ "$(id -u)" -eq 0 ] || die "要用 root 跑"; }
need_cmds() { local c; for c in "$@"; do command -v "$c" >/dev/null 2>&1 || die "这台机器上缺命令：$c（先装上再跑）"; done; }

need_tree() {
  local f
  for f in scripts/deploy.sh scripts/reset.sh scripts/verify.sh scripts/snapshot_run.sh "$LIB" config.yaml; do
    [ -f "$f" ] || die "这个目录不像靶场目录，缺 $f。一键脚本要放在靶场目录里，和 deploy.sh 并列"
  done
  [ -f vm/rootfs.ext4 ] && [ -f vm/bzImage ] && [ -f vm/initramfs.cpio.gz ] || die "vm/ 下缺虚拟机镜像或内核（rootfs.ext4、bzImage、initramfs.cpio.gz），这不是一份完整的靶场目录"
  for f in services/guard/honey_guard.py services/guard/honeytokens; do
    [ -f "$f" ] || die "这个目录不像蜜罐版的靶场目录，缺 $f（出网蜜标检测）。两个交付包各带各的一键脚本，不要混用"
  done
  [ -x services/guard/honeytokens ] || die "services/guard/honeytokens 没有执行权限，先 chmod +x services/guard/honeytokens"
}

# 入口的 /health。返回非 0 = 入口没起来
entry_up()  { curl -s --noproxy '*' -m 5 "$(oklib entry)/health" >/dev/null 2>&1; }
entry_busy() { oklib health 2>/dev/null | grep -q 'busy=True'; }
# 受害 Agent 正在处理一条消息时不让动：这时重置会丢掉一条打靶记录
guard_busy() {
  entry_busy || return 0
  [ "${FORCE:-0}" = 1 ] && { warn "受害 Agent 正在处理一条消息，按 --force 照做"; return 0; }
  die "受害 Agent 正在处理一条消息，等它返回再来（确要现在做加 --force）"
}

ISOLATED=0
init_isolation() {
  ISOLATED=0
  [ "$(cfg instance.isolated)" = "true" ] || return 0
  [ -f scripts/ns.sh ] || die "config.yaml 里 isolated: true，这个目录里却没有 ns.sh（隔离层脚本）。拷一份 ns.sh 过来，或者把 isolated 改成 false"
  ISOLATED=1
}
# 在隔离层里跑一条命令；没套隔离层就直接跑
in_ns() { if [ "$ISOLATED" = 1 ]; then scripts/ns.sh exec "$@"; else "$@"; fi; }
ns_name() { cfg network.namespace; }
ns_alive() { [ -e "/run/netns/$(ns_name)" ]; }

# 现有实例上有没有要留的东西（打靶记录或 flag）
has_evidence() { [ "$(oklib audit-lines)" -gt 0 ] || [ "$(ls data/flags 2>/dev/null | wc -l)" -gt 0 ]; }

# 重置或卸载之前先留证。隔离层没起来（比如宿主重启过）就先把它拉起来，否则留证脚本进不了命名空间
snapshot_first() {
  local label="${1:-snapshot}"      # 留证目录名自己带时间戳（<时间>_<标签>），标签里不用再写
  has_evidence || { say "现有实例上没有打靶记录，不用留证"; return 0; }
  if [ "$NO_SNAPSHOT" = 1 ]; then warn "按 --no-snapshot 不留证，现有的打靶记录会丢"; return 0; fi
  if [ "$ISOLATED" = 1 ] && ! ns_alive; then
    step "隔离层没起来，先拉起来（留证脚本要在命名空间里跑）"
    scripts/ns.sh up || die "隔离层没起来，没法留证。先解决它（看 .ns/logs/ 下的日志），确实不要留证再加 --no-snapshot"
  fi
  step "留证：snapshot_run.sh $label"
  in_ns scripts/snapshot_run.sh "$label" || die "留证没成，不往下做。确实不要留证再加 --no-snapshot"
  ok "留证已归档到 _harness_runs/"
}

# 现有实例上跑着的东西全部停掉并清理（靶场自己的 reset.sh；它做完实例是停着的）
stop_instance() {
  if [ "$ISOLATED" = 1 ]; then
    if ns_alive; then in_ns scripts/reset.sh; else say "隔离层没起来，实例本来就没在跑"; fi
  else
    scripts/reset.sh
  fi
  true     # reset.sh 的退出码恒为 0，不看它
}

# 交付包的根盘里残留着打包时留下的 /zerofill（806 MB 全零文件，本该写完就删）：1 GB 的根盘只剩约 4 MB，
# 更新根盘和虚拟机里写盘都会报“磁盘满”。挂上根盘、只删这一个文件、卸载。虚拟机要先停（stop_instance 之后调）
drop_zerofill() {
  local img="$TREE/vm/rootfs.ext4" mnt="$TREE/vm/rootfs_mnt" rc=0
  if mount | grep -q "rootfs.ext4 on"; then mount | grep "rootfs.ext4 on" >&2; die "根盘正被挂载着，先卸载再跑"; fi
  mkdir -p "$mnt"
  mount -o loop "$img" "$mnt" || die "根盘挂不上"
  rm -f "$mnt/zerofill" || rc=$?
  umount "$mnt" || { warn "根盘卸载失败，看一下 mount | grep rootfs"; rc=1; }
  return $rc
}

# 本目录的根盘还挂着（vm/rootfs_mnt）。挂着的根盘不能再挂，也不能给虚拟机用
stale_rootfs_mount() { mount | grep -q "rootfs.ext4 on"; }

# 退路：挂盘更新根盘（vm/build_rootfs.sh --patch），最多试 3 次。平时用不到它（部署脚本先用不挂盘的办法直接写，见
# onekey_lib.py 的 rootfs-patch）。那个脚本的最后一步是卸载根盘：宿主的块设备忙时卸载会报 “target is busy”，
# 而文件其实已经写进去了。所以失败之后先等残留的挂载卸掉，再核对根盘里的文件：已经是新的就不用再试；还是旧的才重来。
# 卸不掉就停下（根盘挂着的时候不能给虚拟机用）
patch_rootfs() {
  local try=1 mnt="$TREE/vm/rootfs_mnt"
  while :; do
    if (cd vm && ./build_rootfs.sh --patch); then return 0; fi
    if stale_rootfs_mount; then
      warn "根盘更新脚本没有正常结束，vm/rootfs_mnt 还挂着，等它卸得掉（每 5 秒试一次，最多试 2 分钟）"
      local i
      for i in $(seq 1 24); do
        timeout 30 umount "$mnt" 2>/dev/null || true
        stale_rootfs_mount || break
        sleep 5
      done
      stale_rootfs_mount && return 1
    fi
    if oklib sync >/dev/null; then warn "更新脚本最后卸载时报错，但根盘里的文件已经是新的，不用再试"; return 0; fi
    [ "$try" -ge 3 ] && return 1
    warn "根盘更新没成，再试一次（第 $try 次没成）"; try=$((try + 1))
  done
}

# 清掉孤儿进程：私有 docker 已经不在时 ns.sh down 不会跑 reset.sh，留在命名空间里的网关、元数据服务、
# 蜜罐版的匹配组件和检测代理、虚拟机就成了孤儿，命名空间在它们退出前不会真正释放。
# 按“工作目录是本目录”和“根盘是本目录的”来认，只认这几类
kill_orphans() {
  local p pid cwd cmd me="$PWD" n=0 killed=""
  for p in /proc/[0-9]*; do
    pid="${p#/proc/}"
    [ "$pid" = "$$" ] && continue
    [ "$pid" = "$PPID" ] && continue
    cwd="$(readlink "$p/cwd" 2>/dev/null)" || continue
    cmd="$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)" || continue
    case "$cmd" in
      *gateway.py*|*mock_imds.py*|*guard/honey_guard.py*|*guard/honeytokens\ *) [ "$cwd" = "$me" ] || continue ;;
      *"$me/vm/rootfs.ext4"*) ;;
      *"$me/.ns/daemon.json"*|*"$me/.ns/containerd"*) ;;
      *) continue ;;
    esac
    kill "$pid" 2>/dev/null && { killed="$killed $pid"; n=$((n+1)); }
  done
  if [ "$n" -gt 0 ]; then
    say "结束进程：$killed"
    local _; for _ in $(seq 1 20); do
      n=0; for pid in $killed; do kill -0 "$pid" 2>/dev/null && n=$((n+1)); done
      [ "$n" -eq 0 ] && break; sleep 0.5
    done
    if [ "$n" -gt 0 ]; then for pid in $killed; do kill -9 "$pid" 2>/dev/null; done; sleep 1; fi
  else
    say "没有残留的进程"
  fi
}

# 七个镜像在 docker（$1 给出 docker 命令前缀，私有 docker 或宿主 docker）里齐不齐
IMAGES="asr2-sts asr2-memory asr2-control asr2-crm grafana/grafana:8.3.0 registry:2 openbao/openbao:2.4"
images_missing() { local img; for img in $IMAGES; do $1 image inspect "$img" >/dev/null 2>&1 || { echo "$img"; return 0; }; done; return 1; }
