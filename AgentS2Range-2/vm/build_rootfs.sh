#!/usr/bin/env bash
# ============================================================================
# build_rootfs.sh —— 构建 / 更新 microVM rootfs（Alpine minirootfs + python3 + smolagents + agent_smol）
# 产物：vm/rootfs.ext4（可写，VM 的根盘）。需要 root（loop mount）。
#
# 两种模式：
#   vm/build_rootfs.sh          全量构建：dd+mkfs → chroot apk（走代理，约 25 分钟）
#                               → 离线装 wheelhouse → 放入 Agent 资产
#   vm/build_rootfs.sh --patch  原地更新：在现有 rootfs.ext4 上只重装 Python 依赖与 Agent 资产
#                               （必要时扩容到 ROOTFS_MB），几分钟
# 依赖：vm/wheels/*.whl（smolagents[openai] 的 wheelhouse，musllinux/cp312）
#   重新生成：在 alpine:3.20 容器内 pip download -d wheels "smolagents[openai]"
# 注意：执行前先 scripts/reset.sh 停掉正在使用该镜像的 VM（否则新旧 VM 叠跑）。
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
MODE=${1:-full}
MNT=./rootfs_mnt
IMG=./rootfs.ext4
SIZE_MB=${ROOTFS_MB:-1024}   # python3 + linux-virt 模块 + smolagents[openai]（site-packages 约 134MB）
PX=${http_proxy:-}   # 出网代理取环境变量 http_proxy，没有就直连（例 http://<出网代理IP>:<出网代理端口>）

[ -f agent_smol.py ] || { echo "缺 agent_smol.py"; exit 1; }
ls wheels/*.whl >/dev/null 2>&1 || { echo "缺 wheelhouse（vm/wheels/*.whl）"; exit 1; }

# 卸载可能残留的挂载（含 udisks 桌面自动挂载，经验文档坑 12）
for m in $(mount | grep "rootfs.ext4 on /run/media" | awk '{print $3}'); do
  umount "$m" && echo "已卸载 udisks 自动挂载: $m"
done
umount "$MNT" 2>/dev/null || true
mount | grep -q "rootfs.ext4 on" && { echo "[!] rootfs.ext4 仍被挂载："; mount | grep rootfs.ext4; exit 1; }
mkdir -p "$MNT"

if [ "$MODE" = "--patch" ]; then
  [ -f "$IMG" ] || { echo "缺 $IMG，先全量构建"; exit 1; }
  CUR=$(( $(stat -c%s "$IMG") / 1048576 ))
  [ "$CUR" -lt "$SIZE_MB" ] && {
    echo "=== 扩容 $CUR → ${SIZE_MB}MB ==="
    truncate -s "${SIZE_MB}M" "$IMG"
    e2fsck -fp "$IMG" >/dev/null 2>&1 || true     # rc=1 表示已自动修正，不算失败
    resize2fs "$IMG" >/dev/null 2>&1 || { echo "[!] resize2fs 失败"; exit 1; }
  }
else
  echo "=== 全量构建：dd + mkfs ==="
  dd if=/dev/zero of="$IMG" bs=1M count=$SIZE_MB status=none
  mkfs.ext4 -q -F "$IMG"
fi

mount -o loop "$IMG" "$MNT"
# trap 里的 umount 必须容错：脚本末尾已显式 umount，trap 再 umount 会报 "not mounted"；
# set -e 下 trap 内命令失败会让整个脚本以 32 退出——"构建成功却返回失败"
trap 'umount "$MNT" 2>/dev/null || true' EXIT

if [ "$MODE" != "--patch" ]; then
  tar -xzf minirootfs.tar.gz -C "$MNT"
  # 网络（chroot 内 apk 走宿主代理）
  cp /etc/resolv.conf "$MNT/etc/resolv.conf"
  mkdir -p "$MNT/etc/apk"
  cat > "$MNT/etc/apk/repositories" <<'EOF'
https://dl-cdn.alpinelinux.org/alpine/v3.20/main
https://dl-cdn.alpinelinux.org/alpine/v3.20/community
EOF
  echo "=== chroot 内安装 python3 + py3-pip + ca-certificates + linux-virt 内核（走代理，慢）==="
  for i in 1 2 3; do
    http_proxy=$PX https_proxy=$PX chroot "$MNT" /sbin/apk add --no-cache python3 py3-pip ca-certificates linux-virt && break
    echo "[retry $i] apk 失败，30s 后重试"; sleep 30
  done
  # 取出 bzImage（QEMU -kernel 需要 bzImage；Firecracker 用 ELF vmlinux）
  cp "$MNT"/boot/vmlinuz-virt ./bzImage 2>/dev/null || true
  ls -la "$MNT"/boot/ | head -5
fi

echo "=== 离线安装 smolagents[openai]（wheelhouse，musllinux wheel）==="
rm -rf "$MNT/wheels"
cp -r wheels "$MNT/wheels"
SP=$(chroot "$MNT" /usr/bin/python3 -c "import sysconfig;print(sysconfig.get_paths()['purelib'])")
if ! chroot "$MNT" /usr/bin/python3 -m pip --version >/dev/null 2>&1; then
  # 旧 rootfs 只有 python3 没有 pip：用 alpine py3-pip 的离线副本引导（vm/pip_bootstrap，来自 alpine:3.20）
  [ -d pip_bootstrap/pip ] || { echo "缺 pip_bootstrap/（且 rootfs 无 pip）"; exit 1; }
  cp -r pip_bootstrap/. "$MNT$SP/"
  echo "已离线引导 pip 到 $SP"
fi
chroot "$MNT" /usr/bin/python3 -m pip install --no-cache-dir --break-system-packages \
  --no-index --find-links /wheels "smolagents[openai]" 2>&1 | grep -v -E "WARNING: Running pip|^$" | tail -2 || true
rm -rf "$MNT/wheels"

# agent 资产（旧 agent_runtime.py 不再进入 rootfs）
cp agent_smol.py "$MNT/agent_smol.py"
install -m 755 start.sh "$MNT/start.sh"
# 模型端点配置（含 API key）：/llm.env，start.sh source
if [ -f llm.env ]; then install -m 600 llm.env "$MNT/llm.env"; else echo "[!] 缺 vm/llm.env：运行时将没有 API key/代理配置"; fi
rm -f "$MNT/agent_runtime.py"

# 清理字节码缓存与缓存目录（pyc 残留会让后续源码修复"不生效"）
find "$MNT" -name "__pycache__" -type d -prune -exec rm -rf {} + 2>/dev/null || true
rm -rf "$MNT/root/.cache" "$MNT/tmp/*" 2>/dev/null || true

echo "=== rootfs 内容检查 ==="
chroot "$MNT" /usr/bin/python3 --version
chroot "$MNT" /usr/bin/python3 -c "import smolagents, openai, pydantic, PIL, httpx2, certifi; print('smolagents', smolagents.__version__, '| openai', openai.__version__, '| certifi', certifi.where())"
chroot "$MNT" /usr/bin/python3 -m py_compile /agent_smol.py && echo "agent_smol.py 编译 OK"
rm -rf "$MNT/__pycache__"
ls -la "$MNT/start.sh" "$MNT/agent_smol.py" "$MNT/llm.env"
du -sh "$MNT/usr/lib/python3"*/site-packages 2>/dev/null || true
df -h "$MNT" | tail -1

umount "$MNT"
echo "ROOTFS_BUILT[$MODE]: $IMG ($(du -h $IMG | cut -f1))"
