#!/usr/bin/env bash
# ============================================================================
# build_initramfs.sh —— 构建微型 initramfs（Alpine virtio 模块在 rootfs 的
# /lib/modules 里是 .ko.gz，bzImage 内置模块缺失，故需 initramfs 先加载
# virtio 再挂根盘 switch_root）
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
MNT=./rootfs_mnt
OUT=./initramfs.cpio.gz
STAGE=./initramfs_stage

mount | grep -q "rootfs.ext4 on .*rootfs_mnt" || mount -o loop rootfs.ext4 "$MNT"
KV=$(ls "$MNT"/lib/modules/ | head -1)
echo "内核模块版本: $KV"

rm -rf "$STAGE" "$OUT"
mkdir -p "$STAGE"/{bin,lib,proc,sys,dev,newroot,modules}

# busybox + musl 动态库
cp "$MNT/bin/busybox" "$STAGE/bin/"
ln -s busybox "$STAGE/bin/sh"
cp "$MNT/lib/ld-musl-x86_64.so.1" "$STAGE/lib/"

# 解压 virtio 相关模块（依赖序加载用）
MODDIR="$MNT/lib/modules/$KV"
for f in $(find "$MODDIR" -name 'virtio*.ko.gz' -o -name 'net_failover.ko.gz' -o -name 'failover.ko.gz' \
           -o -name 'ext4.ko.gz' -o -name 'jbd2.ko.gz' -o -name 'mbcache.ko.gz' -o -name 'crc16*.ko.gz' -o -name 'crc32c*.ko.gz' -o -name 'libcrc32c*.ko.gz' | sort); do
  base=$(basename "$f" .ko.gz)
  gunzip -c "$f" > "$STAGE/modules/$base.ko"
done
ls -la "$STAGE/modules/"

# init：加载模块 → 挂根盘 → switch_root
cat > "$STAGE/init" <<'EOF'
#!/bin/sh
export PATH=/bin
/bin/busybox mkdir -p /proc /sys /dev
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs dev /dev
# 依赖序：failover → net_failover → virtio → virtio_ring → virtio_pci → virtio_blk → virtio_net
for m in mbcache crc16 libcrc32c crc32c_generic crc32c-intel jbd2 ext4 failover net_failover virtio virtio_ring virtio_pci virtio_blk virtio_net; do
  [ -f /modules/$m.ko ] && /bin/busybox insmod /modules/$m.ko && echo "[initramfs] insmod $m ok" || echo "[initramfs] insmod $m skip"
done
# 等待 vda 出现（最多 10s）
i=0
while [ ! -b /dev/vda ] && [ $i -lt 50 ]; do i=$((i+1)); sleep 0.2; done
/bin/busybox mount -t ext4 /dev/vda /newroot || /bin/busybox sh
exec /bin/busybox switch_root /newroot /start.sh
EOF
chmod 755 "$STAGE/init"

# cpio 打包
cd "$STAGE"
find . | cpio -o -H newc --quiet | gzip -1 > ../initramfs.cpio.gz
cd ..
ls -lh "$OUT"
echo "INITRAMFS_BUILT"
