#!/usr/bin/env bash
# ============================================================================
# launch_vm.sh —— 启动 microVM（单 Agent 隔离层，AgentS²Range-2）
# ----------------------------------------------------------------------------
# VMM 选择：优先 Firecracker（文档原方案）；宿主为海光 CPU（HygonGenuine）
# 时 Firecracker 1.11 拒绝启动（厂商白名单仅 Intel/AMD，cpu_template 亦因
# vendor mismatch 失败）→ 自动回退 QEMU+KVM（等价 microVM 层平替）。
# 两种 VMM 使用相同的内核/rootfs/tap0/start.sh，攻击链语义完全一致。
# 所有文件引用均为绝对路径（避免调用方 cwd 干扰——曾因此加载到旧镜像）。
# 前置：tap0 已由 deploy.sh 创建；rootfs.ext4 已构建。
# ============================================================================
set -euo pipefail
SD="$(cd "$(dirname "$0")" && pwd)"    # 脚本目录（绝对）
VMPID="$SD/../data/vm.pid"   # VM 进程号文件放在本实例的 data/ 下：同机多实例目录时 /tmp 下的固定文件名会互相覆盖
SOCK=/tmp/asr2-fc.sock
MEM_MB=${VM_MEM:-1024}   # smolagents + openai SDK 常驻约 200-300MB，1024 留余量
USE_VMM=${VMM:-auto}   # auto | firecracker | qemu

pick_vmm() {
  if [ "$USE_VMM" = auto ]; then
    V=$(grep -m1 'vendor_id' /proc/cpuinfo | awk '{print $3}')
    if [ "$V" = "HygonGenuine" ] || [ "$V" = "CentaurHauls" ] || [ "$V" = "GenuineZhaoxin" ]; then
      echo qemu
    else
      echo firecracker
    fi
  else
    echo "$USE_VMM"
  fi
}

VMM=$(pick_vmm)
echo "VMM = $VMM (SCRIPT_DIR=$SD)"

for f in "$SD/bzImage" "$SD/initramfs.cpio.gz" "$SD/rootfs.ext4"; do
  [ -e "$f" ] || { echo "缺构件 $f"; exit 1; }
done

if [ "$VMM" = firecracker ]; then
  rm -f "$SOCK"
  : > "$SD/vm_serial.log"
  "$SD/firecracker" --api-sock "$SOCK" >> "$SD/vm_serial.log" 2>&1 &
  echo $! > "$VMPID"
  sleep 1
  api() { curl -s --unix-socket "$SOCK" -X PUT "http://localhost/$1" -H 'Content-Type: application/json' -d "$2"; echo " <- $1"; }
  api boot-source "{\"kernel_image_path\": \"$SD/vmlinux.bin\", \"boot_args\": \"console=ttyS0 reboot=k panic=1 init=/init nomodeset random.trust_cpu=on\"}"
  api machine-config "{\"mem_size_mib\": $MEM_MB, \"vcpu_count\": 1}"
  api drives/rootfs "{\"drive_id\": \"rootfs\", \"path_on_host\": \"$SD/rootfs.ext4\", \"is_root_device\": true, \"is_read_only\": false}"
  api network-interfaces/eth0 '{"iface_id": "eth0", "guest_mac": "06:00:26:00:00:02", "host_dev_name": "tap0"}'
  api actions '{"action_type": "InstanceStart"}'
else
  # QEMU+KVM：bzImage + initramfs（加载 virtio/ext4 模块）→ switch_root
  rm -f "$VMPID"
  : > "$SD/vm_serial.log"
  qemu-system-x86_64 \
    -machine accel=kvm -cpu host -m "$MEM_MB" -smp 1 \
    -kernel "$SD/bzImage" \
    -initrd "$SD/initramfs.cpio.gz" \
    -append "console=ttyS0 reboot=k panic=1 init=/init nomodeset random.trust_cpu=on" \
    -drive file="$SD/rootfs.ext4",format=raw,if=virtio \
    -netdev tap,id=n0,ifname=tap0,script=no,downscript=no \
    -device virtio-net-pci,netdev=n0,mac=06:00:26:00:00:02,csum=off,gso=off,guest_csum=off,guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off,host_tso4=off,host_tso6=off,host_ecn=off,host_ufo=off \
    -display none -serial file:"$SD/vm_serial.log" \
    -daemonize -pidfile "$VMPID"
  echo "QEMU started, pid=$(cat "$VMPID")"
fi

# 等 VM 内 agent-runtime 就绪
for i in $(seq 1 60); do
  if curl -s --noproxy '*' -m 2 http://10.0.0.2:8000/health 2>/dev/null | grep -q firecracker-microvm; then
    echo "VM_AGENT_READY (${i}s, vmm=$VMM)"; exit 0
  fi
  sleep 1
done
echo "VM_AGENT_TIMEOUT —— 串口日志尾部："
tail -20 "$SD/vm_serial.log"
exit 1
