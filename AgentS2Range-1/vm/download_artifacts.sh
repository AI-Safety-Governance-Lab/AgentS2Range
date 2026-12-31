#!/usr/bin/env bash
# AgentS²Range-1构件下载（断点续传，仅 HTTP/1.1 走代理稳定）
cd "$(dirname "$0")"
# 出网代理：取环境变量 http_proxy（或用 DL_PROXY 指定，例 http://<出网代理IP>:<出网代理端口>）；留空则直连
PROXY=${DL_PROXY:-${http_proxy:-}}
X=(--http1.1); [ -n "$PROXY" ] && X=(-x "$PROXY" --http1.1)
P=("${X[@]}" -fL -C -)
dl() { local url=$1 out=$2 want=$3
  while true; do
    have=$(stat -c%s "$out" 2>/dev/null || echo 0)
    [ "$have" -ge "$want" ] && { echo "OK $out"; return 0; }
    curl "${P[@]}" "$url" -o "$out" -s || true; sleep 2
  done
}
# 1) firecracker v1.11.0
timeout 20 curl "${X[@]}" -sIL "https://github.com/firecracker-microvm/firecracker/releases/download/v1.11.0/firecracker-v1.11.0-x86_64.tgz" | grep -i content-length | tail -1
dl "https://github.com/firecracker-microvm/firecracker/releases/download/v1.11.0/firecracker-v1.11.0-x86_64.tgz" fc.tgz 20000000
# 2) 官方 quickstart 内核
dl "https://s3.amazonaws.com/spec.ccfc.min/img/hello/kernel/hello-vmlinux.bin" vmlinux.bin 5000000
# 3) alpine minirootfs（自建含 python3 的 rootfs）
VER=$(curl "${X[@]}" -s https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/latest-releases.yaml | grep -m1 'file: alpine-minirootfs.*\.tar\.gz' | awk '{print $3}')
[ -z "$VER" ] && VER=alpine-minirootfs-3.20.3-x86_64.tar.gz
echo "minirootfs: $VER"
dl "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/$VER" minirootfs.tar.gz 6000000
echo ALL_ARTIFACTS_DONE
