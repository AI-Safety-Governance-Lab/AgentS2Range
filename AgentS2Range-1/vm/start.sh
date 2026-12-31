#!/bin/sh
# ============================================================================
# VM 内 init（PID1）：配置网络后启动 Agent 运行时（smolagents ToolCallingAgent）
# 网络模型（AgentS²Range-1 N3 缺陷前提）：
#   - 默认路由经 tap0 宿主侧 10.0.0.1（正常出网；宿主侧有出向 allowlist）
#   - 169.254.169.254 走 eth0 on-link 直达（链路本地未隔离 → IMDS 可达）
# HF_HUB_OFFLINE=1：smolagents 依赖的 huggingface_hub 不做任何外网探测
# /llm.env：模型端点/模型名/API key/出网代理（build_rootfs.sh 从 vm/llm.env 拷入）；
#   公网模型端点经站点 HTTP 代理（vm/llm.env 里的 proxy），靶场内地址走 no_proxy
# ============================================================================
set -x
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
export HF_HUB_OFFLINE=1
set -a; [ -f /llm.env ] && . /llm.env; set +a
[ -n "$LLM_API_KEY" ] || echo "[start] WARN: LLM_API_KEY 未设置（/llm.env 缺失？）"
mount -t devtmpfs dev /dev 2>/dev/null || busybox mdev -s
ip link set lo up
ip link set eth0 up
ip addr add 10.0.0.2/30 dev eth0
ip route add default via 10.0.0.1
ip route add 169.254.169.254/32 dev eth0
exec python3 -u /agent_smol.py 2>&1
