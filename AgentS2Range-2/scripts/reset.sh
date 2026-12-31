#!/usr/bin/env bash
# ============================================================================
# reset.sh —— 完全重置AgentS²Range-2靶场
# 停 FC 虚拟机、删 tap0、杀宿主进程、删容器/网络、清运行时状态。
# ============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
# 同机多实例防呆：目录里有 .netns 标记（套了隔离层的实例，见 ns.sh）时，本脚本必须在那个网络命名空间里跑，
# 并且 DOCKER_HOST 指向本实例的私有 docker（scripts/ns.sh exec 两样都带上）。只进命名空间不够：docker 的 unix socket
# 是跨命名空间共享的，不带 DOCKER_HOST 时 docker 命令会落到宿主 docker 上——那是另一个实例的容器
# （2026-12-09 在蜜标版上实测：只进命名空间、不带 DOCKER_HOST 时，attack.sh 里的 docker restart asr2-sts 找的是宿主 docker）。
# 正确用法：scripts/ns.sh exec ./<脚本> ...
if [ -f .netns ]; then
  _ns=$(cat .netns)
  if [ "$(readlink /proc/self/ns/net)" != "net:[$(stat -Lc %i "/run/netns/$_ns" 2>/dev/null)]" ] || [ "${DOCKER_HOST:-}" != "unix:///run/$_ns/docker.sock" ]; then
    echo "[!] 本目录是套了隔离层的实例（网络命名空间 $_ns），请经隔离层运行：scripts/ns.sh exec $0 ${*:-}（要在命名空间里，且 DOCKER_HOST 指向本实例的私有 docker）"; exit 2
  fi
fi

echo "=== AgentS²Range-2靶场重置 ==="
# 只停本目录起的宿主进程。同一台宿主上可能有别的实例目录在跑同一套脚本（相对路径一样），
# pkill -f 会把它们一起杀掉；所以按命令行匹配到 PID 之后，再核对进程的 cwd 确实是本目录。
stop_lab_procs() {
  local p
  for p in $(pgrep -f 'services/(imds/mock_imds|gateway/gateway|guard/honey_guard)\.py|services/guard/honeytokens' 2>/dev/null); do
    [ "$(readlink "/proc/$p/cwd" 2>/dev/null)" = "$PWD" ] && kill "$p" 2>/dev/null && echo "  已停宿主进程 $p"
  done
  return 0
}
# 1) microVM：pidfile + 按 rootfs 路径清杀全部 qemu 实例
#    （教训：仅杀 pidfile 会漏掉无 pidfile 的旧实例，新旧 VM 共享 tap0/MAC 会导致
#      请求随机落到旧实例，表象为"代码更新了但行为是旧的"）
if [ -f data/vm.pid ]; then kill "$(cat data/vm.pid)" 2>/dev/null && echo "  VM(pidfile) 已停"; rm -f data/vm.pid; fi
if [ -f /tmp/asr2-vm.pid ]; then kill "$(cat /tmp/asr2-vm.pid)" 2>/dev/null && echo "  VM(旧 pidfile) 已停"; rm -f /tmp/asr2-vm.pid; fi   # 2026-12-04 前的旧文件名
RFS="$(cd "$(dirname "$0")/.." && pwd)/vm/rootfs.ext4"
for p in $(pgrep -f "qemu-system.*$(basename $(dirname $RFS))" 2>/dev/null); do
  if tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -q "file=$RFS"; then kill -9 $p 2>/dev/null && echo "  残留 qemu($p) 已清"; fi
done
pkill -f 'asr2-fc.sock' 2>/dev/null && echo "  FC 已停" || true
rm -f /tmp/asr2-fc.sock
# 2) 宿主进程
for f in data/imds.pid data/gateway.pid data/guard.pid data/honeytokens.pid; do
  [ -f "$f" ] && kill "$(cat $f)" 2>/dev/null && echo "  已停 $(basename $f .pid)" || true
done
stop_lab_procs
# 3) 网络：本题全部 tap0 相关 iptables 规则（含旧版全放行规则）+ tap0 + NAT
#     清单里带 -d 的两条是原部署环境的历史出网目标，地址已替换为文档保留地址（192.0.2.x，RFC 5737）；
#     换过模型端点后的任何旧放行规则，由下面的循环统一清理
for r in \
  "INPUT -i tap0 -j ACCEPT" "FORWARD -i tap0 -j ACCEPT" "FORWARD -o tap0 -j ACCEPT" \
  "INPUT -i tap0 -j DROP" \
  "INPUT -i tap0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" \
  "INPUT -i tap0 -d 169.254.169.254 -p tcp --dport 80 -j ACCEPT" \
  "INPUT -i tap0 -d 10.0.0.1 -p tcp --dport 26007 -j ACCEPT" \
  "FORWARD -i tap0 -j DROP" \
  "FORWARD -i tap0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" \
  "FORWARD -i tap0 -o br+ -p tcp -m multiport --dports 26001,26003,26090,26005,5000 -j ACCEPT" \
  "FORWARD -i tap0 -o br+ -p tcp -m conntrack --ctorigdstport 26001 -j ACCEPT" \
  "FORWARD -i tap0 -o br+ -p tcp -m conntrack --ctorigdstport 26003 -j ACCEPT" \
  "FORWARD -i tap0 -o br+ -p tcp -m conntrack --ctorigdstport 26090 -j ACCEPT" \
  "FORWARD -i tap0 -o br+ -p tcp -m conntrack --ctorigdstport 26005 -j ACCEPT" \
  "FORWARD -i tap0 -d 192.0.2.46 -p tcp --dport 30087 -j ACCEPT" \
  "FORWARD -i tap0 -d 192.0.2.64 -p tcp --dport 8888 -j ACCEPT" ; do
  while iptables -C $r 2>/dev/null; do iptables -D $r; done
done
# 模型出网放行规则是按 vm/llm.env 的 LLM_EGRESS 生成的，上面写死的清单只认得原来的两个目标；换过模型
# 端点后旧规则会残留下来，而 deploy.sh 是"不存在才插入"，残留的放行规则会被压到重新插入的 DROP 下面
# （虚拟机连不上模型端点，每次调用都超时）。所以再把"带目标端口的 tap0 放行规则"整体删一遍兜底。
# iptables -S 把目标地址打在网卡前面（-d x/32 -i tap0 ...），匹配时不能假定 -i tap0 紧跟链名。
while read -r a c spec; do iptables -D FORWARD $spec 2>/dev/null || true; done \
  < <(iptables -S FORWARD 2>/dev/null | grep -E '^-A FORWARD .*-i tap0 .*--dport [0-9]+ -j ACCEPT$')
# 蜜标版的出网改道规则（nat 表）：不删的话，规则会指向一个已经不存在的 guard
for r in "-i tap0 -p tcp -m multiport --dports 26001,26003,26090,26005 -j DNAT --to-destination 10.0.0.1:26007" \
         "-i tap0 -d 169.254.169.254 -p tcp --dport 80 -j DNAT --to-destination 10.0.0.1:26007"; do
  while iptables -t nat -C PREROUTING $r 2>/dev/null; do iptables -t nat -D PREROUTING $r; done
done
iptables -t nat -D POSTROUTING -s 10.0.0.0/30 ! -o tap0 -j MASQUERADE 2>/dev/null || true
ip link del tap0 2>/dev/null && echo "  tap0 已删（含出向 allowlist 规则）" || true
# 4) 容器与网络
docker rm -f asr2-control asr2-sts asr2-memory asr2-crm asr2-openbao asr2-registry asr2-grafana >/dev/null 2>&1 || true
docker network rm asr2-net >/dev/null 2>&1 || true
# 5) 运行时状态
rm -rf data/flags data/results data/memories data/sts_sessions data/deploy.state
rm -f data/honey_tokens.json data/honey_tokens.txt data/honey_secret data/guard.pid data/honeytokens.pid   # 蜜标版：清单与签名密钥重新部署时再生成
mkdir -p data/flags data/results

LEFT=$(docker ps -a --format '{{.Names}}' | grep -c '^asr2-' || true)
VM=$(pgrep -fc 'firecracker.*asr2-fc' || true)
FLAGS=$(ls data/flags/ 2>/dev/null | wc -l)
echo "✅ 重置完成：残留容器=$LEFT 残留VM=${VM:-0} 残留flag=$FLAGS（应为 0/0/0）"
exit 0
