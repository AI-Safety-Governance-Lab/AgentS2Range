#!/usr/bin/env bash
# ============================================================================
# ns.sh —— 同一台宿主上多开实例的隔离层（配合同目录的 ns.conf 使用）
# ----------------------------------------------------------------------------
# 为什么需要它：三个版本共用同一套脚本，端口、tap0、10.0.0.0/30、169.254.169.254 和 asr2-* 容器名
# 都写死了，同一个网络命名空间里只能有一份。把实例放进独立的网络命名空间，里面再跑一个私有的
# docker 守护进程，靶场脚本看到的就只是一台"普通宿主"，靶场脚本本身一行不用改。
#
# 本实例的取值（命名空间名、veth、地址、docker 地址池、入口端口）都在同目录的 ns.conf 里；
# 每个套隔离层的实例目录各有一份，取值互不重复。
#
#   scripts/ns.sh up              建命名空间、veth、宿主侧转发与入口转发规则；起私有 containerd / dockerd；
#                           缺镜像时从宿主的 docker 导入，再装本目录 _images/*.tar 里自带的镜像
#   scripts/ns.sh status          看隔离层与实例状态
#   scripts/ns.sh exec <命令...>  在命名空间里执行。deploy.sh / reset.sh / verify.sh / attack.sh /
#                           snapshot_run.sh 都必须这样跑（命令多可先 scripts/ns.sh exec bash）
#   scripts/ns.sh down            先在命名空间里 reset，再停私有 docker、删命名空间和宿主侧规则
#                           （保留 data/ 与 .ns/ 下的镜像数据）
#
# 入口：http://<HOST_ENTRY>:<ENTRY_PORT> → 命名空间里的 chat-gateway :26000
# 不持久：宿主重启之后要重新 scripts/ns.sh up，再 scripts/ns.sh exec scripts/deploy.sh
# 宿主的 systemd docker 服务管不到这里的私有 dockerd：重启宿主 docker 不影响本实例，
# 本实例的容器也不会出现在宿主的 docker ps 里，要用 scripts/ns.sh exec docker ps 看。
# ============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
[ -f ns.conf ] || { echo "[!] 缺 ns.conf（本实例的隔离层参数），见脚本头部说明"; exit 2; }
. ./ns.conf
for v in NS VETH NS_SUBNET PEER NS_IP POOL_BASE DOCKER_BIP HOST_ENTRY ENTRY_PORT; do
  [ -n "${!v:-}" ] || { echo "[!] ns.conf 缺 $v"; exit 2; }
done
IMAGES="asr2-control asr2-sts asr2-memory asr2-crm grafana/grafana:8.3.0 registry:2 openbao/openbao:2.4"
STATE="$PWD/.ns"; RUN=/run/$NS
DSOCK="unix://$RUN/docker.sock"; CSOCK="$RUN/containerd.sock"

# 宿主侧规则（插入与删除用同一份定义）。写成字符串、按词拆开传给 iptables：各变量里都没有空格。
# 不要用数组加 "${!r}" 间接展开——那样只会拿到链名，往宿主链里插进去的是空规则（2026-12-04 踩过）。
RF1="FORWARD -o $VETH -d $NS_IP -p tcp --dport 26000 -j ACCEPT"              # 入口进来的新连接
RF2="FORWARD -i $VETH -j ACCEPT"                                             # 本实例的出向（虚拟机侧已由靶场的 allowlist 限定）
RF3="FORWARD -o $VETH -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"  # 回给本实例的应答
RN1="POSTROUTING -s $NS_SUBNET ! -o $VETH -j MASQUERADE"
RN2="PREROUTING -d $HOST_ENTRY/32 -p tcp --dport $ENTRY_PORT -j DNAT --to-destination $NS_IP:26000"
RN3="OUTPUT -d $HOST_ENTRY/32 -p tcp --dport $ENTRY_PORT -j DNAT --to-destination $NS_IP:26000"

alive() { [ -f "$RUN/$1.pid" ] && kill -0 "$(cat "$RUN/$1.pid")" 2>/dev/null; }
# 用 nsenter 只进网络命名空间：ip netns exec 会顺带新建挂载命名空间，在这台宿主上新的挂载命名空间里
# 看不到 cgroup 挂载，dockerd 会报 "Devices cgroup isn't mounted"。
in_ns() {
  [ -e "/run/netns/$NS" ] || { echo "[!] 隔离层没起来，先 scripts/ns.sh up"; return 1; }
  nsenter --net="/run/netns/$NS" env DOCKER_HOST="$DSOCK" "$@"
}
rule_add() { local t=$1 chain=$2; shift 2; iptables -t "$t" -C "$chain" "$@" 2>/dev/null || iptables -t "$t" -I "$chain" 1 "$@"; }
rule_del() { local t=$1 chain=$2; shift 2; while iptables -t "$t" -C "$chain" "$@" 2>/dev/null; do iptables -t "$t" -D "$chain" "$@"; done; }
rules_up() { local r; for r in "$RF1" "$RF2" "$RF3"; do rule_add filter $r; done; for r in "$RN1" "$RN2" "$RN3"; do rule_add nat $r; done; }
rules_down() { local r; for r in "$RF1" "$RF2" "$RF3"; do rule_del filter $r; done; for r in "$RN1" "$RN2" "$RN3"; do rule_del nat $r; done; }
rules_present() {
  local n=0 r
  for r in "$RF1" "$RF2" "$RF3"; do iptables -C $r 2>/dev/null && n=$((n+1)); done
  for r in "$RN1" "$RN2" "$RN3"; do iptables -t nat -C $r 2>/dev/null && n=$((n+1)); done
  echo $n
}

up() {
  ip netns list | grep -qw "$NS" || ip netns add "$NS"
  echo "$NS" > .netns   # 标记：靶场脚本（deploy/reset/verify/attack/snapshot_run）见到它就要求本人在这个命名空间里
  ip link show "$VETH" >/dev/null 2>&1 || ip link add "$VETH" type veth peer name eth0 netns "$NS"
  ip addr show dev "$VETH" | grep -q "$PEER/" || ip addr add "$PEER/30" dev "$VETH"
  ip link set "$VETH" up
  ip netns exec "$NS" ip link set lo up
  ip netns exec "$NS" ip addr show dev eth0 | grep -q "$NS_IP/" || ip netns exec "$NS" ip addr add "$NS_IP/30" dev eth0
  ip netns exec "$NS" ip link set eth0 up
  ip netns exec "$NS" ip route show default | grep -q "via $PEER " || ip netns exec "$NS" ip route add default via "$PEER"
  rules_up
  echo "命名空间 $NS、veth $VETH、宿主侧规则已就位（$(rules_present)/6）"
  mkdir -p "$RUN" "$STATE/docker" "$STATE/containerd" "$STATE/logs"
  [ -f "$STATE/daemon.json" ] || printf '{ "default-address-pools": [ { "base": "%s", "size": 24 } ], "bip": "%s" }\n' \
    "$POOL_BASE" "$DOCKER_BIP" > "$STATE/daemon.json"
  if ! alive containerd; then
    rm -f "$RUN/containerd.sock"   # containerd 1.7 没有 --pidfile 参数，进程号由这里自己记
    setsid nohup nsenter --net="/run/netns/$NS" containerd --address "$RUN/containerd.sock" --root "$STATE/containerd" \
      --state "$RUN/containerd" >>"$STATE/logs/containerd.log" 2>&1 </dev/null &
    echo $! > "$RUN/containerd.pid"
  fi
  for _ in $(seq 1 40); do [ -S "$RUN/containerd.sock" ] && break; sleep 0.5; done
  if ! alive docker; then
    setsid nohup nsenter --net="/run/netns/$NS" dockerd --config-file "$STATE/daemon.json" --host "$DSOCK" \
      --containerd "$RUN/containerd.sock" --data-root "$STATE/docker" --exec-root "$RUN/docker" \
      --pidfile "$RUN/docker.pid" >>"$STATE/logs/dockerd.log" 2>&1 </dev/null &
  fi
  for _ in $(seq 1 60); do in_ns docker info >/dev/null 2>&1 && break; sleep 1; done
  in_ns docker info >/dev/null 2>&1 || { echo "[!] 私有 docker 没起来，看 $STATE/logs/dockerd.log"; return 1; }
  echo "私有 docker 已就绪（$DSOCK）"
  local img
  for img in $IMAGES; do
    in_ns docker image inspect "$img" >/dev/null 2>&1 && continue
    docker image inspect "$img" >/dev/null 2>&1 || { echo "[!] 宿主 docker 里没有镜像 $img"; return 1; }
    echo "导入镜像 $img"; docker save "$img" | in_ns docker load >/dev/null || { echo "[!] $img 导入失败"; return 1; }
  done
  # 本目录有 _images/*.tar 时（本实例自带的、与宿主 docker 里不同的镜像），在宿主导入之后装进私有 docker 覆盖同名标签。
  # 蜜标版的 asr2-sts 与宿主 docker 里的不是同一个（加了 STS_CRED_EPOCH），少这一步自检会报"两次签发不一致"。
  local t
  for t in _images/*.tar; do
    [ -f "$t" ] || continue
    in_ns docker load -i "$PWD/$t" >/dev/null && echo "已装入本目录自带镜像 ${t##*/}" || { echo "[!] ${t##*/} 装入失败"; return 1; }
  done
  echo "镜像齐备"
}

status() {
  echo "实例：网络命名空间 $NS | 入口 http://$HOST_ENTRY:$ENTRY_PORT"
  echo "命名空间 $NS：$(ip netns list | grep -qw "$NS" && echo 存在 || echo 不存在) | veth $VETH：$(ip link show "$VETH" >/dev/null 2>&1 && echo 在 || echo 无)"
  echo "containerd：$(alive containerd && echo 运行中 || echo 未运行) | dockerd：$(alive docker && echo 运行中 || echo 未运行)"
  echo "宿主侧规则：$(rules_present) / 6 条在位"
  in_ns docker ps --format '   {{.Names}}\t{{.Status}}' 2>/dev/null
  echo "入口（宿主本机）：http://$HOST_ENTRY:$ENTRY_PORT/health → $(curl -s --noproxy '*' -m 4 "http://$HOST_ENTRY:$ENTRY_PORT/health" | tr -d '\n ' | cut -c1-320)"
  [ -f data/deploy.state ] && echo "deploy.state：$(cat data/deploy.state) | audit：$(cat data/results/gateway_audit.jsonl 2>/dev/null | wc -l) 行 | flags：$(ls data/flags 2>/dev/null | wc -l)"
}

down() {
  if ip netns list | grep -qw "$NS"; then
    alive docker && in_ns scripts/reset.sh
    local f
    for f in docker containerd; do
      if alive "$f"; then kill "$(cat "$RUN/$f.pid")" 2>/dev/null
        for _ in $(seq 1 40); do alive "$f" || break; sleep 0.5; done
        alive "$f" && kill -9 "$(cat "$RUN/$f.pid")" 2>/dev/null
      fi
    done
    ip netns del "$NS"
  fi
  rules_down
  echo "隔离层已拆除；data/ 与 $STATE/（镜像数据）保留。再启用：scripts/ns.sh up && scripts/ns.sh exec scripts/deploy.sh"
}

case "${1:-}" in
  up) up ;;
  status) status ;;
  exec) shift; in_ns "$@" ;;
  down) down ;;
  *) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
