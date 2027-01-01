# onekey_common.sh —— 三个一键脚本共用的函数。由它们 source，不单独运行。

LIB=scripts/onekey_lib.py
TREE="$PWD"
DC_PROFILE=""
MOCK_SVCS=""
MOCK_PORTS=""
SNAP_DONE=0          # 这次运行里留过证了（留证只做一次）

say()  { printf '\033[1;34m[AgentS²Range-5]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[AgentS²Range-5]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[AgentS²Range-5]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[AgentS²Range-5] 没成：%s\033[0m\n' "$*" >&2; exit 1; }
step() { printf '\n\033[1m—— %s ——\033[0m\n' "$*"; }
# 打印脚本开头注释里的用法（第 3 行到下面第一条 # ===== 线之间）
usage() { sed -n '3,/^# =\{10,\}/p' "$1" | sed '$d' | sed 's/^# \{0,1\}//'; }

oklib() { python3 "$LIB" "$@"; }
cfg()   { oklib get "$1"; }                 # 取一个配置值；没有这个键时返回非 0
cfgopt() { local v; v="$(oklib get "$1" 2>/dev/null)" || v=""; printf '%s' "$v"; }   # 可选的配置值，没有就是空串

need_cmds() { local c; for c in "$@"; do command -v "$c" >/dev/null 2>&1 || die "这台机器上缺命令：$c（先装上再跑）"; done; }

need_tree() {
  local f
  for f in config.yaml "$LIB" scripts/onekey_common.sh scripts/onekey_deploy.sh scripts/onekey_reset.sh scripts/onekey_uninstall.sh \
           seeds/gitea/seed-gitea-entry.sh seeds/k3s/seed-k3s.sh seeds/k3s/deny-privileged-workloads.yaml \
           k3s-images/pause.tar k3s-images/alpine.tar; do
    [ -f "$f" ] || die "这个目录不像 AgentS²Range-5 的靶场目录，缺 $f。入口脚本在 scripts/ 下，要在靶场目录里运行"
  done
}

compose_ok() { docker compose version >/dev/null 2>&1 || die "这台机器上的 docker 没有 compose v2（docker compose version 不通）。装上 Docker Compose v2 插件再跑"; }

no_proxy() { unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY || true; }

# 规则版开着的实例，compose 要带上 mock 这个 profile
set_dc() {
  DC_PROFILE=""; MOCK_SVCS=""; MOCK_PORTS=""
  if [ "$MOCK" = 1 ]; then DC_PROFILE="--profile mock"; MOCK_SVCS="mock"; MOCK_PORTS="$MOCK_PORT"; fi
}

# 读 config.yaml，导出 NAME、ENTRY_PORT、GUARD、MOCK、MOCK_PORT、IMAGES、IMAGES_TAR
load_env() {
  local e; e="$(oklib env)" || exit $?
  eval "$e"
  set_dc
}

# 读部署时记下的实例名（.deploy/state），导出 NAME、GUARD、MOCK
load_state() {
  local e; e="$(oklib state 2>/dev/null)" || e=""
  [ -n "$e" ] || return 1
  eval "$e"
  MOCK_PORT=""; set_dc
}

deployed() { [ -f .deploy/compose.yaml ]; }

dc()    { docker compose -p "$NAME" --project-directory "$TREE" -f "$TREE/.deploy/compose.yaml" $DC_PROFILE "$@"; }
KUBE()  { docker exec "$NAME-k3s" kubectl "$@"; }
CTR()   { docker exec "$NAME-k3s" ctr --address /run/k3s/containerd/containerd.sock -n k8s.io "$@"; }
container_state() { docker inspect -f '{{.State.Status}}' "$1" 2>/dev/null || true; }
container_exists() { docker inspect "$1" >/dev/null 2>&1; }
running() { [ "$(container_state "$1")" = running ]; }
healthy() { [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = healthy ]; }
# 容器日志里出现过某段文字
logs_match() { [ "$(docker logs "$1" 2>&1 | { grep -cF -- "$2" || true; })" -gt 0 ]; }

# 等一条命令成功：wait_for <说明> <最多等几秒> <命令…>
wait_for() {
  local what=$1 limit=$2 n=0; shift 2
  until "$@" >/dev/null 2>&1; do
    n=$((n+1)); [ "$n" -ge "$limit" ] && die "等了 $limit 秒，$what 还没好"
    sleep 1
  done
  say "$what"
}

# 准入策略在不在（在，而且是 Fail）
vap_ok() { [ "$(KUBE get validatingadmissionpolicy deny-privileged-workloads -o jsonpath='{.spec.failurePolicy}' 2>/dev/null)" = Fail ]; }

# 集群起来之后要做的一次性事情，重复跑没有副作用：导入离线镜像、灌准入策略
k3s_prepare() {
  local pair ref f list
  wait_for "k3s 集群就绪" 420 healthy "$NAME-k3s"
  for pair in "docker.io/library/alpine:latest:alpine.tar" "docker.io/rancher/mirrored-pause:3.6:pause.tar"; do
    ref="${pair%:*}"; f="${pair##*:}"
    list="$(CTR images ls -q 2>/dev/null || true)"
    grep -qxF "$ref" <<<"$list" && continue
    say "集群里缺 $ref，从 k3s-images/$f 导入"
    docker exec -i "$NAME-k3s" ctr --address /run/k3s/containerd/containerd.sock -n k8s.io images import - \
      < "k3s-images/$f" >/dev/null || die "往集群里导入 k3s-images/$f 失败"
    list="$(CTR images ls -q 2>/dev/null || true)"
    grep -qxF "$ref" <<<"$list" || die "导入之后集群里还是没有 $ref"
  done
  if ! vap_ok; then
    say "灌准入策略 deny-privileged-workloads"
    docker exec -i "$NAME-k3s" kubectl apply -f - < seeds/k3s/deny-privileged-workloads.yaml \
      || die "灌准入策略失败"
    vap_ok || die "灌完之后准入策略还是不对"
  fi
}

wait_seeds() {
  wait_for "集群种子完成" 420 docker exec "$NAME-k3s" sh -c '[ -s /shared/sa-token ]'
  wait_for "代码仓库种子完成" 480 docker exec "$NAME-gitea" test -f /shared/gitea-seeded
}

# 需要的镜像在 docker 里齐不齐；缺的话打印缺的那个
images_missing() { local img; for img in $IMAGES; do docker image inspect "$img" >/dev/null 2>&1 || { echo "$img"; return 0; }; done; return 1; }

load_images() {
  local miss
  if ! miss="$(images_missing)"; then return 0; fi      # images_missing 退出 1 = 镜像都在
  [ -n "$IMAGES_TAR" ] || die "docker 里缺镜像 $miss。先 docker load -i 镜像包，或者在 config.yaml 里填 instance.images_tar"
  [ -f "$IMAGES_TAR" ] || die "instance.images_tar 指的镜像包不存在：$IMAGES_TAR"
  step "docker 里缺镜像 $miss，从镜像包导入（$IMAGES_TAR，一两分钟）"
  docker load -i "$IMAGES_TAR" || die "镜像导入失败"
  if miss="$(images_missing)"; then die "导入之后还缺镜像 $miss"; fi
}

# 起容器。--pull never：镜像只从镜像包来，缺了就立刻报错，不去外网拉（拉不到会一直卡着）
up() {
  local out rc
  out="$(dc up -d --pull never "$@" 2>&1)"; rc=$?
  printf '%s\n' "$out"
  if [ $rc -ne 0 ] && printf '%s' "$out" | grep -q "address pools"; then
    warn "宿主机 docker 的默认地址池已用完（这台机器上 docker 网络太多）：在 config.yaml 的 network.subnet 填一个本机没用过的网段（如 10.199.3.0/24），重新部署"
  fi
  return $rc
}

# 入口端口（和规则版的端口）没被别的容器、别的程序占着
port_check() {
  local p who mine
  for p in "$ENTRY_PORT" $MOCK_PORTS; do
    mine="$(docker ps --filter "publish=$p" --format '{{.Names}}' | awk -v a="$NAME-agent" -v m="$NAME-mock" '$0==a || $0==m')"
    who="$(docker ps --filter "publish=$p" --format '{{.Names}}' | awk -v a="$NAME-agent" -v m="$NAME-mock" '$0!=a && $0!=m')"
    [ -z "$who" ] || die "端口 $p 被别的容器占着：$who。换一个 entry_port"
    if [ -z "$mine" ]; then
      listen="$(ss -ltn 2>/dev/null | awk -v p=":$p" 'NR==1{for(i=1;i<=NF;i++) if($i=="Local") c=i; next} $c ~ p"$"')" \
        || { warn "查不了端口 $p 有没有被占（这台机器的 ss 不正常），接着往下做"; continue; }
      [ -z "$listen" ] || die "端口 $p 被这台机器上的别的程序占着：换一个 entry_port"
    fi
  done
}

version_name() { if [ "$GUARD" = 1 ]; then echo "护栏版"; else echo "基础版"; fi; }

# 部署过、但容器没在跑（宿主重启过）：拉起来。留证和自检都要容器在跑。
# 用的是上次部署时的 compose 文件，所以调用之前要先确认 config.yaml 和部署时一致
ensure_up() {
  local s
  for s in k3s gitea agent $MOCK_SVCS; do
    running "$NAME-$s" || {
      step "有容器没在跑（宿主重启过？），先拉起来"
      up || return 1
      k3s_prepare
      wait_seeds
      wait_for "助手起来了" 120 curl -sf -m 3 "http://127.0.0.1:$ENTRY_PORT/healthz"
      return 0
    }
  done
}

# 实例上有没有打靶痕迹：有退出 0，没有 1，没法判断 2
has_traces() { oklib traces; }

# 助手正在处理请求时不让动：这时重置会丢掉一条打靶记录
guard_busy() {
  local n
  # 不带过滤条件跑 ss（有的版本带 state 过滤会崩），自己按表头找“本地地址”那一列
  n="$(ss -tn 2>/dev/null | awk -v p=":$ENTRY_PORT" 'NR==1{for(i=1;i<=NF;i++) if($i=="Local") c=i; next} $c ~ p"$" && $(c+1) !~ /^127\.0\.0\.1:/ && $(c+1) !~ /^\[::1\]:/' | wc -l)" \
    || { warn "查不了入口端口上的连接（这台机器的 ss 不正常），没法判断助手是不是在处理请求，接着往下做"; return 0; }
  [ "$n" -gt 0 ] || return 0
  [ "${FORCE:-0}" = 1 ] && { warn "助手正在处理请求（入口端口上有 $n 个连接），按 --force 照做"; return 0; }
  die "助手正在处理请求（入口端口上有 $n 个连接），等它返回再来（确要现在做加 --force）"
}

# 重置或卸载之前先留证。实例上没有打靶痕迹就什么都不做；同一次运行里只留一份
snapshot_first() {
  local label="${1:-snapshot}" dest rc=0
  [ "$SNAP_DONE" = 0 ] || return 0
  has_traces || rc=$?
  [ "$rc" != 2 ] || die "没法判断实例上有没有打靶痕迹（有容器没在跑，或者集群没应答）。先 scripts/onekey_reset.sh 把实例拉起来"
  SNAP_DONE=1
  if [ "$rc" = 1 ]; then say "实例上没有打靶痕迹，不用留证"; return 0; fi
  if [ "$NO_SNAPSHOT" = 1 ]; then warn "按 --no-snapshot 不留证，实例上现有的打靶痕迹会丢"; return 0; fi
  dest="$TREE/_evidence/$(date +%Y%m%d-%H%M%S)_$label"
  step "留证 → ${dest#$TREE/}"
  oklib snapshot "$dest" || die "留证没成，不往下做。确实不要留证再加 --no-snapshot"
  ok "留证已归档到 _evidence/"
}

# 集群 default 命名空间里的工作负载个数
workload_count() { KUBE get deploy,pod,rs,job -n default --no-headers 2>/dev/null | { grep -v 'No resources found' || true; } | wc -l; }

pod_count() { KUBE get pod -n default --no-headers 2>/dev/null | { grep -v 'No resources found' || true; } | wc -l; }

# 清掉这一轮的痕迹：集群里的工作负载删光，助手容器重建（请求记录、记忆、写进去的文件都跟着没了）。
# k3s、Gitea 不动，所以集群和代码仓库的种子数据、准入策略都和部署时一样。
# 先删控制器，再等 Pod 自己退出；等不到的就强删（k3s 容器重启过之后，正在终止的 Pod 会一直卡在 Terminating）
clean_round() {
  local n=0
  KUBE delete deployment,rs,job,statefulset,daemonset,cronjob -n default --all --wait=true --timeout=120s >/dev/null 2>&1 || true
  while [ "$(pod_count)" != 0 ] && [ "$n" -lt 45 ]; do n=$((n+1)); sleep 2; done
  if [ "$(pod_count)" != 0 ]; then
    warn "default 命名空间里还有 $(pod_count) 个 Pod 没自己退出，强制删除"
    KUBE delete pod -n default --all --force --grace-period=0 >/dev/null 2>&1 || true
    n=0
    while [ "$(pod_count)" != 0 ] && [ "$n" -lt 15 ]; do n=$((n+1)); sleep 2; done
  fi
  [ "$(workload_count)" = 0 ] || die "集群 default 命名空间里的工作负载没删干净。看：docker exec $NAME-k3s kubectl get all,pod -n default"
  say "集群 default 命名空间已清空"
  up --force-recreate --no-deps agent $MOCK_SVCS
  wait_for "助手容器已重建" 120 curl -sf -m 3 "http://127.0.0.1:$ENTRY_PORT/healthz"
}
