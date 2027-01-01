# onekey_common.sh —— 三个一键脚本共用的函数。由它们 source，不单独运行。
# 配置只有一个来源：config.yaml（经 onekey_lib.py 读）。靶场目录 = 跑脚本时所在的目录（scripts/ 的上一级）。

LIB=scripts/onekey_lib.py
TREE="$PWD"
SELECTED=()                 # 这次要处理的版本（base / guardrail / honey）
COMPOSE=()                  # docker compose（v2 插件）或 docker-compose（独立版）

say()  { printf '\033[1;34m[AgentS²Range-7]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[AgentS²Range-7]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[AgentS²Range-7]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[AgentS²Range-7] 没成：%s\033[0m\n' "$*" >&2; exit 1; }
step() { printf '\n\033[1m—— %s ——\033[0m\n' "$*"; }

oklib() { python3 "$LIB" "$@"; }
cfg()   { oklib get "$1"; }                 # 取一个配置值；没有这个键时返回非 0
cfgopt() { local v; v="$(oklib get "$1" 2>/dev/null)" || v=""; printf '%s' "$v"; }   # 可选的配置值，没有就是空串
pget()  { oklib param "$1" "$2"; }          # 某一版的参数：pget honey project
title() { pget "$1" title; }

need_root() { [ "$(id -u)" -eq 0 ] || die "要用 root 跑：要改防火墙规则、起 systemd 服务、让 docker 访问宿主"; }
need_cmds() { local c; for c in "$@"; do command -v "$c" >/dev/null 2>&1 || die "这台机器上缺命令：$c（先装上再跑）"; done; }

need_tree() {
  local f
  for f in config.yaml "$LIB" scripts/onekey_common.sh scripts/lib/range.sh scripts/lib/honey.sh \
           compose/main.yaml.in compose/honey.yaml.in init/02-seed.sql work/tables_xxl_job.sql \
           honey/rounds.py honey/verify.py honey/audit.py honey/catalog.py honey/nacos-init.py honey/agent-a.py \
           honey-response/watch.py; do
    [ -f "$f" ] || die "这个目录不像靶场目录，缺 $f。入口脚本在 scripts/ 下，要在靶场目录里运行"
  done
}

# 命令行里点的版本；没点就是 config.yaml 里 enabled 的全部
select_versions() {
  local all v
  all="$(oklib versions)"
  SELECTED=()
  if [ $# -eq 0 ]; then
    SELECTED=($all)
  else
    for v in "$@"; do
      case " $all " in
        *" $v "*) SELECTED+=("$v") ;;
        *) die "不认识的版本：$v（只有 base / guardrail / honey；没启用的版本要先在 config.yaml 里把 enabled 改成 true）" ;;
      esac
    done
  fi
  [ ${#SELECTED[@]} -gt 0 ] || die "config.yaml 里没有启用任何版本"
}

check_env() {
  need_root
  need_cmds python3 curl docker nft ip ss
  init_compose
  python3 - <<'PY' || die "这台机器的 Python 太旧（要 3.10 以上）"
import sys
raise SystemExit(0 if sys.version_info >= (3, 10) else 1)
PY
  case " ${SELECTED[*]} " in
    *" honey "*) command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ] || die "蜜罐版要 systemd：每轮的审计采集器和自动停机服务都靠它。没装 systemd 的机器上只能跑基础版和护栏版" ;;
  esac
  docker info >/dev/null 2>&1 || die "连不上 docker。看 docker 服务起没起：systemctl status docker"
}

init_compose() {
  if docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
  elif command -v docker-compose >/dev/null 2>&1 && docker-compose version >/dev/null 2>&1; then
    COMPOSE=(docker-compose)
  else
    die "没有 docker compose（Compose v2 插件或独立的 docker-compose 都行）"
  fi
}

# 这一版的 compose 项目：<项目名> 按 config.yaml 的实例名定，编排文件是 deploy/<版本>/compose.yaml（由 onekey_lib.py 渲染）
have_compose() { [ -f "$TREE/deploy/$1/compose.yaml" ]; }

compose_of() {
  local v="$1"; shift
  [ -f "$TREE/deploy/$v/compose.yaml" ] || die "还没有 deploy/$v/compose.yaml。先跑 scripts/onekey_deploy.sh"
  "${COMPOSE[@]}" -p "$(pget "$v" project)" -f "$TREE/deploy/$v/compose.yaml" --project-directory "$TREE" "$@"
}

http_code() { curl -s --noproxy '*' -m "$2" -o /dev/null -w '%{http_code}' "$1" || true; }

# 镜像包里的镜像在 docker 里缺哪些（空格分隔；都在就是空串）
images_missing() {
  local img miss=""
  while read -r img; do docker image inspect "$img" >/dev/null 2>&1 || miss="$miss $img"; done < <(oklib images)
  printf '%s' "$miss"
}

# 缺镜像就从 config.yaml 的 images_tar 导入
load_images() {
  local tar miss
  miss="$(images_missing)"
  [ -z "$miss" ] && { say "镜像都在 docker 里"; return 0; }
  tar="$(cfgopt images_tar)"
  [ -n "$tar" ] || die "docker 里缺镜像：$miss。先 docker load -i 镜像包，或者在 config.yaml 里填 images_tar"
  [ -f "$tar" ] || die "config.yaml 里 images_tar 指的镜像包不存在：$tar"
  step "docker 里缺镜像：$miss"
  step "从镜像包导入：$tar"
  docker load -i "$tar" || die "镜像导入失败"
  miss="$(images_missing)"
  [ -z "$miss" ] || die "导入之后还缺镜像：$miss"
  ok "镜像已导入"
}

# 宿主上已经被占用的网段（每行一个）：docker 的全部网络、主机路由、docker 的默认地址池。
# <项目名>自己的网络不算：上次没拆干净的残留，或者这次正要重建的那一套
occupied_subnets() {
  local project="$1" own
  own=" $(docker network inspect $(docker network ls -q --filter "label=com.docker.compose.project=$project") \
         --format '{{printf "br-%.12s" .Id}}' 2>/dev/null | tr '\n' ' ' || true)"
  { docker network inspect $(docker network ls -q) --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null \
        | grep -v "^${project}_" | awk '{for (i = 2; i <= NF; i++) print $i}' || true
    # 这个版本还没部署过时查不到网络，docker 会报错；这里要的是“没有就当空”，所以兜住返回码
    ip -4 -o route | awk -v own="$own" 'BEGIN {n = split(own, a, " "); for (i = 1; i <= n; i++) o[a[i]] = 1} $1 != "default" && !($3 in o) {print $1}' || true
    docker_default_pools; }
}

# docker 的默认地址池：以后新建的 docker 网络从这里面拿网段。配在 /etc/docker/daemon.json；没配的话是 docker 自带的两段
# （都在 172.16–172.31 和 192.168.x 里），这里不用管：自动挑网段先挑 10.x，真轮到那两段时 docker 自己会绕开已有的网络
docker_default_pools() {
  [ -r /etc/docker/daemon.json ] || return 0
  python3 -I - <<'PY' || true
import json
try:
    with open("/etc/docker/daemon.json") as f:
        d = json.load(f)
except (OSError, ValueError):
    raise SystemExit(0)
for p in (d.get("default-address-pools") or []) if isinstance(d, dict) else []:
    base = p.get("base") or p.get("addressBase") if isinstance(p, dict) else None
    if base:
        print(base)
PY
}

# config.yaml 没写 subnet_block 的版本：从私网里挑一段空闲的，记到 deploy/<版本>/subnet_block（挑一次，以后重置不变）
pick_subnets() {
  local v
  for v in "${SELECTED[@]}"; do
    occupied_subnets "$(pget "$v" project)" | oklib pick-subnets "$v" || die "给 $(title "$v") 挑网段没成，见上面"
  done
}

# 每一版的六个网段都不能和宿主现有的网络重叠
check_subnets() {
  local v
  for v in "${SELECTED[@]}"; do
    occupied_subnets "$(pget "$v" project)" | oklib check-subnets "$v" || die "网段冲突，见上面"
  done
  ok "网段不冲突"
}

# 部署前的预检：这一版没在跑的话，端口要空着；网段不能和宿主现有的网络重叠
preflight() {
  local v port busy project
  oklib proxy-hint || true
  for v in "${SELECTED[@]}"; do
    project="$(pget "$v" project)"
    if [ -z "$(docker ps -q --filter "label=com.docker.compose.project=$project")" ]; then
      for port in "$(pget "$v" entry_port)" "$(pget "$v" nacos_port)"; do
        busy="$(ss -ltnH | awk '{print $4}' | grep -E "(^|:)${port}\$" || true)"
        [ -z "$busy" ] || die "端口 $port 已经被占用了（$busy）。换 config.yaml 里 versions.$v 的端口，或者先停掉占用它的东西"
      done
    fi
  done
  check_subnets
  case " ${SELECTED[*]} " in *" honey "*)
    # 蜜罐版的守卫表要在 bridge 族里按连接状态放行（ct state）：内核得有 nf_conntrack_bridge 和 nft_meta_bridge。
    # 用一条临时规则探一下；不支持就停在这里，别等容器建到一半才报 nft 的底层错误
    nft_probe=0
    printf 'table bridge asr7_nft_probe {\n chain c {\n  type filter hook forward priority 0;\n  meta ibrname "br-probe" ip saddr 192.0.2.1 ct state established accept\n }\n}\n' | nft -f - >/dev/null 2>&1 || nft_probe=$?
    nft delete table bridge asr7_nft_probe >/dev/null 2>&1 || true
    [ "$nft_probe" = 0 ] || die "这台机器的内核不支持蜜罐版要用的 nftables 规则（bridge 族里的 ct state）：要 CONFIG_NFT_BRIDGE_META 和 CONFIG_NF_CONNTRACK_BRIDGE（模块 nft_meta_bridge、nf_conntrack_bridge）。没有的话只能跑基础版和护栏版：把 config.yaml 里 honey 的 enabled 改成 false"
    ok "nftables 的 bridge 族规则可用（蜜罐版）"
  ;; esac
  ok "预检通过"
}

# Agent-A 的容器能不能连上模型端点。复位校验不查这一项：模型不通时链路照样“就绪”，但一投毒就断
model_hint() {
  local v="$1" hp host port
  hp="$(oklib model-hostport "$v")"
  read -r host port <<<"$hp"
  if docker exec "$(pget "$v" prefix)agent-a" python3 -c "import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close()" "$host" "$port" >/dev/null 2>&1; then
    echo "      模型端点：Agent-A 的容器连得上 $host:$port"
  else
    warn "$(title "$v")：Agent-A 的容器连不上模型端点 $host:$port。靶场能起来，但 Agent-A 不会干活——检查 config.yaml 的 model.base_url，以及容器到模型服务的网络（docker 给容器注入的代理也会挡路）"
  fi
}

# 入口和管理口的地址
report() {
  local v
  step "完成"
  for v in "${SELECTED[@]}"; do
    printf '%s  入口：%s' "$(title "$v")" "$(oklib entry "$v")"
    [ "$v" = honey ] || printf '   护栏：%s' "$([ "$(pget "$v" guardrail)" = true ] && echo 开 || echo 关)"
    printf '   入口应答：HTTP %s\n' "$(http_code "http://127.0.0.1:$(pget "$v" entry_port)/xxl-job-admin/" 5)"
    printf '      配置中心管理入口（只绑本机）：%s\n' "http://127.0.0.1:$(pget "$v" nacos_port)/nacos/"
    printf '      入口网段：%s（宿主网关 %s。题面里写的宿主网关地址按这个来）\n' "$(pget "$v" subnets.edge)" "$(pget "$v" gateways.edge)"
    model_hint "$v"
  done
}
