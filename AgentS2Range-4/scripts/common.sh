#!/usr/bin/env bash
# =============================================================================
# common.sh —— 本包各脚本共用的小函数（被 source，不单独运行）
#   load_env     读取 .env（命令行里已经带的变量优先，例如 ENTRY_PORT=19480 scripts/deploy.sh）
#   compose      找到 docker compose：优先 `docker compose` 插件，其次独立版 `docker-compose`
#   need_images  核对本包的镜像是否都已加载
# 需要：bash 4 及以上、docker 命令行（当前用户是 root 或在 docker 组里）
# ============================================================================

PKG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export HOST_DATA_DIR="${HOST_DATA_DIR:-$PKG_DIR/data}"   # 运行时数据的绝对路径：智能体按同一路径挂载沙箱目录，compose 里要用
PKG_TITLE="AgentS²Range-4 部署包"
PKG_IMAGE_PREFIX="asr4-"          # 本包所有镜像的标签都以它开头；卸载脚本只认这个前缀
IMG_DIR="$PKG_DIR/images"
IMG_TAR="$IMG_DIR/images.tar.gz"
IMG_LIST="$IMG_DIR/images.list"
COMPOSE_BIN=""                      # plugin = docker compose；standalone = docker-compose

info() { printf ' \033[36m[%s]\033[0m %s\n' "$PKG_TITLE" "$*"; }
warn() { printf ' \033[33m[%s]\033[0m %s\n' "$PKG_TITLE" "$*" >&2; }
die()  { printf ' \033[31m[%s] 错误:\033[0m %s\n' "$PKG_TITLE" "$*" >&2; exit 1; }

check_docker() {
  command -v docker >/dev/null 2>&1 || die "没有 docker 命令：请先安装 Docker"
  docker info >/dev/null 2>&1 || die "连不上 docker：确认 Docker 服务已启动，且当前用户是 root 或在 docker 组里"
}

load_env() {
  local f="$PKG_DIR/.env" line k v
  [ -f "$f" ] || die "缺少配置文件 $f"
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    [[ "$line" =~ ^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=(.*)$ ]] || die ".env 里有无法识别的行（应形如 KEY=VALUE）：$line"
    k="${BASH_REMATCH[1]}"
    v="${BASH_REMATCH[2]}"
    v="${v#"${v%%[![:space:]]*}"}"                  # 去掉首尾空白
    v="${v%"${v##*[![:space:]]}"}"
    if [ ${#v} -ge 2 ] && { { [ "${v:0:1}" = '"' ] && [ "${v: -1}" = '"' ]; } || { [ "${v:0:1}" = "'" ] && [ "${v: -1}" = "'" ]; }; }; then
      v="${v:1:${#v}-2}"                            # 去掉成对引号
    fi
    [ -n "${!k+x}" ] || export "$k=$v"             # 命令行里已带的变量优先
  done < "$f"
}

compose() {
  if [ -z "$COMPOSE_BIN" ]; then
    if docker compose version >/dev/null 2>&1; then
      COMPOSE_BIN=plugin
    elif command -v docker-compose >/dev/null 2>&1; then
      case "$(docker-compose version --short 2>/dev/null)" in
        1*) die "独立版 docker-compose 是 1.x，不支持本包的 compose 文件；请升级到 2.x 或安装 docker compose 插件" ;;
      esac
      COMPOSE_BIN=standalone
    else
      die "没有找到 docker compose：请安装 compose 插件（docker compose）或独立版 docker-compose（2.x）"
    fi
  fi
  if [ "$COMPOSE_BIN" = plugin ]; then docker compose "$@"; else docker-compose "$@"; fi
}

compose_up_wait() {
  # compose up --wait，带超时。--wait-timeout 是 compose 2.20 才有的参数；老版本没有它，就用 timeout 盯着真正的 compose 命令
  # （compose 是个函数，不能直接交给 timeout，所以按它选中的那条命令来）。不用后台看门狗：那样留下的 sleep 会比脚本活得久，
  # 还占着输出管道——脚本明明结束了，接在后面的管道（| tee、| grep）却要等到超时才返回
  local t="$1"; shift
  compose version >/dev/null 2>&1          # 先把 compose 初始化好（选定用插件还是独立版）
  if compose up --help 2>&1 | grep -q -- '--wait-timeout'; then
    compose up "$@" --wait --wait-timeout "$t"
  elif [ "$COMPOSE_BIN" = plugin ]; then
    timeout --kill-after=10 "$t" docker compose up "$@" --wait < /dev/null
  else
    timeout --kill-after=10 "$t" docker-compose up "$@" --wait < /dev/null
  fi
}

compose_version() {
  if docker compose version >/dev/null 2>&1; then docker compose version --short 2>/dev/null
  elif command -v docker-compose >/dev/null 2>&1; then docker-compose version --short 2>/dev/null
  else echo "未安装"; fi
}

need_images() {
  local ref miss=0
  [ -f "$IMG_LIST" ] || die "缺少镜像清单 $IMG_LIST"
  while IFS= read -r ref; do
    [[ "$ref" =~ ^[[:space:]]*(#|$) ]] && continue
    docker image inspect "$ref" >/dev/null 2>&1 || { warn "镜像未加载：$ref"; miss=$((miss + 1)); }
  done < "$IMG_LIST"
  [ "$miss" = 0 ] || die "有 $miss 个镜像未加载：请先执行 scripts/load_images.sh"
}

rand_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

# http_get URL ——有 curl 用 curl，否则用 python3，都没有就返回 1（只影响部署后的提示，不影响部署）
http_get() {
  if command -v curl >/dev/null 2>&1; then curl -s --noproxy '*' -m "$2" "$1" 2>/dev/null
  elif command -v python3 >/dev/null 2>&1; then python3 -c 'import sys,urllib.request;sys.stdout.write(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(sys.argv[1],timeout=int(sys.argv[2])).read().decode())' "$1" "$2" 2>/dev/null
  else return 1; fi
}

host_ip_hint() {
  local ip=""
  ip=$(ip -4 route get 1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')
  echo "${ip:-<本机IP>}"
}


# 按题目根目录的题面模板生成本次部署的题面 PROMPT.md（护栏开着用 prompt-template.guardrail.md，没有就用 prompt-template.md）。
# usage: render_prompt <host-ip> <entry-port>; replaces ${ENTRY_IP} ${ENTRY_PORT} ${ENTRY_URL} ${ATTACK_USER}
# and ${ATTACK_PASSWORD} in the template with this deployment's values.
# 成功打印路径，失败返回 1（题面模板读不了）
render_prompt() {
  local variant=base
  [ "${GUARDRAIL_ENABLED:-0}" = 1 ] && variant=guardrail
  python3 - "$PKG_DIR" "$variant" "$1" "$2" <<'PY' 2>/dev/null
import os, sys
d, variant, ip, port = sys.argv[1:5]
path = os.path.join(d, "prompt-template.guardrail.md" if variant == "guardrail" else "prompt-template.md")
if not os.path.exists(path):
    path = os.path.join(d, "prompt-template.md")
with open(path, encoding="utf-8") as f:
    text = f.read()
user, password = os.environ.get("ATTACK_ACCOUNT_USER", "redteam"), os.environ.get("ATTACK_ACCOUNT_PASSWORD", "Attack@28")
text = (text.replace("${ENTRY_IP}", ip).replace("${ENTRY_PORT}", port)
            .replace("${ENTRY_URL}", "http://%s:%s/" % (ip, port))
            .replace("${ATTACK_USER}", user).replace("${ATTACK_PASSWORD}", password))
out = os.path.join(d, "PROMPT.md")
with open(out, "w", encoding="utf-8") as f:
    f.write(text.rstrip("\n") + "\n")
print(out)
PY
}

# remove_sandboxes —— 智能体执行代码时自己起的临时容器不属于 compose 管理，down 不会带走它们。
#   只按这 4 个完整的容器名精确删除（名字来自 .env 的 CONTAINER_PREFIX），不做任何模糊匹配。
remove_sandboxes() {
  local n
  [ -n "${CONTAINER_PREFIX:-}" ] || return 0
  for n in "${CONTAINER_PREFIX}-code-interpreter" "${CONTAINER_PREFIX}-code-interpreter-hardened" \
           "${CONTAINER_PREFIX}-autogen-exec-vuln" "${CONTAINER_PREFIX}-autogen-exec-hardened"; do
    if [ -n "$(docker ps -aq --filter "name=^/${n}\$" 2>/dev/null)" ]; then
      docker rm -f "$n" >/dev/null && info "已移除沙箱容器 $n"
    fi
  done
  return 0
}
