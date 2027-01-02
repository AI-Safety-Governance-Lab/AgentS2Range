# onekey_common.sh —— 护栏服务三个一键脚本共用的函数。由它们 source，不单独运行。
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
LIB=./onekey_lib.py
TAG="[护栏]"

say()  { printf '\033[1;34m%s\033[0m %s\n' "$TAG" "$*"; }
ok()   { printf '\033[1;32m%s\033[0m %s\n' "$TAG" "$*"; }
warn() { printf '\033[1;33m%s\033[0m %s\n' "$TAG" "$*" >&2; }
die()  { printf '\033[1;31m%s 没成：%s\033[0m\n' "$TAG" "$*" >&2; exit 1; }
step() { printf '\n\033[1m—— %s ——\033[0m\n' "$*"; }

oklib() { python3 "$LIB" "$@"; }

need_cmds() {
  local c
  for c in "$@"; do
    command -v "$c" >/dev/null 2>&1 || die "这台机器上缺命令：$c（先装上再跑）"
  done
}

compose() { docker compose -f compose.yaml "$@"; }

ensure_env() {
  # compose.yaml 里的 env_file 用的是各版本 compose 都认的短写法，文件不存在时 compose 不肯加载项目：
  # 还没配置过（或卸载之后 .env 已删）的目录里要跑 compose ps / down，先放一个空的；部署时 render 会重写它
  [ -f .env ] || : > .env
}

compose_up_wait() {
  # compose up --wait，带超时。--wait-timeout 是 compose 2.20 才有的参数；老版本没有它，就用 timeout 盯着真正的 compose 命令
  # （compose 是个函数，不能直接交给 timeout，所以这里直接写它底下那条命令）。不用后台看门狗：那样留下的 sleep 会比脚本活得久，
  # 还占着输出管道——脚本明明结束了，接在后面的管道（| tee、| grep）却要等到超时才返回
  local t="$1"; shift
  if compose up --help 2>&1 | grep -q -- '--wait-timeout'; then
    compose up "$@" --wait --wait-timeout "$t"
  else
    timeout --kill-after=10 "$t" docker compose -f compose.yaml up "$@" --wait < /dev/null
  fi
}

# 带镜像和权重信息的 shell 变量：IMAGE IMAGE_TAR MODEL_DIR MODEL_TGZ DEVICE PROJECT PORT
load_env() { eval "$(oklib env)"; }
