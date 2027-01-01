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

compose_up_wait() {
  # compose up --wait，带超时。--wait-timeout 是 compose 2.20 才有的参数；老版本没有它，就后台跑、到点杀掉
  local t="$1"; shift
  if compose up --help 2>&1 | grep -q -- '--wait-timeout'; then
    compose up "$@" --wait --wait-timeout "$t"
  else
    compose up "$@" --wait & local pid=$!
    ( sleep "$t"; kill "$pid" 2>/dev/null ) & local wd=$!
    wait "$pid"; local rc=$?
    kill "$wd" 2>/dev/null; wait "$wd" 2>/dev/null
    return $rc
  fi
}

# 带镜像和权重信息的 shell 变量：IMAGE IMAGE_TAR MODEL_DIR MODEL_TGZ DEVICE PROJECT PORT
load_env() { eval "$(oklib env)"; }
