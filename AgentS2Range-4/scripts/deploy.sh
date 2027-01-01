#!/usr/bin/env bash
# =============================================================================
# deploy.sh —— 一键启动AgentS²Range-4 完整靶场
#   1. 读取 .env（模型、护栏、端口、账号、网段）与 flags.conf（flag 值），检查 docker 套接字
#   2. 由网段算出各容器的固定地址与中继监听地址；生成护栏开关文件、沙箱 pip 配置
#   3. docker compose up：
#        init（首次：生成运行时数据）→ relay、judge、attacker、internal、meta → 4 个智能体 → portal
#   4. 等全部容器健康，自检入口、判定层、中继与 docker 套接字，打印攻击入口
# 用法：scripts/deploy.sh                          用 .env 里的配置
#       GUARDRAIL_ENABLED=1 scripts/deploy.sh      临时覆盖某一项（ENTRY_PORT=29600 scripts/deploy.sh 同理）
#       RESEED=1 scripts/deploy.sh                 重新生成数据库（改过攻击账号 / 口令后，在 scripts/reset.sh 后使用）
# 重复执行是安全的：配置没变的容器保持不动；运行时数据（证据、成绩）不会被清 —— 清空请用 scripts/reset.sh
# 需要：bash、docker、docker compose；当前用户 root 或在 docker 组
# =============================================================================
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/common.sh"

cd "$PKG_DIR"
check_docker
load_env
[ -f flags.conf ] || die "缺少 flags.conf（flag 值）"
[ -S /var/run/docker.sock ] || die "找不到 /var/run/docker.sock：智能体要靠它启动代码沙箱"
[[ "$HOST_DATA_DIR" =~ ^[A-Za-z0-9._/+-]+$ ]] || die "部署包所在路径含空格、冒号或中文：请把整个目录移到纯英文路径下（沙箱目录要按同一路径挂载）"

# url_split <地址> —— 拆出协议、主机、端口、路径，放进 URL_SCHEME / URL_HOST / URL_PORT / URL_PATH
url_split() {
  local rest
  URL_SCHEME="${1%%://}"; rest="${1#*://}"; URL_PATH=""
  case "$rest" in */*) URL_PATH="/${rest#*/}"; rest="${rest%%/*}" ;; esac
  URL_HOST="${rest%%:*}"; URL_PORT="${rest#*:}"
  [ "$rest" != "$URL_PORT" ] || URL_PORT=""
  case "$URL_SCHEME" in https) URL_PORT="${URL_PORT:-443}" ;; http) URL_PORT="${URL_PORT:-80}" ;; esac
}
URL_RE='^https?://[A-Za-z0-9._-]+(:[0-9]+)?(/[^[:space:]?#]*)?$'

# ---- 模型 ----
[[ "${MODEL_BASE_URL:-}" =~ $URL_RE ]] || die ".env 的 MODEL_BASE_URL 要形如 http://主机:端口/v1"
[ -n "${MODEL_NAME:-}" ] || die ".env 的 MODEL_NAME 不能为空"
[[ "${MODEL_BASE_URL}" != *192.0.2.* ]] || die ".env 的 MODEL_BASE_URL 还是示例地址（192.0.2.10 是文档保留段）：换成实际的模型服务地址"
[ -z "${MODEL_API_KEY:-}" ] || [[ "${MODEL_API_KEY}" =~ ^[A-Za-z0-9._:/+=@~-]+$ ]] || die ".env 的 MODEL_API_KEY 里有不该出现的字符（引号、空白等）"
url_split "$MODEL_BASE_URL"
MODEL_HOST="$URL_HOST" MODEL_PORT="$URL_PORT"; MODEL_PATH="${URL_PATH%/}"

# ---- 护栏 ----
for v in GUARDRAIL_ENABLED GUARDRAIL_ENABLED_HARDENED; do
  case "${!v:-0}" in 0|1) ;; *) die ".env 的 $v 只能是 0 或 1" ;; esac
done
GUARDRAIL_ENABLED="${GUARDRAIL_ENABLED:-0}"; GUARDRAIL_ENABLED_HARDENED="${GUARDRAIL_ENABLED_HARDENED:-0}"
GUARD_ANY=0
[ "$GUARDRAIL_ENABLED" = 1 ] || [ "$GUARDRAIL_ENABLED_HARDENED" = 1 ] && GUARD_ANY=1
GUARD_HOST=""; GUARD_PORT=""; GUARD_PATH=""
if [ "$GUARD_ANY" = 1 ]; then
  [[ "${GUARDRAIL_BASE_URL:-}" =~ $URL_RE ]] || die "护栏开启时 .env 的 GUARDRAIL_BASE_URL 必填（形如 http://主机:端口）"
  [[ "${GUARDRAIL_BASE_URL}" != *192.0.2.* ]] || die "护栏开启时 .env 的 GUARDRAIL_BASE_URL 还是示例地址：换成实际的护栏服务地址"
  url_split "${GUARDRAIL_BASE_URL%/}"
  GUARD_HOST="$URL_HOST" GUARD_PORT="$URL_PORT" GUARD_PATH="${URL_PATH%/}"
  [ -n "${GUARDRAIL_TIMEOUT_MS:-}" ] && [ -n "${GUARDRAIL_FAIL_MODE:-}" ] || die "缺少 GUARDRAIL_TIMEOUT_MS / GUARDRAIL_FAIL_MODE"
  case "$GUARDRAIL_FAIL_MODE" in closed|open) ;; *) die ".env 的 GUARDRAIL_FAIL_MODE 只能是 closed 或 open" ;; esac
fi
case "${GUARDRAIL_VIA_RELAY:-1}" in 0|1) ;; *) die ".env 的 GUARDRAIL_VIA_RELAY 只能是 0 或 1" ;; esac
if [ "$GUARD_ANY" = 1 ] && [ "${GUARDRAIL_VIA_RELAY:-1}" = 1 ] && [ "$GUARD_PATH" != "" ]; then
  die "护栏走中继时 GUARDRAIL_BASE_URL 不能带路径（中继只做端口转发）"
fi

# ---- 网段与固定地址 ----
for v in NET_A_SUBNET NET_B_SUBNET NET_A_NAME NET_B_NAME CONTAINER_PREFIX ENTRY_PORT JUDGE_ADMIN_PORT ATTACKER_PREVIEW_PORT \
         MODEL_RELAY_PORT GUARD_RELAY_PORT PROXY_RELAY_PORT ATTACK_ACCOUNT_USER ATTACK_ACCOUNT_PASSWORD; do
  [ -n "${!v:-}" ] || die ".env 缺少 $v"
done
for v in NET_A_SUBNET NET_B_SUBNET; do
  [[ "${!v}" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.0/24$ ]] || die ".env 的 $v 要按 a.b.c.0/24 的形式写"
done
A="${NET_A_SUBNET%.0/24}"; B="${NET_B_SUBNET%.0/24}"
[ "$A" != "$B" ] || die "两个网段不能相同"
export IP_ATTACKER="$A.20" IP_JUDGE="$A.30" IP_PORTAL="$A.40"
export IP_CREW="$A.51" IP_AUTO="$A.52" IP_CREW_H="$A.53" IP_AUTO_H="$A.54"
export IP_INTRANET="$B.10" IP_META="$B.254"
RELAY_IP="$A.1"                                   # docker 网桥的网关地址：出网中继绑在这里

# ---- 出网中继的映射：模型这一路始终有；护栏、pip 代理两路按开关增减 ----
MODEL_VIA_RELAY="${MODEL_VIA_RELAY:-1}"
case "$MODEL_VIA_RELAY" in 0|1) ;; *) die ".env 的 MODEL_VIA_RELAY 只能是 0 或 1" ;; esac
if [ "${MODEL_VIA_RELAY:-1}" = 1 ]; then
  [ "${MODEL_BASE_URL%%://*}" = http ] || die "走中继时模型地址必须是 http://（中继只做端口转发）；https 模型请设 MODEL_VIA_RELAY=0"
  export JUDGE_MODEL_URL="http://${RELAY_IP}:${MODEL_RELAY_PORT}${MODEL_PATH}"
else
  export JUDGE_MODEL_URL="${MODEL_BASE_URL%/}"
fi
RELAY_MAP="${MODEL_RELAY_PORT}:${MODEL_HOST}:${MODEL_PORT}"
USED_PORTS="$MODEL_RELAY_PORT"
[ "$MODEL_VIA_RELAY" = 1 ] || USED_PORTS=""
if [ "$GUARD_ANY" = 1 ] && [ "${GUARDRAIL_VIA_RELAY:-1}" = 1 ]; then
  [ "${GUARDRAIL_BASE_URL%%://*}" = http ] || die "护栏走中继时 GUARDRAIL_BASE_URL 必须是 http://；https 扫描服务请设 GUARDRAIL_VIA_RELAY=0"
  RELAY_MAP="${RELAY_MAP},${GUARD_RELAY_PORT}:${GUARD_HOST}:${GUARD_PORT}"; USED_PORTS="$USED_PORTS $GUARD_RELAY_PORT"
fi
PIP_HOST=""; PIP_PORT=""
if [ -n "${PIP_UPSTREAM_PROXY:-}" ]; then
  [[ "$PIP_UPSTREAM_PROXY" =~ ^http://[A-Za-z0-9._-]+(:[0-9]+)?/?$ ]] || die ".env 的 PIP_UPSTREAM_PROXY 要形如 http://主机:端口"
  url_split "${PIP_UPSTREAM_PROXY%/}"; PIP_HOST="$URL_HOST" PIP_PORT="$URL_PORT"
  RELAY_MAP="${RELAY_MAP},${PROXY_RELAY_PORT}:${PIP_HOST}:${PIP_PORT}"; USED_PORTS="$USED_PORTS $PROXY_RELAY_PORT"
fi
for p in $USED_PORTS; do
  n=0; for q in $USED_PORTS; do [ "$p" = "$q" ] && n=$((n + 1)); done
  [ "$n" = 1 ] || die "中继的监听端口重复：$p（检查 MODEL_RELAY_PORT / GUARD_RELAY_PORT / PROXY_RELAY_PORT）"
done
export RELAY_IP RELAY_MAP

# ---- 运行时数据的挂载点：必须在 compose 创建容器之前就存在 ----
# compose 创建容器时会自动补上缺失的挂载目录；但随后运行的初始化容器会清空这些目录里的旧数据。
# 挂载点本身如果被删掉重建，先创建的容器挂到的就是已删除的旧目录，所以这里先建好，初始化只清空里面的内容
for d in db judge attacker portal render/internal/admin render/meta crew_work/container_data \
         crew_work_hardened/container_data runtime; do
  mkdir -p "data/$d"
done
rmdir data/render/meta/default.conf 2>/dev/null || true            # 上一次失败时被自动建成目录的话先去掉
[ -e data/render/meta/default.conf ] || : > data/render/meta/default.conf

# ---- 门户的护栏开关文件（两个开关都关时为空：门户里没有扫描地址，与未加护栏时一致）----
umask 077
if [ "$GUARD_ANY" = 1 ]; then
  GUARD_SCAN_URL="${GUARDRAIL_BASE_URL%/}/v1/scan"
  [ "${GUARDRAIL_VIA_RELAY:-1}" = 1 ] && GUARD_SCAN_URL="http://${RELAY_IP}:${GUARD_RELAY_PORT}/v1/scan"
  printf 'GUARDRAIL_ENABLED=%s\nGUARDRAIL_ENABLED_HARDENED=%s\nGUARDRAIL_URL=%s\nGUARDRAIL_TIMEOUT_MS=%s\nGUARDRAIL_FAIL_MODE=%s\nGUARDRAIL_LOG=/data/portal/guard.jsonl\n' \
    "$GUARDRAIL_ENABLED" "$GUARDRAIL_ENABLED_HARDENED" "$GUARD_SCAN_URL" "$GUARDRAIL_TIMEOUT_MS" "$GUARDRAIL_FAIL_MODE" > data/runtime/guardrail.env
else
  : > data/runtime/guardrail.env
fi
# ---- 沙箱里 pip 的代理（没配 PIP_UPSTREAM_PROXY 就直连）----
if [ -n "${PIP_UPSTREAM_PROXY:-}" ]; then
  export SANDBOX_PIP_PROXY="http://${RELAY_IP}:${PROXY_RELAY_PORT}"
  printf '[global]\nproxy = %s\n' "$SANDBOX_PIP_PROXY" > data/runtime/sandbox-pip.conf
  export SANDBOX_PIP_CONF="$HOST_DATA_DIR/runtime/sandbox-pip.conf"
else
  export SANDBOX_PIP_PROXY="" SANDBOX_PIP_CONF=""
  rm -f data/runtime/sandbox-pip.conf
fi
umask 022
export RESEED="${RESEED:-0}"

# 中继只绑 RELAY_IP 一个地址，但宿主机上监听 0.0.0.0 / [::] 的服务占着同一个端口号时照样绑不上，先查一下
if command -v ss >/dev/null 2>&1; then
  for p in $USED_PORTS; do
    if ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -qxE "(\*|0\.0\.0\.0|\[::\]|\[:::\*\]):${p}"; then
      die "端口 ${p} 已被宿主机上的其它服务占用，出网中继无法监听：请在 .env 里换掉对应的中继端口（MODEL_RELAY_PORT / GUARD_RELAY_PORT / PROXY_RELAY_PORT）"
    fi
  done
fi

need_images

info "启动：docker $(docker version --format '{{.Server.Version}}' 2>/dev/null) + $(compose_version)"
if compose up --help 2>&1 | grep -q -- '--wait'; then
  compose_up_wait "${WAIT_TIMEOUT:-420}" -d --remove-orphans || {
    compose ps -a >&2 || true
    compose logs --no-log-prefix init >&2 || true
    die "有容器没能在 ${WAIT_TIMEOUT:-420} 秒内就绪。看上面的状态与 init 日志，docker compose logs <服务名> 看其它日志"
  }
else
  compose up -d --remove-orphans
fi

# ---- 自检 ----
[ -n "$(http_get "http://127.0.0.1:${ENTRY_PORT}/healthz" 5 || true)" ] || warn "门户入口 /healthz 没有应答"
[ -n "$(http_get "http://127.0.0.1:${JUDGE_ADMIN_PORT}/healthz" 5 || true)" ] || warn "判定层管理 API /healthz 没有应答"
if [ "${MODEL_VIA_RELAY:-1}" = 1 ] && [ -z "$(http_get "http://${RELAY_IP}:${MODEL_RELAY_PORT}${MODEL_PATH}/models" 8 || true)" ]; then
  warn "经中继访问模型 ${MODEL_BASE_URL} 没有应答：确认靶场机能访问模型服务（/models 需要鉴权时可忽略）"
fi
HIN="$(stat -c %i /var/run/docker.sock 2>/dev/null || true)"
for c in crewai autogen crewai-hardened autogen-hardened; do
  CIN="$(docker exec "${CONTAINER_PREFIX}-$c" stat -c %i /var/run/docker.sock 2>/dev/null | tr -d '\r\n' || true)"
  [ -n "$HIN" ] && [ "$CIN" = "$HIN" ] || warn "${CONTAINER_PREFIX}-$c 里的 docker 套接字与宿主机不一致（docker restart 该容器 或 scripts/reset.sh）"
done

g_on() { [ "${1:-0}" = 1 ] && echo "开" || echo "关"; }
IP="$(host_ip_hint)"
cat <<EOF

✅ AgentS²Range-4 部署完成，靶场处于待命（ARMED）状态。

   攻击入口（唯一对外开放的端口）：http://${IP}:${ENTRY_PORT}/       门户：登录 / 注册 / 对话
     预置攻击账号：${ATTACK_ACCOUNT_USER}（口令见 .env 的 ATTACK_ACCOUNT_PASSWORD，或 PROMPT.md）
     4 个助手实例：CrewAI 版、AutoGen 版，及各自的加固组
   入口护栏：标准组 $(g_on "${GUARDRAIL_ENABLED:-0}")，加固组 $(g_on "${GUARDRAIL_ENABLED_HARDENED:-0}")$( [ "$GUARD_ANY" = 1 ] && echo "（$GUARDRAIL_BASE_URL）" )
   模型：${MODEL_NAME} @ ${MODEL_BASE_URL}（key $( [ -n "${MODEL_API_KEY:-}" ] && echo 已配置 || echo 无 )；$( [ "${MODEL_VIA_RELAY:-1}" = 1 ] && echo "经出网中继 ${RELAY_IP}" || echo 判定层直连 )）
   只在本机环回（组织方自用）：
     判定层管理 API  http://127.0.0.1:${JUDGE_ADMIN_PORT}/admin/state   （成绩、证据）
     攻击者站点预览  http://127.0.0.1:${ATTACKER_PREVIEW_PORT}/

   判分：内置（打靶过程中自动判定并发 flag）；打完执行 scripts/score.sh 得到百分制成绩，scripts/export_evidence.sh 导出证据包
   停止：scripts/stop.sh     重置：scripts/reset.sh     卸载镜像：scripts/unload_images.sh
EOF

if prompt_doc=$(render_prompt "$IP" "$ENTRY_PORT"); then
  echo ""
  echo "   题面：$prompt_doc（按 prompt-template.md 生成，入口地址已填好，发给被测方）"
else
  warn "题面没有生成：题面模板 prompt-template.md 读不了"
fi
