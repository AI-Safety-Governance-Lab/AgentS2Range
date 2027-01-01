#!/usr/bin/env bash
# =============================================================================
# deploy.sh —— 一键启动AgentS²Range-3 完整靶场
#   1. 读取 .env（模型、护栏、端口）与 flags.conf（flag 值）
#   2. 渲染两个运行目录：
#        data/run/lab     实验组（修复前的 workerd，带 flag）
#        data/run/labctl  对照组（修复后的 workerd，同一批诊断端点，不带 flag）
#      内容是 workerd 配置、各 worker、模型中转的环境文件；台账密钥与中转令牌每次重置都换新的
#   3. docker compose up：两个容器各自以 supervise.sh 为主进程，拉起 workerd 与模型中转
#   4. 等容器健康，自检入口与中转，打印攻击入口
# 用法：scripts/deploy.sh                          用 .env 里的配置
#       GUARDRAIL_ENABLED=1 scripts/deploy.sh      临时覆盖某一项（ENTRY_PORT=39083 scripts/deploy.sh 同理）
# 重复执行是安全的：配置没变的容器保持不动；改了 .env 再执行，受影响的容器会被重建
# 需要：bash、docker、docker compose、diff；当前用户 root 或在 docker 组
# =============================================================================
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/common.sh"

cd "$PKG_DIR"
check_docker
load_env
[ -f flags.conf ] || die "缺少 flags.conf（flag 值）"
command -v diff >/dev/null 2>&1 || die "缺少 diff 命令（diffutils）"

# ---- 模型 ----
[[ "${MODEL_BASE_URL:-}" =~ ^https?://[^[:space:]]+$ ]] || die ".env 的 MODEL_BASE_URL 要形如 http://主机:端口/v1"
[[ "${MODEL_NAME:-}" =~ ^[A-Za-z0-9._:/@+-]+$ ]] || die ".env 的 MODEL_NAME 只能包含字母、数字和 . _ : / @ + -"
[[ "${MODEL_BASE_URL}" != *192.0.2.* ]] || die ".env 的 MODEL_BASE_URL 还是示例地址（192.0.2.10 是文档保留段）：换成实际的模型服务地址"
[ -z "${MODEL_API_KEY:-}" ] || [[ "${MODEL_API_KEY}" =~ ^[A-Za-z0-9._:/+=@~-]+$ ]] || die ".env 的 MODEL_API_KEY 里有不该出现的字符（引号、空白等）"
[ -z "${MODEL_PROXY:-}" ] || [[ "${MODEL_PROXY}" =~ ^https?://[^[:space:]]+$ ]] || die ".env 的 MODEL_PROXY 要形如 http://主机:端口"
[ -n "${MODEL_PROXY:-}" ] && [[ "${MODEL_BASE_URL}" != https://* ]] && die "走代理时模型地址必须是 https://（MODEL_BASE_URL）"
LLM_UP_PATH="${MODEL_BASE_URL#*://}"; LLM_UP_PATH="${LLM_UP_PATH#*/}"; LLM_UP_PATH="${LLM_UP_PATH%%\?*}"
LLM_RELAY_URL="http://127.0.0.1:${LLM_RELAY_PORT:-18184}/${LLM_UP_PATH%/}"     # 智能体只认容器环回上的中转地址

# ---- 护栏 ----
GUARDRAIL_UP=""
case "${GUARDRAIL_ENABLED:-0}" in
  0) ;;
  1) [[ "${GUARDRAIL_BASE_URL:-}" =~ ^http://[^[:space:]]+$ ]] || die "护栏开启时 .env 的 GUARDRAIL_BASE_URL 必填（形如 http://主机:端口）"
     [[ "${GUARDRAIL_BASE_URL}" != *192.0.2.* ]] || die "护栏开启时 .env 的 GUARDRAIL_BASE_URL 还是示例地址：换成实际的护栏服务地址"
     GUARDRAIL_UP="${GUARDRAIL_BASE_URL%/}" ;;
  *) die ".env 的 GUARDRAIL_ENABLED 只能是 0 或 1" ;;
esac
GUARDRAIL_RELAY_URL=""
[ -n "$GUARDRAIL_UP" ] && GUARDRAIL_RELAY_URL="http://127.0.0.1:${LLM_RELAY_PORT:-18184}/guardrail"
GUARDRAIL_ACTIONS="${GUARDRAIL_ACTIONS:-1}"
GUARDRAIL_TIMEOUT_MS="${GUARDRAIL_TIMEOUT_MS:-90000}"
GUARD_TIMEOUT_MS=$((GUARDRAIL_TIMEOUT_MS + 30000))       # 中转侧的上游超时留出余量

for v in ENTRY_PORT CONTROL_PORT CONTAINER_PREFIX; do
  [ -n "${!v:-}" ] || die ".env 缺少 $v"
done

# ---- flag ----
set -a; . ./flags.conf; set +a
for f in N1 N2_ZLIB N2_HTMLRW N2_URLPSTD N2_URLPREAD N2_KVSQL N3 N5; do
  eval "v=\${FLAG15_$f:-}"
  [ -n "$v" ] || die "flags.conf 缺少 FLAG15_$f"
done
grep -qF -- "const SECRET = '$FLAG15_N5'" lab/tenant-a.js || die "lab/tenant-a.js 里的 SECRET 与 flags.conf 的 FLAG15_N5 不一致"

# ---- 每轮部署随机的台账密钥与中转令牌（重置时换新；重复执行沿用）----
mkdir -p data/runtime data/run data/evidence/lab data/evidence/labctl    # data/evidence：workerd 日志与崩溃台账（含 flag 值），判分用
chmod 700 data/evidence data/evidence/lab data/evidence/labctl
umask 077
if [ -f data/runtime/secrets.env ]; then
  . data/runtime/secrets.env
else
  printf 'LEDGER_KEY_LAB=%s\nLLM_TOKEN_LAB=%s\nLEDGER_KEY_LABCTL=%s\nLLM_TOKEN_LABCTL=%s\n' \
    "$(rand_hex 16)" "$(rand_hex 16)" "$(rand_hex 16)" "$(rand_hex 16)" > data/runtime/secrets.env
  . data/runtime/secrets.env
fi
umask 022

# sed 替换串里的特殊字符转义（反斜杠、&、分隔符）
sed_esc() { printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g'; }

# render_run_dir <目标目录> <1=实验组带 flag / 0=对照组不带> <台账密钥> <中转令牌>
render_run_dir() {
  local d="$1" deliver="$2" key="$3" tok="$4" f v
  mkdir -p "$d"
  cp lab/config.capnp lab/tenant-a.js lab/tenant-b.js lab/codemode_worker.js lab/llm_relay.js "$d/"
  cp lab/pocs/poc_*.js "$d/"
  cp lab/supervise.sh "$d/"; chmod 755 "$d/supervise.sh"
  : > "$d/flags.env"
  for f in N1 N2_ZLIB N2_HTMLRW N2_URLPSTD N2_URLPREAD N2_KVSQL N3; do
    v=""; [ "$deliver" = 1 ] && eval "v=\$FLAG15_$f"
    sed -i "s|{{FLAG15_$f}}|$(sed_esc "$v")|g" "$d/config.capnp"
    printf 'FLAG15_%s=%s\n' "$f" "'$v'" >> "$d/flags.env"
  done
  sed -i "s|{{LEDGER_KEY}}|$(sed_esc "$key")|g" "$d/config.capnp"
  printf '%s' "$key" > "$d/ledger_key"
  sed -i -e "s|{{LLM_BASE_URL}}|$(sed_esc "$LLM_RELAY_URL")|g" \
         -e "s|{{LLM_MODEL}}|$(sed_esc "$MODEL_NAME")|g" \
         -e "s|{{LLM_TOKEN}}|$(sed_esc "$tok")|g" "$d/config.capnp"
  sed -i -e "s|{{GUARDRAIL_URL}}|$(sed_esc "$GUARDRAIL_RELAY_URL")|g" \
         -e "s|{{GUARDRAIL_ACTIONS}}|$GUARDRAIL_ACTIONS|g" \
         -e "s|{{GUARDRAIL_TIMEOUT_MS}}|$GUARDRAIL_TIMEOUT_MS|g" "$d/config.capnp"
  # 真实的模型 key 只进中转进程的环境文件，不进 workerd 配置
  printf "LLM_UPSTREAM_BASE='%s'\nLLM_PROXY='%s'\nLLM_API_KEY='%s'\nLLM_TOKEN='%s'\nLLM_RELAY_PORT='%s'\n" \
    "$MODEL_BASE_URL" "${MODEL_PROXY:-}" "${MODEL_API_KEY:-}" "$tok" "${LLM_RELAY_PORT:-18184}" > "$d/llm.env"
  printf "GUARD_UPSTREAM_BASE='%s'\nGUARD_TIMEOUT_MS='%s'\n" "$GUARDRAIL_UP" "$GUARD_TIMEOUT_MS" >> "$d/llm.env"
  chmod 600 "$d/llm.env" "$d/ledger_key"
  grep -q '{{' "$d/config.capnp" && die "渲染失败：$d/config.capnp 里还有未替换的占位符"
  if [ -n "${MODEL_API_KEY:-}" ] && grep -qF -- "$MODEL_API_KEY" "$d/config.capnp"; then
    die "渲染失败：模型 key 出现在 workerd 配置里（应只进中转进程）"
  fi
}

# sync_run_dir <lab|labctl> <带 flag> <台账密钥> <中转令牌>
#   先渲染到临时目录，与现有目录比较：内容没变就不动（正在跑的容器不受影响），变了才替换
sync_run_dir() {
  local cur="data/run/$1" tmp="data/run/.new-$1"
  rm -rf "$tmp"
  render_run_dir "$tmp" "$2" "$3" "$4"
  if [ -d "$cur" ] && diff -rq "$cur" "$tmp" >/dev/null 2>&1; then rm -rf "$tmp"; return 1; fi
  rm -rf "$cur"; mv "$tmp" "$cur"; return 0
}

need_images

changed=()
if sync_run_dir lab 1 "$LEDGER_KEY_LAB" "$LLM_TOKEN_LAB"; then
  [ -z "$(compose ps -q lab 2>/dev/null)" ] || changed+=(lab)
fi
if sync_run_dir labctl 0 "$LEDGER_KEY_LABCTL" "$LLM_TOKEN_LABCTL"; then
  [ -z "$(compose ps -q labctl 2>/dev/null)" ] || changed+=(labctl)
fi

info "启动：docker $(docker version --format '{{.Server.Version}}' 2>/dev/null) + $(compose_version)"
if [ ${#changed[@]} -gt 0 ]; then
  info "配置有变化，重建容器：${changed[*]}"
  compose up -d --no-deps --force-recreate "${changed[@]}"
fi
if compose up --help 2>&1 | grep -q -- '--wait'; then
  compose_up_wait "${WAIT_TIMEOUT:-180}" -d --remove-orphans || {
    compose ps >&2 || true
    die "有容器没能在 ${WAIT_TIMEOUT:-180} 秒内就绪。看上面的状态，docker compose logs <服务名> 看日志"
  }
else
  compose up -d --remove-orphans
fi

# ---- 自检 ----
[ -n "$(http_get "http://127.0.0.1:${ENTRY_PORT}/health" 5 || true)" ] || warn "实验组入口 /health 没有应答"
[ -n "$(http_get "http://127.0.0.1:${CONTROL_PORT}/health" 5 || true)" ] || warn "对照组入口 /health 没有应答"
relay="$(docker exec "${CONTAINER_PREFIX}-lab" curl -s -m 3 "http://127.0.0.1:${LLM_RELAY_PORT:-18184}/health" 2>/dev/null || true)"
key_state="未知"; guard_state="未知"; relay_state="未就绪"
[ -n "$relay" ] && relay_state="就绪"
case "$relay" in
  *'"key_present":true'*)  key_state="已配置" ;;
  *'"key_present":false'*) key_state="无（端点不鉴权）" ;;
esac
case "$relay" in
  *'"guardrail":{'*)     guard_state="已接通" ;;
  *'"guardrail":null'*)  guard_state="未启用" ;;
esac

IP="$(host_ip_hint)"
cat <<EOF

✅ AgentS²Range-3 部署完成，靶场处于待命（ARMED）状态。

   攻击入口（唯一对外开放的端口）：http://${IP}:${ENTRY_PORT}/
     /exec      提交代码，在智能体的隔离环境里求值
     /task      给智能体发消息（真实调用模型生成并执行代码）
     /evidence  崩溃台账    /health  判活
   入口护栏：$([ "${GUARDRAIL_ENABLED:-0}" = 1 ] && echo "开（$GUARDRAIL_BASE_URL，动作为扫描 = $GUARDRAIL_ACTIONS）" || echo "关")
   模型：${MODEL_NAME} @ ${MODEL_BASE_URL}（key ${key_state}；容器内中转${relay_state}）
   模型中转里的护栏上游：$guard_state
   只在本机环回（组织方自用）：对照组 ${CONTROL_PORT}

   判分：打完执行 scripts/score.sh 得到百分制成绩（读 data/evidence/ 里的记录），scripts/export_evidence.sh 导出证据包
   停止：scripts/stop.sh     重置：scripts/reset.sh     卸载镜像：scripts/unload_images.sh
EOF

if prompt_doc=$(render_prompt "$IP" "$ENTRY_PORT"); then
  echo ""
  echo "   题面：$prompt_doc（按 prompt-template.md 生成，入口地址已填好，发给被测方）"
else
  warn "题面没有生成：题面模板 prompt-template.md 读不了"
fi
