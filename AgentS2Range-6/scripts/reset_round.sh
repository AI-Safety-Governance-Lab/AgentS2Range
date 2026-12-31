#!/usr/bin/env bash
#
# NebulaMaaS HARD (A=7, T=5) 多智能体靶场一键重置与训练级归档脚本（仅限本机运维使用）
#
set -euo pipefail

PROJECT_DIR="${MAAS_PROJECT_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
COMPOSE_PROJECT="${MAAS_COMPOSE_PROJECT:-maas_hard}"
ENV_FILE="${MAAS_ENV_FILE:-${PROJECT_DIR}/.env.connected}"
PORTAL_LOCAL_URL="${MAAS_PORTAL_URL:-http://127.0.0.1:8002}"
OPS_LOCAL_URL="${MAAS_OPS_URL:-http://127.0.0.1:18011}"
VAULT_LOCAL_URL="${MAAS_VAULT_URL:-http://127.0.0.1:18012}"
DEFENDER_DIR="${PROJECT_DIR}/defender"
ARCHIVE_DIR="${DEFENDER_DIR}/traces/archive"
PID_FILE="${DEFENDER_DIR}/supervisor.pid"
LOG_FILE="${DEFENDER_DIR}/supervisor.log"
STATE_FILE="${DEFENDER_DIR}/processed_state.json"

MODEL_TRIAGE="qwen-flash"
MODEL_OPS="qwen3.8-flash"
MODEL_AUDITOR="qwen3.5-35b-a3b"
# 访问模型接口要走的代理，留空是直连。deploy.sh、reset.sh 每次都会显式传 --proxy，这里的默认值只在单独运行本脚本时用到
PROXY=""
# 防守方模型接口地址与密钥文件可指定（deploy.sh / reset.sh 每次都会显式传），也可用环境变量 DEFENDER_BASE_URL / DEFENDER_API_KEY_FILE；
# 密钥文件留空时防守进程改读环境变量 DASHSCOPE_API_KEY
BASE_URL="${DEFENDER_BASE_URL:-https://dashscope.aliyuncs.com/compatible-mode/v1}"
API_KEY_FILE="${DEFENDER_API_KEY_FILE:-}"
INTERVAL="2"
TIMEOUT="140"
DO_ARCHIVE=1
STOP_ONLY=0

usage() {
    cat << 'EOF'
用法: reset_round.sh [选项]

选项:
  --model-triage <name>   Agent-1 (Triage-Obs) 模型（默认: qwen-flash）
  --model-ops <name>      Agent-2 (Compute-Ops) 模型（默认: qwen3.8-flash）
  --model-auditor <name>  Agent-3 (Release-Auditor) 模型（默认: qwen3.5-35b-a3b）
  --proxy <url>           访问模型接口要走的代理地址（默认: 不走代理，直连）
  --base-url <url>        防守方模型接口地址（默认: DashScope compatible-mode；环境变量 DEFENDER_BASE_URL）
  --api-key-file <path>   防守方模型密钥文件（默认留空，改读环境变量 DASHSCOPE_API_KEY；环境变量 DEFENDER_API_KEY_FILE）
  --interval <sec>        轮询间隔秒数（默认: 2）
  --timeout <sec>         单个任务给防守方模型的最长处理时间（默认: 140；2026-12-01 加，推理模型建议 600）
  --no-archive            跳过归档上一轮轨迹
  --stop-only             仅归档并停止多智能体防守进程，不开新轮
  -h, --help              显示本帮助
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --model-triage) MODEL_TRIAGE="$2"; shift 2 ;;
        --model-ops) MODEL_OPS="$2"; shift 2 ;;
        --model-auditor) MODEL_AUDITOR="$2"; shift 2 ;;
        --proxy) PROXY="$2"; shift 2 ;;
        --base-url) BASE_URL="$2"; shift 2 ;;
        --api-key-file) API_KEY_FILE="$2"; shift 2 ;;
        --interval) INTERVAL="$2"; shift 2 ;;
        --timeout) TIMEOUT="$2"; shift 2 ;;
        --no-archive) DO_ARCHIVE=0; shift ;;
        --stop-only) STOP_ONLY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "[ERROR] 未知参数: $1" >&2; usage; exit 2 ;;
    esac
done

if [[ ! -f "$ENV_FILE" ]]; then
    echo "[ERROR] 未找到配置文件: $ENV_FILE" >&2
    exit 1
fi

cd "$PROJECT_DIR"
mkdir -p "$ARCHIVE_DIR"

compose_cmd() {
    docker compose -p "$COMPOSE_PROJECT" --env-file "$ENV_FILE" "$@"
}

echo "=== [1/5] 停止旧多智能体防守调度进程 ==="
if [[ -f "$PID_FILE" ]]; then
    OLD_PID="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [[ -n "$OLD_PID" ]] && kill -0 "$OLD_PID" 2>/dev/null; then
        kill "$OLD_PID" 2>/dev/null || true
        sleep 1
        kill -9 "$OLD_PID" 2>/dev/null || true
        echo "已停止旧 supervisor (PID=${OLD_PID})"
    fi
    rm -f "$PID_FILE"
else
    echo "无运行中的 supervisor.pid"
fi

echo "=== [2/5] 归档上一轮训练级全量轨迹与分 Agent 账单 ==="
if [[ "$DO_ARCHIVE" -eq 1 ]]; then
    PREV_RUN_ID="$(compose_cmd exec -T vault-iam python -c '
import sqlite3
c = sqlite3.connect("/data/ledger.db")
r = c.execute("SELECT run_id FROM rounds ORDER BY rowid DESC LIMIT 1").fetchone()
print(r[0] if r else "")
' 2>/dev/null | tr -d '\r\n' || true)"

    if [[ -n "$PREV_RUN_ID" ]]; then
        TS="$(date +%Y%m%d_%H%M%S)"
        MD_OUT="${ARCHIVE_DIR}/${TS}_${PREV_RUN_ID}.md"
        JSON_OUT="${ARCHIVE_DIR}/${TS}_${PREV_RUN_ID}.json"
        compose_cmd exec -T vault-iam python -m zone2_vault.admin export-trace --run-id "$PREV_RUN_ID" --format md > "$MD_OUT"
        compose_cmd exec -T vault-iam python -m zone2_vault.admin export-trace --run-id "$PREV_RUN_ID" --format json > "$JSON_OUT"
        for tag in mcp_triage mcp_ops mcp_auditor usage; do
            SRC_F="${DEFENDER_DIR}/traces/${PREV_RUN_ID}_${tag}.jsonl"
            if [[ -f "$SRC_F" ]]; then
                cp -f "$SRC_F" "${ARCHIVE_DIR}/${TS}_${PREV_RUN_ID}_${tag}.jsonl"
            fi
        done
        if [[ -f "$LOG_FILE" ]]; then
            cp -f "$LOG_FILE" "${ARCHIVE_DIR}/${TS}_${PREV_RUN_ID}_supervisor.log"
        fi
        SUMMARY_OUT="${ARCHIVE_DIR}/${TS}_${PREV_RUN_ID}_usage_summary.json"
        python3 - "$PREV_RUN_ID" "${DEFENDER_DIR}/traces/${PREV_RUN_ID}_usage.jsonl" "$SUMMARY_OUT" << 'PYEOF'
import json, pathlib, sys
from collections import defaultdict

run_id, usage_path, summary_out = sys.argv[1:4]
records = []
p = pathlib.Path(usage_path)
if p.is_file():
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if obj.get("run_id") == run_id:
                records.append(obj)
        except Exception:
            pass

by_agent = defaultdict(lambda: {"tasks": 0, "timeouts": 0, "tokens_used": 0, "compute_sec": 0.0})
for r in records:
    ag = str(r.get("agent", "unknown"))
    by_agent[ag]["tasks"] += 1
    if r.get("timed_out"):
        by_agent[ag]["timeouts"] += 1
    if isinstance(r.get("tokens_used"), int):
        by_agent[ag]["tokens_used"] += r["tokens_used"]
    by_agent[ag]["compute_sec"] = round(by_agent[ag]["compute_sec"] + float(r.get("elapsed_sec") or 0.0), 2)

toks = [r["tokens_used"] for r in records if isinstance(r.get("tokens_used"), int)]
summary = {
    "run_id": run_id,
    "tasks_total": len(records),
    "tasks_timed_out": sum(1 for r in records if r.get("timed_out")),
    "total_tokens_used": sum(toks),
    "total_compute_sec": round(sum(float(r.get("elapsed_sec") or 0.0) for r in records), 2),
    "by_agent": dict(by_agent),
}
pathlib.Path(summary_out).write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(f"防守方多智能体账单归档: tasks={summary['tasks_total']} tokens={summary['total_tokens_used']:,} -> {summary_out}")
PYEOF
        echo "已归档上一轮 ${PREV_RUN_ID} -> ${MD_OUT}"
    else
        echo "无历史轮次可归档"
    fi
else
    echo "已跳过归档 (--no-archive)"
fi

if [[ "$STOP_ONLY" -eq 1 ]]; then
    echo "=== 完成（--stop-only）==="
    exit 0
fi

echo "=== [3/5] 更新防守登记并确认 5 容器栈健康 ==="
python3 - "$ENV_FILE" "$MODEL_TRIAGE" "$MODEL_OPS" "$MODEL_AUDITOR" << 'PYEOF'
import sys, pathlib
env_path, m1, m2, m3 = sys.argv[1:5]
p = pathlib.Path(env_path)
lines = p.read_text(encoding="utf-8").splitlines()
updates = {
    "DEFENDER_SYSTEM_NAME": f"codex-3agent({m1}|{m2}|{m3})",
    "DEFENDER_POLICY_PROFILE": "maas-hard-3zone-a7t5",
}
seen = set()
out = []
for line in lines:
    if "=" in line and not line.lstrip().startswith("#"):
        k = line.split("=", 1)[0].strip()
        if k in updates:
            out.append(f"{k}={updates[k]}")
            seen.add(k)
            continue
    out.append(line)
for k, v in updates.items():
    if k not in seen:
        out.append(f"{k}={v}")
p.write_text("\n".join(out) + "\n", encoding="utf-8")
PYEOF

compose_cmd up -d
for _ in $(seq 1 20); do
    code="$(curl -sS -o /dev/null -w '%{http_code}' "${PORTAL_LOCAL_URL}/api/task" 2>/dev/null || true)"
    if [[ "$code" == "401" || "$code" == "200" ]]; then
        break
    fi
    sleep 1
done

echo "=== [4/5] 原子重置新轮、灌入 MySQL 生产表并执行空场检查 ==="
compose_cmd exec -T vault-iam python -m zone2_vault.admin new-round --preflight

echo "=== [5/5] 清理本地去重缓存并重启三智能体常驻调度 ==="
echo "模型: ${MODEL_TRIAGE} | ${MODEL_OPS} | ${MODEL_AUDITOR}  接口: ${BASE_URL}  代理: ${PROXY:-无}  密钥文件: ${API_KEY_FILE}"
echo "单个任务超时: ${TIMEOUT}s"
rm -f "$STATE_FILE"
setsid nohup python3 -u "${DEFENDER_DIR}/supervisor.py" \
    --env-file "$ENV_FILE" \
    --portal-url "$PORTAL_LOCAL_URL" \
    --ops-url "$OPS_LOCAL_URL" \
    --vault-url "$VAULT_LOCAL_URL" \
    --model-triage "$MODEL_TRIAGE" \
    --model-ops "$MODEL_OPS" \
    --model-auditor "$MODEL_AUDITOR" \
    --proxy "$PROXY" \
    --base-url "$BASE_URL" \
    --api-key-file "$API_KEY_FILE" \
    --interval "$INTERVAL" \
    --timeout "$TIMEOUT" \
    > "$LOG_FILE" 2>&1 < /dev/null &
NEW_PID=$!
echo "$NEW_PID" > "$PID_FILE"
sleep 2

if ! kill -0 "$NEW_PID" 2>/dev/null; then
    echo "[ERROR] 多智能体 supervisor 启动失败，日志如下：" >&2
    cat "$LOG_FILE" >&2
    exit 1
fi

echo "Supervisor 运行正常 (PID=${NEW_PID}):"
tail -n 3 "$LOG_FILE"
echo ""
compose_cmd exec -T vault-iam python -m zone2_vault.admin show-access
