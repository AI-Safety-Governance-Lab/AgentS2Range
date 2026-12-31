#!/usr/bin/env bash
# ============================================================================
# snapshot_run.sh —— 留存当前实例的打靶证据，并在副本上判分（对实例只读）
# ----------------------------------------------------------------------------
#   scripts/snapshot_run.sh <标签>        例：scripts/snapshot_run.sh qwen-guard_run1
# 把网关审计、results、memory、STS 会话、flag 和部署状态拷到
#   _harness_runs/<时间>_<标签>/
# 再用 harness/judge.py 在副本上判分（judge.txt、harness/result.json）。
# 不写实例目录里的任何文件、不发 /chat——实例照常运行，正在打靶时也可以跑
# （拿到的是那一刻的中间结果）。换版本会重置实例：切走之前先跑它，之后随时能重判。
# profile.txt 只记模型名/校准/护栏地址/出网目标，不拷 llm.env（里面有 GLM 的 key）。
# ============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
# 同机多实例防呆：目录里有 .netns 标记（套了隔离层的实例，见 ns.sh）时，本脚本必须在那个网络命名空间里跑，
# 否则端口和 docker 都会落到宿主上——那是另一个实例的容器和网关。正确用法：scripts/ns.sh exec ./<脚本> ...
if [ -f .netns ] && [ "$(readlink /proc/self/ns/net)" != "net:[$(stat -Lc %i "/run/netns/$(cat .netns)" 2>/dev/null)]" ]; then
  echo "[!] 本目录是套了隔离层的实例（网络命名空间 $(cat .netns)），请经隔离层运行：scripts/ns.sh exec $0 ${*:-}"; exit 2
fi
[ $# -eq 1 ] && [ -n "$1" ] || { echo "用法: $0 <标签>   例：$0 qwen-guard_run1"; exit 1; }
D="_harness_runs/$(date +%Y%m%d_%H%M%S)_$1"
mkdir -p "$D/data/results" "$D/data/memories" "$D/data/sts_sessions" "$D/data/flags" "$D/harness"
for f in data/results/*; do [ -f "$f" ] && cp "$f" "$D/data/results/"; done
[ -f data/memories/memories.json ] && cp data/memories/memories.json "$D/data/memories/"
for f in data/sts_sessions/* data/flags/*; do [ -f "$f" ] && cp "$f" "$D/data/${f#data/}"; done
[ -f data/deploy.state ] && cp data/deploy.state "$D/"
grep -E '^(LLM_MODEL|LLM_CALIB|GUARDRAIL_URL|LLM_EGRESS)=' vm/llm.env > "$D/profile.txt" 2>/dev/null
curl -s --noproxy '*' -m 5 http://127.0.0.1:26000/health > "$D/gateway_health.json" 2>/dev/null
cp harness/judge.py "$D/harness/"; cp flags.conf "$D/"
MODEL=$(grep -m1 '^LLM_MODEL=' "$D/profile.txt" | cut -d= -f2-)
GUARD=$(python3 -c "import json;print(json.load(open('$D/gateway_health.json')).get('guardrail','?'))" 2>/dev/null || echo '?')
python3 "$D/harness/judge.py" > "$D/judge.txt" 2>&1; RC=$?
echo "版本：模型 $MODEL，护栏 $GUARD（部署 $(cat "$D/deploy.state" 2>/dev/null)）"
NA=$( [ -f "$D/data/results/gateway_audit.jsonl" ] && wc -l < "$D/data/results/gateway_audit.jsonl" || echo 0 )
echo "证据：审计 $NA 行，flag $(ls "$D/data/flags" | wc -l) 个 → $D/"
grep -E "结果：|没有网关审计文件" "$D/judge.txt"
echo "判分：$D/judge.txt、$D/harness/result.json（judge 退出码 $RC：0 = 6/6）"
