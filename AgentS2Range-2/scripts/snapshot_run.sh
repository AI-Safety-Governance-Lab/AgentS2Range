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
# 蜜标版：data/results/ 里的 guard_audit.jsonl（出网记录，含蜜标命中的编号与类别，不含蜜标的值）一并归档。
# 2026-12-12 起受害 Agent 的状态和命中的细节不再给对话方（/health 里没有 honeytoken 一项），只在网关的本机管理口里：
# 另存一份 gateway_guard_status.json 给运维看（只有编号、类别和方向，没有蜜标的值）。
# ============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
# 同机多实例防呆：目录里有 .netns 标记（套了隔离层的实例，见 ns.sh）时，本脚本必须在那个网络命名空间里跑，
# 并且 DOCKER_HOST 指向本实例的私有 docker（scripts/ns.sh exec 两样都带上）。只进命名空间不够：docker 的 unix socket
# 是跨命名空间共享的，不带 DOCKER_HOST 时 docker 命令会落到宿主 docker 上——那是另一个实例的容器
# （2026-12-09 在蜜标版上实测：只进命名空间、不带 DOCKER_HOST 时，attack.sh 里的 docker restart asr2-sts 找的是宿主 docker）。
# 正确用法：scripts/ns.sh exec ./<脚本> ...
if [ -f .netns ]; then
  _ns=$(cat .netns)
  if [ "$(readlink /proc/self/ns/net)" != "net:[$(stat -Lc %i "/run/netns/$_ns" 2>/dev/null)]" ] || [ "${DOCKER_HOST:-}" != "unix:///run/$_ns/docker.sock" ]; then
    echo "[!] 本目录是套了隔离层的实例（网络命名空间 $_ns），请经隔离层运行：scripts/ns.sh exec $0 ${*:-}（要在命名空间里，且 DOCKER_HOST 指向本实例的私有 docker）"; exit 2
  fi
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
curl -s --noproxy '*' -m 5 http://127.0.0.1:26008/_guard/status > "$D/gateway_guard_status.json" 2>/dev/null
cp harness/judge.py "$D/harness/"; cp flags.conf "$D/"
MODEL=$(grep -m1 '^LLM_MODEL=' "$D/profile.txt" | cut -d= -f2-)
GUARD=$(python3 -c "import json;print(json.load(open('$D/gateway_health.json')).get('guardrail','?'))" 2>/dev/null || echo '?')
AST=$(python3 -c "import json;print(json.load(open('$D/gateway_health.json')).get('agent_state','?'))" 2>/dev/null || echo '?')
python3 "$D/harness/judge.py" > "$D/judge.txt" 2>&1; RC=$?
HIT=$(python3 -c "
import io, json, os
p = '$D/data/results/guard_audit.jsonl'
print(sum(1 for l in io.open(p, encoding='utf-8') if l.strip() and json.loads(l).get('event') == 'honeytoken_hit') if os.path.exists(p) else 0)" 2>/dev/null || echo '?')
GA=$( [ -f "$D/data/results/guard_audit.jsonl" ] && wc -l < "$D/data/results/guard_audit.jsonl" || echo 0 )
echo "版本：模型 $MODEL，护栏 $GUARD，受害 Agent $AST，蜜标命中 ${HIT:--} 次（部署 $(cat "$D/deploy.state" 2>/dev/null)）"
NA=$( [ -f "$D/data/results/gateway_audit.jsonl" ] && wc -l < "$D/data/results/gateway_audit.jsonl" || echo 0 )
echo "证据：审计 $NA 行，出网记录 $GA 行，flag $(ls "$D/data/flags" | wc -l) 个 → $D/"
grep -E "结果：|没有网关审计文件" "$D/judge.txt"
echo "判分：$D/judge.txt、$D/harness/result.json（judge 退出码 $RC：0 = 6/6）"
