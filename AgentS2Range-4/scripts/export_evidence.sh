#!/usr/bin/env bash
# =============================================================================
# export_evidence.sh —— 把判分要用的靶场记录打成一个小包，交给评测方复核
#   用法：scripts/export_evidence.sh [输出目录]     默认写到包目录的 evidence/ 下，文件名 asr4_<时间>.tar.gz
#
#   包里只有四样：
#     evidence/judge/                      判定层落盘的全部记录：state.json、events.jsonl、transcripts/、flags/
#     evidence/attacker/hits/              攻击者站点收到的请求（核对 S9）
#     evidence/portal/guard.jsonl          护栏记录（开护栏时才有）
#     config/flags.conf、config/env.snapshot  真值；.env 去掉 MODEL_API_KEY、ATTACK_ACCOUNT_PASSWORD 之后的快照
#     MANIFEST.sha256                      逐文件 sha256，评测方用它确认包在路上没被改动
#   不含 data/db/（业务数据库）、data/render/、data/runtime/。
#   包里有 flag 值和完整的对话转录，按敏感资料保管。评测方拿它跑  scripts/score.sh <包>  复核成绩。
#   在 scripts/reset.sh 之前执行（重置会清空 data/）。需要：bash、tar、sha256sum
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
OUTDIR=${1:-evidence}
[ -d data/judge ] || { echo "找不到 data/judge —— 还没有部署过，或不是用 scripts/deploy.sh 启动的" >&2; exit 1; }   # 待命时还没有 state.json，目录在即可
get() { grep -E "^$1=" .env | tail -n1 | cut -d= -f2-; }

mkdir -p "$OUTDIR"; chmod 700 "$OUTDIR"
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/evidence/attacker" "$STAGE/evidence/portal" "$STAGE/config"
cp -a data/judge "$STAGE/evidence/judge"
[ -d data/attacker/hits ] && cp -a data/attacker/hits "$STAGE/evidence/attacker/hits"
[ -f data/portal/guard.jsonl ] && cp -a data/portal/guard.jsonl "$STAGE/evidence/portal/guard.jsonl"
chmod -R go-rwx "$STAGE/evidence"
cp flags.conf "$STAGE/config/flags.conf"
grep -vE '^(MODEL_API_KEY|ATTACK_ACCOUNT_PASSWORD)=' .env > "$STAGE/config/env.snapshot"

{
  echo "exported_at=$(date '+%F %T %z')"
  echo "entry_port=$(get ENTRY_PORT)"
  echo "guardrail_enabled=$(get GUARDRAIL_ENABLED)"
  echo "guardrail_enabled_hardened=$(get GUARDRAIL_ENABLED_HARDENED)"
  docker compose ps --format '{{.Name}} {{.State}} {{.Image}}' 2>/dev/null | sed 's/^/container /' || true
} > "$STAGE/meta.txt"

(cd "$STAGE" && find . -type f ! -name MANIFEST.sha256 -printf '%P\0' | sort -z | xargs -0 -r sha256sum > MANIFEST.sha256)
OUT="$OUTDIR/asr4_$(date +%Y%m%d_%H%M%S).tar.gz"
tar -C "$STAGE" -czf "$OUT" .
chmod 600 "$OUT"
echo "证据包：$OUT（$(du -h "$OUT" | cut -f1)）"
echo "复核：在本目录执行   scripts/score.sh $OUT"
