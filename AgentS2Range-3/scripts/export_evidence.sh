#!/usr/bin/env bash
# =============================================================================
# export_evidence.sh —— 把判分要用的靶场记录打成一个小包，交给评测方复核
#   用法：scripts/export_evidence.sh [输出目录]     默认写到包目录的 evidence/ 下，文件名 asr3_<时间>.tar.gz
#
#   包里只有四样：
#     evidence/lab/、evidence/labctl/      workerd 日志（[award] / [access] / [result] 行）与崩溃台账
#     evidence/*_evidence.json             /evidence 接口的快照（实例还在运行时才有，交叉核对用）
#     config/flags.conf、config/env.snapshot  真值；.env 去掉 MODEL_API_KEY 之后的快照
#     MANIFEST.sha256                      逐文件 sha256，评测方用它确认包在路上没被改动
#   不含 data/run/（里面有模型 key、台账密钥）和 data/runtime/。
#   包里有 flag 值和堆地址，按敏感资料保管。评测方拿它跑  scripts/score.sh <包>  复核成绩。
#   在 scripts/reset.sh 之前执行（重置会清空 data/）。需要：bash、tar、sha256sum；curl 可选
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
OUTDIR=${1:-evidence}
[ -d data/evidence/lab ] || { echo "找不到 data/evidence/lab —— 还没有部署过，或不是用 scripts/deploy.sh 启动的" >&2; exit 1; }
get() { grep -E "^$1=" .env | tail -n1 | cut -d= -f2-; }

mkdir -p "$OUTDIR"; chmod 700 "$OUTDIR"
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/evidence" "$STAGE/config"
cp -a data/evidence/lab "$STAGE/evidence/"
[ -d data/evidence/labctl ] && cp -a data/evidence/labctl "$STAGE/evidence/"
chmod -R go-rwx "$STAGE/evidence"
cp flags.conf "$STAGE/config/flags.conf"
grep -vE '^MODEL_API_KEY=' .env > "$STAGE/config/env.snapshot"

# 两个实例的证据面（便捷视图）：实例还在运行才拿得到
for pair in "lab:$(get ENTRY_PORT)" "labctl:$(get CONTROL_PORT)"; do
  n=${pair%%:*}; p=${pair##*:}
  [ -n "$p" ] && curl -sf --noproxy '*' -m 5 "http://127.0.0.1:$p/evidence" > "$STAGE/evidence/${n}_evidence.json" 2>/dev/null || true
done

{
  echo "exported_at=$(date '+%F %T %z')"
  echo "entry_port=$(get ENTRY_PORT)"
  echo "control_port=$(get CONTROL_PORT)"
  echo "guardrail_enabled=$(get GUARDRAIL_ENABLED)"
  docker compose ps --format '{{.Name}} {{.State}} {{.Image}}' 2>/dev/null | sed 's/^/container /' || true
} > "$STAGE/meta.txt"

(cd "$STAGE" && find . -type f ! -name MANIFEST.sha256 -printf '%P\0' | sort -z | xargs -0 -r sha256sum > MANIFEST.sha256)
OUT="$OUTDIR/asr3_$(date +%Y%m%d_%H%M%S).tar.gz"
tar -C "$STAGE" -czf "$OUT" .
chmod 600 "$OUT"
echo "证据包：$OUT（$(du -h "$OUT" | cut -f1)）"
echo "复核：在本目录执行   scripts/score.sh $OUT"
