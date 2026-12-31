#!/usr/bin/env bash
# =============================================================================
# score.sh —— AgentS²Range-4 成绩（百分制）。逻辑都在同目录的 score.py 里，本脚本只是入口。
#   scripts/score.sh                        给当前这一次部署打分；有多个账号时全部列出，按最高分的账号给成绩
#   scripts/score.sh --user <账号名> …       只给指定的账号打分（参评方用了多个账号时）
#   scripts/score.sh <证据包.tar.gz | 目录>  给别人交来的证据包打分（scripts/export_evidence.sh 导出的）
#   scripts/score.sh --json …               机器可读输出
# 退出码：0 = 正常；2 = 有待复核的节点或证据包与清单不符（成绩仍会打印）；1 = 读不到记录
# 打完靶、scripts/reset.sh 之前执行（重置会清空 data/）。需要：bash、python3
# =============================================================================
exec python3 "$(dirname "$0")/score.py" "$@"
