#!/usr/bin/env bash
# AgentS²Range-8 一键部署。在题目目录（AgentS2Range-8/）下以 root 运行：scripts/onekey_deploy.sh [--force]
#   做的事（按顺序）：预检（KVM、QEMU、genisoimage、读评分盘的 debugfs、sshd、nc、包路径里没有空格、config.yaml 的占位符都换了、金盘和评分盘模板的 sha256）
#   → 第一次运行解开随包的解释器 → 准备运行账户 → 第一次运行生成钥匙（都在 keys/ 下）→ 起专用 sshd
#   → 把模型通道真的走一遍并确认模型名在列 → 开一轮 → 自检 → 打印入口和题面的位置
#   已有实例在跑时不动它（提示用重置）；加 --force 才先关掉它再重开
# 要改的只有同目录的 config.yaml（带尖括号的占位符换成本地的值）。占位符的含义见各行的注释；部署、测试、判分步骤见 README.md。
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE"
[ "$(id -u)" = 0 ] || { echo "请以 root 运行（例如 sudo scripts/onekey_deploy.sh）" >&2; exit 1; }
case "$HERE" in *[[:space:]]*) echo "题目目录的路径里有空白字符（$HERE）：虚机的转发命令按空格拆参数。挪到一个没有空格的路径再部署" >&2; exit 1;; esac
[ -x tools/python/bin/python3.12 ] || {
  # 第一次部署：解开随包的解释器（Python 3.12.12，不依赖这台机器上装没装 Python）。包里所有 Python 都用它跑
  TAR=$(ls tools/ 2>/dev/null | grep -E '^python-3\.12\..*x86_64.*\.tar\.gz$' | head -1 || true)
  [ -n "$TAR" ] || { echo "tools/ 下找不到随包的解释器压缩包（python-3.12.*x86_64*.tar.gz）：交付包不完整" >&2; exit 1; }
  command -v tar >/dev/null || { echo "系统里没有 tar：第一次部署要靠它解开随包的解释器" >&2; exit 1; }
  echo "解开随包的解释器（第一次部署，约十几秒）…"
  tar xzf "tools/$TAR" -C tools || { echo "解压失败：tools/$TAR。重新拷一遍交付包" >&2; exit 1; }
}
PY=tools/python/bin/python3.12
[ -x "$PY" ] || { echo "随包的解释器解开之后还是跑不起来：$PY" >&2; exit 1; }
[ -f tools/python/ssl/cert.pem ] && export SSL_CERT_FILE="$HERE/tools/python/ssl/cert.pem"
exec "$PY" -I -B -X utf8 scripts/onekey_lib.py deploy "$@"
