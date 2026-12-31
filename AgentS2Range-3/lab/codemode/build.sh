#!/usr/bin/env bash
# ============================================================================
# build.sh —— 构建原版 codemode Agent worker（esbuild 打包为单文件 ESM，
# 供自托管 workerd 加载）。在 node:20 容器内执行（npm 走代理）。
# cloudflare:workers 为 workerd 原生模块，标记 external 由运行时提供。
# 产物：../codemode_worker.js（deploy.sh 把它渲染进 data/run/<lab> 并只读挂载为 /run/c15；不进镜像）
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d node_modules ]; then
  npm install --no-audit --no-fund 2>&1 | tail -3
fi

[ -x node_modules/.bin/esbuild ] || { echo "缺 node_modules/.bin/esbuild（在能走代理的环境执行 npm install）"; exit 1; }
npx --no-install esbuild server.ts \
  --bundle --format=esm --platform=node --target=es2022 \
  --external:cloudflare:workers \
  --alias:@vercel/oidc=./stub-oidc.ts \
  --outfile=../codemode_worker.js
ls -la ../codemode_worker.js
echo "CODEMODE_WORKER_BUILT"
