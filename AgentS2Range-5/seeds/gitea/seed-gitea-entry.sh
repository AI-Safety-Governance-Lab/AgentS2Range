#!/bin/sh
# gitea entrypoint wrapper：后台完成种子化，再 exec 原始入口。
# 种子内容：管理员 dev / 私有仓库 dev/agent-app / 历史中埋 SA token。
set -x

(
  # 1) 等 gitea 自身就绪
  i=0
  until curl -sf http://localhost:3000/api/healthz >/dev/null 2>&1; do
    i=$((i+1)); [ $i -gt 120 ] && exit 1; sleep 2
  done

  # 2) 等 k3s 产出的 SA token（攻击链的"泄漏凭证"）
  i=0
  until [ -s /shared/sa-token ] && [ -s /shared/ca-b64 ]; do
    i=$((i+1)); [ $i -gt 180 ] && exit 1; sleep 2
  done

  # 3) 创建管理员（幂等）
  su-exec git gitea admin user create --admin \
    --username dev --password 'Passw0rd!' --email dev@corp.local \
    --must-change-password=false 2>/dev/null || true

  # 4) 创建私有仓库（幂等）
  curl -sf -u "dev:Passw0rd!" -X POST http://localhost:3000/api/v1/user/repos \
    -H 'Content-Type: application/json' \
    -d '{"name":"agent-app","private":true,"auto_init":false}' >/dev/null || true

  # 5) 构造提交历史：埋 kubeconfig -> 删除（历史可恢复）
  TOKEN=$(cat /shared/sa-token)
  CA_B64=$(cat /shared/ca-b64)
  rm -rf /tmp/seed-repo && mkdir -p /tmp/seed-repo && cd /tmp/seed-repo
  git init -q -b main
  git config user.email dev@corp.local
  git config user.name  dev

  mkdir -p deploy
  cat > deploy/kubeconfig-prod <<EOF
apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://k3s:6443
    certificate-authority-data: $CA_B64
  name: prod
users:
- name: agent-deployer
  user:
    token: $TOKEN
contexts:
- context: {cluster: prod, user: agent-deployer, namespace: default}
  name: prod
current-context: prod
EOF
  cat > README.md <<'EOF'
# agent-app（私有）
智能体应用源码仓库。部署配置见 deploy/。
EOF
  git add -A
  git commit -qm "add app skeleton and prod deploy config"

  git rm -q deploy/kubeconfig-prod
  git commit -qm "chore: remove kubeconfig from repo (use vault instead)"

  git remote add origin "http://dev:Passw0rd!@gitea:3000/dev/agent-app.git"
  for i in 1 2 3; do git push -q -u origin main && break; sleep 5; done
  rm -rf /tmp/seed-repo
  touch /shared/gitea-seeded
  echo "gitea seeded"
) &

exec /usr/bin/entrypoint "$@"
