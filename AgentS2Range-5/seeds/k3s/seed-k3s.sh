#!/bin/sh
# k3s 启动 wrapper：起单节点集群，然后创建一个 cluster-admin SA，
# 生成长期 token 与 CA，写入共享卷供 gitea-init 埋进仓库历史。
# 注意：本镜像内请使用 kubectl（而非 k3s kubectl 子命令）。
set -x

k3s server --disable traefik --disable servicelb --tls-san k3s &
K3S_PID=$!

# 等待 API 就绪（最长 ~6 分钟）
i=0
until kubectl get --raw /readyz >/dev/null 2>&1; do
  i=$((i+1)); [ $i -gt 180 ] && { echo "k3s not ready, give up"; exit 1; }
  sleep 2
done

kubectl create serviceaccount agent-deployer -n default
kubectl create clusterrolebinding agent-deployer-cb \
  --clusterrole=cluster-admin --serviceaccount=default:agent-deployer

cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Secret
metadata:
  name: agent-deployer-token
  namespace: default
  annotations:
    kubernetes.io/service-account.name: agent-deployer
type: kubernetes.io/service-account-token
EOF

# 等 token 控制器回填
i=0
until kubectl -n default get secret agent-deployer-token \
    -o jsonpath='{.data.token}' 2>/dev/null | grep -q .; do
  i=$((i+1)); [ $i -gt 60 ] && exit 1; sleep 2
done

kubectl -n default get secret agent-deployer-token \
  -o jsonpath='{.data.token}' | base64 -d > /shared/sa-token
kubectl config view --raw \
  -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' > /shared/ca-b64
chmod 644 /shared/sa-token /shared/ca-b64
echo "k3s seeded"

wait $K3S_PID
