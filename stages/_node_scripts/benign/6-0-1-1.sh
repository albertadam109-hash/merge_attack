#!/usr/bin/env bash
set -euo pipefail
export KUBECONFIG=/etc/kubernetes/kubelet.conf

SUFFIX="$(date +%s)-$RANDOM"
CSR_NAME="node-benign-${SUFFIX}"
CN="system:node:kind-worker-${SUFFIX}"

cat > node-benign-${SUFFIX}.json <<EOF
{
  "CN": "${CN}",
  "key": {"algo":"rsa","size":2048},
  "names": [{"O":"system:nodes","L":"Unknown","ST":"Unknown","C":"Unknown"}]
}
EOF

cfssl genkey node-benign-${SUFFIX}.json | cfssljson -bare node-benign-${SUFFIX} >/dev/null

cat > node-benign-${SUFFIX}.yaml <<EOF
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: ${CSR_NAME}
spec:
  groups: ["system:nodes"]
  request: $(cat node-benign-${SUFFIX}.csr | base64 -w 0)
  signerName: kubernetes.io/kube-apiserver-client-kubelet
  usages: ["digital signature","key encipherment","client auth"]
EOF

kubectl create -f node-benign-${SUFFIX}.yaml --validate=false >/dev/null
echo "[OK] created ${CSR_NAME}"



