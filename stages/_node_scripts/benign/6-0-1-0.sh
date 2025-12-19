#!/usr/bin/env bash
set -euo pipefail
export KUBECONFIG=/etc/kubernetes/kubelet.conf

SUFFIX="$(date +%s)-$RANDOM"
CSR_NAME="admin-benign-${SUFFIX}"
CN="admin-good-${SUFFIX}"

cat > admin-benign-${SUFFIX}.json <<EOF
{
  "CN": "${CN}",
  "key": {"algo":"rsa","size":2048},
  "names": [{"O":"kubeadm:cluster-admins","L":"Unknown","ST":"Unknown","C":"Unknown"}]
}
EOF

cfssl genkey admin-benign-${SUFFIX}.json | cfssljson -bare admin-benign-${SUFFIX} >/dev/null

cat > admin-benign-${SUFFIX}.yaml <<EOF
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: ${CSR_NAME}
spec:
  groups: ["kubeadm:cluster-admins"]
  request: $(cat admin-benign-${SUFFIX}.csr | base64 -w 0)
  signerName: kubernetes.io/kube-apiserver-client
  usages: ["digital signature","key encipherment","client auth"]
EOF

kubectl create -f admin-benign-${SUFFIX}.yaml --validate=false >/dev/null
echo "[OK] created ${CSR_NAME}"



