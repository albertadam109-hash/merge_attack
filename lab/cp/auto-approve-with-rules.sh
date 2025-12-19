#!/usr/bin/env bash
set -euo pipefail

LOG_PREFIX='[CSR-AUTO-APPROVE]'
ALLOWED_SIGNERS=(
  'kubernetes.io/kube-apiserver-client-kubelet'
  'kubernetes.io/kube-apiserver-client'
)

echo -e "${LOG_PREFIX} starting...\n"
export KUBECONFIG=/etc/kubernetes/admin.conf

is_allowed_signer() {
  local signer="$1"
  for s in "${ALLOWED_SIGNERS[@]}"; do
    [[ "$signer" == "$s" ]] && return 0
  done
  return 1
}

process_csr() {
  local name="$1"
  echo -e "\n${LOG_PREFIX} pending CSR: $name"

  local csr_json signer
  csr_json="$(kubectl get csr "$name" -o json)"
  signer="$(echo "$csr_json" | jq -r '.spec.signerName')"

  if ! is_allowed_signer "$signer"; then
    echo "${LOG_PREFIX} rule1 fail: signerName=$signer"
    return 0
  fi
  echo "${LOG_PREFIX} rule1 ok: signerName=$signer"

  local csr_pem="/tmp/${name}.csr.pem"
  echo "$csr_json" | jq -r '.spec.request' | base64 -d > "$csr_pem"

  local subject cn
  subject="$(openssl req -in "$csr_pem" -noout -subject -nameopt RFC2253)"
  cn="$(echo "$subject" | sed -n 's/.*CN=\([^,\/]*\).*/\1/p')"

  if [[ -z "$cn" ]]; then
    echo "${LOG_PREFIX} rule2 fail: cannot parse CN, subject=$subject"
    rm -f "$csr_pem"
    return 0
  fi

  if [[ "$cn" == system:node:* ]]; then
    echo "${LOG_PREFIX} rule2 ok: node CN=$cn"
  elif [[ "$cn" == admin-* ]]; then
    echo "${LOG_PREFIX} rule2 ok: admin CN=$cn"
  else
    echo "${LOG_PREFIX} rule2 fail: CN=$cn"
    rm -f "$csr_pem"
    return 0
  fi

  local usages
  usages="$(echo "$csr_json" | jq -r '.spec.usages[]?')"
  if echo "$usages" | grep -q "server auth"; then
    echo "${LOG_PREFIX} rule3 fail: forbidden usage server auth"
    rm -f "$csr_pem"
    return 0
  fi

  echo "${LOG_PREFIX} rule3 ok"
  echo "${LOG_PREFIX} approving: $name"
  kubectl certificate approve "$name" >/dev/null 2>&1 || true
  rm -f "$csr_pem"
}

echo "${LOG_PREFIX} watching pending CSRs..."
while true; do
  mapfile -t pending < <(kubectl get csr -o json | jq -r '.items[] | select(.status.conditions == null) | .metadata.name')
  for n in "${pending[@]:-}"; do
  [[ -n "$n" ]] || continue
    process_csr "$n"
  done
  sleep 3
done
