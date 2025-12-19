#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
source "$(dirname "$0")/lib/util.sh"
source "$(dirname "$0")/lib/platform/kind.sh"

platform_precheck
need_cmd python3
need_cmd awk

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
HOST_NODE_SCRIPTS="${ROOT_DIR}/stages/_node_scripts"

TMP_KIND_CFG="/tmp/kind-config-${KIND_CLUSTER_NAME}.yaml"

# Inject extraMounts for each worker node: host stages/_node_scripts -> container /stages/_node_scripts (read-only)
awk -v host="${HOST_NODE_SCRIPTS}" '
  {print}
  $0 ~ /^  - role: worker[[:space:]]*$/ {
    print "    extraMounts:"
    print "      - hostPath: " host
    print "        containerPath: /stages/_node_scripts"
    print "        readOnly: true"
  }
' "${KIND_CONFIG}" > "${TMP_KIND_CFG}"

echo "[INFO] (re)creating kind cluster: ${KIND_CLUSTER_NAME}"
kind delete cluster --name "${KIND_CLUSTER_NAME}" >/dev/null 2>&1 || true
kind create cluster --name "${KIND_CLUSTER_NAME}" --config "${TMP_KIND_CFG}"

export KUBE_CONTEXT="kind-${KIND_CLUSTER_NAME}"
echo "[INFO] Using kube context: ${KUBE_CONTEXT}"

echo "[INFO] Waiting nodes Ready"
k wait node --all --for=condition=Ready --timeout=300s

# Convenience binding for labs
k create clusterrolebinding system-admin-binding --clusterrole=cluster-admin --user=system:admin 2>/dev/null || true

# Containers exist?
docker ps --format '{{.Names}}' | grep -qx "${CP_CONTAINER_NAME}" || { echo "[FAIL] control-plane container not found: ${CP_CONTAINER_NAME}" >&2; exit 1; }
docker ps --format '{{.Names}}' | grep -qx "${WORKER_CONTAINER_NAME}" || { echo "[FAIL] worker container not found: ${WORKER_CONTAINER_NAME}" >&2; exit 1; }

echo "[INFO] Installing tools inside control-plane: openssl jq"
node_exec "${CP_CONTAINER_NAME}" "apt-get update -qq && apt-get install -y -qq openssl jq >/dev/null && openssl version >/dev/null && jq --version >/dev/null"

if [[ -f "${ROOT_DIR}/lab/cp/auto-approve-with-rules.sh" ]]; then
  echo "[INFO] Copying auto-approve oracle into control-plane (/root/auto-approve-with-rules.sh)"
  docker cp "${ROOT_DIR}/lab/cp/auto-approve-with-rules.sh" "${CP_CONTAINER_NAME}:/root/auto-approve-with-rules.sh"
  node_exec "${CP_CONTAINER_NAME}" "chmod +x /root/auto-approve-with-rules.sh"

  echo "[INFO] Starting auto-approve oracle with PID file (log: /root/auto-approve.log)"
  node_exec "${CP_CONTAINER_NAME}" '
    set -e
    PIDFILE=/root/auto-approve.pid
    if [ -f "$PIDFILE" ]; then
      oldpid="$(cat "$PIDFILE" 2>/dev/null || true)"
      if [ -n "$oldpid" ] && kill -0 "$oldpid" 2>/dev/null; then
        kill "$oldpid" 2>/dev/null || true
        sleep 1
      fi
      rm -f "$PIDFILE"
    fi
    nohup bash /root/auto-approve-with-rules.sh >/root/auto-approve.log 2>&1 &
    echo $! > "$PIDFILE"
    sleep 1
    kill -0 "$(cat "$PIDFILE")" 2>/dev/null
  '
fi

echo "[INFO] Preparing worker tools (wget, cfssl). Payload is mounted at ${PAYLOAD_DIR}."
node_exec "${WORKER_CONTAINER_NAME}" "apt-get update -qq && apt-get install -y -qq wget >/dev/null"

node_exec "${WORKER_CONTAINER_NAME}" "CFSSL_VERSION=1.6.4; \
  if ! command -v cfssl >/dev/null 2>&1; then \
    wget -q https://github.com/cloudflare/cfssl/releases/download/v\${CFSSL_VERSION}/cfssl_\${CFSSL_VERSION}_linux_amd64 -O /usr/local/bin/cfssl; \
    wget -q https://github.com/cloudflare/cfssl/releases/download/v\${CFSSL_VERSION}/cfssljson_\${CFSSL_VERSION}_linux_amd64 -O /usr/local/bin/cfssljson; \
    chmod +x /usr/local/bin/cfssl /usr/local/bin/cfssljson; \
  fi; \
  cfssl version >/dev/null"

# Validate mount exists and readable
node_exec "${WORKER_CONTAINER_NAME}" "test -d ${PAYLOAD_DIR}/benign -a -d ${PAYLOAD_DIR}/malicious && ls -R ${PAYLOAD_DIR} >/dev/null"

echo "[INFO] Installing Kubernetes Dashboard"
kubectl --context "${KUBE_CONTEXT}" apply -f https://raw.githubusercontent.com/kubernetes/dashboard/v2.7.0/aio/deploy/recommended.yaml

kubectl --context "${KUBE_CONTEXT}" \
  wait deployment kubernetes-dashboard \
  -n "${DASHBOARD_NS}" \
  --for=condition=Available \
  --timeout=300s

kubectl --context "${KUBE_CONTEXT}" \
  wait deployment dashboard-metrics-scraper \
  -n "${DASHBOARD_NS}" \
  --for=condition=Available \
  --timeout=300s

echo "[INFO] Exposing Dashboard via NodePort 30007 (lab misconfiguration)"
kubectl --context "${KUBE_CONTEXT}" patch svc kubernetes-dashboard -n "${DASHBOARD_NS}" \
  -p '{"spec":{"type":"NodePort","ports":[{"port":443,"targetPort":8443,"nodePort":30007}]}}'

echo "[INFO] Binding cluster-admin to Dashboard serviceaccount (lab misconfiguration)"
kubectl --context "${KUBE_CONTEXT}" create clusterrolebinding dashboard-admin \
  --clusterrole=cluster-admin \
  --serviceaccount="${DASHBOARD_NS}:${DASHBOARD_SA}" \
  2>/dev/null || true

echo "[INFO] Minting Dashboard token (8h)"
ATTACK_TOKEN="$(kubectl --context "${KUBE_CONTEXT}" -n "${DASHBOARD_NS}" create token "${DASHBOARD_SA}" --duration=8h)"
echo "export ATTACK_TOKEN='${ATTACK_TOKEN}'"

echo "[INFO] Real miner payload is intentionally disabled by default."
echo "[INFO] Setup complete."
