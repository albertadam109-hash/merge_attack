#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
source "$(dirname "$0")/lib/util.sh"

# Best-effort cleanup (safe for repeated runs)

if command -v kubectl >/dev/null 2>&1; then
  echo "[INFO] Cleaning workloads (best-effort)"
  k_mal delete deploy "${MAL_DEPLOY_NAME}" -n "${MAL_NS}" --ignore-not-found=true >/dev/null 2>&1 || true
  k_mal delete job cpu-benchmark -n "${NS_PERF}" --ignore-not-found=true >/dev/null 2>&1 || true
  k_mal delete secret db-credentials -n "${NS_BENIGN}" --ignore-not-found=true >/dev/null 2>&1 || true
  k_mal delete ns "${NS_BENIGN}" --ignore-not-found=true >/dev/null 2>&1 || true
  k_mal delete ns "${NS_PERF}" --ignore-not-found=true >/dev/null 2>&1 || true

  echo "[INFO] Reverting Dashboard misconfig (best-effort)"
  k delete clusterrolebinding dashboard-admin --ignore-not-found=true >/dev/null 2>&1 || true
  k patch svc kubernetes-dashboard -n "${DASHBOARD_NS}" -p '{"spec":{"type":"ClusterIP"}}' >/dev/null 2>&1 || true
fi

# Stop the CSR auto-approve oracle if present
if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' | grep -qx "${CP_CONTAINER_NAME}"; then
  echo "[INFO] Stopping auto-approve oracle in control-plane (best-effort)"
  node_exec "${CP_CONTAINER_NAME}" '
    set -e
    PIDFILE=/root/auto-approve.pid
    if [ -f "$PIDFILE" ]; then
      pid="$(cat "$PIDFILE" 2>/dev/null || true)"
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
      fi
      rm -f "$PIDFILE"
    fi
  ' >/dev/null 2>&1 || true
fi

if command -v kind >/dev/null 2>&1; then
  echo "[INFO] Deleting kind cluster: ${KIND_CLUSTER_NAME}"
  kind delete cluster --name "${KIND_CLUSTER_NAME}" >/dev/null 2>&1 || true
fi

echo "[INFO] Teardown complete."
