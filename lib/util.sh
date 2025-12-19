#!/usr/bin/env bash
set -euo pipefail

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || { echo "[FAIL] missing dependency: $1" >&2; return 1; }
}

ts_now() {
  if command -v python3 >/dev/null 2>&1; then
    python3 - <<'PY'
import datetime
print(datetime.datetime.utcnow().replace(microsecond=0).isoformat()+"Z")
PY
  else
    date -u +"%Y-%m-%dT%H:%M:%SZ"
  fi
}

# Standard kubectl (benign)
k() {
  kubectl --context "${KUBE_CONTEXT}" "$@"
}

# "Attacker" kubectl. If ATTACK_TOKEN is set, use it; otherwise fall back to normal.
k_mal() {
  if [[ -n "${ATTACK_TOKEN:-}" ]]; then
    kubectl --context "${KUBE_CONTEXT}" --token="${ATTACK_TOKEN}" "$@"
  else
    kubectl --context "${KUBE_CONTEXT}" "$@"
  fi
}

# Execute a command inside a kind node container.
node_exec() {
  local container="$1"; shift
  docker exec -i "${container}" bash -lc "$*"
}

tactic_from_stage() {
  case "$1" in
    initial_access) echo "Initial Access" ;;
    discovery) echo "Discovery" ;;
    execution) echo "Execution" ;;
    credential_access) echo "Credential Access" ;;
    impact) echo "Impact" ;;
    _node_scripts) echo "Node Scripts" ;;
    *) echo "$1" ;;
  esac
}
