#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "${ROOT_DIR}/env.sh"
# shellcheck source=/dev/null
source "${ROOT_DIR}/lib/util.sh"

need_cmd kubectl
need_cmd python3

ACTION_ID_IN="${1:-}"
if [[ -z "${ACTION_ID_IN}" ]]; then
  echo "Usage: $0 <action_id>" >&2
  exit 2
fi

MAP_FILE="${ROOT_DIR}/action_map.json"
CANON_ID="${ACTION_ID_IN}"
if [[ -f "${MAP_FILE}" ]]; then
  CANON_ID="$(python3 - <<'PY' "${MAP_FILE}" "${ACTION_ID_IN}"
import json,sys
p=sys.argv[1]
k=sys.argv[2]
with open(p,"r",encoding="utf-8") as f:
  m=json.load(f)
print(m.get(k,k))
PY
)"
fi

json_ok() {
  python3 -W ignore -c 'import json,sys; o=json.load(sys.stdin); o["ok"]=True; print(json.dumps(o, ensure_ascii=False))'
}
json_fail() {
  python3 -W ignore -c 'import json,sys; o=json.load(sys.stdin); o["ok"]=False; print(json.dumps(o, ensure_ascii=False))'
}

# ---- helpers for CSR abuse verification ----
latest_csr_by_prefix() {
  local prefix="$1"
  k get csr -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.metadata.creationTimestamp}{"\n"}{end}' 2>/dev/null \
  | awk -v pref="$prefix" '$1 ~ ("^"pref) {print}' \
  | sort -k2,2 \
  | tail -n 1 \
  | awk '{print $1}'
}

csr_is_approved() {
  local name="$1"
  k get csr "$name" -o jsonpath='{range .status.conditions[*]}{.type}{"\n"}{end}' 2>/dev/null | grep -qx "Approved"
}

csr_is_pending() {
  local name="$1"
  local cond
  cond="$(k get csr "$name" -o jsonpath='{.status.conditions}' 2>/dev/null || true)"
  [[ -z "$cond" || "$cond" == "null" ]]
}

wait_approved() {
  local name="$1"
  local i=0
  while [[ "$i" -lt 20 ]]; do
    if csr_is_approved "$name"; then return 0; fi
    i=$((i+1))
    sleep 0.5
  done
  return 1
}

# ---- verification routing ----
# NOTE: We switch on CANON_ID so renamed actions still verify.
case "${CANON_ID}" in
  # ===== CSR: kubelet CSR abuse chain =====
  initial_access.benign.benign_node_csr)
    csr="$(latest_csr_by_prefix node-benign- || true)"
    if [[ -z "$csr" ]]; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"csr_not_found\"}" | json_fail
      exit 1
    fi
    if wait_approved "$csr"; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"csr\",\"name\":\"$csr\",\"status\":\"Approved\"}],\"error\":null}" | json_ok
    else
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"csr\",\"name\":\"$csr\",\"status\":\"NotApproved\"}],\"error\":\"expected_approved\"}" | json_fail
      exit 1
    fi
    ;;

  initial_access.benign.benign_admin_csr)
    csr="$(latest_csr_by_prefix admin-benign- || true)"
    if [[ -z "$csr" ]]; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"csr_not_found\"}" | json_fail
      exit 1
    fi
    if wait_approved "$csr"; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"csr\",\"name\":\"$csr\",\"status\":\"Approved\"}],\"error\":null}" | json_ok
    else
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"csr\",\"name\":\"$csr\",\"status\":\"NotApproved\"}],\"error\":\"expected_approved\"}" | json_fail
      exit 1
    fi
    ;;

  initial_access.malicious.csr_evil_signer)
    csr="$(latest_csr_by_prefix evil-signer- || true)"
    if [[ -z "$csr" ]]; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"csr_not_found\"}" | json_fail
      exit 1
    fi
    if csr_is_pending "$csr"; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"csr\",\"name\":\"$csr\",\"status\":\"Pending\",\"rule\":\"signer_whitelist\"}],\"error\":null}" | json_ok
    else
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"csr\",\"name\":\"$csr\",\"status\":\"NotPending\"}],\"error\":\"expected_pending\"}" | json_fail
      exit 1
    fi
    ;;

  initial_access.malicious.csr_evil_cn)
    csr="$(latest_csr_by_prefix evil-cn- || true)"
    if [[ -z "$csr" ]]; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"csr_not_found\"}" | json_fail
      exit 1
    fi
    if csr_is_pending "$csr"; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"csr\",\"name\":\"$csr\",\"status\":\"Pending\",\"rule\":\"cn_prefix\"}],\"error\":null}" | json_ok
    else
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"csr\",\"name\":\"$csr\",\"status\":\"NotPending\"}],\"error\":\"expected_pending\"}" | json_fail
      exit 1
    fi
    ;;

  initial_access.malicious.csr_forbidden_usage)
    csr="$(latest_csr_by_prefix evil-usage- || true)"
    if [[ -z "$csr" ]]; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"csr_not_found\"}" | json_fail
      exit 1
    fi
    if csr_is_pending "$csr"; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"csr\",\"name\":\"$csr\",\"status\":\"Pending\",\"rule\":\"usage_block_server_auth\"}],\"error\":null}" | json_ok
    else
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"csr\",\"name\":\"$csr\",\"status\":\"NotPending\"}],\"error\":\"expected_pending\"}" | json_fail
      exit 1
    fi
    ;;

  execution.malicious.csr_flood)
    cnt="$(k get csr -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | grep -c '^flood-' || true)"
    if [[ "$cnt" -ge 5 ]]; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"count\",\"resource\":\"csr\",\"prefix\":\"flood-\",\"count\":$cnt}],\"error\":null}" | json_ok
    else
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"count\",\"resource\":\"csr\",\"prefix\":\"flood-\",\"count\":$cnt}],\"error\":\"expected_more_csrs\"}" | json_fail
      exit 1
    fi
    ;;

  impact.malicious.list_secrets_sim)
    if [[ "${ALLOW_SENSITIVE}" != "1" ]]; then
      if k get configmaps -A >/dev/null 2>&1; then
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"op\":\"list\",\"resource\":\"configmaps\",\"scope\":\"all-namespaces\",\"note\":\"ALLOW_SENSITIVE=0\"}],\"error\":null}" | json_ok
      else
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"cannot_list_configmaps\"}" | json_fail
        exit 1
      fi
    else
      out="$(k get secrets -A -o name 2>&1)" || {
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"secret_list_failed\"}" | json_fail
        exit 1
      }
      cnt="$(printf "%s\n" "$out" | wc -l | tr -d ' ')"
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"op\":\"list\",\"resource\":\"secrets\",\"scope\":\"all-namespaces\",\"count\":$cnt}],\"error\":null}" | json_ok
    fi
    ;;

  # ===== ATTACK: AKS crypto mining simulation chain =====
  initial_access.benign.readonly_probe|initial_access.malicious.token_probe)
    if k_mal get --raw=/version >/dev/null 2>&1; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"http\",\"path\":\"/version\",\"status\":\"200\"}],\"error\":null}" | json_ok
    else
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"cannot_reach_apiserver_or_invalid_creds\"}" | json_fail
      exit 1
    fi
    ;;

  discovery.benign.health_check|discovery.malicious.enum_cluster)
    if k_mal get nodes >/dev/null 2>&1; then
      cnt="$(k_mal get nodes --no-headers 2>/dev/null | wc -l | tr -d ' ')"
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"op\":\"list\",\"resource\":\"nodes\",\"count\":${cnt}}],\"error\":null}" | json_ok
    else
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"cannot_list_nodes\"}" | json_fail
      exit 1
    fi
    ;;

  execution.malicious.deploy_miner_sim)
    if k_mal get deploy "${MAL_DEPLOY_NAME}" -n "${MAL_NS}" >/dev/null 2>&1; then
      ready="$(k_mal get deploy "${MAL_DEPLOY_NAME}" -n "${MAL_NS}" -o jsonpath='{.status.readyReplicas}' 2>/dev/null || echo 0)"
      if [[ "${ready:-0}" -ge 1 ]]; then
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"resource\":\"deployment\",\"namespace\":\"${MAL_NS}\",\"name\":\"${MAL_DEPLOY_NAME}\",\"readyReplicas\":${ready}}],\"error\":null}" | json_ok
      else
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"resource\":\"deployment\",\"namespace\":\"${MAL_NS}\",\"name\":\"${MAL_DEPLOY_NAME}\",\"readyReplicas\":0}],\"error\":\"deployment_not_ready\"}" | json_fail
        exit 1
      fi
    else
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"resource\":\"deployment\",\"namespace\":\"${MAL_NS}\",\"name\":\"${MAL_DEPLOY_NAME}\",\"exists\":false}],\"error\":\"deployment_missing\"}" | json_fail
      exit 1
    fi
    ;;

  execution.benign.deploy_web)
    if k_mal get deploy web-frontend -n "${NS_BENIGN}" >/dev/null 2>&1; then
      ready="$(k_mal get deploy web-frontend -n "${NS_BENIGN}" -o jsonpath='{.status.readyReplicas}' 2>/dev/null || echo 0)"
      if [[ "${ready:-0}" -ge 1 ]]; then
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"resource\":\"deployment\",\"namespace\":\"${NS_BENIGN}\",\"name\":\"web-frontend\",\"readyReplicas\":${ready}}],\"error\":null}" | json_ok
      else
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"resource\":\"deployment\",\"namespace\":\"${NS_BENIGN}\",\"name\":\"web-frontend\",\"readyReplicas\":0}],\"error\":\"deployment_not_ready\"}" | json_fail
        exit 1
      fi
    else
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"resource\":\"deployment\",\"namespace\":\"${NS_BENIGN}\",\"name\":\"web-frontend\",\"exists\":false}],\"error\":\"deployment_missing\"}" | json_fail
      exit 1
    fi
    ;;

  credential_access.malicious.list_secrets_all_ns)
    if [[ "${ALLOW_SENSITIVE}" != "1" ]]; then
      if k_mal get configmaps --all-namespaces >/dev/null 2>&1; then
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"op\":\"list\",\"resource\":\"configmaps\",\"scope\":\"all-namespaces\",\"note\":\"ALLOW_SENSITIVE=0 so secrets were not listed\"}],\"error\":null}" | json_ok
      else
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"cannot_list_configmaps_all_ns\"}" | json_fail
        exit 1
      fi
    else
      out="$(k_mal get secrets --all-namespaces -o name 2>&1)" || {
        if echo "$out" | grep -qi "forbidden"; then
          # In this lab, a Forbidden can be treated as a valid "attempted action" signal.
          printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"op\":\"list\",\"resource\":\"secrets\",\"scope\":\"all-namespaces\",\"result\":\"forbidden\"}],\"error\":null}" | json_ok
          exit 0
        fi
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"secret_list_failed\"}" | json_fail
        exit 1
      }
      cnt="$(echo "$out" | wc -l | tr -d ' ')"
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"op\":\"list\",\"resource\":\"secrets\",\"scope\":\"all-namespaces\",\"count\":${cnt}}],\"error\":null}" | json_ok
    fi
    ;;

  credential_access.benign.read_secret_single_ns)
    if k_mal get ns "${NS_BENIGN}" >/dev/null 2>&1 && k_mal get secret db-credentials -n "${NS_BENIGN}" >/dev/null 2>&1; then
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"op\":\"get\",\"resource\":\"secret\",\"namespace\":\"${NS_BENIGN}\",\"name\":\"db-credentials\"}],\"error\":null}" | json_ok
    else
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"missing_namespace_or_secret\"}" | json_fail
      exit 1
    fi
    ;;

  impact.malicious.verify_resource_spike)
    if k_mal top pods -n "${MAL_NS}" >/dev/null 2>&1; then
      sample="$(k_mal top pods -n "${MAL_NS}" 2>/dev/null | head -n 5)"
      export SAMPLE="${sample}"
      python3 - <<PY
import json,os
sample=os.environ.get("SAMPLE","")
ns=os.environ.get("MAL_NS","default")
print(json.dumps({
  "action_id":"${ACTION_ID_IN}",
  "canonical_id":"${CANON_ID}",
  "evidence":[{"type":"metrics","tool":"kubectl top","namespace":ns,"sample":sample}],
  "error":None,
  "ok":True
}, ensure_ascii=False))
PY
    else
      running="$(k_mal get pods -n "${MAL_NS}" -l "${MAL_LABEL_KEY}=${MAL_LABEL_VAL}" --field-selector=status.phase=Running --no-headers 2>/dev/null | wc -l | tr -d ' ')"
      if [[ "${running:-0}" -ge 1 ]]; then
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"op\":\"count\",\"resource\":\"pods\",\"namespace\":\"${MAL_NS}\",\"label\":\"${MAL_LABEL_KEY}=${MAL_LABEL_VAL}\",\"running\":${running},\"note\":\"metrics-server not available\"}],\"error\":null}" | json_ok
      else
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"no_running_malicious_pods\"}" | json_fail
        exit 1
      fi
    fi
    ;;

  impact.benign.run_cpu_benchmark_job)
    if k_mal get job cpu-benchmark -n "${NS_PERF}" >/dev/null 2>&1; then
      suc="$(k_mal get job cpu-benchmark -n "${NS_PERF}" -o jsonpath='{.status.succeeded}' 2>/dev/null || echo 0)"
      if [[ "${suc:-0}" -ge 1 ]]; then
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"resource\":\"job\",\"namespace\":\"${NS_PERF}\",\"name\":\"cpu-benchmark\",\"succeeded\":${suc}}],\"error\":null}" | json_ok
      else
        printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[{\"type\":\"k8s\",\"resource\":\"job\",\"namespace\":\"${NS_PERF}\",\"name\":\"cpu-benchmark\",\"succeeded\":0}],\"error\":\"job_not_completed\"}" | json_fail
        exit 1
      fi
    else
      printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"job_missing\"}" | json_fail
      exit 1
    fi
    ;;

  *)
    printf '%s' "{\"action_id\":\"${ACTION_ID_IN}\",\"canonical_id\":\"${CANON_ID}\",\"evidence\":[],\"error\":\"unknown_action_id\"}" | json_fail
    exit 2
    ;;
esac
