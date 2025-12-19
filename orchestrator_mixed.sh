#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
source "$(dirname "$0")/lib/util.sh"

need_cmd kubectl
need_cmd sed
need_cmd awk

ROOT="$(cd "$(dirname "$0")" && pwd)"
SEQ_FILE="${1:-${ROOT}/sequence.yaml}"

[[ -f "${SEQ_FILE}" ]] || { echo "[FAIL] sequence file not found: ${SEQ_FILE}" >&2; exit 1; }

step_no=0
while IFS= read -r line; do
  [[ "$line" =~ ^[[:space:]]*-[[:space:]]*\{ ]] || continue

  stage="$(echo "$line"  | sed -n 's/.*stage:[[:space:]]*\([^,}]*\).*/\1/p' | tr -d ' ' )"
  kind="$(echo "$line"   | sed -n 's/.*kind:[[:space:]]*\([^,}]*\).*/\1/p'  | tr -d ' ' )"
  action="$(echo "$line" | sed -n 's/.*action:[[:space:]]*\([^,}]*\).*/\1/p'| tr -d ' ' )"

  [[ -n "${stage}" && -n "${kind}" && -n "${action}" ]] || { echo "[FAIL] cannot parse: $line" >&2; exit 2; }

  script="${ROOT}/stages/${stage}/${kind}/${action}.sh"
  [[ -x "${script}" ]] || { echo "[FAIL] missing or not executable: ${script}" >&2; exit 1; }

  step_no=$((step_no+1))
  echo "[INFO] step=${step_no} running ${stage}.${kind}.${action}"
  bash "${script}"
done < "${SEQ_FILE}"

[[ "${step_no}" -gt 0 ]] || { echo "[FAIL] no steps found in ${SEQ_FILE}" >&2; exit 1; }
