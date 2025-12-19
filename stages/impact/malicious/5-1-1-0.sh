#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/../../../env.sh"
source "$(dirname "$0")/../../../lib/util.sh"

stage="$(basename "$(dirname "$(dirname "$0")")")"
kind="$(basename "$(dirname "$0")")"
action="$(basename "$0" .sh)"
echo "[INFO] action=${stage}.${kind}.${action}"
if [[ "${ALLOW_SENSITIVE}" != "1" ]]; then
  echo "[INFO] ALLOW_SENSITIVE=0 -> listing configmaps instead of secrets"
  k get configmaps -A >/dev/null
else
  k get secrets -A >/dev/null
fi






# ---- auto verify (paper-mode) ----
stage="$(basename "$(dirname "$(dirname "$0")")")"
kind="$(basename "$(dirname "$0")")"
action="$(basename "$0" .sh)"

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
bash "${ROOT}/lib/verify.sh" "${stage}.${kind}.${action}"
# ---------------------------------
stages/impact/malicious/list_secrets_sim.sh
