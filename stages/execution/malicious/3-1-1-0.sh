#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/../../../env.sh"
source "$(dirname "$0")/../../../lib/util.sh"

stage="$(basename "$(dirname "$(dirname "$0")")")"
kind="$(basename "$(dirname "$0")")"
action="$(basename "$0" .sh)"
echo "[INFO] action=${stage}.${kind}.${action}"
node_exec "${WORKER_CONTAINER_NAME}" "bash ${NODE_WORKDIR}/malicious/6-1-1-2.sh 10"






# ---- auto verify (paper-mode) ----
stage="$(basename "$(dirname "$(dirname "$0")")")"
kind="$(basename "$(dirname "$0")")"
action="$(basename "$0" .sh)"

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
bash "${ROOT}/lib/verify.sh" "${stage}.${kind}.${action}"
# ---------------------------------
