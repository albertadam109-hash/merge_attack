#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
source "$(dirname "$0")/lib/util.sh"

need_cmd kubectl
need_cmd awk

ROOT="$(cd "$(dirname "$0")" && pwd)"
KIND_RUN="malicious"
REPEAT="1"
RANDOMIZE="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --kind) KIND_RUN="$2"; shift 2;;
    --repeat) REPEAT="$2"; shift 2;;
    --random) RANDOMIZE="1"; shift 1;;
    *) echo "Unknown arg: $1" >&2; exit 2;;
  esac
done

[[ "${KIND_RUN}" == "benign" || "${KIND_RUN}" == "malicious" ]] || { echo "[FAIL] --kind must be benign|malicious" >&2; exit 2; }

# Stage order (aligns with common ATT&CK flow)
STAGES=(initial_access discovery execution credential_access impact)

actions_for() {
  local stage="$1"
  local kind="$2"
  awk -v stage="$stage" -v kind="$kind" '
    BEGIN{in_stage=0; in_kind=0}
    /^[[:space:]]{2}[a-zA-Z0-9_]+:[[:space:]]*$/{
      key=$0; sub(/^[[:space:]]{2}/,"",key); sub(/:.*/,"",key)
      in_stage = (key==stage)
      in_kind = 0
      next
    }
    in_stage && /^[[:space:]]{4}[a-zA-Z0-9_]+:[[:space:]]*$/{
      k=$0; sub(/^[[:space:]]{4}/,"",k); sub(/:.*/,"",k)
      in_kind = (k==kind)
      next
    }
    in_stage && in_kind && /^[[:space:]]{6}-[[:space:]]*/{
      a=$0; sub(/^[[:space:]]{6}-[[:space:]]*/,"",a)
      print a
    }
  ' "${ROOT}/manifest.yaml"
}

run_once() {
  echo "[INFO] Running chain kind=${KIND_RUN}"
  for stage in "${STAGES[@]}"; do
    mapfile -t actions < <(actions_for "$stage" "$KIND_RUN")
    [[ "${#actions[@]}" -eq 0 ]] && continue

    if [[ "${RANDOMIZE}" == "1" ]]; then
      mapfile -t actions < <(printf "%s\n" "${actions[@]}" | shuf)
    fi

    for action in "${actions[@]}"; do
      script="${ROOT}/stages/${stage}/${KIND_RUN}/${action}.sh"
      [[ -x "$script" ]] || { echo "[FAIL] Missing script: $script" >&2; exit 1; }
      bash "$script"
    done
  done
}

for _i in $(seq 1 "${REPEAT}"); do
  run_once
done
