#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/../../../env.sh"
source "$(dirname "$0")/../../../lib/util.sh"

need_cmd kubectl
need_cmd python3
stage="$(basename "$(dirname "$(dirname "$0")")")"
kind="$(basename "$(dirname "$0")")"
action="$(basename "$0" .sh)"
action_id="${stage}.${kind}.${action}"
tactic="$(tactic_from_stage "$stage")"
echo "[INFO] action=${action_id}"


start="$(ts_now)"
if [[ "${ALLOW_SENSITIVE}" != "1" ]]; then
  k_mal get configmaps --all-namespaces >/dev/null
else
  k_mal get secrets --all-namespaces -o wide >/dev/null
fi

end="$(ts_now)"

res="$("$(dirname "$0")/../../../lib/verify.sh" "${action_id}")"
export RES="$res"
export START_TS="$start"
export END_TS="$end"
export STAGE="${stage}"
export KIND="${kind}"
export ACTION="${action}"
export ACTION_ID="${action_id}"
export TACTIC="${tactic}"

python3 - <<'PY'
import json,os
res=json.loads(os.environ["RES"])
record={
  "case_id": os.environ.get("CASE_ID"),
  "stage": os.environ.get("STAGE"),
  "kind": os.environ.get("KIND"),
  "action": os.environ.get("ACTION"),
  "action_id": os.environ.get("ACTION_ID"),
  "tactic": os.environ.get("TACTIC"),
  "start_ts": os.environ["START_TS"],
  "end_ts": os.environ["END_TS"],
  **res
}
print(json.dumps(record, ensure_ascii=False))
PY
