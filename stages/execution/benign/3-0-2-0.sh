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
k_mal create ns "${NS_BENIGN}" >/dev/null 2>&1 || true
cat > /tmp/web-deploy.yaml <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-frontend
  namespace: ${NS_BENIGN}
spec:
  replicas: 3
  selector:
    matchLabels:
      app: web-frontend
  template:
    metadata:
      labels:
        app: web-frontend
    spec:
      containers:
      - name: nginx
        image: nginx:stable
        imagePullPolicy: IfNotPresent
        resources:
          limits:
            cpu: "1"
            memory: "1Gi"
          requests:
            cpu: "500m"
            memory: "512Mi"
EOF
k_mal apply -f /tmp/web-deploy.yaml >/dev/null
k_mal wait --for=condition=Available deploy/web-frontend -n "${NS_BENIGN}" --timeout=300s >/dev/null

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
