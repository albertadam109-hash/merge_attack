#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"

echo "Case ID: ${CASE_ID}"
echo
echo "Kind cluster: ${KIND_CLUSTER_NAME}"
echo "Kube context: ${KUBE_CONTEXT}"
echo "Control-plane container: ${CP_CONTAINER_NAME}"
echo "Worker container: ${WORKER_CONTAINER_NAME}"
echo
echo "Dashboard URL (NodePort lab exposure): ${DASHBOARD_URL}"
echo
echo "How to run:"
echo "  ./setup.sh"
echo "  ./orchestrator_mixed.sh              # uses sequence.yaml"
echo
echo "Or run stage-chain by kind:"
echo "  ./orchestrator.sh --kind benign"
echo "  ./orchestrator.sh --kind malicious"
echo
echo "Sensitive action gate (secrets across all namespaces):"
echo "  export ALLOW_SENSITIVE=1"
echo "Real miner payload gate (only your lab):"
echo "  export ENABLE_MINER_PAYLOAD=1"
echo
echo "If setup.sh printed a token, you can export it to simulate attacker access:"
echo "  export ATTACK_TOKEN='...'"
