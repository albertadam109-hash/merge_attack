#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

# Print all runnable action scripts (one per line), with stage/kind/action_id
# NOTE: stages/_node_scripts/*/*.sh are node-internal helper scripts; they are not in manifest/sequence by default.
for f in stages/*/*/*.sh; do
  stage="$(echo "$f" | cut -d/ -f2)"
  kind="$(echo "$f" | cut -d/ -f3)"
  action="$(basename "$f" .sh)"
  printf "%s\t%s\t%s\t%s\n" "${stage}" "${kind}" "${action}" "${f}"
done
