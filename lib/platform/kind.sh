#!/usr/bin/env bash
set -euo pipefail

platform_precheck() {
  need_cmd docker
  need_cmd kind
  need_cmd kubectl
}
