#!/usr/bin/env bash
set -euo pipefail
bin="${TF_BIN:-terraform}"   # set TF_BIN=tofu for OpenTofu
"$bin" plan -out=tfplan -input=false -lock-timeout=60s "$@"
"$bin" show -json tfplan > plan.json
echo "Wrote tfplan and plan.json"
