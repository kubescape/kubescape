#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fixture="$here/../../../core/pkg/prioritize/prioritize_order_test.go"
cd "${1:?usage: reproduce.sh CHECKOUT}"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp "$fixture" "$tmp/prioritize_order_test.go"
python3 - "$PWD/core/pkg/prioritize/prioritize_order_test.go" "$tmp/prioritize_order_test.go" >"$tmp/overlay.json" <<'PY'
import json
import sys
print(json.dumps({"Replace": {sys.argv[1]: sys.argv[2]}}))
PY
GOMAXPROCS=4 go test -buildvcs=false -overlay "$tmp/overlay.json" ./core/pkg/prioritize -run '^TestRankFindingIdentityOrder$' -count=1 -v
