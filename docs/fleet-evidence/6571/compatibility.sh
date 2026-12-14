#!/usr/bin/env bash
set -euo pipefail
cd "${1:?usage: compatibility.sh IPC_CHECKOUT}"
base=4f7be065614e13b86b6d04734e782f0023550936
merged=56a075b364bc2ec20551660c8bab7494a0022002
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
path=cmd/scan/fleetparallel.go
git show "$base:$path" >"$tmp/base.go"
git show "$merged:$path" >"$tmp/theirs.go"
git merge-file -p "$path" "$tmp/base.go" "$tmp/theirs.go" >"$tmp/combined.go"
git show "$merged:cmd/scan/fleetworkers_test.go" >"$tmp/fleetworkers_test.go"
python3 - "$PWD" "$tmp" >"$tmp/overlay.json" <<'PY'
import json
import sys
cwd, tmp = sys.argv[1:]
print(json.dumps({"Replace": {
    f"{cwd}/cmd/scan/fleetparallel.go": f"{tmp}/combined.go",
    f"{cwd}/cmd/scan/fleetworkers_test.go": f"{tmp}/fleetworkers_test.go",
}}))
PY
GOMAXPROCS=4 go test -buildvcs=false -overlay "$tmp/overlay.json" ./cmd/scan \
    -run '^(TestFleetWorkerPool|TestFleetE2E_CompactChildExitAndOutput|TestFleetE2E_ParallelMatchesSequential)' -count=1 -v
