#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
head="$(git -C "$here" rev-parse --show-toplevel)"
target="$(git -C "${1:?usage: reproduce.sh <checkout>}" rev-parse --show-toplevel)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

test_file=httphandler/storage/sweep_test.go
python3 - "$target/$test_file" "$head/$test_file" > "$scratch/overlay.json" <<'PY'
import json
import sys

print(json.dumps({"Replace": {sys.argv[1]: sys.argv[2]}}))
PY

cd "$target"
go test -race -count=1 -v -overlay="$scratch/overlay.json" \
  -run '^(TestCollectedKindsCovers_RequiresAllRBACKinds|TestSweepOrphanedPostureResults_KeepsRBACRecordWhenOnlyRolesListed)$' \
  ./httphandler/storage
