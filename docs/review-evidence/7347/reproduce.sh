#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
target="$(git -C "${1:?usage: reproduce.sh <checkout>}" rev-parse --show-toplevel)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

fixture="$scratch/review_effective_access_capture_test.go"
cp "$here/capture_test.go.txt" "$fixture"
python3 - "$target/cmd/mcpserver/review_effective_access_capture_test.go" "$fixture" > "$scratch/overlay.json" <<'PY'
import json
import sys

print(json.dumps({"Replace": {sys.argv[1]: sys.argv[2]}}))
PY

cd "$target"
KUBESCAPE_REVIEW_OUTPUT="$scratch/responses.json" \
  go test -count=1 -overlay="$scratch/overlay.json" -run '^TestReviewEffectiveAccessCapture$' ./cmd/mcpserver >&2
cat "$scratch/responses.json"
