#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=$(cd "${1:?usage: compare.sh BASE HEAD OUTPUT}" && pwd)
head=$(cd "${2:?head is required}" && pwd)
mkdir "${3:?fresh output directory is required}"
out=$(cd "$3" && pwd)
export GOMAXPROCS=4 GOGC=60 GOMEMLIMIT=4GiB GOFLAGS=-buildvcs=false CGO_ENABLED=1
base_cli=${FLEET_BASE_CLI:-$out/kubescape-base}
head_cli=${FLEET_HEAD_CLI:-$out/kubescape-head}
if [[ -z ${FLEET_BASE_CLI:-} ]]; then (cd "$base" && go build -p 3 -o "$base_cli" .); fi
if [[ -z ${FLEET_HEAD_CLI:-} ]]; then (cd "$head" && go build -p 3 -o "$head_cli" .); fi
python3 "$here/cli.py" "$base_cli" "$base" --compare "$head_cli" --capture "$out/raw" | tee "$out/commands.txt"
python3 "$here/normalize.py" "$out/raw" | tee "$out/normalized-diffs.txt"
