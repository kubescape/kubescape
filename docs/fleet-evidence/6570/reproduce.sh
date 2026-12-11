#!/usr/bin/env bash
set -euo pipefail

evidence=$(cd "$(dirname "$0")" && pwd)
issue=$(basename "$evidence")
mode=${1:?usage: reproduce.sh MODE CHECKOUT}
checkout=$(cd "${2:?checkout is required}" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$checkout"
export GOMAXPROCS=4 GOGC=60 GOMEMLIMIT=4GiB GOFLAGS=-buildvcs=false CGO_ENABLED=1

overlay() {
    python3 - "$checkout/cmd/scan/$1" "$2" >"$tmp/overlay.json" <<'PY'
import json
import sys
print(json.dumps({"Replace": {sys.argv[1]: sys.argv[2]}}))
PY
}

case "$mode" in
    cli|wire)
        binary=${FLEET_PROOF_CLI:-$tmp/kubescape}
        if [[ -z ${FLEET_PROOF_CLI:-} ]]; then
            go build -p 3 -o "$binary" .
        fi
        opts=()
        if [[ $mode == wire ]]; then opts+=(--wire); fi
        python3 "$evidence/cli.py" "$binary" "$checkout" "${opts[@]}"
        ;;
    regression|bench)
        binary=${FLEET_PROOF_TEST:-$tmp/fleet.test}
        if [[ -z ${FLEET_PROOF_TEST:-} ]]; then
            if [[ $mode == regression ]]; then
                cp "$evidence/../../../cmd/scan/fleetworkers_test.go" "$tmp/fleetworkers_test.go"
                overlay fleetworkers_test.go "$tmp/fleetworkers_test.go"
            elif [[ $issue == 6570 ]]; then
                cp "$evidence/scheduler_test.go.txt" "$tmp/benchmark_test.go"
                overlay zz_fleet_evidence_test.go "$tmp/benchmark_test.go"
            else
                adapter=wire-full
                if grep -q '^type fleetChildStatus struct' cmd/scan/fleetparallel.go; then
                    adapter=wire-compact
                fi
                cat "$evidence/ipc_test.go.txt" "$evidence/$adapter.go.inc" >"$tmp/benchmark_test.go"
                overlay zz_fleet_evidence_test.go "$tmp/benchmark_test.go"
            fi
            go test -p 3 -overlay "$tmp/overlay.json" -ldflags="-s -w" -c -o "$binary" ./cmd/scan
        fi
        cd cmd/scan
        if [[ $mode == regression ]]; then
            KS_LOGGER_NAME=none "$binary" -test.run '^TestFleetWorkerPool' -test.v -test.count=1
        else
            benchmark=FleetSchedulerCancel
            if grep -Fq 'slots := make(chan struct{}, scanInfo.KubeContextParallel)' fleetparallel.go; then
                export FLEET_SCHEDULER_MODE=baseline
            elif grep -Fq 'workers.Go(' fleetparallel.go; then
                export FLEET_SCHEDULER_MODE=bounded
            else
                echo "unrecognized fleet scheduler in $checkout" >&2
                exit 2
            fi
            KS_LOGGER_NAME=none "$binary" -test.run '^$' -test.bench "^Benchmark$benchmark$" \
                -test.benchmem -test.benchtime=120ms -test.count=5
        fi
        ;;
    *)
        echo "unknown mode: $mode" >&2
        exit 2
        ;;
esac
