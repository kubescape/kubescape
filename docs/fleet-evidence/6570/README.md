# Fleet review evidence for #6570

Run on Linux with Git, Bash, Python 3.8+, Go 1.27.4, and a C compiler. The CLI uses four localhost Kubernetes API doubles with 3, 11, 7, and 2 pods, plus the repository's NSA policy fixtures. No live cluster or credentials are needed.

```bash
set -o pipefail
root=$(mktemp -d)
git clone --branch fix/6570-bounded-fleet-workers https://github.com/praykaria31/kubescape.git "$root/evidence"
git -C "$root/evidence" worktree add --detach "$root/base" 4f7be065614e13b86b6d04734e782f0023550936
git -C "$root/evidence" worktree add --detach "$root/head" 5341963a27ca7d8699509ae59da305b4f0040976
runner="$root/evidence/docs/fleet-evidence/6570/reproduce.sh"
for revision in base head; do
    bash "$runner" cli "$root/$revision" | tee "$root/cli-$revision.txt"
    bash "$runner" bench "$root/$revision" | tee "$root/bench-$revision.txt"
done
diff -u "$root/cli-base.txt" "$root/cli-head.txt"
go run golang.org/x/perf/cmd/benchstat@v0.0.0-20261208171149-96dec0409c4f "$root/bench-base.txt" "$root/bench-head.txt"
```

Run the same worker tests on both checkouts. The runner overlays the PR's exact test file onto each revision. The queued-cancellation case checks the worker bound while children are blocked. A separate case starts real fixture subprocesses and checks the process cap. Other assertions cover input-order outcomes, one outcome per context, and cancellation.

```bash
bash "$runner" regression "$root/base"    # exit 1: worker bound violated
bash "$runner" regression "$root/head"    # exit 0
```

The runner uses the scheduler implementation in each checkout to select the expected queue size. The scheduler benchmark blocks eight launches in the production scheduler at 1,000 and 10,000 contexts. The benchmark counts scheduler stack frames, including one fixture coordinator, so unrelated runtime goroutines cannot affect the queue check. Cancellation timings cover returning all ordered outcomes. The synthetic launches keep cluster latency and process startup out of the benchmark.

[Captured terminal output and raw benchmark results](results/) are from Ubuntu 22.04.5 (WSL2), linux/amd64, Go 1.27.4, and an Intel Core i7-1255U. Benchmarks use five runs with `-benchmem`. CLI transcripts print exit codes and a projection of the real JSON reports, including the ordered fleet entries. Volatile timestamps and report IDs are excluded from that comparison. Timings vary by host.


The baseline assertion's source path is checkout-relative in the saved transcript.

Use `bash "$runner" wire "$root/head"` to check the full child-result payload. This branch does not introduce the compact protocol.
