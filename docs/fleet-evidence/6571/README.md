# Fleet review evidence for #6571

Run on Linux with Git, Bash, Python 3.8+, Go 1.27.4, and a C compiler. The CLI uses four localhost Kubernetes API doubles with 3, 11, 7, and 2 pods, plus the repository's NSA policy fixtures. No live cluster or credentials are needed.

```bash
set -o pipefail
root=$(mktemp -d)
git clone --branch fix/6571-compact-fleet-child-results https://github.com/praykaria31/kubescape.git "$root/evidence"
git -C "$root/evidence" worktree add --detach "$root/base" 4f7be065614e13b86b6d04734e782f0023550936
git -C "$root/evidence" worktree add --detach "$root/head" 6bdb60b225ff8255ae7ae06e3f6e829425bda8d1
runner="$root/evidence/docs/fleet-evidence/6571/reproduce.sh"
for revision in base head; do
    bash "$runner" cli "$root/$revision" | tee "$root/cli-$revision.txt"
    bash "$runner" bench "$root/$revision" | tee "$root/bench-$revision.txt"
done
diff -u "$root/cli-base.txt" "$root/cli-head.txt"
go run golang.org/x/perf/cmd/benchstat@v0.0.0-20261208171149-96dec0409c4f "$root/bench-base.txt" "$root/bench-head.txt"
```

Inspect the actual full and compact child-result files on the PR implementation.

```bash
bash "$runner" wire "$root/head"
bash "$runner" focused "$root/head"
```

Both CLI runs exercise normal per-context scans, a compliance gate failure, and fleet aggregation. The IPC benchmark uses the same 1/64-context by 1/1,000-finding workload on both revisions. The runner chooses the adapter for each production protocol. Encode timings include real atomic writes. Disk usage covers retained child JSON files and excludes logs and transient write files.

[Captured terminal output and raw benchmark results](results/) are from Ubuntu 22.04.5 (WSL2), linux/amd64, Go 1.27.4, and an Intel Core i7-1255U. Benchmarks use five runs with `-benchmem`. CLI transcripts print exit codes and a projection of the real JSON reports, including the ordered fleet entries. Volatile timestamps and report IDs are excluded from that comparison. Timings vary by host.
