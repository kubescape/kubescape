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

## Full CLI output and report parity

Run this in the setup above with a new output directory.

```bash
bash "$root/evidence/docs/fleet-evidence/6571/compare.sh" "$root/base" "$root/head" "$root/comparison"
```

This runs the two real CLIs against the same live localhost API doubles, byte-identical kubeconfig, and copies of the same three NSA policy inputs. Each revision gets an empty home. Before each case, the fixture removes the prior output files. It checks exit codes and requires all expected reports.

- [Actual CLI stdout and stderr](results/cli-terminal.txt) includes the captured exit codes. Terminal log timestamps and concurrent launch order are intentionally left as emitted.
- [Raw capture archive](results/cli-raw.tar.gz) contains both CLIs' generated JSON reports, stdout, stderr, exit codes, the shared kubeconfig, and the policy SHA-256s. Extract with `tar -xzf cli-raw.tar.gz`. Recheck the output with `python3 normalize.py raw`.
- [Normalized before/after diffs](results/normalized-diffs.txt) show the exit code and hashes for each of the 13 pairs. An empty diff means all retained data matches.

Normalization removes only `generationTime` (run timestamp) and `reportGUID` (generated ID) from posture reports, including the posture reports embedded in the fleet report. The fleet report also drops `metadata.generatedAt` (run timestamp) and each cluster's `duration` (elapsed wall time). Object keys are sorted for comparison. Array order, numeric spellings and types, and all other fields are retained.

The captured implementation binary was built from `6bdb60b225ff8255ae7ae06e3f6e829425bda8d1`. Follow-up evidence commits do not change the implementation.

To verify compatibility with the merged worker pool, fetch its merge commit and run the scoped overlay check. This leaves the checkout unchanged.

```bash
git -C "$root/head" fetch https://github.com/kubescape/kubescape.git 56a075b364bc2ec20551660c8bab7494a0022002
bash "$root/evidence/docs/fleet-evidence/6571/compatibility.sh" "$root/head"
```
