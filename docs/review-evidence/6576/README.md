# Deterministic finding order reproducer

```bash
root=$(mktemp -d)
git clone --branch fix/6576-deterministic-findings https://github.com/praykaria31/kubescape.git "$root/head"
git -C "$root/head" worktree add --detach "$root/base" 0476c8775a8b792f6627a990030cf2edbff93262
runner="$root/head/docs/review-evidence/6576/reproduce.sh"
bash "$runner" "$root/base" # expected exit 1
bash "$runner" "$root/head" # expected exit 0
```

Both commands overlay the same committed regression file. It feeds the same five findings to production `prioritize.Rank` in original and reversed order, asserting exact full order and exact selections at limits 1 and 2. The capture is from the production ranking function used by the MCP tool. It does not invoke an MCP server for the before/after comparison.

- [Baseline terminal output](results/baseline.txt) and [head terminal output](results/head.txt). Checkout path prefixes and incidental trailing whitespace were removed.
- [Environment](results/environment.txt) and [scoped checks](results/checks.txt).
