# RBAC posture sweep regression

Run the same regressions against base `db49f2ecf979810f86fd196661da08e24b40bc98` and the PR checkout. Run these commands from the PR checkout.

```bash
base=$(mktemp -d)
git worktree add --detach "$base" db49f2ecf979810f86fd196661da08e24b40bc98
runner="$PWD/docs/review-evidence/7358/reproduce.sh"
bash "$runner" "$base" > baseline.txt 2>&1 # Expected exit 1
bash "$runner" "$PWD" > head.txt 2>&1    # Expected exit 0
```

The runner overlays the PR's `httphandler/storage/sweep_test.go` onto both checkouts. It uses the same race-enabled test command and inputs in both runs. The base retains its original production code. The table test checks which RBAC collections authorize sweeping, and the storage regression checks that a roles-only collection preserves the existing posture summary.
