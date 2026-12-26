# Effective RBAC access before and after

Run the same MCP request fixtures against base `db49f2ecf979810f86fd196661da08e24b40bc98` and the PR checkout. Run these commands from the PR checkout.

```bash
base=$(mktemp -d)
git worktree add --detach "$base" db49f2ecf979810f86fd196661da08e24b40bc98
runner="$PWD/docs/review-evidence/7347/reproduce.sh"
bash "$runner" "$base" > baseline.json
bash "$runner" "$PWD" > head.json
diff -u baseline.json head.json
```

Both runs overlay the same [capture test](capture_test.go.txt) and run it with `go test -count=1 -overlay="$scratch/overlay.json" -run '^TestReviewEffectiveAccessCapture$' ./cmd/mcpserver`. The fixture dispatches `analyze_rbac_escalation_paths` through the registered MCP tool with a fake Kubernetes client. The results contain the full response for each request. Every existing response field matched between the two runs. The PR adds `effective_access`.

- The namespace-scoped binding yields one applicable, two inapplicable, and one unknown permission.
- The cluster-wide binding yields two applicable permissions.

[Base output](results/baseline.json) · [PR output](results/head.json)
