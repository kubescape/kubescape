# VerifyCommand removal: before/after evidence

This PR removes the unused `opaprocessor.VerifyCommand` type. Nothing
instantiates or references it: `git grep` finds the type declaration and no
use, and Go does not reject an unused type, so the removal is behaviour
preserving. The script below proves both directions.

```bash
bash docs/review-evidence/6713/reproduce.sh <checkout>
```

- [master output](results/master.txt): revision `2284245`.
- [PR head output](results/head.txt): the head of this branch.

What the script checks, in order:

1. `git grep -n 'VerifyCommand' -- core/pkg/opaprocessor`. This is the
   failing-then-passing step: on master the type is still there, so grep
   reports matches (`exit=0`, step RESULT: FAIL). On the head there is no
   match, so grep exits 1 and the step passes. Any other grep status (for
   example 128 from a non-repository path or invalid option) is a search
   failure and fails the step rather than counting as proof of absence.
2. `go build ./core/pkg/opaprocessor/` succeeds on both revisions.
3. `go vet ./core/pkg/opaprocessor/` succeeds on both revisions.
4. `go test ./core/pkg/opaprocessor/` succeeds on both revisions.

Step 4 sets `DOCKER_CONFIG` to an empty directory. The cosign tests ask the
local Docker credential helper for registry credentials; on a machine with a
desktop helper configured but not installed (`docker-credential-desktop`), those
tests fail on master and on the head for that reason alone. The empty
`DOCKER_CONFIG` removes that dependency so the package itself is measured. If
the temporary directory cannot be created, the script stops with exit 2 instead
of falling back to the developer's `~/.docker` configuration.

The script exits 1 on master (step 1 fails) and 0 on the head.
