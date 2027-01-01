# GoReleaser Post-Build E2E Hook

Kubescape can run its smoke tests against the binary that GoReleaser builds. The hook is opt-in: a normal build does not run tests.

## How the hook is wired

The `cli` build in [`.goreleaser.yaml`](../.goreleaser.yaml) has a post-build hook:

```yaml
hooks:
  post:
    - cmd: sh .github/scripts/goreleaser-post-e2e.sh
      env:
        - GOOS={{ .Os }}
        - GOARCH={{ .Arch }}
```

GoReleaser calls [`.github/scripts/goreleaser-post-e2e.sh`](../.github/scripts/goreleaser-post-e2e.sh) for each target in the build matrix and passes the target platform in `GOOS` and `GOARCH`.

The release workflow ([`.github/workflows/02-release.yaml`](../.github/workflows/02-release.yaml)) sets `RUN_E2E: "true"` in the `Run GoReleaser` step, so every tagged release runs the smoke tests. Pull request builds leave `RUN_E2E` unset and skip the hook. Code-change pull requests still run `smoke_testing/init.py` in the separate `Smoke Testing` step in [`.github/workflows/a-pr-scanner.yaml`](../.github/workflows/a-pr-scanner.yaml).

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `RUN_E2E` | `false` | Set to `1`, `true`, `TRUE`, `yes`, `YES`, `y`, or `Y` to run the smoke tests. Any other value skips the hook with exit code 0. |
| `E2E_FAIL_ON_ERROR` | `1` | Set to `1`, `true`, `TRUE`, `yes`, `YES`, `y`, or `Y` to make a failed smoke test or a missing prerequisite fail the build. An empty value uses the default `1` and does not disable failures. Any other non-empty value, such as `0` or `false`, logs the problem and exits 0. |
| `GOOS` | Set by GoReleaser | The hook runs only for `linux`. Other operating systems skip it. |
| `GOARCH` | Set by GoReleaser | The hook runs only for `amd64`. Other architectures skip it. |

`GORELEASER_E2E_MODE`, described in [TODO_GORELEASER_E2E.md](TODO_GORELEASER_E2E.md), is a proposal and is not implemented. The current hook always runs `smoke_testing/init.py` when `RUN_E2E` is enabled.

## What the script does

1. Skips with exit code 0 unless `GOOS=linux` and `GOARCH=amd64`.
2. Skips with exit code 0 unless `RUN_E2E` is enabled.
3. Finds a file named `kubescape` under `dist/` whose path contains `linux_amd64`.
4. Makes the file executable.
5. Finds `python3` on `PATH`, or `python` if `python3` is absent.
6. Checks that `smoke_testing/init.py` exists.
7. Runs `python3 smoke_testing/init.py <artifact>` and streams the output to the GoReleaser log.

When `E2E_FAIL_ON_ERROR` is enabled, the script exits non-zero for each failure:

| Exit code | Cause |
| --- | --- |
| `1` | No `linux_amd64` `kubescape` artifact in `dist/` |
| `2` | Neither `python3` nor `python` is on `PATH` |
| `3` | `smoke_testing/init.py` is missing |
| Any non-zero | A smoke test failed. This includes `1`, `2`, and `3`. |

The smoke runner can also exit with `1`, `2`, or `3`, so the code alone does not show the cause. Check the `[goreleaser-post-e2e]` lines in the hook log to tell the cause.

When `E2E_FAIL_ON_ERROR` is disabled, the script logs each of these conditions and exits 0. The artifact, Python, and smoke runner checks still apply.

In GitHub Actions, the script prints `::group::Smoke tests` and `::endgroup::` around the test output so the log stays readable.

## Prerequisites

- `python3` 3.6 or later on `PATH`, or a `python` executable that is Python 3.6 or later. The script falls back to `python` when `python3` is absent and does not check its version. The smoke runner uses f-strings and type annotations, so Python 2 fails.
- The `smoke_testing/init.py` runner in the repository.
- A `linux_amd64` build of `kubescape` in `dist/`. `goreleaser build --snapshot --clean --single-target` builds for the host platform, so on a non-linux/amd64 host it does not produce this artifact.
- A Linux/amd64 host, or emulation, to run the artifact. The script runs `smoke_testing/init.py` against the `linux_amd64` binary, so the local examples below need a host that can execute a Linux/amd64 binary. On a macOS or other non-Linux/amd64 host, use a Linux/amd64 container or other emulation.

The release workflow passes these environment variables to the GoReleaser step, and the hook inherits them:

- `KUBESCAPE_SKIP_UPDATE_CHECK=true`
- `RELEASE`
- `CLIENT`
- Smoke-test settings: `CUSTOMER`, `USERNAME`, `PASSWORD`, `CLIENT_ID`, `SECRET_KEY`, `REGISTRY_USERNAME`, `REGISTRY_PASSWORD`

The workflow fills the secret values from GitHub Actions secrets. Do not print these values or put them in `.goreleaser.yaml`.

## Run the hook locally

Run a full GoReleaser snapshot with the smoke tests enabled:

```bash
CLIENT=local RUN_E2E=true goreleaser release --snapshot --clean --skip=sign,sbom,docker
```

This example skips the signing, SBOM, and Docker stages. Without `--skip=sign,sbom,docker`, a snapshot also runs those stages and needs `cosign`, `syft`, and Docker. Keyless `cosign` signing can also ask for an interactive login.

Build the `cli` targets, then call the hook directly:

```bash
CLIENT=local goreleaser build --snapshot --clean --id cli
GOOS=linux GOARCH=amd64 RUN_E2E=true sh .github/scripts/goreleaser-post-e2e.sh
```

The smoke tests write scan reports in the current directory, such as `results.json`. A file with the same name is replaced. Back up such files, or run the examples in a disposable checkout.

These examples do not set `RELEASE`, so `smoke_testing/test_version.py` only checks that the binary reports a version. If you want it to compare the output with an expected version, set `RELEASE` to the tag that GoReleaser embedded in the artifact (the value of `{{ .Tag }}` in the GoReleaser log). Set it on the same command that runs the smoke tests. A different value fails the comparison.

To let a failed smoke test pass the build, add `E2E_FAIL_ON_ERROR=0` to the command.

To check only that the hook script has valid POSIX shell syntax, run:

```bash
sh -n .github/scripts/goreleaser-post-e2e.sh
```

## Validation in CI

`repo-hygiene.yaml` validates this hook on every pull request that touches the workflow files, `.goreleaser.yaml`, or this document:

- `goreleaser check` validates `.goreleaser.yaml`, including the post-build hook entry.
- `go test -v ./internal/ghworkflows/...` runs `TestGoreleaserPostE2EHook` in `internal/ghworkflows/goreleasere2e_test.go`. The test checks that the `cli` build calls this script, that the script passes `sh -n`, and that this document and its index link exist and name the environment variables.
