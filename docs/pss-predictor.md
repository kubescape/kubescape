# Pod Security Standards (PSS) Compliance Predictor

Kubescape includes a built-in Pod Security Standards compliance predictor available via both the CLI (`kubescape predict pss`) and the MCP server (`predict_pss_compliance` tool).

The predictor answers the fundamental hardening question:
> **"What would break if I enforced Baseline or Restricted on this namespace?"**

It allows platform engineers, security teams, and developers to assess the impact and blast radius of Pod Security Standards enforcement *before* modifying cluster admission control or applying namespace labels.

---

## What are Pod Security Standards?

The Kubernetes [Pod Security Standards (PSS)](https://kubernetes.io/docs/concepts/security/pod-security-standards/) define three cumulative security levels for pod isolation:

| Level | Purpose | Target Audience |
|-------|---------|-----------------|
| **Privileged** | Unrestricted policy, providing the widest possible level of permissions. | Administrative, infrastructure, or device-driver workloads (e.g. CNI plugins, CSI drivers). |
| **Baseline** | Minimally restrictive policy that prevents known privilege escalations with minimal configuration friction. | General workloads, business applications. |
| **Restricted** | Heavily restricted policy hardening pods against a wide range of potential bypasses and container escapes. | Security-critical applications, multi-tenant environments. |

---

## Evaluated PSS Controls (v1.37)

The predictor implements full evaluation of the Kubernetes PSS v1.37 controls:

| Category | Level | Evaluated Checks |
|----------|-------|------------------|
| **Host Namespaces** | Baseline | Disallows `hostNetwork: true`, `hostPID: true`, and `hostIPC: true`. |
| **HostProcess** | Baseline | Disallows `windowsOptions.hostProcess: true` at pod and container level. |
| **Privileged Containers** | Baseline | Disallows `privileged: true` on containers, init containers, and ephemeral containers. |
| **Capabilities** | Baseline & Restricted | **Baseline**: Disallows adding capabilities beyond the default allowed set (`AUDIT_WRITE`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `MKNOD`, `NET_BIND_SERVICE`, `SETFCAP`, `SETGID`, `SETPCAP`, `SETUID`, `SYS_CHROOT`).<br>**Restricted**: Requires explicitly dropping `ALL` capabilities; only permits adding `NET_BIND_SERVICE`. (Exempted on Windows workloads). |
| **HostPath Volumes** | Baseline | Disallows `hostPath` volumes across all volume definitions. |
| **Host Ports** | Baseline | Disallows `hostPort > 0` in all container port definitions. |
| **AppArmor** | Baseline | Validates structured container `appArmorProfile` and legacy annotations (`container.apparmor.security.beta.kubernetes.io/*`). Disallows `Unconfined`. |
| **SELinux** | Baseline | Restricts `type` to standard non-privileged values (`container_t`, `container_init_t`, `container_kvm_t`, `container_engine_t`); requires `user` and `role` to be unset; disallows custom types like `spc_t`. |
| **Proc Mount** | Baseline & Restricted | Requires `procMount` to be `Default` (disallows `Unmasked`). Relaxed at Baseline for pods running in a user namespace (`hostUsers: false`) since v1.35; Restricted maintains the requirement. |
| **Sysctls** | Baseline | Only allows safe sysctls: `kernel.shm_rmid_forced`, `net.ipv4.ip_local_port_range`, `net.ipv4.ip_local_reserved_ports`, `net.ipv4.ip_unprivileged_port_start`, `net.ipv4.tcp_syncookies`, `net.ipv4.ping_group_range`, `net.ipv4.tcp_keepalive_time`, `net.ipv4.tcp_fin_timeout`, `net.ipv4.tcp_keepalive_intvl`, `net.ipv4.tcp_keepalive_probes`, `net.ipv4.tcp_rmem` (v1.32+), `net.ipv4.tcp_wmem` (v1.32+), `net.ipv4.tcp_slow_start_after_idle` (v1.37+), and `net.ipv4.tcp_notsent_lowat` (v1.37+). |
| **Host Probes & Lifecycle** | Baseline | Disallows setting `host` in `httpGet` or `tcpSocket` handlers across probes (`livenessProbe`, `readinessProbe`, `startupProbe`) and lifecycle hooks (`postStart`, `preStop`) (v1.34+). |
| **Volume Types** | Restricted | Restricts volumes to permitted types: `configMap`, `csi`, `downwardAPI`, `emptyDir`, `ephemeral`, `image`, `persistentVolumeClaim`, `projected`, `secret`. |
| **Privilege Escalation** | Restricted | Requires `allowPrivilegeEscalation: false` on all containers (exempted on Windows workloads). |
| **Running as Non-Root** | Restricted | Requires `runAsNonRoot: true` at pod or container level; disallows `runAsUser: 0` (relaxed for pods in a user namespace with `hostUsers: false` since v1.35). |
| **Seccomp** | Baseline & Restricted | **Baseline**: Any configured profile must be `RuntimeDefault` or `Localhost/*` (disallows `Unconfined`).<br>**Restricted**: Requires seccomp profile to be explicitly configured as `RuntimeDefault` or `Localhost/*` at pod or container level (exempted on Windows workloads). |

---

## CLI Usage: `kubescape predict pss`

### Basic Syntax

```bash
kubescape predict pss [<path>.../`-`] [flags]
```

### Cluster Mode

In cluster mode (no positional path arguments provided), Kubescape connects to your active Kubernetes cluster, enumerates workloads in the target namespace, and evaluates them.

```bash
# Evaluate compliance against Restricted (default level)
kubescape predict pss -n production

# Evaluate compliance against Baseline
kubescape predict pss -n staging --level Baseline

# Check a single workload before deploying changes
kubescape predict pss -n production --workload Deployment/orders-service
```

### All Namespaces

`-A, --all-namespaces` evaluates every namespace in one run and adds a per-namespace readiness table. Each row shows the namespace's current `pod-security.kubernetes.io/enforce` label, the strictest level every workload in it passes, and whether it is ready for the target level. An enforce label with an invalid value is reported as `Restricted`, which is how Pod Security Admission enforces it. When the namespaces cannot be listed, the workloads are still evaluated and the `ENFORCED` column shows `-`.

```bash
kubescape predict pss --all-namespaces --level Restricted
```
```
Namespace Readiness (3):

  NAMESPACE   ENFORCED    EFFECTIVE   STATUS     PASSING  FAILING  UNEVALUATED
  monitoring  Privileged  Privileged  NOT READY  0        2        0
  payments    Baseline    Restricted  READY      4        0        0
  web         -           Baseline    NOT READY  1        3        0
```

The table is rendered by the `pretty-printer`, `table`, `markdown` and `github-actions` (step summary) formats, and the `json` format carries it as a `namespaces` array; `sarif` and `junit` report workloads only. A row is built from the scanned workloads, so a namespace with no workloads has no row, even when it carries an enforce label. When a namespace contains unevaluated workloads (including a mix of evaluated and unevaluated workloads), `EFFECTIVE` comes from the evaluated workloads and shows `-` only when no workload was evaluated; `STATUS` is `NOT READY` if an evaluated workload fails at the target, and otherwise `INCOMPLETE` while any workload remains unevaluated. With `--workload`, the table is omitted because a single workload says nothing about its namespace's readiness. Local manifests that span more than one namespace get the same table in the `pretty-printer`, `markdown`, `github-actions` and `json` formats, without the `ENFORCED` values.

> **Automatic Deduplication**: In cluster mode, child workloads (e.g. `ReplicaSets` and `Pods` generated by `Deployments`) are automatically deduplicated so you only see root workload violations. Standalone pods and workloads created by custom CRD operators are retained as roots.

### Local Manifest Mode

Pass one or more file or directory paths to evaluate local Kubernetes manifests:

```bash
# Scan a single manifest file
kubescape predict pss ./deploy/app.yaml

# Scan all YAML/JSON manifests in a directory
kubescape predict pss ./k8s/manifests/

# Filter by workload name in local manifests
kubescape predict pss ./manifests/ --workload Deployment/web-api

# Scope local manifests to a specific namespace
kubescape predict pss ./manifests/ -n production

# Read manifests from stdin, such as a rendered Helm chart
# (pipefail makes a failed helm template fail the pipeline)
set -o pipefail
helm template ./chart | kubescape predict pss -
```

A single `-` reads the manifests from stdin instead of from files. It cannot be combined with other paths.

Local manifests are evaluated when their kind carries a pod spec: `Pod`, `PodTemplate`, `Deployment`, `DaemonSet`, `StatefulSet`, `ReplicaSet`, `ReplicationController`, `Job` and `CronJob`, including inside `List` envelopes and OpenShift `Template` objects, which are read with the default values of their parameters, and the Deployments in the install strategy of an OLM `ClusterServiceVersion`. An object in a `Template` with a non-string field (`${{NAME}}`) whose parameter has no known value is an error. As in Pod Security Admission, the object must also be in the kind's built-in API group: the core group (`apiVersion: v1`) for `Pod`, `PodTemplate` and `ReplicationController`, `batch` for `Job` and `CronJob`, and `apps` for the rest. A custom resource that reuses one of these kind names, such as a Volcano `batch.volcano.sh/v1alpha1` `Job`, is skipped like any other kind. A manifest whose `apiVersion` is missing or does not parse names no group, so it is matched by its kind alone.

A skipped object that embeds a pod spec at `spec.template.spec`, `spec.jobTemplate.spec.template.spec` or `spec.jobTargetRef.template.spec`, such as an Argo `Rollout`, is named in a warning on stderr. Its pods are still subject to Pod Security Admission, but it is not part of the report, the readiness or the exit code. Check it by hand before enforcing the level.

> [!NOTE]
> When scanning local manifests without `-n, --namespace`, workloads across all files are aggregated together. If identical `Kind/Name` pairs exist across different manifests/namespaces, use `-n, --namespace` to scope evaluation to a specific namespace and disambiguate resources.

---

## Output Formats

The CLI supports eight output formats via the `-f, --format` flag:

| Format | Description | Primary Use Case |
|--------|-------------|------------------|
| `pretty-printer` | Rich terminal formatting with failing workload breakdown and summary | Interactive terminal review (default) |
| `table` | Tabular format listing Workload Kind, Name, Passes-At level, and Violations | Quick CLI scanning and pipeable outputs |
| `json` | Structured JSON matching the MCP predictor schema | Automation, scripting, custom dashboards |
| `sarif` | Standard Static Analysis Results Interchange Format | Repository-level GitHub Code Scanning alerts |
| `junit` | JUnit XML test suites and cases | CI/CD pipeline gating (Jenkins, GitLab CI, CircleCI) |
| `markdown` | GitHub-flavored Markdown report with a summary table and the failing workloads | Pull request comments, wikis and job summaries |
| `github-actions` | `::error` workflow annotations for PSS violations (at most 10 per step, then a `::warning`), plus a Markdown summary appended to `GITHUB_STEP_SUMMARY` when it is set | Inline annotations in GitHub Actions |
| `gitlab-codequality` | GitLab Code Quality JSON report. Local manifest files inside a repository only, not stdin or cluster scans | Merge request code quality widget in GitLab CI |

### Examples by Format

#### Table Format
```bash
kubescape predict pss -n production -f table
```
```
KIND        NAME           PASSES_AT   VIOLATIONS
Deployment  legacy-api     Baseline    Capabilities:main, RunAsNonRoot:main
DaemonSet   node-exporter  Privileged  HostNetwork:pod, HostPath:pod

Summary: 10/12 workloads pass at Restricted (current effective level: Privileged)
```

#### JSON Format
```bash
kubescape predict pss -n production -f json -o pss-report.json
```

#### GitHub Code Scanning (SARIF)
```bash
kubescape predict pss ./manifests/ -f sarif -o pss.sarif
```

> [!NOTE]
> Every SARIF result has a logical workload location (`<namespace>/<kind>/<name>/<container>`). A workload read from a manifest file also has a physical location: the file's path and the line and column where the workload's YAML document or JSON object starts. SARIF columns count UTF-16 code units. A workload inside a `List` points at its own item, or at the `List` when the item cannot be located on its own, such as an item that is a YAML alias. Code Scanning resolves paths against the repository root, so a file inside a git worktree is given relative to the worktree's root, from whichever directory the command runs. A file outside any worktree is given relative to the working directory when it is under it, and as a `file://` URI otherwise. Workloads read from a live cluster or from stdin have no file to point at, so their results carry only the logical location, and GitHub Code Scanning rejects results without a physical location.

#### CI/CD Test Results (JUnit)
```bash
kubescape predict pss ./manifests/ -f junit -o pss-results.xml
```

#### GitHub Actions Annotations
```bash
kubescape predict pss ./manifests/ -f github-actions
```

> [!NOTE]
> GitHub shows an annotation inline on a file only when the annotation has a file location. A workload read from a local manifest file gets one: the file's path and the line and column where the workload's YAML document or JSON object starts. A workload inside a `List` points at its own item, or at the `List` when the item cannot be located on its own, such as an item that is a YAML alias. The path is relative to the root of the git worktree holding the file. A file outside any worktree is given relative to the working directory when it is under it, and as an absolute path otherwise. A path with a control character other than a tab or a line break gets no location. Workloads read from a live cluster or from stdin have no file, so their annotations carry no location and are listed only with the workflow run, not on a file.

#### GitLab Code Quality
```bash
kubescape predict pss ./manifests/ -f gitlab-codequality -o gl-code-quality-report.json
```

> [!NOTE]
> Code Quality paths are relative to one root, so every failing workload must come from a manifest file under it. The root is the git repository holding the working directory. When the working directory is not inside a repository, it is the repository holding the first failing manifest, or else the working directory. If a failing manifest resolves outside that root, for example when manifests from two repositories are scanned together, the command fails. Scan each repository separately, from inside it.

#### Markdown Report
```bash
kubescape predict pss -n production -f markdown -o pss-report.md
```

---

## Understanding the Results

### 1. Per-Workload Violations
Each failing workload details:
- **Passes At**: The strictest PSS level this workload *currently* satisfies.
- **Violations**: The specific checks that failed at the target level, indicating container name and violation description.

### 2. Current Effective Level
The **Current Effective Level** indicates the highest PSS enforcement level that can be enabled on the namespace **today** without breaking any existing workload:
- If all workloads pass Restricted: `Restricted`
- If all workloads pass Baseline but some fail Restricted: `Baseline`
- If even one workload fails Baseline: `Privileged`

### 3. Exit Codes
- `0`: All workloads were evaluated and pass at the requested target level.
- `1`: One or more workloads violate the requested target level, or the evaluation is incomplete because workloads could not be evaluated.

---

## Recommended Migration Workflows

### Workflow 1: Safely Enforce Baseline Across Namespaces
1. Run `kubescape predict pss -n <namespace> --level Baseline`.
2. If the command completes successfully with no failures or unevaluated workloads: Label the namespace for Baseline enforcement:
   ```bash
   kubectl label namespace <namespace> pod-security.kubernetes.io/enforce=baseline
   ```
3. If failures exist: Fix the offending configurations (e.g. remove `hostPath` or `privileged: true`) and re-run.

### Workflow 2: Plan Migration to Restricted
1. Run `kubescape predict pss -n <namespace> --level Restricted`.
2. Inspect the **Failing Workloads** list to identify common gaps:
   - Missing `securityContext.runAsNonRoot: true`
   - Missing `securityContext.allowPrivilegeEscalation: false`
   - Missing `capabilities.drop: ["ALL"]`
   - Missing `seccompProfile.type: RuntimeDefault`
3. Update manifests incrementally, using `kubescape predict pss ./manifests/` in pull requests to verify compliance.

### Workflow 3: CI/CD Pull Request Gate
Add PSS prediction to your CI pipeline to prevent non-compliant workloads from ever merging:

```yaml
- name: Predict PSS Compliance
  run: |
    kubescape predict pss ./kubernetes/ --level Baseline -f junit -o pss-results.xml
```

---

## CLI vs. MCP Predictor

| Capability | CLI (`kubescape predict pss`) | MCP Tool (`predict_pss_compliance`) |
|------------|--------------------------------|--------------------------------------|
| **Interface** | Terminal / Shell / CI/CD scripts | AI Assistant prompt (Claude, ChatGPT) |
| **Local Manifests** | Supported (`kubescape predict pss ./path`, or `-` for stdin) | Cluster only (reads via dynamic client) |
| **Output Formats** | Pretty, Table, JSON, SARIF, JUnit, Markdown, GitHub Actions, GitLab Code Quality | JSON text payload for AI reasoning |
| **Automation** | Direct integration into GitOps & GitHub Actions | Conversational hardening planning & audit |
