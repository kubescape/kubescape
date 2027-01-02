# Kubescape CLI Reference

This document provides a complete reference for all Kubescape CLI commands and options.

## Global Options

These options are available for all commands:

| Option | Description |
|--------|-------------|
| `--cache-dir <path>` | Cache directory (default: `~/.kubescape`) |
| `--kube-context <context>` | Kubernetes context to use (default: current-context) |
| `-l, --logger <level>` | Log level: `debug`, `info`, `warning`, `error`, `fatal` |
| `--server <url>` | Backend discovery server URL |
| `-h, --help` | Help for any command |

---

## kubescape scan

Scan Kubernetes clusters, files, or images for security issues.

### Synopsis

```bash
kubescape scan [target] [flags]
```

### Target Types

- No target: Scans the current cluster
- Path: Scans local YAML files, Helm charts, Kustomize directories, or Terraform modules
- URL: Scans a Git repository or a folder or file in it

#### Operator bundles

Operators for the Operator Lifecycle Manager (OLM) are packaged with a
`ClusterServiceVersion`, which holds the Deployments and the permissions of the
operator. Kubescape scans the objects that OLM creates from its
`spec.install.spec`:

- A Deployment for each entry of `deployments`.
- A Role and RoleBinding for each entry of `permissions`, and a ClusterRole and
  ClusterRoleBinding for each entry of `clusterPermissions`. OLM adds a hash to
  their names. In the report they are named after the operator and the service
  account.

The objects that have a namespace, and the service accounts in the bindings, are
in the namespace of the `ClusterServiceVersion`. If it has none, they get
`placeholder`, which bundles use by convention, because the operator is installed
in the namespace of its subscription. The webhooks in
`spec.webhookdefinitions` and the examples in annotations are not scanned.

An entry that can't be read, such as a permission without `serviceAccountName`,
is not scanned, and its manifest is listed among the skipped ones. The rest of
the bundle is scanned, as is the rest of the Helm chart, Kustomize build or
Terraform configuration it is in.

#### Terraform file scope

A local `.tf` or `.tf.json` path and a Git link to that file both select its enclosing
Terraform module. Kubescape renders the other `.tf` files in the same directory
and follows local module calls within the scan scope. For example, if
`deploy/main.tf` calls `./web`, scanning `deploy/main.tf` can report resources
from both `deploy/pods.tf` and `deploy/web/main.tf`. An uncalled module in
`deploy/other/` is left out. Scanning the directory `deploy/` instead discovers
Terraform modules recursively, including `other/`.

The `.tofu` files of OpenTofu are read like `.tf` files. When a directory has both
`main.tf` and `main.tofu`, only `main.tofu` is scanned, since OpenTofu ignores
`main.tf` then. The scan log has a warning for each `.tf` file left out this way.

Files in the [JSON syntax](https://developer.hashicorp.com/terraform/language/syntax/json),
`.tf.json` and `.tofu.json`, are read as well. A module can mix both syntaxes. This
includes the `cdk.tf.json` files that `cdktf synth` writes to `cdktf.out/stacks/`.

When comparing scans, keep the same target and check the source of each
reported resource (`resources[].source.relativePath` in JSON v2) and any
skipped modules. Switching from a directory to a file can remove a workload
from the report while its finding remains unresolved.

#### Terraform resources

Kubescape scans these resources of a Terraform module:

- The typed resources of the `kubernetes` provider, such as
  `kubernetes_deployment_v1`.
- `kubernetes_manifest`, with the object in `manifest`.
- `kubectl_manifest` of the `gavinbunney/kubectl` and `alekc/kubectl` providers,
  with one object as YAML text in `yaml_body`. An `override_namespace` replaces
  the namespace in the text.

A resource that needs a value Kubescape can't resolve, such as a data source, is not
scanned and is listed among the skipped manifests.

Expressions can use `path.module` and `path.root`, and read files with `file()`,
`fileexists()`, `filebase64()`, `templatefile()` and the hash functions such as
`filesha256()`. A relative path starts at the folder of the root module, where
Terraform is usually run. Only regular files up to 1 MiB that are in the scanned
folder and not excluded are read, also through symlinks. A resource that needs
another file is not scanned, as above. To include files next to a module, scan a
folder that contains both.

If a module reads files, and the object of one of its resources is the same as in a
manifest file of the scanned folder, it is only reported for that file. An example
is a `kubectl_manifest` with `yaml_body = file("app.yaml")`.

#### Aggregated ClusterRoles in files

Kubernetes fills in the rules of a ClusterRole that has an `aggregationRule`
from the ClusterRoles its selectors match, so its manifest usually says
`rules: []`. When you scan files, Kubescape collects those rules from the
scanned ClusterRoles before it runs the controls that follow a binding to its
role. The manifest is not changed. In a JSON report, a user, group or service
account that fails such a control lists the role under `relatedObjects` with the
collected rules. A workload that fails because of its service account refers to
the role as it is in the manifest.

Only scanned ClusterRoles count. If a selector matches a role that is not in
the files, such as the built-in `system:aggregate-to-view`, scan the cluster to
include its rules.

#### Sensitive Terraform variables

Controls see the real value of a variable declared `sensitive = true`, but scan results
do not carry it. Every field whose value comes from such a variable is overwritten, also
when the value passes through locals, expressions, `for_each`, `dynamic` blocks or the
inputs of a local module. A field that can hold text becomes `XXXXXX`; a number, a
boolean, a time or a quantity such as a memory limit becomes `null`. A field that is set
to the variable itself or a part of it looks the same if the value is `null`: also an
argument with a single value, which Terraform leaves out then, is shown as if it had
one. As in Terraform, `nonsensitive()` declares that a value may be shown, and a value
computed from a sensitive one, such as its hash, is sensitive too.

What this does not cover:

- The `apiVersion`, `kind`, name and namespace of a resource and the names of its
  containers and environment variables, which the results use to say what a
  finding is about.
- The keys of maps and the number of elements in lists. A map or a list that is `null`
  is shown as `null` or left out.
- A `null` in any other expression than the variable itself, a part of it such as
  `var.x[count.index]`, an object or a list of these, and `merge()` with a sensitive map
  as an argument. For example, `tostring(var.x)`, `var.on ? var.x : null` and
  `merge({ a = var.x }, {})` show a `null`. So does a module variable with a set or a
  tuple type, an object with an empty key, and a key or an index from a variable or a
  local with a sensitive part.
  What such an expression shows depends on the value: text becomes `XXXXXX`, or `null`
  under `resources`, and everything else `null`. Open text in it or next to it can be
  shown, or overwritten, for `null` only.
- Whether a value is text, in a field without a known type, such as the fields of a
  custom resource outside of its metadata and its pod template. Text becomes `XXXXXX`
  there, or `null` under `resources`, and everything else `null`. A `null` looks like
  text only if its type is known to be a string, for example from `type = map(string)`,
  and not after `merge()`.
- Whether a resource is in the results at all. One with an expression that fails for
  `null`, such as `"https://${var.x}"`, is listed among the skipped manifests then.
- A `null` in a `List`, in an operator bundle, in the rules that an aggregated
  ClusterRole has from others, in a field of a built-in kind that Kubernetes doesn't
  know, and in a resource that another input of the scan has too, where it isn't
  sensitive. It is shown there, and what the other fields show depends on the value.
- The names of the scanned images in the results of `--scan-images`.
- What a finding says by itself. A failed control for privileged containers tells
  that `privileged` is `true`. The line of an argument is only known if it isn't `null`.
- Evidence shown with `--show-secrets`. With this flag, a sensitive `null` isn't hidden
  in the results either, and what a field shows depends on the value.
- Warnings in the scan log, which can quote a value if an expression fails.

A manifest decoded from text that contains a sensitive value, for example with
`yamldecode()` or in the `yaml_body` of a `kubectl_manifest`, is sensitive as a
whole. In a `List`, a field that is sensitive in
one item is overwritten in all of them. A resource that uses the `sensitive()`
function is not scanned, and is listed among the skipped manifests.

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--account <id>` | Kubescape SaaS account ID | from cache |
| `--access-key <key>` | Kubescape SaaS access key | from cache |
| `--cluster-name <name>` | Custom name for the cluster in reports. Not the same as `--kube-context` | - |
| `--compliance-threshold <float>` | Fail if compliance score is below threshold. Applies to `scan framework`, `scan control`, `--view resource\|control`, and scans whose `--scan-contract` selects a policy — see [score thresholds](#score-thresholds). | `0` |
| `--controls-config <path>` | Path to a local controls configuration file. Replaces the otherwise selected control input source instead of merging with it — see [control configuration](#control-configuration) | - |
| `--controls-version <tag>` | Pin the [regolibrary](https://github.com/kubescape/regolibrary/releases) release tag used to download controls. Has no effect when `--account` is set, because the cloud backend is used instead | latest release |
| `--custom-rules <path>` | Path to user-authored custom rules — see [custom rules](#custom-rules) | - |
| `--include-controls <ids>` | Scan only these control IDs (comma-separated, case-insensitive); all other controls are skipped. A control's CIS section number is accepted where the control carries one | - |
| `--skip-controls <ids>` | Skip these control IDs (comma-separated, case-insensitive). A control's CIS section number is accepted where the control carries one | - |
| `--exclude-controls <ids>` | Leave these control IDs (comma-separated, case-insensitive) out of every framework in the scan. Excluded controls are not evaluated and do not affect the compliance score. A control's CIS section number is accepted where the control carries one | - |
| `-e, --exclude-namespaces <ns>` | Namespaces to exclude (comma-separated). Cannot be combined with `--include-namespaces` | - |
| `--encrypt` | Encrypt sensitive report metadata using the master key provided through the `KUBESCAPE_MASTER_KEY` environment variable. Requires `--format json` for reports that will later be decrypted with `kubescape decrypt`. If both `--encrypt` and `--hide` are specified, `--encrypt` takes precedence. | `false` |
| `--exceptions <path>` | Path to exceptions file | - |
| `--honor-inline-exceptions` | Honor `kubescape.io/skip-*` annotations as inline exception policies. For supported Kubernetes workload kinds in their built-in API group (`Deployment`, `DaemonSet`, `StatefulSet`, `ReplicaSet`, `ReplicationController`, `Job`, `CronJob`, and `PodTemplate`), pod-template annotations (`spec.template.metadata.annotations`, `spec.jobTemplate.spec.template.metadata.annotations`, and `template.metadata.annotations` for `PodTemplate`) are honored too; an annotation on the workload's own metadata takes precedence if both set the same key. Top-level annotations are honored on all resources, including custom resources, but a custom resource's `spec.template` is not treated as a pod template | on for local manifest files, off for live-cluster scans |
| `--audit-exceptions` | Include exception usage details in supported scan outputs | `false` |
| `--baseline <path>` | Path to a saved JSON scan report to diff the fresh scan against. With `scan image`, a report from `scan image --format json` — see [failing only on new vulnerabilities](image-scanning.md#failing-only-on-new-vulnerabilities). Not supported with `--encrypt` | - |
| `--baseline-fail-on-new` | With `--baseline`, exit with code `1` when new or incomparable failures are found compared with the baseline. A failure is incomparable when a change in scan scope or coverage means it cannot be classified safely | `false` |
| `--baseline-granularity <unit>` | With `--baseline`, the comparison unit: `evidence` or `control`. Posture scans only | `evidence` |
| `--baseline-severity-threshold <sev>` | With `--baseline` and `--baseline-fail-on-new`, count only new or incomparable failures at or above this severity | - |
| `--fail-coverage-below <float>` | Fail if the scan coverage score is below threshold (`0` disables). Applies in every view — see [score thresholds](#score-thresholds). | `0` |
| `--fail-on-degraded-config` | Fail the scan (exit code `1`) if control configurations or exceptions could not be loaded from their configured source and bundled defaults were used instead | `false` |
| `--scan-contract <path>` | Path to an explicit repository scan contract. Posture scans only: `scan image` rejects it | - |
| `--contract <name>` | Named contract to select from the `--scan-contract` file. Requires `--scan-contract` | `spec.defaultContract` |
| `--contract-allow <sections>` | Comma-separated list of contract sections allowed to take effect: policy, scope, evaluation, failure, output. Requires `--scan-contract`; `scan image` rejects it | All |
| `-f, --format <format>` | Output format: `pretty-printer`, `json`, `junit`, `prometheus`, `pdf`, `html`, `sarif`, `gitlab-sast`, `gitlab-codequality`, `gitlab-container-scanning`, `github-actions`, `yaml`, `csv`, `markdown`, `policyreport`, `exceptions`, `cyclonedx-json`, `spdx-json` — see [generating an exceptions baseline](#generating-an-exceptions-baseline) and [generating an SBOM](#generating-an-sbom). `github-actions` emits failed High/Critical controls as `::error` workflow commands for inline PR annotations; local file scans and `scan image` only, capped at GitHub's 10-annotations-per-step limit. `gitlab-codequality` writes a GitLab Code Quality report for merge request widgets; local file scans only | `pretty-printer` |
| `--hide` | Replace sensitive report metadata with deterministic pseudonyms. Ignored when `--encrypt` is also specified. | `false` |
| `--host-scan` | Enable host data collection from cluster nodes for certain controls. When not set, Kubescape auto-detects node-agent CRDs and uses a CRD-based host sensor if available. Use `--host-scan=false` to disable host data collection. See the [Kubescape operator](https://github.com/kubescape/helm-charts/tree/main/charts/kubescape-operator) for a managed alternative. | auto-detect |
| `--include-namespaces <ns>` | Namespaces to include (comma-separated). Cannot be combined with `--exclude-namespaces` | - |
| `--include-kinds <kinds>` | Scan only these Kubernetes resource kinds (comma-separated, case-insensitive, kind name only, not group/version qualified), e.g. `Deployment,DaemonSet` | - |
| `--exclude-kinds <kinds>` | Leave these Kubernetes resource kinds out of the scan (comma-separated, case-insensitive, kind name only, not group/version qualified), e.g. `Job,CronJob` | - |
| `--exclude-path <pattern>` | Exclude paths from file, directory and repository scans, using gitignore syntax relative to the scan root, e.g. `'test/**'` or `'!test/prod.yaml'`. Repeat for more than one. Combined with the patterns in a `.kubescapeignore` file at the scan root. Helm charts, Kustomize configurations and Terraform modules are excluded as whole directories | - |
| `--no-ignore-file` | Ignore the `.kubescapeignore` file at the scan root; only `--exclude-path` patterns apply | `false` |
| `--enable-kustomize-remote-resources` | Allow a Kustomize build during a scan to fetch the remote resources, bases, components and Helm chart repositories the scanned configuration declares. Off by default because scanned input is untrusted; the fetched content is rendered and scanned. A Kustomization's Helm `configHome` is refused even with this flag, since it can make Helm run a plugin from the scanned repository | `false` |
| `--label-selector <selector>` | Filter collected resources by Kubernetes label selector. Accepts any expression `kubectl -l` supports, e.g. `app=nginx,env!=dev` or `env in (prod,staging)`. Syntax is validated before scanning begins; filtering is applied during live cluster collection and ignored when scanning local files. | - |
| `--labels-to-copy <labels>` | Workload labels to copy into scan reports for easy identification (comma-separated), e.g. `app,team,environment` | - |
| `--keep-local` | Don't report results to backend | `false` |
| `--notify <url>` | POST the scan summary to a webhook URL. Slack incoming webhooks receive Block Kit, Microsoft Teams webhooks an Adaptive Card, and other destinations generic JSON. Repeat for multiple endpoints. Delivery is best-effort and does not affect scan exit status. | - |
| `--kubeconfig <path>` | Path to kubeconfig file | - |
| `--kube-contexts <ctx,...>` | Scan each of these kube contexts in one run, one after another, writing one report per context named after `--output`. Requires `--output`. See [scanning a fleet of clusters](fleet-scanning.md). | - |
| `--parallel <n>` | With `--kube-contexts`, how many contexts to scan at once. Above 1, each context is scanned in its own Kubescape process. See [scanning a fleet of clusters](fleet-scanning.md). | `1` |
| `--max-parallel-pulls <n>` | Maximum number of parallel resource pulls from the Kubernetes API server | `8` (or `KUBESCAPE_MAX_PARALLEL_PULLS`) |
| `--git-clone-depth <n>` | Clone depth for remote Git repository scans. Use `0` for full commit history or `1` for a shallow tip-only clone. A Git URL pinned to a commit SHA always uses a full clone, even when a positive depth is requested | `0` |
| `--fleet-report <path>` | With `--kube-contexts`, also write one combined JSON report across every context. Not supported with `--hide` or `--encrypt`. | - |
| `--reference-cluster <ctx>` | With `--fleet-report`, the context the other clusters are compared against. Must be one of `--kube-contexts`. | - |
| `--retries <n>` | With `--kube-contexts`, how many more times to try a cluster whose API server never answered, waiting 2s, then 4s, doubling up to 30s. `0` disables retries. | `2` |
| `--fleet-config <path>` | Read `--kube-contexts`, `--output`, `--fleet-report`, `--reference-cluster` and `--retries` from a `FleetConfig` file. A flag on the command line overrides the file. See [fleet config file](fleet-scanning.md#fleet-config-file). | - |
| `-o, --output <path>` | Output file path. An existing file is only replaced once the scan has a report to write, so a scan that fails before the report is written leaves the file's contents intact (its mode may be tightened to 0600) and never leaves an empty file at a new path. For `scan validate-contract`, the destination must not refer to the input contract, including through symbolic or hard links | stdout |
| `--release-name <name>` | Helm release name made available as `.Release.Name` when rendering a chart | `release-name` |
| `--release-namespace <ns>` | Helm release namespace made available as `.Release.Namespace` when rendering a chart | `default` |
| `--kube-version <version>` | Kubernetes version made available as `.Capabilities.KubeVersion` when rendering a chart, as in `helm template`. A chart whose `kubeVersion` constraint rejects it is not rendered | the newest version the chart's `kubeVersion` allows, up to the Kubernetes version Kubescape is built with; `v1.20` (Helm's library default) when the chart declares none or no such version satisfies it |
| `--api-versions <group/version,...>` | Kubernetes API versions added to `.Capabilities.APIVersions` when rendering a chart, as in `helm template`. Repeat or separate with commas | built-in APIs only |
| `--set <key=value>` | Set Helm values when scanning a chart. Repeat for more than one | - |
| `--set-file <key=path>` | Set Helm values from files when scanning a chart. Repeat for more than one | - |
| `--set-string <key=value>` | Set Helm string values when scanning a chart. Repeat for more than one | - |
| `--otel-endpoint <endpoint>` | Export scan traces and metrics to an OTLP collector — see [OpenTelemetry export](#opentelemetry-export). Accepts `host:port` (plaintext) or a `http(s)://` URL. | `OTEL_EXPORTER_OTLP_ENDPOINT` |
| `--scan-images` | Also scan container images for vulnerabilities. Required for `--format cyclonedx-json` and `--format spdx-json` — see [generating an SBOM](#generating-an-sbom) | `false` |
| `--image-platform <platform>` | OCI platform for workload image scans, such as `linux/amd64`. Overrides platform inferred from Nodes and hard scheduling constraints | inferred |
| `--image-scan-concurrency <n>` | Number of concurrent workers for image scanning | `1` |
| `--use-default-matchers` | Use the default vulnerability matchers (`true`) or CPE matchers (`false`) for image scanning | `true` |
| `--grype-db-url <url>` | Grype vulnerability database URL | - |
| `--registry-username <user>` | Username for image registry login when no docker config or credential helper is available. Also read from `KUBESCAPE_REGISTRY_USERNAME` | - |
| `--registry-password <password>` | Password for image registry login when no docker config or credential helper is available. Also read from `KUBESCAPE_REGISTRY_PASSWORD` | - |
| `--registry-token <token>` | Bearer token for image registry login when no docker config or credential helper is available. Also read from `KUBESCAPE_REGISTRY_TOKEN` | - |
| `--registry-authority <host[:port]>` | Registry `host[:port]` that the `--scan-images` registry credentials apply to | - |
| `--registry-mapping <from=to>` | Map internal registry hosts to reachable ones, as `host[:port]` without a scheme, e.g. `image-registry.openshift-image-registry.svc:5000=registry.company.com` | - |
| `--min-severity <sev>` | Only show findings at or above this severity: `low`, `medium`, `high`, `critical`. Applies to posture controls and image vulnerabilities. Output-only — exit codes are computed on the full unfiltered report | - |
| `--max-severity <sev>` | Only show findings at or below this severity. Applies to posture controls and image vulnerabilities. Output-only — exit codes are computed on the full unfiltered report | - |
| `--severity-threshold <sev>` | Fail if findings at or above severity: `low`, `medium`, `high`, `critical`. Failed controls with unknown severity (missing base score) are treated as exceeding any threshold. Also fails if a control at or above the severity could not be evaluated because a rule returned an error. An error in a CEL policy that only skips the affected resources does not trigger it (see [below](#rule-errors-and-the-gates)). Controls that timed out or whose resources could not be collected do not trigger it; use `--fail-coverage-below` for those | - |
| `--fail-on-kev` | Fail image scans when any vulnerability is listed in the CISA Known Exploited Vulnerabilities catalog, whatever its severity. Requires `scan image`, `scan workload` or `--scan-images` — see [failing on exploitable vulnerabilities](image-scanning.md#failing-on-exploitable-vulnerabilities) | `false` |
| `--epss-threshold <0..1>` | Fail image scans when any vulnerability's EPSS score is at or above this value. `0` disables the gate. Requires `scan image`, `scan workload` or `--scan-images`. Pair with `--max-db-age` and `--fail-on-stale-db` | `0` |
| `--only-fixable` | With `--severity-threshold` on image scans, count only CVEs that have a fix available toward the pass/fail decision | `false` |
| `--skip-db-update` | Do not update the vulnerability database before scanning images; uses the locally cached database. Fails if the local database is missing or unusable (run once without this flag to download it). | `false` |
| `--max-db-age <duration>` | Maximum age of the vulnerability database before it is considered stale, e.g. `120h` or `168h`. Always warns; fails only with `--fail-on-stale-db`. `0` selects the default. An explicitly passed value, even `0`, wins over `KS_MAX_DB_AGE` | `120h` |
| `--fail-on-stale-db` | Fail image scans when the vulnerability database is older than `--max-db-age` instead of only warning. When the database is updated, failing requires network access for the update check. An explicitly passed value, even `false`, wins over `KS_FAIL_ON_STALE_DB` | `false` |
| `--submit` | Submit results to Kubescape SaaS. Posture scans only: `scan image` rejects it | `false` |
| `--use-artifacts-from <path>` | Load artifacts from local directory (offline mode). The scan fails if the directory has no usable framework and `--use-from` does not name one. | - |
| `--use-from <path>` | Load specific policy from path. Posture scans only: `scan image` rejects it | - |
| `--use-default` | Load the local policy object from the default path instead of downloading the latest. Posture scans only: `scan image` rejects it | `false` |
| `--values <path>` | Helm values file or URL to use when scanning a chart. Repeat, or separate with commas, for more than one | - |
| `-v, --verbose` | Display all resources, not just failed ones | `false` |
| `-E, --show-evidence` | Show evidence paths with current field values for each failed control (`pretty-printer` only) | `false` |
| `--show-secrets` | Show secret field values in evidence output instead of redacting them. Only effective with `--show-evidence`, but it also changes how [sensitive Terraform variables](#sensitive-terraform-variables) are masked in the results | `false` |
| `--view <type>` | View type: `security`, `control`, `resource`, `namespace`. `namespace` prints the per-namespace compliance rollup as a table, ranked worst-first, in `pretty-printer` output. In every view, `json` and `yaml` reports carry the rollup in their `namespaceSummaries` field (the field is left out when the rollup is empty, and from the deprecated `--format-version v1` JSON), and formats such as `junit`, `sarif` and `html` do not include it. The view can also change the frameworks a scan runs, and so its results: `security` scans files with `workloadscan` and `allcontrols`, and the other views with `allcontrols`, `nsa` and `mitre` | `security` |
| `--dry-run` | Check whether the current credentials can list every resource type the requested policies need, without collecting resources or evaluating controls. Cluster scans only | `false` |
| `--watch` | Scan the given local files or directories, then scan again whenever they change, saying which findings are new, resolved or unchanged, until the command is interrupted — see [watch mode](#watch-mode). Local manifests only: not for a cluster, an image scan, a remote repository or standard input. The command refuses flags a watch cannot honour: `--format`, `--output`, `--notify`, `--submit`, `--baseline` and the other `--baseline-*` flags, `--scan-images`, `--dry-run`, `--encrypt`, `--kube-context`, `--kube-contexts`, `--fleet-config`, `--fleet-report`, `--omit-raw-resources`, the `--min-severity`/`--max-severity` pair, `--severity-threshold`, `--compliance-threshold`, `--fail-coverage-below`, `--fail-on-degraded-config`, and any `--view` other than the default `security` | `false` |
| `--scan-timeout <duration>` | Maximum duration of the scan, e.g. `5m`. When the timeout is reached the scan exits with a non-zero code. `0` means no timeout | `0` |
| `--control-timeout <duration>` | Maximum duration for evaluating a single control, e.g. `30s`. Controls that exceed it are marked as not evaluated and the scan continues. Must be lower than `--scan-timeout` when both are set. `0` means no timeout | `0` |
| `--incremental` | Cache each resource's verdict, keyed by a hash of its spec and metadata plus the controls-config version, and skip re-evaluating unchanged resources on the next scan. Scan output is unaffected. The cache is invalidated when the controls-config version changes; clear it with `kubescape config delete cache` | `false` |
| `--enable-streaming` | Process cluster resources in batches instead of loading them all at once, to reduce memory use on large clusters | `false` (on automatically above 2,500 resources) |
| `--whole-cluster-policy <policy>` | How to run the whole-cluster controls (C-0261, C-0266, C-0267, C-0272): `projected` (incremental projection of matching resources), `fallback` (materialize the full cluster in memory), `skip` (skip them, for minimum memory) or `verify` (debug check that `projected` and `fallback` agree; a mismatch fails the scan). Without the flag, `KUBESCAPE_WHOLE_CLUSTER_POLICY` applies if it is set, and otherwise `KUBESCAPE_WHOLE_CLUSTER_PARITY_CHECK=true` selects `verify` | `projected` |
| `--enable-rego-prints` | Send Rego `print` output to the logs; use with `-l debug` | `false` |

Helm charts are rendered as a new installation (`.Release.IsInstall` is `true`,
`.Release.IsUpgrade` is `false`, and `.Release.Revision` is `1`), matching
`helm template`. This includes installation-only templates in the scan.

### Watch mode

`--watch` keeps a scan of local manifests running while you edit them. It scans
the given files or directories once, then scans again each time one of them
changes. When a baseline exists, it compares successful scans against it:

```bash
kubescape scan ./manifests --watch
```

```text
Watching ./manifests for changes. Press Ctrl+C to stop.
Running the initial scan...
Initial scan complete: 15 failing control(s) on 1 resource(s). Later scans are compared with it.
Change detected, scanning again...
Findings: 2 new, 0 resolved, 0 changed, 0 removed, 0 renamed, 25 existing, 0 not comparable.
New:
  + [C-0057] Privileged container (High) on redis.yaml::apps/v1::_::Deployment::redis-cart at spec.template.spec.containers[0].securityContext.privileged
  + [C-0211] Apply Security Context to Your Pods and Containers (High) on redis.yaml::apps/v1::_::Deployment::redis-cart at spec.template.spec.containers[0].securityContext.privileged
Watch stopped.
```

Here `securityContext.privileged: true` was added to the container while the
watch was running.

Findings are compared by failed path, so the counts after a change can be
higher than the number of failing controls. Each kind of change lists up to 20
findings before saying how many more there are.

- A glob input such as `'./manifests/*.yaml'` is watched through the directory
  it is listed from. Quote it, so that the shell passes the pattern to Kubescape
  instead of the files that match it now: unquoted, a file added later is
  neither watched nor scanned. A kustomization or a Terraform file is watched
  through its directory, since it is rendered with the files around it.
  Any file in the folder of a Terraform module counts, because expressions can
  read it. From outside a module, `file()` and `templatefile()` inputs count if
  they are named `.tftpl` or like a manifest.
- The file that the output is redirected to, as in `--watch > watch.log`, never
  starts a scan. A file that another program writes, such as `tee`, counts like
  any other, so keep that one out of the watched directory.
- A failed scan keeps the baseline and prints no comparison, including when
  every manifest is invalid. A successful but incomplete scan compares with an
  existing baseline without replacing it. An initial incomplete scan has no
  baseline to compare with. The first complete scan establishes the baseline.
- If the first scan finds no manifest, cannot parse one, or finds no Kubernetes
  object to scan, the watch keeps running and scans again after the next
  change. Any other failure of the first scan, such as policies that cannot be
  loaded, ends the watch.
- The watch prints its comparison instead of writing a report, so it refuses
  flags that shape a report or an exit code, or that send results elsewhere:
  `--format`, `--output`, `--notify`, `--submit`, `--min-severity`,
  `--max-severity`, the `--baseline*` flags, `--compliance-threshold`,
  `--severity-threshold`, `--fail-coverage-below`, `--fail-on-degraded-config`
  and `--omit-raw-resources`. Only the default `--view=security` is supported.
- It watches local manifests only. It refuses a cluster (`--kube-context`,
  `--kube-contexts`, `--fleet-config`, `--fleet-report`), a remote repository
  URL, `--scan-images`, `--dry-run`, `--encrypt` and standard input (`-`).
- It is a flag of `kubescape scan` itself, not of `scan framework`,
  `scan control`, `scan workload` or `scan image`.

### Framework-scoped exceptions

Exceptions scoped to a framework apply only when that framework is selected and
contains the matching control. For a failed control shared by NSA and MITRE, an
NSA-only exception makes the NSA view passed with an exception, while the MITRE
view and the aggregate result remain failed. The aggregate can still carry the
`w/exceptions` substatus. Audit counts (`--audit-exceptions`) and
`ExceptionMatched` events include only exceptions applicable to the selected
frameworks; a partially excepted aggregate can still have a matched exception.

A cluster scan emits `ExceptionMatched` events only when the scanning identity
can create and patch core `events` in every namespace. Kubescape checks this once
per scan with SelfSubjectAccessReviews. If the check is denied (info) or cannot
reach a decision (warning), it logs one message and emits no events, so a scan
without that permission does not log a rejected event for every matched
exception. The Kubescape operator Helm chart grants these permissions only when
`capabilities.riskAcceptance` is enabled.

Compatibility note: the scan retains raw rule evaluations and exception policies.
Raw results embedded in MCP `failedResources` can still carry failed evaluations
for controls excepted in a framework. Consumers should use `summaryDetails` for
effective statuses, or `cautils.ControlStatus` with the report summary when
processing Go result objects. Enriched JSON output carries effective control
statuses. Reports written by older versions remain readable, but failures
discarded by older serializers cannot be reconstructed.

A `scan control` invocation has no framework context, so framework-scoped
exceptions do not apply. Unscoped exceptions continue to apply.

### Webhook notifications

Use `--notify` to send a compact summary after a posture scan or image vulnerability scan. Official Slack and GovSlack incoming webhook URLs receive a Block Kit message, Microsoft Teams incoming webhooks (`*.webhook.office.com`, `outlook.office.com`, `outlook.office365.com`) receive an Adaptive Card, and every other URL receives a JSON summary object:

```bash
export SLACK_WEBHOOK_URL='https://hooks.slack.com/services/T00000000/B00000000/SECRET'
kubescape scan manifests/ --notify "$SLACK_WEBHOOK_URL"

export TEAMS_WEBHOOK_URL='https://contoso.webhook.office.com/webhookb2/00000000-0000-0000-0000-000000000000@.../IncomingWebhook/.../...'
kubescape scan manifests/ --notify "$TEAMS_WEBHOOK_URL"
kubescape scan manifests/ --notify https://hooks.example.com/kubescape
kubescape scan manifests/ --notify https://ops.example.com/kubescape --notify https://audit.example.com/kubescape

# Image vulnerability scan notifications
kubescape scan image nginx:latest --notify "$SLACK_WEBHOOK_URL"
kubescape scan image nginx:latest --notify "$TEAMS_WEBHOOK_URL"
kubescape scan image nginx:latest --notify https://hooks.example.com/kubescape
```

Each destination gets one synchronous request with `Content-Type: application/json`; Kubescape allows up to five seconds per destination and does not follow redirects. Failures are logged as warnings and never override the scan's own exit status. The payload follows `--min-severity` and `--max-severity` output filtering. `--severity-threshold` continues to affect only the exit status.

Slack messages contain the compliance score, passed/failed/skipped control counts, and up to ten failing controls ordered by severity, failed resource count, and control ID. The top-level `text` field provides a notification and accessibility fallback. For example:

```json
{
  "text": "Kubescape scan completed: 73.2% compliance; 2 of 8 controls failed.",
  "blocks": [
    {"type": "header", "text": {"type": "plain_text", "text": "Kubescape scan results"}},
    {"type": "section", "fields": [
      {"type": "mrkdwn", "text": "*Controls*\n2 failed / 8 total\n5 passed · 1 skipped", "verbatim": true},
      {"type": "mrkdwn", "text": "*Compliance score*\n73.2%", "verbatim": true}
    ]},
    {"type": "section", "text": {"type": "mrkdwn", "text": "*Top failing controls*\n• *Critical* · `C-0001` — Privileged container", "verbatim": true}}
  ]
}
```

Teams messages carry the same content as an Adaptive Card wrapped in the incoming-webhook envelope, with the counts in a `FactSet` and the failing controls keyed by control ID. For example:

```json
{
  "type": "message",
  "attachments": [{
    "contentType": "application/vnd.microsoft.card.adaptive",
    "contentUrl": null,
    "content": {
      "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
      "type": "AdaptiveCard",
      "version": "1.4",
      "body": [
        {"type": "TextBlock", "text": "Kubescape scan results", "size": "Large", "weight": "Bolder", "wrap": true},
        {"type": "FactSet", "facts": [
          {"title": "Compliance score", "value": "73.2%"},
          {"title": "Controls failed", "value": "2 of 8"},
          {"title": "Passed", "value": "5"},
          {"title": "Skipped", "value": "1"}
        ]},
        {"type": "TextBlock", "text": "Top failing controls", "weight": "Bolder", "wrap": true},
        {"type": "FactSet", "facts": [
          {"title": "C-0001", "value": "Critical — Privileged container"}
        ]}
      ]
    }
  }]
}
```

Generic destinations continue to receive only the scan summary. An abridged example is:

```json
{
  "status": "failed",
  "frameworks": [],
  "ResourceCounters": {"passedResources": 5, "failedResources": 2, "skippedResources": 1, "excludedResources": 0},
  "score": 73.2,
  "complianceScore": 73.2
}
```

For image vulnerability scans (`kubescape scan image`), notifications deliver image-specific summaries including image targets, total/fixable vulnerability counts, severity breakdowns, and up to ten top vulnerabilities ordered by severity and fixability across Slack Block Kit, Teams Adaptive Cards, and generic JSON endpoints:

```json
{
  "images": ["nginx:latest"],
  "totalVulnerabilities": 18,
  "fixableVulnerabilities": 8,
  "severityCounts": {
    "Critical": 2,
    "High": 5,
    "Medium": 10,
    "Low": 1
  },
  "topVulnerabilities": [
    {
      "id": "CVE-2023-0001",
      "severity": "Critical",
      "package": "libcrypto",
      "version": "1.1.1",
      "fixedState": "fixed",
      "fixVersions": ["1.1.2"]
    }
  ]
}
```

The summary and control names may contain identifiers from the scan. Use `--hide` where appropriate and send only to trusted webhook endpoints. Slack and Teams webhook URLs are secrets; keep them out of source control and prefer passing them through environment variables.

### Generating an exceptions baseline

`--exceptions` consumes a posture exception file, but there was no way to
produce one from a scan. The `exceptions` output format writes the current
failures as exception policies, so an existing posture can be accepted as a
baseline and only new findings fail afterwards.

```bash
# capture today's failures
kubescape scan . --format exceptions --output baseline

# review and trim the file, then scan against it
kubescape scan . --exceptions baseline.exceptions.json
```

The file holds one policy per failed control, listing the resources that failed
it by `kind`, `namespace` and `name`, in the same shape as the samples under
[examples/exceptions](../examples/exceptions). Designators carry no `cluster`
attribute, so the same file applies wherever those workloads run. Policies use
the `disable` action, which suppresses the baseline findings as passed with
exceptions. For evaluated findings, use `alertOnly` in a hand-written policy
when a finding should be acknowledged but remain failed and continue
contributing to the compliance score. Manual-review controls have separate
status handling.

It is a normal output format, so it composes with the others and honours
`--output`, writing `scan-result.json` and `scan-result.exceptions.json`:

```bash
kubescape scan . --format json,exceptions --output scan-result
```

Like every other format, the file reflects the report the printers were given,
so `--min-severity` narrows the baseline to the findings it left in view.

Kubescape matches control IDs and designator attributes as regular expressions,
so generated values are escaped and match only what the scan reported: a name
such as `web-1.2.3` is written `web-1\.2\.3` rather than a pattern that would
also cover `web-1x2y3`.

Every designator pins the namespace axis. A resource that reported no namespace
— a cluster-scoped object, or a manifest that omits `metadata.namespace` — is
written as `"namespace": "^$"`, matching the object as scanned rather than the
same kind and name in any namespace. A `Namespace` object is pinned by its own
name, which is how Kubescape matches that axis for the kind. Delete the line to
widen the policy.

Resources read from files also carry `"path"`, the manifest they came from, so a
repository that declares the same object in more than one place — a kustomize
base and its overlay — keeps a separate entry per file. Cluster scans have no
path and omit the attribute.

Everything in the file is meant to be reviewed before use: accepting a whole
scan unedited silences every current finding. Narrow a policy by deleting
resources from it, or widen one by replacing an escaped `name` with a regular
expression of your own.

Exceptions are posture-only and the format is rejected for `scan image`.

### Generating an SBOM

`--scan-images` already pulls and analyses every image a scan finds. Adding
`--format cyclonedx-json` or `--format spdx-json` writes the software bill of
materials that analysis produced, so one command inventories everything running
in a cluster or referenced by a set of manifests:

```bash
# CycloneDX SBOM for every image running in the cluster
kubescape scan --scan-images --format cyclonedx-json --output cluster.cdx.json

# SPDX SBOM for the images referenced by a manifest directory
kubescape scan ./manifests --scan-images --format spdx-json --output manifests.spdx.json

# Posture report and SBOM from a single scan
kubescape scan --scan-images --format json,cyclonedx-json --output report
```

One document is emitted per image, as a JSON array when the scan covered several
and as the bare document when it covered one — the same shape `kubescape scan
image` produces. The SBOM describes images only; posture results belong to the
other formats, so pair them with `--format` when both are needed.

Without `--scan-images` there is nothing to describe and the scan stops before it
starts, rather than writing an empty file. To scan an image directly, without a
posture scan around it, use [`kubescape scan image`](#kubescape-scan-image).

`--hide` and `--encrypt` are rejected with these formats. An SBOM is the Anchore
scan document, whose package identity and relationships are keyed by
content-derived IDs that anonymization cannot rewrite, so it would name the
images and packages a `--hide` run is meant to conceal. Anonymized runs keep the
posture formats, where image references are pseudonymized.

### Custom rules

`--custom-rules` loads user-authored rules alongside the downloaded framework.
Rego and CEL rule directories and standalone rule files can be mixed in one
directory.

A **rule directory** holds `raw.rego` next to `rule.metadata.json`. This is the
layout of this repository's `rules/` tree and the one `kubescape policy test`
reads, so a rule can be tested and then scanned without being reshaped:

```
myrules/
  no-privileged-containers/
    raw.rego
    rule.metadata.json
  no-host-network/
    policy.yaml
```

```bash
kubescape policy test ./myrules
kubescape scan ./manifests --custom-rules ./myrules
```

`policy test` reads each test case from a directory under the rule's `test/`:
an `input/` directory of YAML (`.yaml`, `.yml`) or JSON (`.json`) manifests, and
the `expected.json` the rule must produce for them.

`kubescape policy init` writes that layout for you, including a flagged and a
clean test case whose `expected.json` already matches the generated rule, so the
new rule passes `policy test` before you start editing it:

```bash
kubescape policy init ./myrules/no-privileged-containers
kubescape policy init ./myrules/no-privileged-pods --kind Pod
```

`--kind` selects the workload the generated rule matches (`CronJob`,
`DaemonSet`, `Deployment`, `Job`, `Pod`, `StatefulSet`; default `Deployment`),
and `--description`, `--remediation` and `--force` set the metadata text and
allow overwriting an existing rule directory.

The generated rule reports the field it flags in `deletePaths`. A scan takes a
finding's location from a rule's `deletePaths`, `reviewPaths` and `fixPaths`,
so keep naming the offending field there as you change the rule. The deprecated
`failedPaths` is not read: a finding that only has `failedPaths` is reported
without the field, and formats such as SARIF place it at line 1.

Once you change the rule, `--update` rewrites each case's `expected.json` from
the rule's current output instead of comparing against it, which saves
hand-writing the matched object into the fixture:

```bash
kubescape policy test ./myrules --update
```

Review the resulting diff before committing it: `--update` records whatever the
rule currently produces, so it will happily bless a regression.

`--run` narrows a run to the cases whose `<rule>/<case>` name, as printed next to
each case's result, matches a regular expression. The pattern is not
anchored, so `--run flagged` selects every case with `flagged` in its name, and
`^no-privileged-containers/flagged$` selects exactly one. Rules without a
matching case are left out of the run, and a pattern that matches no case at all
is an error rather than an empty pass. Combined with `--update`, it rewrites the
`expected.json` of the selected cases only and leaves the others as they are:

```bash
kubescape policy test ./myrules --run '^no-privileged-containers/flagged$'
kubescape policy test ./myrules --run '/flagged$' --update
```

Symlinked rule and case directories are followed. If a selected case's
`expected.json` resolves to the same file as another discovered case, for
example through a symlinked case directory, a symlinked or dangling
`expected.json` target, or a hard link, `--update` refuses to write it because
two logical cases cannot share one baseline. A filtered update is not blocked by
an unrelated unselected case whose baseline cannot be resolved.

`--junit-report <file>` also writes the results to `<file>` as a JUnit XML
report, which CI systems such as GitLab, Jenkins and Azure Pipelines can display
as test results. Each rule that has test cases is a test suite and each of its
cases a test case. A case whose output differs from its `expected.json` is a
failure that carries the diff, and a case that could not be loaded or evaluated
is an error. The report is written whether or not every case passes, so a
failing case still fails the command; a report that cannot be written fails it
too. It cannot be combined with `--update`:

```bash
kubescape policy test ./myrules --junit-report policy-test.xml
```

To scaffold the same privileged-container check as a CEL policy, run:

```sh
kubescape policy init ./myrules/no-privileged-pods --language cel --kind Pod
kubescape policy test ./myrules/no-privileged-pods
```

The command writes `policy.yaml` and a flagged and clean fixture with their
expected findings. Rego remains the default. Use a separate directory for each
language.

For a CEL rule, place a single standalone `ValidatingAdmissionPolicy` without
`spec.paramKind` in `policy.yaml` beside the same `test/` directory. Use
`policy test --update` to generate the case's `expected.json`, then review the
findings before committing the fixture. To evaluate expressions that read
`namespaceObject`, include the corresponding Namespace manifest in the case's
`input/` directory.

```sh
kubescape policy test ./myrules/require-team-label
kubescape scan ./manifests --custom-rules ./myrules/require-team-label
```

To scan with all the rules in a collection, pass its parent directory. The scan
loads `policy.yaml` from immediate child rule directories and skips their test
fixtures.

For Rego, `policy test` gives a rule that reads
[control configuration](#control-configuration) its inputs from an optional
`data.json` in the test case directory, in the format regolibrary's fixtures
use:

```json
{
  "postureControlInputs": {
    "untrustedRegistries": ["evil.example.com/"]
  },
  "dataControlInputs": {
    "cloudProvider": "eks"
  }
}
```

As in a scan, a posture input reaches the rule only if its
`rule.metadata.json` lists it in `controlConfigInputs`, for example with the
path `settings.postureControlInputs.untrustedRegistries`. `cloudProvider` is
the provider a scan detects for the cluster. A case without `data.json` is
evaluated with no control inputs.

Pass either the parent directory or a single rule directory. The metadata
supplies the rule's name, description, remediation and `match` selectors, so the
rule is only evaluated against the kinds it targets.

A **bare `.rego` file** is also accepted, for a rule with no metadata:

```bash
kubescape scan ./manifests --custom-rules ./myrules/no-root.rego
```

A bare rule is matched against every resource kind, so it must filter input
itself. Prefer a rule directory when the rule targets specific kinds.

A **ValidatingAdmissionPolicy** YAML file is accepted too, so a guardrail can be
scanned locally before it is applied to a cluster:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: disallow-host-ipc
spec:
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
  validations:
    - expression: "!has(object.spec.hostIPC) || !object.spec.hostIPC"
      message: "hostIPC is forbidden"
```

```bash
kubescape scan ./manifests --custom-rules ./myrules/disallow-host-ipc.yaml
```

The policy is evaluated only against the resources its `matchConstraints`
target. Every policy document must declare a `metadata.name` (nameless policies
are rejected with an error; Kubescape does not derive control IDs from file names).
A file may hold more than one policy separated by `---`, as in a
manifest passed to `kubectl apply`; each document becomes its own
`custom-<metadata.name>` control. Policies that narrow with
`namespaceSelector` are refused because the offline scan cannot guarantee the
namespace labels admission uses.

A policy that declares a `paramKind` is not always refused. When the scan has a
single matching `ValidatingAdmissionPolicyBinding` whose `paramRef` names a
parameter object it can resolve, and that binding covers the resource matched by
the policy, that object supplies `params` even when its kind is not the bundled
`ControlConfiguration`. Conversely, non-bundled kinds are refused when parameter
resolution falls back to the bundled `ControlConfiguration` — when there is no
binding, the binding does not cover the matched resource, or the binding names no
object — because the scan cannot supply the inputs admission uses. (Policies
matched by multiple bindings that supply parameters, or bindings that select parameters dynamically via
`spec.paramRef.selector`, are also refused before resolution to preserve
admission parity. Several bindings that supply no parameters change nothing,
since a binding steers a scan only through its params.)

Every custom rule becomes a control named `custom-<rule>` in the report.

#### Custom rule severity

A custom rule is **medium** severity (base score `5`) unless it says otherwise.
Any layout can declare its own severity with a `# @baseScore <1-10>` comment
anywhere in its source. In a multi-document VAP file each policy can declare its
own score; a document without one is medium:

```rego
package armo_builtins

# @baseScore 9

deny[msga] { ... }
```

The base score is bucketed the same way as a built-in control — `1-3` low,
`4-6` medium, `7-8` high, `9-10` critical — so it drives the report's severity
column, `--min-severity`/`--max-severity` and `--severity-threshold`. A value
outside `1-10`, a malformed value, or duplicate annotations within a single
policy document (or rule file) fail the scan rather than defaulting, because a
rule whose severity cannot be determined is treated as exceeding every
`--severity-threshold`. Distinct documents in a multi-document bundle may each
declare their own `@baseScore`.


### API group matching in SecurityExceptions

In `SecurityException` and `ClusterSecurityException`, each
`spec.match.resources[]` entry can constrain the Kubernetes API group:

- `apiGroup: apps` matches the group in `apiVersion: apps/v1`.
- `apiGroup: ""` matches only the core group, such as `apiVersion: v1` Pods.
- Omitting `apiGroup` leaves the API group unconstrained.

The group is matched as a regular expression, like other resource designator
attributes. It is combined with the entry's `kind` and `name`, namespace scope,
and any `objectSelector`; it is not a Kubernetes label. RBAC subject findings
use their explicit `apiGroup` even when they have no `apiVersion`.

The same presence rules apply to `resources[].attributes.apiGroup` in posture
exception JSON files passed through `--exceptions`.

When primary (file/cloud) and CRD exceptions match the same finding with a
covered control/framework/rule scope, the primary takes precedence, including
when API groups overlap through an omitted group or regular expression. The
CRD remains effective for resources outside the primary match. For example, a
core-only primary with `AlertOnly` keeps a core Pod finding failed while an
unscoped CRD with `Disable` can still suppress findings in named API groups.

### Inline vs CRD exception precedence

When `--honor-inline-exceptions` and cluster `SecurityException` /
`ClusterSecurityException` CRDs are both enabled, an inline
`kubescape.io/skip-controls` exception (top-level or pod-template) is created
without the `kubescape.io/secondary-exception-source` attribute.
`FilterMatchedExceptions` therefore treats the inline exception as **primary**
and removes overlapping secondary CRD matches for the covered control scope
before computing control status, exception audit entries, and match events.

Consequences of the current behavior:

- **Finding status:** An inline `Disable` shadows an overlapping CRD `AlertOnly`,
  suppressing the finding on that resource.
- **Audit entries:** Only the inline exception remains on the matched rule's
  `Exception` list.
- **CRD match events:** No `ExceptionMatched` event is emitted for the shadowed
  CRD; the event is attached to the scanned resource instead.

Non-overlapping controls, frameworks, rules, or resources matched by the CRD
are unaffected. This documents the current behavior; changing inline-versus-CRD
authority is tracked separately as a policy decision in `#7616`.

### Label selectors in SecurityExceptions

`spec.match.objectSelector`, and `spec.match.namespaceSelector` in a
`ClusterSecurityException`, are Kubernetes label selectors: they accept
`matchLabels` and `matchExpressions` and nothing else. An exception whose
selector carries any other key, such as a misspelled `matchLabel`, is skipped
with a warning that names the key. It is not applied with the selector treated
as empty, because an empty selector selects every namespace or every workload
in scope.

### Exception Audit

Use `--audit-exceptions` with `--format json` or `--format yaml` to include an `exceptionAudit` object in scan output. The audit contains:

| Field | Description |
|-------|-------------|
| `summary` | Counts for total, active, expired, matched, unused, and invalid-control exceptions |
| `items` | One entry per loaded exception, including name, status, match count, control IDs, unmatched control selectors (`invalidControls`), and matched resources when present |
| `generated` | Indicates that the audit was requested and generated |

Item `status` values are `matched`, `unused`, `expired`, and `invalid-control`.

`invalidControls` is **relative to this scan**, not a full-catalog validation:
it lists the exception's control selectors that matched no selected control ID.
It cannot distinguish an unknown ID from a valid control that the scan did not
select. This also applies to custom controls and offline scans. Do not use this
field alone to decide whether to remove an exception from a shared file.

For example, if this scan selects only `C-0016`:

| Exception selects | Finding matched? | `status` | `invalidControls` |
|---|---|---|---|
| `C-0016` and `C-0018` | Yes, for `C-0016` | `matched` | `["C-0018"]` |
| `C-0018` only | No | `invalid-control` | `["C-0018"]` |

Expired exceptions retain `expired` status. If there are no selected controls
to compare against, the audit does not populate `invalidControls`.

### Examples

```bash
# Scan current cluster
kubescape scan

# Scan with specific framework
kubescape scan framework nsa
kubescape scan framework mitre
kubescape scan framework cis-v1.23-t1.0.1

# Scan specific control
kubescape scan control C-0005 -v

# Scan local files
kubescape scan /path/to/manifests/

# Scan Git repository
kubescape scan https://github.com/org/repo

# Anonymize sensitive report metadata
kubescape scan --hide

# Generate an anonymized JSON report
kubescape scan --hide --format json --output report.json

# Generate the master key once and keep it where only you can read it, since
# decrypting needs exactly the same key. The key file is created empty and set
# to mode 600 before the key is written, which also holds in a directory with
# a default ACL. With noclobber, the command fails instead of overwriting a key
# file that already exists. The key is a passphrase of at least 16 bytes. It is
# stretched into an AES-256 key with Argon2id, so a longer, random value is
# stronger. Keep the key file out of version control, for example outside the
# repository.
#
# Then generate an encrypted JSON report. The scan runs only if the key file
# was just created, and it reads the key from that file for this command only,
# with the hex variable cleared, so a key exported earlier in the shell is
# never used instead.
(umask 077 && set -o noclobber && : > master-key.txt && chmod 600 master-key.txt &&
  openssl rand -base64 32 >> master-key.txt) &&
  KUBESCAPE_MASTER_KEY="$(cat master-key.txt)" KUBESCAPE_MASTER_KEY_HEX= \
  kubescape scan --encrypt --format json --output encrypted-report.json
# Hex-encoded key material works too, in the other variable:
# (umask 077 && set -o noclobber && : > master-key.hex && chmod 600 master-key.hex &&
#   openssl rand -hex 32 >> master-key.hex) &&
#   KUBESCAPE_MASTER_KEY= KUBESCAPE_MASTER_KEY_HEX="$(cat master-key.hex)" \
#   kubescape scan --encrypt --format json --output encrypted-report.json

# Encrypt another report with the key you already have
KUBESCAPE_MASTER_KEY="$(cat master-key.txt)" KUBESCAPE_MASTER_KEY_HEX= \
  kubescape scan --encrypt --format json --output another-report.json
# or, for a hex key:
# KUBESCAPE_MASTER_KEY= KUBESCAPE_MASTER_KEY_HEX="$(cat master-key.hex)" \
#   kubescape scan --encrypt --format json --output another-report.json

# Decrypt the report later with the same key, in the same variable
unset KUBESCAPE_MASTER_KEY_HEX; export KUBESCAPE_MASTER_KEY="$(cat master-key.txt)"
# or, for a hex key (setting both variables is an error):
# unset KUBESCAPE_MASTER_KEY; export KUBESCAPE_MASTER_KEY_HEX="$(cat master-key.hex)"
kubescape decrypt encrypted-report.json > decrypted-report.json

# Output to JSON file
kubescape scan --format json --output results.json

# Set compliance threshold (exit 1 if below). Combine with a framework,
# control, or --view resource|control (see "Score thresholds" below).
kubescape scan framework nsa --compliance-threshold 80
kubescape scan --view resource --compliance-threshold 80

# Exclude namespaces
kubescape scan --exclude-namespaces kube-system,kube-public

# Scan only resources matching a label selector
kubescape scan --label-selector "app=nginx"

# Combine a label selector with a specific framework
kubescape scan framework nsa --label-selector "env=prod,team=backend"

# Set-based label selector using the 'in' operator
kubescape scan framework mitre --label-selector "env in (prod,staging)"
```
### Score thresholds

`--compliance-threshold` (compliance score) applies to the following
invocations:

- `kubescape scan framework <name> ...`
- `kubescape scan control <id> ...`
- `kubescape scan --view resource ...` or `--view control ...`
- `kubescape scan --scan-contract <file> ...` when the selected contract has a
  `policy` section, in every view unless `--view security` is given explicitly.
  This includes fleet scans with `--kube-contexts`.

Without such a contract, the default `kubescape scan [path]` uses
`--view security`, which does not evaluate against a score threshold. To gate
a pipeline on the compliance score, use one of the forms above.
`--severity-threshold` and `--fail-coverage-below` apply in every view.

For CI pipelines scanning Terraform inputs, see
[migrating CI pipelines for partial Terraform scans](scan-coverage.md#migrating-ci-pipelines-for-partial-terraform-scans).

For a contract-driven policy scan the threshold is the stricter of the
contract's `failure.complianceBelow` and an explicit `--compliance-threshold`.
Selecting `--view security` explicitly keeps the security view's exemption; the
report's contract provenance then records the requested floor but no effective
compliance gate.

`--fail-coverage-below` gates on the **scan coverage score**, not the raw
ratio of evaluated controls. The score starts from the percentage of controls
that were evaluated and then subtracts a fixed penalty for each runtime gap:
**3 points per silent failed GVR pull** (a resource type that failed to collect
entirely but whose dependent controls still evaluated via other resource types),
**2 points per partial GVR pull**, and **5 points per degraded policy input**
(control configurations or exceptions served from a fallback source). As a
result a scan in which 100% of controls were evaluated can still drop below the
threshold — for example, a single silent failed GVR pull yields a score of 97.

> **Behavior change:** earlier releases compared only the ratio of evaluated
> controls. Pipelines that tuned `--fail-coverage-below` against that narrower
> meaning may now fail on scans that previously passed. Re-check your threshold
> if you rely on this flag in CI.

#### Rule errors and the gates

A rule that fails to evaluate (for example a Rego rule that does not compile,
or a CEL control with no policy in the embedded bundle) does not fail the scan,
unless `--severity-threshold` is set and its control is at or above that severity.
Its control is reported as not evaluated, with the error as the reason, and
the coverage score drops. To fail the run whenever any control could not be
evaluated, pass `--fail-coverage-below 100`: the report is still written. This
is stricter than failing on rule errors alone, since every penalty above and
every timed-out control also take the score below 100. An applicable CEL
validation that cannot run without Namespace data also keeps that control
from counting as fully evaluated. Independent findings are still reported,
and the JSON report lists the affected IDs in
`scanCoverage.missingNamespaceControls`.

This applies to errors that stop a whole control. An expression in a CEL policy
that does not compile, or that exhausts the policy's shared cost budget, is
handled for each resource instead, and the outcome depends on the rest of the
policy:

- Such an error in a validation or match condition logs a warning and skips the
  resource for that control. By itself, the skip fails neither
  `--severity-threshold` nor `--fail-coverage-below 100`.
- If another validation in the same policy is still evaluated and is violated,
  the resource is reported as failed rather than skipped, and that failure
  counts for `--severity-threshold`. A broken match condition stops the
  validations from running, so it does not lead to this.
- A match condition that does not compile is ignored, without a warning, when
  another match condition is false, unless a later condition runs out of
  budget: the policy does not apply to the resource.
- A `messageExpression` with such an error does not change the verdict. The
  violation is reported with the static `message`, or a default one, and the
  `messageExpression` error is not logged.

A runtime error in a validation or match condition, including exceeding the
per-expression cost limit, follows the policy's `failurePolicy` instead. Under
`Fail`, the default, the resource is reported as failed. Under `Ignore`, the
error is ignored without a warning: the validation passes, or, for a match
condition, the policy does not apply. A false match condition still excludes the
resource in either case, unless a later condition exhausts the shared budget, in
which case the scan logs a warning and skips it. A runtime error in a
`messageExpression` does not follow `failurePolicy`: the violation stands, with
the fallback message.

When several match conditions have errors and none is false, the first error
decides the outcome, unless the shared budget runs out. For example, a compile
error listed before a runtime error skips the resource with a warning, even
under `Fail`.

Check the scan log for `CEL evaluation error` when you add a CEL policy with
`--custom-rules`, but do not rely on it to catch every broken expression.

### Scan coverage reporting across output formats

Scan coverage gaps (skipped or unevaluated controls, missing GVR permissions, partial query results, and degraded policy inputs) are consistently surfaced across output formats (#3884):

- **Terminal (pretty-printer):** Displays the aggregate coverage score, evaluated vs. total control counts, and a degraded warning banner when gaps exist.
- **JUnit (`--format junit`):** Records coverage metrics (`coverageScore`, `evaluatedControls`, `totalControls`, `degraded`) as testsuite properties and marks skipped controls with diagnostic skip reasons.
- **SARIF (`--format sarif`):** Emits unevaluated controls and runtime gaps through tool execution notifications and invocation descriptor properties.
- **GitHub Actions (`--format github-actions`):** Emits workflow warnings for degraded scan coverage and annotates skipped controls with their failure or skip reasons.
- **PDF (`--format pdf`):** Displays scan coverage metrics alongside the resource summary and appends a `Skipped controls` section detailing severity, control reference, control name, and skip reasons (omitted on 100% clean scans).
- **CSV (`--format csv`):** Emits unevaluated and skipped controls as rows with status `skipped`, populating remediation with the diagnostic reason. With `--scan-images` and `--output`, image vulnerabilities go to a `<name>-vulnerabilities.csv` file next to the report.

### SARIF finding identity

For plain YAML and JSON manifests scanned from Git URLs,
`kubescapeLogicalFindingFingerprint` includes the repository and ref even
when scanned alone. Adding a second repository keeps the same key for an
unchanged finding. A unique named workload can move within its file.
Duplicate or unnamed workloads still depend on the document index.

Earlier single-repository keys omitted the repository and ref. Consumers
that store these keys should refresh their baseline once for those scans.
For multi-repository scans, refresh keys for Azure DevOps default and
branch URLs and explicit commit URLs. These now include the Azure project
or the requested commit SHA.

SARIF can only distinguish findings that reach the report. If two inputs
produce the same catalog ID (for example, the same manifest in two Azure
projects with matching repository and branch names), scan them separately
to retain both findings.

#### Migrating location-only consumers

When Git resolves a symlink in the temporary checkout path or expands a
short Windows path, reports from before [#7475](https://github.com/kubescape/kubescape/pull/7475)
could include `kubescapeFindingFingerprint` for a file-level fallback.
The same finding now carries only `kubescapeLogicalFindingFingerprint`.
The reported line (often line 1) is a display fallback. Reusing the old
key or deriving one from that line would imply an exact field match.

To audit a Git manifest report, list the findings a location-only index
would miss. The last column is empty when no logical key is available.

```sh
jq -r '
  .runs[].results[]?
  | select(.partialFingerprints.kubescapeFindingFingerprint == null)
  | [.ruleId, .locations[0].physicalLocation.artifactLocation.uri,
     .partialFingerprints.kubescapeLogicalFindingFingerprint]
  | @tsv
' scan.sarif
```

- **If you can change the consumer**, index logical keys separately from
  location keys. Rescan the same revision with the same Git URL, ref and
  policies to seed a logical baseline. Review unmatched findings before
  carrying over suppressions. An old location key alone cannot be converted
  to a logical key.
- **If the consumer requires a location key**, keep the original SARIF and
  review unindexed results separately. A baseline refresh alone cannot
  supply a missing key. Keep previously tracked findings open for review
  when their location key disappears. Its absence does not prove a fix.

### PolicyReport results for generated names

When a manifest has `metadata.generateName` but no `metadata.name`,
`--format policyreport` records the prefix in `properties.generateName`
and the scan resource ID in `properties.resourceID` on each result.
Use the ID to distinguish manifests with the same prefix within a scan.
The resource reference omits `name` because Kubernetes assigns it at creation.

### PolicyReport namespaces

For manifest scans, `--format policyreport` uses the manifest's
`metadata.namespace` when set. If it is omitted, Kubescape uses `default`
for kinds it recognizes as namespaced, such as `autoscaling/v2`
`HorizontalPodAutoscaler`. Kubescape looks up built-in resources by API group
and kind across versions using client-go's typed resource interfaces that
expose a `Get` method. If that lookup misses, Kubescape checks kyaml's
bundled Kubernetes OpenAPI schema.

If neither source knows the scope, Kubescape leaves the namespace empty and
includes the finding in a `ClusterPolicyReport`. This can happen with custom
resources and with the create-only built-in `authorization.k8s.io/v1`
`LocalSubjectAccessReview`. To get a `PolicyReport` for that resource, set
`metadata.namespace` explicitly, even if the intended namespace is `default`.

In a cluster scan, findings for an RBAC subject go to the `PolicyReport` of
the subject's namespace. A binding can name a ServiceAccount in a namespace
that was deleted, and the API server rejects a `PolicyReport` there. If the
scan listed all namespaces and the subject's is not among them, Kubescape
reports the subject where its binding is: in the `ClusterPolicyReport` for a
`ClusterRoleBinding`, or in the binding's namespace for a `RoleBinding`.

The API server also rejects a new `PolicyReport` in a namespace that is
`Terminating`, which can last as long as a finalizer holds the namespace.
Kubescape reports an RBAC subject there as if the namespace were already
deleted, or in the `ClusterPolicyReport` if its `RoleBinding` is in a
terminating namespace too. All other findings in that namespace go to the
`ClusterPolicyReport`. Each result still names its resource and the resource's
namespace. Kubernetes deletes the reports that the namespace already has together
with its other objects.

If the scan does not read all Namespaces, as in `scan control C-0035`, or with
`--label-selector` or a kind filter that leaves them out, this format makes
Kubescape list the namespaces with an extra request. It uses only their names
and deletion timestamps: they are not scanned or counted. If the account cannot
list all namespaces, Kubescape logs a warning and the findings stay in the resource's
namespace. They also stay there in a single-workload scan and with `--hide` and
`--encrypt`, which send no extra request.

**Stale reports after scope changes (limitation):** When a missing
ServiceAccount namespace is recreated (or a binding is removed), a later scan
can move the finding back to its new destination. Because the printer emits
reports only for destinations present in the current scan's results, even a
full scan replaces an old report only when it emits results for that
destination — if a removed binding leaves a namespace with no remaining
results, the old report stays in place until pruned. Likewise, when a partial
scan (such as `scan control C-0035,C-0209`) emits no report for the old
destination, applying its YAML leaves the old `PolicyReport` or
`ClusterPolicyReport` stale and can show duplicate findings; if a partial scan
does emit other results for that same destination, applying it can replace and
discard findings from controls outside the partial scan's scope. Until
automated report reconciliation is implemented (tracked in `#7607`), generate
and apply the full scan's `--format policyreport` YAML, then prune obsolete
reports explicitly after namespace or binding changes.

For publishers, the [offline reconciliation example](../examples/policyreport/README.md)
previews changes to owned reports for a declared set of controls. It requires
complete cluster-wide coverage of those controls and does not modify the cluster.

### OpenTelemetry export

`--otel-endpoint` sends the scan's traces and metrics to any OTLP collector.
Kubescape already instruments its scan pipeline; the flag is what installs the
exporter that makes those spans and metrics leave the process. When neither the
flag nor `OTEL_EXPORTER_OTLP_ENDPOINT` is set, no telemetry SDK is initialised
and the scan behaves exactly as before.

```bash
# Export to a collector listening on the standard gRPC port
kubescape scan --otel-endpoint localhost:4317

# The standard environment variable works too
export OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4318
export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
kubescape scan
```

A bare `host:port` is sent in plaintext. Use an `https://` URL, or set
`OTEL_EXPORTER_OTLP_INSECURE=false`, to require TLS. `OTEL_EXPORTER_OTLP_PROTOCOL`
selects `grpc` (default) or `http/protobuf`, and `OTEL_SERVICE_NAME` overrides
the reported service name (`kubescape`).

Export failures never change the scan's results or its exit code: they are
logged as a warning and the final flush is bounded, so an unreachable collector
cannot hang a pipeline.

**Spans.** One `kubescape.scan` root span per run, with the pipeline's phases
nested beneath it:

| Span | Phase |
|------|-------|
| `kubescape.scan` | Root span for the whole command |
| `initialization` | Setup, policy download and resource collection |
| `policies` / `policyHandler.getPolicies` | Loading frameworks and controls |
| `resources` / `resourcehandler.CollectResources` | Resource collection |
| `opa testing` / `OPAProcessor.Process` | Control evaluation |
| `prioritization` | Attack-path prioritization |
| `reporting` | Printing results and submission |

A failed command records its error on the root span. The `reporting` span has it
too if it comes from handling the results, which an exceeded severity threshold
does not. When `scan image --registry` can't list a registry, or not completely,
the spans say so without the owner and package names. The error on the command
line still names them.

**Metrics.** Recorded once per scan, alongside the existing `--format prometheus`
output:

| Metric | Type | Attributes |
|--------|------|------------|
| `kubescape_scan_duration_seconds` | histogram | `kubescape.scan.target` |
| `kubescape_scan_compliance_score` | gauge | `kubescape.scan.target` |
| `kubescape_scan_controls_evaluated_total` | counter | `kubescape.scan.target` |
| `kubescape_scan_controls_total` | counter | `kubescape.scan.target`, `kubescape.control.status`, `kubescape.severity` |
| `kubescape_scan_resources_total` | counter | `kubescape.scan.target`, `k8s.resource.kind` |
| `kubescape_scan_image_vulnerabilities_total` | counter | `kubescape.image`, `kubescape.severity`, `kubescape.vulnerability.fixable` |
| `kubescape_scan_image_vulnerability_db_age_seconds` | gauge | `kubescape.image` |

`kubescape.vulnerability.fixable` partitions each severity, so summing over it
gives that severity's total rather than double-counting the fixable findings.

Counts describe the full scan. Narrowing the output with `--min-severity` or
`--max-severity` does not change them, matching how the exit-code thresholds are
evaluated.

`kubescape.image` carries one value per scanned image, so a cluster with many
distinct images produces a correspondingly wide series. With `--hide` or
`--encrypt` the image name is dropped and the per-image counts are collapsed
into a single unnamed series, and the host attributes are left off the exported
resource — a run that anonymizes its report does not describe the same things
to the collector in the clear.

---

## kubescape scan framework

Scan against a specific security framework.

### Synopsis

```bash
kubescape scan framework <framework-name> [target] [flags]
```

### Available Frameworks

| Framework | Description |
|-----------|-------------|
| `nsa` | NSA-CISA Kubernetes Hardening Guidance |
| `mitre` | MITRE ATT&CK® for Kubernetes |
| `cis-v1.23-t1.0.1` | CIS Kubernetes Benchmark |
| `soc2` | SOC 2 compliance |
| `pci-dss` | PCI DSS compliance |
| `hipaa` | HIPAA compliance |

### Flags

| Flag | Description |
|------|-------------|
| `--file-path <path>` | Path to the YAML file. Cannot be used together with a positional `[target]`. |

### Examples

```bash
kubescape scan framework nsa
kubescape scan framework mitre --include-namespaces production
kubescape scan framework cis-v1.23-t1.0.1 /path/to/manifests
cat ./manifests/deployment.yaml | kubescape scan framework nsa -
```

---

## kubescape scan control

Scan for a specific control.

### Synopsis

```bash
kubescape scan control <control-id> [target] [flags]
```

A control is named by its ID (`C-0057`), by its name as `kubescape list controls` prints it (`"privileged container"`, case-insensitive) or, for a control that carries one, by its framework section number (`CIS-5.2.1`).

### Flags

| Flag | Description |
|------|-------------|
| `--file-path <path>` | Path to the YAML file. Cannot be used together with a positional `[target]`. |

### Examples

```bash
# Scan for privileged containers
kubescape scan control C-0057 -v

# Scan for privileged containers, naming the control
kubescape scan control "privileged container" -v

# Scan specific files for a control
kubescape scan control C-0013 /path/to/deployment.yaml

# Scan a manifest from stdin
cat ./manifests/deployment.yaml | kubescape scan control C-0013 -
```

A manifest read from stdin (`-`) is named `stdin.yaml` in the report.

---

## kubescape scan workload

Scan a specific workload.

### Synopsis

```bash
kubescape scan workload [<namespace>/]<kind>[.<version>[.<group>]]/<name> [`<glob pattern>`/`-`] [flags]
```

Unlike `kubectl`'s `TYPE.VERSION.GROUP` (which takes a plural resource), this command requires a **Kind** (e.g. `Deployment.v1.apps`, not `deployments.v1.apps`). The workload identifier can optionally include a namespace prefix (e.g. `staging/Deployment/nginx`).

> [!NOTE]
> When providing both a namespace prefix in the workload argument and the `--namespace` / `-n` flag, the two values must agree. If they differ (for example, `staging/Deployment/nginx --namespace prod` or `staging/Deployment/nginx -n "*"`), the command exits with a conflict error rather than silently overriding one value with the other. To fix this error, specify the namespace in only one place or ensure both values match.

### Flags

| Flag | Description |
|------|-------------|
| `--namespace <ns>` | Namespace of the workload (defaults to `'default'` for live-cluster scans, or pass `'*'` for cluster-wide search which requires cluster-level list permissions. When scanning local files or stdin, an omitted namespace matches manifests across any namespace. Must not conflict with a namespace prefix in the workload argument) |
| `--file-path <path>` | Path to a manifest that contains the workload |
| `--chart-path <path>` | Path to the Helm chart the workload is part of. Must be used with `--file-path` |
| `--api-version <version>` | API version of the workload, e.g. `apps/v1` |

### Examples

```bash
kubescape scan workload Deployment/nginx --namespace default
kubescape scan workload staging/Deployment/nginx
kubescape scan workload Deployment/nginx -n "*"
kubescape scan workload Deployment.v1.apps/nginx
kubescape scan workload DaemonSet/fluentd --namespace logging
kubescape scan workload Deployment/nginx ./manifests
cat ./manifests/deployment.yaml | kubescape scan workload Deployment/nginx -
kubescape scan workload Deployment/nginx --file-path ./manifests/deployment.yaml
kubescape scan workload Deployment/nginx --chart-path ./chart --file-path ./chart/templates/deployment.yaml
```

---

## kubescape scan image

Scan one or more container images for vulnerabilities. For a detailed overview, see the [Image Scanning guide](image-scanning.md).

### Synopsis

```bash
kubescape scan image <image>:<tag> [<image>:<tag>...] [flags]
kubescape scan image --registry <provider> (--org <organization> | --user <user>) [flags]
```

### Flags

| Flag | Description |
|------|-------------|
| `--allow-http-registry` | Allow a localhost, loopback or private-network `--registry-url` for `--registry harbor`; image pulls and the Harbor login may then use plain http and send credentials unencrypted. Use it only for local or test registries |
| `--exceptions <path>` | Path to exceptions file. Targets are matched per image, so one file can carry rules for every image in the run |
| `-f, --format <format>` | Output format: `pretty-printer`, `json`, `junit`, `prometheus`, `pdf`, `html`, `sarif`, `gitlab-sast`, `gitlab-container-scanning`, `github-actions`, `yaml`, `csv`, `markdown`, `cyclonedx-json`, `spdx-json`, `policyreport` — see [CSV export](image-scanning.md#csv-export) and [GitHub Actions annotations](image-scanning.md#github-actions-annotations) |
| `--image-scan-concurrency <n>` | Number of images scanned in parallel (default `1`) |
| `-p, --password <pass>` | Registry password |
| `--platform <platform>` | OCI platform to scan, for example `linux/amd64`, `linux/arm64/v8`, or `windows/amd64`. Applies to every image in the run |
| `--registry-url <address>` | Registry address for self-hosted providers (required for `--registry harbor`), e.g. `harbor.example.com` or `https://harbor.example.com:8443`. `--registry-url` must be a host reached over https, with no path; localhost, loopback, link-local, private and unspecified addresses (10.x, 172.16-31.x, 192.168.x, fc00::/7, 0.0.0.0, ::) and numeric forms such as `127.1` are rejected unless `--allow-http-registry` is set, because image pulls from them may use plain http. With `--allow-http-registry`, image pulls and the Harbor login may use plain http and send credentials unencrypted, so use it only for local or test registries. A host without a dot needs a port (e.g. `harbor:443`). Enumerated images are pulled straight from the registry, never through a local docker, podman or containerd daemon |
| `-u, --username <user>` | Registry username |
| `--use-default-matchers` | Use the default vulnerability matchers; `false` uses CPE matchers instead (default `true`) |
| `--registry <provider>` | Container registry provider to enumerate images from: `ghcr`, `quay` or `harbor` (Harbor also needs `--registry-url`). The enumerated images are added to the image arguments, and duplicates are scanned once, so `nginx:1.27 --registry ghcr --org acme` scans both |
| `--org <organization>` | Organization, namespace or Harbor project to enumerate when `--registry` is set. Exactly one of `--org` or `--user` is required |
| `--user <user>` | User account to enumerate when `--registry` is set (GHCR only). Cannot be combined with `--org` and is rejected by `--registry quay` and `--registry harbor` |
| `--list-only` | Discover registry images without vulnerability scanning. Supports default text output and JSON. Requires `--registry` |
| `--package-filter <pattern>` | Glob pattern for package or repository names. Requires `--registry` |
| `--tag-filter <pattern>` | Glob pattern for image tags. Requires `--registry` |

### Filtering registry images

Use `--registry` with `--org` or `--user` to enumerate tagged images from a registry. GHCR supports organizations and user accounts; Quay supports organizations or namespaces; Harbor supports projects (with `--registry-url`).

Use `--package-filter` to restrict package or repository names and `--tag-filter` to restrict image tags. Both filters are optional and can be used independently or together.

### Discover registry images without scanning

Use `--list-only` to enumerate tagged images without vulnerability scanning or loading the vulnerability database.

    kubescape scan image --registry ghcr --org acme --list-only
    kubescape scan image --registry ghcr --org acme --list-only --format json
    kubescape scan image --registry quay --org acme --list-only --tag-filter "v2.*"

The output contains sorted and unique image references. JSON output is an array of strings. Existing registry authentication and filters remain supported.

Empty results and enumeration failures return an error without producing a partial list. Positional images, scan-specific options and --output are not supported in discovery-only mode.

Harbor results preserve the registry source selector for subsequent scanning.

```bash
# Scan matching GHCR packages and release tags
kubescape scan image --registry ghcr --org acme --package-filter "backend-*" --tag-filter "v2.*"

# Scan matching Quay repositories and release tags
kubescape scan image --registry quay --org acme --package-filter "backend-*" --tag-filter "v2.*"
```

Filters use case-sensitive Go `path.Match` glob syntax. The `*` wildcard does not match `/` in nested package names. Empty filters preserve the default enumeration behavior.

Package filtering is applied before fetching package versions or repository tags, avoiding unnecessary API requests. Tag filtering is applied before constructing image references.

Explicitly supplied positional images are not affected by registry filters. Invalid patterns are rejected before registry enumeration. If no registry images match the supplied filters, the command returns an error.
### Scanning several images at once

Passing several images scans them in a single run: the vulnerability database is
loaded and updated once instead of once per image, and every image lands in one
report. Repeated arguments are scanned once.

Credentials, `--platform` and `--exceptions` apply to the whole run, so images
that need different registry credentials still need separate invocations.

An image that cannot be scanned — an unreachable registry, a bad reference — does
not abort the run: the remaining images are still scanned and reported, the
failures are summarized at the end, and the command exits non-zero. The severity
threshold is evaluated across all images, so `--severity-threshold` fails the run
when any single image crosses it. The same holds for `--fail-on-kev` and
`--epss-threshold`.

Output formats behave as follows for a multi-image run: `json`, `cyclonedx-json`
and `spdx-json` emit a JSON array with one document per image (a single image
keeps the bare document shape), while the table, HTML, PDF, markdown, CSV,
SARIF, GitLab SAST, JUnit and Prometheus outputs report every image in one
document.

Compare two image JSON reports with `kubescape diff base.json head.json --format junit`.
JUnit diff testcase names include the package type when known, for example
`CVE-1 (requests 2.0) [python]`, to distinguish findings in different package
ecosystems. When the type is missing, the name remains `CVE-1 (requests 2.0)`.
If multiple findings would share a name, each with a package URL (PURL)
also gets its version-independent PURL in brackets. Findings without a
PURL keep their original names.

`policyreport` writes one `ClusterPolicyReport` per image, with one result per
vulnerability. Each report is labeled `kubescape.io/report-type:
image-vulnerabilities` and annotated with the image reference, so a cluster
scan with `--scan-images` lists image findings next to its posture reports in
Policy Reporter. A VEX status of `not_affected` or `fixed` is reported as
`skip`.

GitLab reports require separate posture and image scans. Combining
`--scan-images` with `--format gitlab-sast` is rejected because a SAST artifact
cannot also serve as a dependency scanning artifact. Run a posture scan and
`kubescape scan image` separately for GitLab, or use `--format json` or
`--format sarif` to include both kinds of findings in a combined scan.

### Examples

```bash
# Scan public image
kubescape scan image nginx:1.21

# Scan several images in one run
kubescape scan image nginx:1.27 redis:7 postgres:16

# Scan several images four at a time and write one SARIF report
kubescape scan image nginx:1.27 redis:7 postgres:16 \
  --image-scan-concurrency 4 --format sarif --output images.sarif

# Scan with verbose output
kubescape scan image nginx:1.21 -v

# Scan private registry image
kubescape scan image myregistry.io/myimage:tag -u myuser -p mypass

# Scan the amd64 variant even when Kubescape runs on an ARM machine
kubescape scan image nginx:1.27 --platform linux/amd64

# Scan every tagged image in a Harbor project
kubescape scan image --registry harbor --registry-url harbor.example.com --org myproject
```

See [multi-architecture image scanning](multi-architecture-image-scanning.md) for workload inference, heterogeneous clusters, and CI examples.

---

## kubescape fix

Auto-fix misconfigurations found by a scan. Manifest files are fixed in place;
a cluster scan has no files to rewrite, so its fixes are printed for you to
review and apply.

### Synopsis

```bash
kubescape fix <report-file> [flags]
```

### Supported manifest formats

YAML and JSON manifests are both fixed in place, in the format they were written
in. Only the changed lines are rewritten, so a YAML file keeps its comments and
layout and a JSON file keeps its layout; a field a fix adds is written in the
file's own syntax. A JSON manifest that the editor cannot edit in place, such
as one containing `\/`, is re-encoded instead, at the indentation it already
used, so the formatting of lines no fix touches can change.

A manifest that wraps several resources in one document, such as a `kind: List`,
is left alone in either format: the fix paths would resolve against the wrapper
rather than the resources they belong to. The same goes for fixes of the objects
that a `ClusterServiceVersion` installs, while fixes of the
`ClusterServiceVersion` itself are applied. Multi-document YAML is fixed
normally, each document there being a resource in its own right.

Before writing a file or a fixed copy, Kubescape checks that the scanned
resource still has the same API version, kind, namespace and name at the
recorded document position. If the resource moved or changed identity,
Kubescape leaves the file untouched. Re-scan the manifest and use the new
report. If the same identity appears more than once, remove the duplicate
before re-scanning. An in-place fix also refuses to overwrite a manifest
that was replaced while the fix was being prepared.

Helm charts are reported as suggestions rather than edited, because a rendered
resource's fix path does not map reliably back to a template line. Resources
from any other source are listed as unfixed with the reason. To generate machine-applicable
Kustomize JSON 6902 patches for Helm-rendered resources, use `--output-kustomize`.

### Removing fields

Some findings are fixed by removing a field instead of setting one. `fix` removes
these fields from a manifest file when a failed control asks for it:

- `hostPID`, `hostIPC` and `hostNetwork`
- `hostPort` of a container port
- `privileged` of a container, if no other fix sets it to `false`
- The flagged items of `capabilities.add`

The preview lists them as `remove <path>`. A workload that needs one of them, such
as a network plugin that runs with `hostNetwork`, stops working without it. Leave
its control out with `--skip-controls`, for example `--skip-controls C-0041`.

A field stays in place, and its control is listed as unfixed, when:

- Removing it needs a decision. For example, a `hostPath` volume can't be removed
  without the `volumeMounts` that use it.
- The manifest changed since the scan, so that the field, its value or its container
  is no longer the scanned one. Re-scan it first.
- It is part of a YAML anchor or alias.
- Another setting needs it. A Windows HostProcess Pod is only valid with `hostNetwork`,
  and a volume mount with `mountPropagation: Bidirectional` only in a `privileged`
  container.
- The resource comes from a cluster scan, a Kustomize overlay or a Helm chart.
- The resource is not a built-in workload, such as a `Pod`, `Deployment` or
  `CronJob`. The schema of a custom resource can require the field.

### Helm values export

`--output-helm-values <file>` writes the suggested `values.yaml` edits for a Helm chart
to a file. Each value is checked by rendering the chart with it, and only the
values that give the expected fix are written.

The file can be partial even when the command succeeds. The command fails only when
there is nothing to write or the file would be wrong. When it leaves a value out, it
logs a warning that names the value and the resource:

- `leaving .Values.<key> of <resource> out of "<file>"`: the fix is not in the file.
  Either the rendered chart did not contain the expected fix, or the resource
  matched more than one rendered resource, such as two Jobs that have only a
  `generateName`.
- `.Values.<key> is in "<file>" for another resource, but was not checked on <resource>`:
  the value is in the file, but its effect on this resource is unknown.

Fixes that don't match any `.Values` key are not in the file and have no warning.
They are only in the printed suggestions. In a pipeline, don't rely on the exit code
or the file alone. Read the warnings and verify the proposed values before deployment.

Keep the chart version, dependencies and values from the original scan. Pass the
values files in deployment order, with the proposed file last if that is how you
will deploy it. Later files override earlier ones. Repeat any `--set`, `--set-string`
and `--set-file` overrides too. They take precedence over files, so update or remove
any conflicting override in both the verification and the deployment.

Pass the original release name and namespace to both `fix` and the chart scan.
This example verifies a suggested values change for control `C-0016`.

```bash
kubescape fix output.json --release-name my-release --release-namespace production \
  --values base.yaml --values prod.yaml --output-helm-values proposed-values.yaml
kubescape scan control C-0016 ./my-chart --release-name my-release --release-namespace production \
  --values base.yaml --values prod.yaml --values proposed-values.yaml --view control --verbose
```

If an affected template branches on `.Capabilities`, `fix` cannot verify the
scan-time capabilities and refuses to write the values file. In that case,
review the printed suggestions and prepare `proposed-values.yaml` manually.

A chart scan renders a new install. For an upgrade or a chart that depends on
cluster capabilities, render with the deployment inputs before scanning. This
example simulates an upgrade.

```bash
helm template my-release ./my-chart --namespace production --is-upgrade \
  --kube-version 1.32.0 --api-versions monitoring.coreos.com/v1 \
  --values base.yaml --values prod.yaml --values proposed-values.yaml > rendered.yaml
kubescape scan control C-0016 rendered.yaml --view control --verbose
```

Use your target cluster's Kubernetes version and available APIs. `--is-upgrade`
sets `.Release.IsUpgrade` but does not reproduce the actual `.Release.Revision`.
If the chart relies on that revision, live lookups, or other deployment steps
that local rendering cannot reproduce, scan the final manifests generated by
your deployment workflow with the proposed values.

In either case, repeat the original controls or frameworks, policy version,
control configuration and exceptions (for example, `--use-from`, `--controls-config`
and `--exceptions`). Check that the original control ran on each affected
workload. A missing workload or skipped control can hide a finding.

The verbose view lists a workload under **Passed** even when a `disable`
exception suppresses the finding. To verify the fix, repeat the same scan with
`--format json --output verification.json`. Find the workload by `resourceID` in
`results[]` and the original `controlID` in its `controls[]`. If the control's
`status` contains `"subStatus": "w/exceptions"`, the pass does not prove the
finding was fixed. Check the affected field in the rendered manifest or rescan
without the matching exception.

### Helm-rendered resources and Kustomize overlays

When Helm charts cannot be modified in place (for example, third-party charts or GitOps pipelines),
pass `--output-kustomize <dir>` to generate a machine-applicable overlay consisting of
a `kustomization.yaml`, a `base.yaml` snapshot of rendered resources, and RFC 6902 JSON patch
files targeting each remediated resource.

#### Usage

```bash
# Scan a local Helm chart directory
kubescape scan ./my-chart --format json --output output.json

# Generate Kustomize patch overlay
kubescape fix output.json --output-kustomize ./patches --values ./my-chart/values.yaml

# Build and apply the overlay
kustomize build ./patches | kubectl apply -f -
```

#### Directory protection and staging

Writing to `--output-kustomize` follows the output directory protection policy:
- Generation is staged in a temporary directory and promoted to the target directory under exclusive file locking. If writing a file fails, the operation attempts a best-effort rollback. If the process is abruptly terminated or killed during publication, partial output or leftover staging directories (`.kust-staging-*`) may remain on disk:
  - Backups of original pre-existing files that were replaced are held under `.kust-staging-*/.backup` within the output directory; inspect and manually restore or remove them as appropriate before retrying.
  - Because leftover staging directories make the output directory non-empty, retrying `kubescape fix` against the directory will require `--no-confirm`.
- When overwrite is confirmed or `--no-confirm` is passed, files that the command generates (`base.yaml`, `kustomization.yaml`, and the generated patch files) overwrite same-named files. Other files in the directory are left in place, but the new `kustomization.yaml` does not reference them.
- Exclusive file locking (`.kust.lock`) coordinates concurrent Kubescape emitters. External readers such as `kustomize build` must not run against the destination directory during an overwrite, as the emitter lock does not protect readers from observing partially promoted overlay files while staged files are being moved into place.

#### Applicable Helm options

When resolving and rendering chart templates for Kustomize overlays, you can supply Helm value options to match scan-time parameters:
- `-f`, `--values`: Provide one or more YAML values files.
- `--set`, `--set-string`, `--set-file`: Override specific chart values.
- `--release-name`: Release name used during rendering.
- `--release-namespace`: Release namespace used during rendering. Namespaced resources without an explicit template namespace are scoped to this namespace, while cluster-scoped resources remain namespace-free.

#### Container workload refusal

Container workloads from ordinary scan reports are declined under `--output-kustomize`. Ordinary scan reports redact container environment configuration (substituting `XXXXXX` and stripping `envFrom`), and ordinary report producers do not supply scan-time provenance (`UnredactedBase` or `FidelityProvenance`). Generating patches from redacted reports could drop production environment variables. Eligible non-container Helm resources (such as `Service`) are emitted normally.

### Cluster scans

A cluster scan records live objects, not manifests, so there is no file to
rewrite. The scanned object is patched in memory and the resulting manifest is
printed to stdout as a `---` separated document stream, which pipes straight
into `kubectl apply -f -`. Progress and summary output goes to stderr, so the
pipe carries manifests only.

Nothing is ever written to the cluster. Applying is your decision.

Two details worth knowing:

- The manifests reflect the cluster **as it was scanned**, not a live read. A
  resource that changed since the scan should be re-scanned before applying.
- Server-managed fields (`status`, `metadata.managedFields`, `resourceVersion`,
  `uid`, `generation`, `creationTimestamp`, and the
  `kubectl.kubernetes.io/last-applied-configuration` annotation) are stripped,
  since a manifest carrying them will not apply cleanly.

#### What is skipped, and why

A cluster fix is only offered where the emitted manifest would be both correct
and applicable. Everything else is listed as unfixed with its reason, so nothing
disappears silently:

- **Resources whose scan record is redacted.** A scan report is built for
  reporting, not for round-tripping: before results are aggregated Kubescape
  replaces every container environment value with `XXXXXX` and drops
  `valueFrom`/`envFrom`, and redacts `data`/`stringData` on Secrets and
  ConfigMaps. A manifest rendered from such a record would overwrite your real
  configuration with the placeholder, so workloads with container environment
  variables, along with Secrets and ConfigMaps, are declined.

  This is the main limitation of cluster fixes today, and it is why a cluster
  with many findings may yield few manifests. Fixing a manifest file is
  unaffected — that path patches the file on disk and only reads the report to
  decide which edits to make.

- **Resources owned by another.** A Pod belonging to a ReplicaSet, or a static
  control-plane Pod owned by its Node, cannot be patched where it stands: the
  API server rejects nearly every change to an existing Pod's spec, and the
  owner would recreate it from its own template regardless. Fix the owner.

- **RBAC and cloud findings.** These describe a relationship across several
  related objects rather than one addressable resource, so there is no single
  manifest to emit.

One known gap: a container that uses only `envFrom` cannot be detected, because
`envFrom` is removed outright rather than replaced with a marker. The manifest
is then incomplete rather than wrong, and `kubectl apply` does not delete fields
a config omits, so the live `envFrom` survives.

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--dry-run` | Preview changes without applying | `false` |
| `--no-confirm` | Apply without confirmation | `false` |
| `-i`, `--interactive` | Show each resource's changes and ask before fixing it, instead of one prompt for the whole run. Only manifest files fixed in place are asked about: with `--dry-run`, `--no-confirm`, `--output-dir`, `--output-patch` or a cluster scan, the changes are shown without asking | `false` |
| `--skip-user-values` | Skip changes requiring user values. Helm-rendered resources still list them as manual changes, which are never exported | `true` |
| `--output-dir` | Write the fixes into this directory instead of their default destination. Manifest files: fixed copies that mirror the scanned tree, originals untouched. Cluster scans: one patched manifest per resource. A non-empty directory is refused unless `--no-confirm` is passed | *(fix in place / print to stdout)* |
| `--output-patch` | Write the fixes for manifest files to this file as one unified diff instead of changing the manifests. Apply it from the scanned directory with `git apply` or `patch -p1`. The manifests are never modified, and an existing file is replaced only with `--no-confirm`. Not for cluster scans; cannot be combined with `--output-dir`, `--dry-run` or `--verify` | - |
| `--verify` | After the fixes are applied in place, rescan the scanned directories and report, for each fixed control, whether the finding is `resolved`, `still failing` or `unverified`. Exits with an error unless every fix is resolved. Cannot be combined with `--dry-run`, `--output-dir` or `--output-patch`; not for cluster scans | `false` |
| `--controls-config` | With `--verify`, the controls-config file the rescan uses instead of the one the report records. `--verify` refuses to run, before anything is changed or written, if the file it would use cannot be read or holds no control inputs. Only applies to `--verify` | - |
| `--output-helm-values` | Write the suggested `values.yaml` edits for Helm-rendered resources into this file. The file can be partial even when the command succeeds, so check the warnings (see [Helm values export](#helm-values-export)). An existing file is replaced only with `--no-confirm`. Cannot be combined with `--dry-run` | - |
| `--output-kustomize` | Write a `kustomization.yaml` and JSON 6902 patch files for Helm-rendered resources into this directory. A non-empty directory is refused unless `--no-confirm` is passed | - |
| `--output-post-renderer <dir>` | Write an executable Helm `--post-renderer` script into this directory. Requires `--output-kustomize` to also be set. `renderer.sh` is written only when Kustomize patches are emitted: if both fixable resources and Helm suggestions are empty, the command logs `No issues to fix.` and returns without writing the script (with `--output-helm-values` also set, it instead fails with `no correlated Helm values to write to "<path>": the report holds no fixes to export`); if Kustomize patch emission is attempted but no patches are emitted (for example, every resource is declined or skipped), it skips the script with a warning. With `--dry-run`, patch emission is bypassed; declining the Kustomize overwrite prompt logs cancellation instead. Neither case produces the post-renderer warning. The patches `test` the values they were generated from, so applying them fails, instead of overwriting, when the chart later renders one of those fields differently: scan again and rerun `fix`. Apply with: `helm install <release> <chart> --post-renderer <dir>/renderer.sh` | - |
| `-f`, `--values` | Specify Helm values in a YAML file (can specify multiple) | - |
| `--set` | Set Helm values on the command line (e.g. `key1=val1,key2=val2`) | - |
| `--set-string` | Set Helm STRING values on the command line | - |
| `--set-file` | Set Helm values from respective files specified via the command line | - |
| `--release-name` | Release name to use when rendering Helm charts | `release-name` |
| `--release-namespace` | Release namespace to use when rendering Helm charts | `default` |
| `--include-controls` | Remediate only these control IDs (comma-separated, case-insensitive). Disables `--container-profile` drift remediation — see [selecting controls to fix](#selecting-controls-to-fix) | *(all)* |
| `--skip-controls` | Leave these control IDs untouched (comma-separated, case-insensitive). Takes precedence over `--include-controls`, and disables `--container-profile` drift remediation | - |
| `--base-path <path>` | Restrict fixes to this directory: the report's recorded scan location must resolve inside it. Use it when the report file comes from a source you don't fully trust, such as a shared CI artifact; without it, the recorded location is trusted as-is | - |

### Recovering from a stale Helm post-renderer patch

**Verify without the old renderer.** After a patch test fails, render the current chart
matching the release, namespace, values, overrides, upgrade mode and cluster capabilities.
Use `--is-upgrade` when the deployment is an upgrade; `helm template --is-upgrade` does
not reproduce the actual `.Release.Revision`, so scan the final manifests if a template
reads it. Pass `--kube-version` and `--api-versions` matching the target cluster (the
minimal example below uses the same capability flags as the chart scan). `--api-versions`
adds to Helm's built-in API versions rather than exactly copying cluster capabilities, so
a local render can still select a different API branch than the deployment even when
resource identity matches; use a deployment-generated manifest or verify manually when a
relevant API branch cannot be reproduced locally. For every scan below, reuse the
original controls or frameworks, pinned policy version, control inputs and exceptions.
Adapt the flags and run from the parent of `my-chart/`.

```bash
scan=(kubescape scan control C-0016 --use-from policy.json --controls-config controls.json \
      --exceptions exceptions.json --format json)
helm template my-release ./my-chart --namespace production --values prod.yaml \
  --kube-version 1.32.0 --api-versions monitoring.coreos.com/v1 > rendered.yaml
"${scan[@]}" rendered.yaml --output verification.json
```

Source paths affect `resourceID`. Use it to link `resources[]` and `results[]` within each report.
Across reports, match each affected `resources[].object` by `apiVersion`, `kind`,
`metadata.namespace` and `metadata.name`. Stop on missing or ambiguous matches.
Then check each original `controlID` in the matched result's `controls[]`. Local scans honor
inline exceptions. For `status.subStatus` of `w/exceptions`, rescan without that exception.
Remove `--post-renderer` only if every affected control ran and passed on each resource.

**If findings remain, scan the chart.** `fix` needs a chart report to generate Helm patches.
Use the same shell, directory, values and overrides. Chart scans render as a new install:
they pass only the release name and namespace to Helm, and rendering defaults to install
mode (`.Release.IsInstall` is `true`, `.Release.IsUpgrade` is `false`,
`.Release.Revision` is `1`). They have no upgrade-mode flag. To render
`.Capabilities`-gated templates the way the target cluster does, pass `--kube-version`
and `--api-versions` matching the verification render. When `--kube-version` is omitted,
rendering uses the newest supported Kubernetes minor that satisfies the chart's
`kubeVersion` constraint, falling back to Helm's default when none does. Choose a fresh
output directory.

```bash
"${scan[@]}" ./my-chart --release-name my-release --release-namespace production \
  --values prod.yaml --kube-version 1.32.0 --api-versions monitoring.coreos.com/v1 \
  --output chart-report.json
kubescape fix chart-report.json --release-name my-release --release-namespace production \
  --values prod.yaml --output-kustomize ./replacement --output-post-renderer ./replacement
```

`fix` has no `--kube-version` or `--api-versions` flags. When it checks and exports
suggestions, it uses Helm's built-in API versions and chooses `.Capabilities.KubeVersion`
from the chart's `kubeVersion` constraint: the newest supported Kubernetes minor that
satisfies it, falling back to Helm's default when none does. A chart that branches on
`.Capabilities` can therefore still render a different resource set during `fix` than
during the scan or target deployment. Likewise, a template that branches on
`.Release.IsUpgrade` (or another upgrade-only condition) can exist in the verification
render but be missing or different in the chart scan and generated patches. In either
case, chart-based replacement cannot represent the affected output: stop and remediate
manually instead of relying on `--output-kustomize`/`--output-post-renderer`.

A no-output run can leave stale files. Review skipped-resource warnings even if both
`Kustomize patches written` and `Helm post-renderer script written` appear.
After both messages, render with `--post-renderer ./replacement/renderer.sh` using the
deployment's release, namespace, values, overrides, upgrade mode and cluster
capabilities, then rescan that output with the JSON checks above. Deploy only if every
affected resource is matched uniquely and every original control passes; do not deploy
when a resource or control is missing, ambiguous, or the rescan cannot reproduce
upgrade-mode or capability-gated output.

### Selecting controls to fix

By default `kubescape fix` remediates every failed control it can. In a pipeline
that is rarely what you want: some remediations are safe to apply unattended,
others need a human. `--include-controls` and `--skip-controls` narrow the run to
the controls you trust:

```bash
# Only apply the two remediations this pipeline has signed off on
kubescape fix results.json --no-confirm --include-controls C-0016,C-0017

# Apply everything except the one that breaks this workload
kubescape fix results.json --no-confirm --skip-controls C-0055
```

Matching is case-insensitive on the control ID, and `--skip-controls` wins when a
control appears in both. Controls outside the selection are left untouched and
are not listed as unfixed, so the run's counts describe only what you asked for.

A field can be remediated by more than one control, so skipping a control does
not always leave its field unchanged — another selected control may still set it.

Each run reports how much of the report the selection kept, so the later
"Fixed N of M" counts are read against the right total:

```
--include-controls selected 1 of 22 flagged control instances
Fixed 1 of 1 flagged control instances across 1 file(s).
```

`--container-profile` drift remediation is skipped while a selection is active,
and says so. Those fixes come from observed runtime behaviour rather than from a
control, so nothing attributes them to a selected one — applying them anyway
would edit the manifest for controls you excluded. Drop the selection flags to
get profile drift remediation back; behaviour without them is unchanged.

A selection that matches nothing warns rather than fails, since a targeted
control can legitimately have passed in that report:

```
--include-controls excluded all 22 flagged control instances; nothing will be remediated
```

### Examples

```bash
# Generate scan results
kubescape scan /path/to/manifests --format json --output results.json

# Apply fixes
kubescape fix results.json

# Preview fixes
kubescape fix results.json --dry-run

# Apply without prompts
kubescape fix results.json --no-confirm

# Leave the manifests untouched: write the fixed copies to a directory instead
kubescape fix results.json --output-dir ./fixed

# Leave the manifests untouched: export the fixes as a patch to review and apply
kubescape fix results.json --output-patch remediation.patch
# Apply the fixes, then rescan to check that each one resolved its finding
kubescape fix results.json --no-confirm --verify
```

With `--output-dir` the copies recreate the scanned tree, and a multi-document
file stays one file. Where the tree starts depends on the scan:

| Scan | Copies are laid out from | `scan` input → copy |
|------|--------------------------|---------------------|
| Inside a git repository | the repository root | `k8s/prod` → `./fixed/k8s/prod/deploy.yaml` |
| One directory, outside git | that directory | `/path/to/manifests` → `./fixed/k8s/prod/deploy.yaml` |
| Several directories, outside git | the directory they share | `apps/web/k8s infra/db/k8s` → `./fixed/apps/web/k8s/deploy.yaml` and `./fixed/infra/db/k8s/deploy.yaml` |

The layout depends only on what was scanned, so a later run of the same scan
writes into the same tree even if it fixes fewer files or selects fewer
controls. Review the copies against the originals, then copy them over the
originals or apply them as they are.

Before writing anything, `--output-dir` refuses a run that could not keep the
originals intact and the copies apart, even with `--no-confirm`:

- A copy would overwrite a manifest the scan read. That covers the scanned
  directory itself, a directory inside a scanned input, and a file reached
  through a hard link or symlink. Manifests with nothing to fix count too.
- Two manifests would be written to the same copy.
- A path from the report would leave the output directory.
- The scanned inputs share no common directory, such as inputs on two Windows
  drives.

While writing, it also refuses to follow a symlink in the output directory to a
place outside it, and to replace a copy it has already written in the same run
under another name, as two names differing only in case are on a
case-insensitive filesystem.

### Exporting the fixes as a patch

`--output-patch` writes the fixes as one unified diff instead of changing any
manifest. Generating the fixes, exporting them and applying them become three
separate steps, so the changes can be reviewed, committed through your usual
review process, or applied by someone else:

```bash
kubescape scan /path/to/manifests --format json --output results.json
kubescape fix results.json --output-patch remediation.patch

# Review remediation.patch, then from the repository root (inside a git
# repository) or from the scanned directory (outside one):
git apply --check remediation.patch   # does it apply cleanly?
git apply remediation.patch
# or, without git:
patch -p1 < remediation.patch
```

Paths in the patch start where the `--output-dir` layout starts (see the table
above): the repository root inside git, the scanned directory for a single
input, and the directory the inputs share for several. Apply the patch from
that directory. Inside a git repository `git apply` reads the paths from the
repository root, and skips a patch whose paths are not under the directory it
runs in while still exiting 0, so use `git apply -v` to see what it did. Some
`patch` implementations, such as the BSD one that ships with macOS, cannot read
file names that git has to quote (those with a `"`, a tab or a `\`); use
`git apply` for those.

The patch holds exactly the edits `kubescape fix` would make in place: the same
fixer runs on the same manifests, and applying the patch to a clean copy gives
the same files `--output-dir` writes. Where the other modes write the fixed
files, this one writes the difference, so the changes show up in a code review
and a patch for several files is one file to hand over.

**Format.** A standard unified diff, with one `diff --git a/<path> b/<path>`
section for each manifest that changes, in path order, and three lines of
context around each change. Paths are relative and laid out as `--output-dir`
lays out its copies, so a patch made on one machine applies on another, and it
holds no timestamps, user names or absolute paths. A manifest the fixes leave
as it is has no section. A file that does not end with a newline is marked as
`diff` marks it.

**Safety.** No manifest is modified, and there is no confirmation prompt, since
nothing is edited in place. The patch is written to a temporary file and moved
into place, so the file is either complete or not there. It is created readable
by its owner only, because it contains the manifests' content. Before any work
is done, `--output-patch` refuses a path that:

- is a scanned manifest or the report being fixed, even with `--no-confirm`
  (including through a hard link or symlink);
- is a directory, or sits in a directory that does not exist;
- already exists, unless `--no-confirm` is passed.

**Partial remediation.** A patch is a proposal and not a statement that the
findings are resolved. The summary says how many files and resources the patch
changes and how many of the flagged control instances it covers, and lists the
controls that cannot be fixed automatically, which need manual work as they do
with every other mode:

```
Wrote a patch changing 2 file(s) and 3 resource(s) to remediation.patch, covering 5 of 9 flagged control instances. The original files were not modified.
```

**When there is nothing to export.** If no manifest would change, no file is
written, and the run says so. An existing patch file is left as it was. If a
manifest cannot be read or fixed, the whole export fails and no patch is
written, since a patch that left a file out would read as complete.

**Limitations.**

- A change inside a line replaces the whole line in the patch.
- Manifests are edited in place, so comments, key order and the formatting of
  the lines that are not fixed are kept, in YAML and JSON alike. A JSON manifest
  that the editor cannot edit in place, such as one containing `\/`, is
  re-encoded instead, so its formatting can change throughout the patch.
- It is for manifest files. A cluster scan has no manifests to patch; use
  `--output-dir` to write one patched manifest per resource.
- It cannot be combined with `--output-dir`, which also leaves the manifests
  untouched, with `--dry-run`, which writes nothing, or with `--verify`, which
  rescans manifests that have to have been changed.
- The patch is made against the manifests as they are on disk when it is
  written. If they change afterwards, check it with `git apply --check` before
  applying it, or scan again.

### Verifying the fixes

`--verify` answers the question a fix leaves open: did it work. After the fixes
are written in place, it rescans the scanned directories and judges every
control that was fixed, one finding at a time:

```
Verification: 2 resolved, 1 still failing, 1 unverified
  Deployment/web: C-0016 resolved (control_passed): the control passed in the fresh scan, which completed
  Deployment/web: C-0057 still_failing (control_failed): the control is still reported as failed in the fresh scan
  Deployment/api: C-0057 resolved (control_passed): the control passed in the fresh scan, which completed
  Pod/db: C-0017 unverified (resource_not_found): the resource_id is not in the fresh scan; ...
```

Every fixed control gets a line with its verdict and the reason for it, and
the ones that are not `resolved` are printed as warnings.

| Verdict | Meaning |
|---------|---------|
| `resolved` | The resource is in the rescan, exactly one result for the control is `passed` with no sub-status, and the rescan completed with nothing skipped or degraded |
| `still_failing` | The resource is in the rescan and the control is reported as failed |
| `unverified` | Anything else, each with a reason: the resource or control is missing or reported twice, the control was not evaluated or passed with an exception, or the rescan was incomplete |

The same rules decide the `verify_remediation` tool of the MCP server. A finding
is never resolved by absence: a resource ID depends on the file's path under the
scan root and on the document's position, so a renamed, moved or reordered
resource, or one that was deleted, is not found and so is `unverified`. A
rescan that skipped a manifest or did not fully complete resolves nothing.

**Exit status.** The command exits `0` only when every fixed control is
resolved, and `1` when any is `still failing` or `unverified`, or when the
rescan itself could not run. A rescan that fails is an error, not a verdict.
When some fixes could not be applied, verification is skipped and the existing
failure is reported. A control that has no automatic fix, or a fix that was
only partial, is not rescanned; it stays in the list of what needs manual
work. When no fix was applied, there is nothing to verify and the command says
so without scanning.

**What the rescan covers.** It reads the manifests through the same roots the
original scan did, which are the scanned directories (the repository root inside
git, so a scan of one subdirectory of a repository rescans the whole
repository). It checks only the controls that were fixed.

**The configuration a verdict holds for.** What a control demands depends on the
controls configuration, so a rescan under another is not a check of the fix: a
default more lenient than the original would call resolved a finding the
original configuration still fails. The report records the path of the
controls-config file of the scan that made it, and the rescan uses that file.
It is never replaced by the default: if the recorded file can no longer be read,
or no longer holds a controls configuration (a JSON object with at least one
control input), `--verify` stops before it changes or writes anything, the
`--output-kustomize` files included, and asks for the file with
`--controls-config`, which is also how to point the rescan at a different one.
A file given with `--controls-config` is checked the same way.
The output names the configuration used every time, and says when the report was
made by another Kubescape version, whose policies may judge a control
differently.

**What the report does not record.** The exceptions the scan used, its controls
version, where its policies came from, and filters such as `--include-kinds`, so
the rescan takes the defaults for those, and the command says so each time. A
verdict holds for that configuration; if your scan used other settings, scan
again with them to confirm the result. Exceptions are the setting with the least
reach, which is why there is no `--exceptions` option. An exception attaches to
a finding that is still there: if the fix worked there is nothing for it to
attach to and the control is `resolved` as before, and if the finding persists,
an exception the original scan did not have makes it `still failing` (an
`alertOnly` exception) or `unverified` (any other), never `resolved`.

**No cluster is contacted.** The rescan reads manifests only. It does not reach
for the cluster in your kubeconfig, so a kubeconfig whose server is down does not
stall it.

`--verify` needs the manifests to have been changed, so it cannot be combined
with `--dry-run`, `--output-dir` or `--output-patch`, and a cluster scan has no
manifests to rescan. Helm-rendered resources are only suggested, never applied, so they are
not verified.

Fixing a cluster scan:

```bash
# Scan the cluster
kubescape scan --format json --output cluster.json

# Print the patched manifests
kubescape fix cluster.json

# Review, then apply
kubescape fix cluster.json | kubectl apply -f -

# For a cluster with many findings, write one manifest per resource
kubescape fix cluster.json --output-dir ./fixes
kubectl apply -f ./fixes
```

> **Note:** The confirmation prompt requires a real interactive terminal. If
> stdin isn't a TTY — `kubescape fix results.json < /dev/null`, a piped
> answer like `echo y | kubescape fix results.json`, or any CI/script
> context — the prompt is skipped and no changes are applied. Use
> `--no-confirm` to apply fixes in non-interactive contexts.
>
> The in-place file modification confirmation prompt does not apply to cluster
> scans, `--output-dir` or `--output-patch` (which write manifests to stdout,
> separate files or a patch file).
> However, with `--output-kustomize`, if the target directory already contains
> Kustomize files, Kubescape prompts for confirmation before overwriting; in
> non-interactive contexts, a non-empty directory is refused unless you pass
> `--no-confirm`.

---

## kubescape patch

Patch container images to fix OS-level vulnerabilities.

### Synopsis

```bash
kubescape patch [flags]
```

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `-i, --image <image>` | Image to patch (required) | - |
| `-t, --tag <tag>` | Output image tag | `<image>-patched` |
| `-a, --address <address>` | BuildKit daemon address | none (auto-detects local docker daemon, falling back to `unix:///run/buildkit/buildkitd.sock`) |
| `--timeout <duration>` | Patching timeout | `5m` |
| `--push` | Push the patched image to the source registry. Sets `--output-mode` to `image`, so it cannot be combined with `--output-mode oci` or `local` | `false` |
| `--output-mode <mode>` | Output mode for the patched image: `docker`, `image`, `oci` or `local` | `docker` |
| `--output-path <path>` | Destination path for the `oci` and `local` output modes | - |
| `-u, --username <user>` | Registry username | - |
| `-p, --password <pass>` | Registry password | - |
| `--grype-db-url <url>` | Grype vulnerability database URL | - |
| `-s, --severity-threshold <sev>` | Severity threshold is the severity of a vulnerability at which the command fails and returns exit code 1. Vulnerabilities whose severity cannot be determined are counted as exceeding any threshold. When `--output-mode` is `oci` or `local`, the command returns before re-scanning and evaluating the severity threshold, so this threshold is not enforced. | - |
| `--use-default-matchers` | Use the default vulnerability matchers (`true`) or CPE matchers (`false`) for image scanning | `true` |
| `-f, --format <format>` | Output format: `pretty-printer`, `json`, `sarif` | - |
| `-o, --output <path>` | Output file | stdout |
| `-v, --verbose` | Verbose output | `false` |

### Examples

```bash
# Start buildkitd first
sudo buildkitd &

# Patch an image
sudo kubescape patch --image nginx:1.22

# Custom output tag
sudo kubescape patch --image nginx:1.22 --tag nginx:1.22-fixed

# Verbose output
sudo kubescape patch --image nginx:1.22 -v

# Also push the patched image back to the source registry
sudo kubescape patch --image myregistry.example.com/team/app:1.2.3 --push
```

> By default the patched image is only loaded into the local image store. Pass `--push` if you also want it pushed to the source registry.

---

## kubescape diff

Compare a base scan report with a head scan report to show new failures, resolved findings, unchanged evidence, and results that cannot be compared safely.

### Synopsis

```bash
kubescape diff <base-report.json> <head-report.json> [flags]
```

### Description

By default, failed rules and paths are compared, so a regression inside an
already-failing control is detected. Image reports written by
`kubescape scan image --format json` are compared by vulnerability instead: a
CVE is identified by its ID, package name, package type and the versionless
package URL, so upgrading a package that still carries the same CVE counts as
unchanged, while the same package name in a different package namespace is a
different finding. Findings are pooled across all images of a multi-image
report. Both reports must be of the same
kind.

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--fail-on-new` | Exit with code `1` when new or incomparable failures are found, or new vulnerabilities for image reports. Combine with `--severity-threshold` to limit the gate | `false` |
| `--severity-threshold <sev>` | Count only new and incomparable failures at or above this severity: `low`, `medium`, `high`, `critical`. It also filters the SARIF, JUnit, GitLab, Markdown, GitHub Actions, CSV and summary diff output, with or without `--fail-on-new`; without that flag it changes only the output, not the exit code. A finding whose severity cannot be resolved, such as a control with a missing base score, is kept at every threshold and can fail the gate even at `high` | - |
| `--granularity <unit>` | Comparison unit for posture reports: `evidence` or `control` | `evidence` |
| `-f, --format <format>` | `pretty-printer`, `summary-json`, `summary-yaml`, `summary-csv`, `json`, `yaml`, `sarif`, `junit`, `gitlab-sast`, `markdown`, `github-actions`, `gitlab-codequality`, `csv`. `gitlab-container-scanning` is image-only and is rejected for a posture diff. Image reports support `pretty-printer`, `json`, `yaml`, `markdown`, `junit`, `sarif`, `github-actions`, `csv`, `gitlab-container-scanning`, `summary-json`, `summary-yaml` and `summary-csv` | `pretty-printer` |
| `-o, --output <path>` | Output file path, or a base name. Formats with a fixed extension get it appended when the path does not already end with it, so `--format sarif --output result` writes `result.sarif`; the directory part is kept as given | stdout |

### Examples

```bash
# Scan the base and head branches, then compare them. Each scan reads the
# working tree, so select the branch (or use a separate worktree) before it
git checkout base-branch
kubescape scan --format json --output base.json .
git checkout head-branch
kubescape scan --format json --output head.json .
kubescape diff base.json head.json

# Fail CI when new high or critical failures are introduced
kubescape diff base.json head.json --fail-on-new --severity-threshold high

# Compare whole controls instead of single evidence entries
kubescape diff base.json head.json --granularity control

# Write only the regressions as SARIF for GitHub Code Scanning
kubescape diff base.json head.json --format sarif --output kubescape-diff
```

---

## Hiding sensitive metadata

Generate a report with anonymized sensitive report metadata.

### Synopsis

```bash
kubescape scan [target] --hide [flags]
```

### Description

Replaces sensitive report metadata with deterministic pseudonyms.

This reduces incidental exposure but is not a confidentiality guarantee.
Values drawn from small or predictable sets (such as common namespace names)
may be recovered by comparing candidate hashes.

Use `--encrypt` when sensitive metadata requires confidentiality.

### Examples

```bash
# Scan the current cluster and generate an anonymized report
kubescape scan --hide --format json --output report.json

# Scan local manifests and save an anonymized report
kubescape scan /path/to/manifests \
  --hide \
  --format json \
  --output report.json
```
`--hide` and `--encrypt` also cover node names, hostnames and IP addresses in
resource objects: `nodeName`, `hostname`, `subdomain`, `hostAliases` and
`dnsConfig` in pod specs, Service addresses and `externalName`, Ingress hosts,
and NetworkPolicy `ipBlock` ranges. Values that name no particular machine, such
as `0.0.0.0/0`, `127.0.0.1` and `None`, are kept. A pod's `nodeName` gets the same
pseudonym as the `metadata.name` of its Node. Under `--hide` an address or range
becomes a text pseudonym such as `ip-<hash>`, which is not a valid IP address or
CIDR, and `--encrypt` cannot keep the format either.

With `--labels-to-copy`, `--hide` and `--encrypt` also cover the values of the
copied labels wherever built-in kinds repeat them in resource objects:
`metadata.labels` and pod template labels, `matchLabels` and the `In`/`NotIn`
values of `matchExpressions` in any label selector (workload selectors, pod
affinity, topology spread constraints, NetworkPolicy selectors), `nodeSelector`,
StorageClass `allowedTopologies`, and the selector of a ReplicationController or
a Service. Under `--hide` every copy of a value gets the same pseudonym, so
selectors still match what they select. Label maps that only custom resources
define, such as Istio `subsets[].labels`, and selectors written as strings are
not covered. A report encrypted this way can only be decrypted by a
`kubescape decrypt` that includes this coverage.

> `--hide` replaces sensitive values with deterministic pseudonyms derived from an
> unsalted hash of the original value. Values drawn from a small or guessable set —
> such as common namespace names — can be recovered by hashing candidate values and
> matching the result, and identical values produce identical pseudonyms across
> reports. Use `--hide` to reduce incidental exposure, not as a confidentiality
> guarantee. To share a report whose metadata is genuinely protected, use
> `--encrypt` and withhold the master key.

---

## Encrypting sensitive metadata

Generate a report with encrypted sensitive report metadata.

### Synopsis

```bash
kubescape scan [target] --encrypt [flags]
```

### Description

Encrypts sensitive report metadata using the master key supplied through the
`KUBESCAPE_MASTER_KEY` environment variable.

The master key is a passphrase of at least 16 bytes. The minimum counts bytes,
not characters, so a character outside ASCII counts as two or more. Kubescape
stretches the key into the encryption key with Argon2id, and uses the value
exactly as set, including any leading or trailing whitespace. You can also
supply hex-encoded key material in `KUBESCAPE_MASTER_KEY_HEX`, which must be at
least 16 bytes once decoded (32 hex digits). Set only one of the two variables.
Setting both is an error.

Generate the key once and keep it. `kubescape decrypt` needs exactly the same
key, so a report encrypted with a key that was lost or replaced cannot be
decrypted.

Use `--format json` to produce a report that can later be decrypted with
`kubescape decrypt`.

If both `--encrypt` and `--hide` are specified, `--encrypt` takes precedence.

### Examples

```bash
# Generate the master key once and keep it where only you can read it, since
# decrypting needs exactly the same key. The key file is created empty and set
# to mode 600 before the key is written, which also holds in a directory with
# a default ACL. With noclobber, the command fails instead of overwriting a key
# file that already exists. The key is a passphrase of at least 16 bytes. It is
# stretched into an AES-256 key with Argon2id, so a longer, random value is
# stronger. Keep the key file out of version control, for example outside the
# repository.
#
# Then scan the current cluster and generate an encrypted report. The scan
# runs only if the key file was just created, and it reads the key from that
# file for this command only, with the hex variable cleared, so a key exported
# earlier in the shell is never used instead.
(umask 077 && set -o noclobber && : > master-key.txt && chmod 600 master-key.txt &&
  openssl rand -base64 32 >> master-key.txt) &&
  KUBESCAPE_MASTER_KEY="$(cat master-key.txt)" KUBESCAPE_MASTER_KEY_HEX= \
  kubescape scan \
    --encrypt \
    --format json \
    --output encrypted-report.json
# Hex-encoded key material works too, in the other variable:
# (umask 077 && set -o noclobber && : > master-key.hex && chmod 600 master-key.hex &&
#   openssl rand -hex 32 >> master-key.hex) &&
#   KUBESCAPE_MASTER_KEY= KUBESCAPE_MASTER_KEY_HEX="$(cat master-key.hex)" \
#   kubescape scan --encrypt --format json --output encrypted-report.json

# Scan local manifests and generate an encrypted report, with the key you
# already have
KUBESCAPE_MASTER_KEY="$(cat master-key.txt)" KUBESCAPE_MASTER_KEY_HEX= \
  kubescape scan /path/to/manifests \
    --encrypt \
    --format json \
    --output encrypted-report.json
# or, for a hex key:
# KUBESCAPE_MASTER_KEY= KUBESCAPE_MASTER_KEY_HEX="$(cat master-key.hex)" \
#   kubescape scan /path/to/manifests \
#     --encrypt \
#     --format json \
#     --output encrypted-report.json
```
> `--encrypt` requires the `KUBESCAPE_MASTER_KEY` or `KUBESCAPE_MASTER_KEY_HEX`
> environment variable. The key must be at least 16 bytes long and the same key
> must be supplied later when running `kubescape decrypt`.

---

## kubescape decrypt

Decrypt an encrypted Kubescape report.

### Synopsis

```bash
kubescape decrypt <report-file>
```

### Description

Decrypts a JSON report that was protected with `kubescape scan --encrypt`.
The command restores encrypted repository metadata, Kubernetes resource
metadata, source paths, container fields, network identifiers, copied resource labels, raw resource
copies in results, and recoverable resource ID references. If ciphertext or an
irreversible legacy resource ID remains, decryption fails instead of returning
a partially restored report.

Text that mentions the `ENC[AES256_GCM,` marker is kept as it is when a space,
a line break or a quotation mark follows the marker, because `kubescape scan
--encrypt` never writes one there. Decryption still fails if the text starts
with a recognizable nonce, comma, and encrypted body, even if the value has
line breaks or spaces around the comma or is missing its closing bracket. It
also fails for a value that was cut off early, including when the short body
ends with a closing bracket. With spaces next to the comma, an intact nonce
must contain a digit, `+` or `/` or use the mixed casing of random base64;
this preserves prose containing a long word before a comma without accepting a
truncated ciphertext whose nonce happens to contain only letters. A nonce split by spaces or tabs
can also match when it still has 16 base64 characters and the comma directly
joins it to a short base64 body. Spaces between words after the comma are not
removed, so prose such as `internationalize, localization teams publish
updates` stays text, while ciphertext wrapped at spaces is still detected from
its random-looking nonce. Without a complete authentication tag, plaintext
with the same shape can be rejected and more heavily damaged values can be kept
as text. A complete wrapped envelope ending in a closing bracket is always
rejected, even when its nonce and body look like words after whitespace
normalization. In particular, an all-letter nonce in a single case, or a
camelCase-shaped nonce with up to four lower-to-upper case changes, can still
read as a word when the value is truncated or unclosed. Ciphertext directly
after the marker still fails decryption.
These rules apply to fields the command does not restore. In a field it does
restore, such as an error or reason in `scanCoverage`, text with the marker can
still make decryption fail.

Only fields encrypted by `kubescape scan --encrypt` are restored.
Metadata pseudonymized with `--hide` cannot be recovered by `kubescape decrypt`.
Older encrypted reports may contain `ref-<hash>` resource IDs that were written
with a one-way mapping. Those IDs cannot be recovered, so the command reports
an error rather than silently treating the report as fully decrypted.

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--max-report-size <bytes>` | Largest report file, in bytes, that the command reads. A larger report is refused before it is decrypted. Without the flag, `KUBESCAPE_MAX_REPORT_SIZE` applies if it is set. Must be a positive integer | `104857600` (100 MiB) |
| `-h, --help` | Help for decrypt | - |

### Examples

```bash
# Supply the same key that encrypted the report, in the same variable, for
# example from the file it was saved to when it was generated
unset KUBESCAPE_MASTER_KEY_HEX; export KUBESCAPE_MASTER_KEY="$(cat master-key.txt)"
# or, for a hex key (setting both variables is an error):
# unset KUBESCAPE_MASTER_KEY; export KUBESCAPE_MASTER_KEY_HEX="$(cat master-key.hex)"

# Decrypt an encrypted report
kubescape decrypt encrypted-report.json

# Save the decrypted report to a file
kubescape decrypt encrypted-report.json > decrypted-report.json
```

> `kubescape decrypt` restores report fields encrypted by
> `kubescape scan --encrypt`. It does not reverse
> deterministic pseudonymization produced by `--hide`.

---
## kubescape attest

Sign a scan report and write a verifiable attestation next to it.

### Synopsis

```bash
kubescape attest <report.json> --key <private-key.pem> [--out <path>] [--cluster <name>] [--policy-version <release>]
```

### Description

Signs an existing Kubescape posture or vulnerability report and writes an
in-toto statement in a DSSE envelope. The default output is the report path
with `.att.json` added, so `report.json` gets `report.json.att.json`. The report
file itself is not changed.

The statement records the report digest, the report kind, and the Kubescape
version that produced the attestation. `--cluster` and `--policy-version`
record what the report describes. Signing keys are Ed25519, ECDSA (P-256,
P-384, P-521) or RSA private keys in PEM form. The signature covers both the
statement and the payload type, so neither can be swapped without detection.

Reports that are neither a posture report nor a vulnerability report are
rejected: signing a file that carries no scan result proves nothing.

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--key` | Path to a PEM private key (Ed25519, ECDSA or RSA; regular file, max 1 MiB) | - |
| `-o, --out` | Write the attestation here instead of `<report>.att.json` | - |
| `--cluster` | Cluster name the report describes | - |
| `--policy-version` | Policy release the report was evaluated against | - |
| `--max-report-size` | Maximum report size to read, in bytes (regular file) | 104857600 |
| `-h, --help` | Help for attest | - |

### Input file restrictions

Keys, reports, and attestations must be regular files. Directories, FIFOs (named
pipes), device nodes, and shell process substitutions such as `<(...)` are
rejected before the file is opened and again after opening. Keys passed to
`--key` are limited to **1 MiB** (`1048576` bytes); there is no flag to raise
this limit.

If a workflow previously passed a key, report, or attestation via a FIFO or
process substitution, write it to a private temporary regular file first:

```bash
key_file=$(mktemp)
trap 'rm -f "$key_file"' EXIT
chmod 600 "$key_file"
get-signing-key > "$key_file"
kubescape attest report.json --key "$key_file"
```

### Examples

```bash
# Write report.json.att.json
kubescape attest report.json --key signing-key.pem

# Record the cluster and policy release, and keep the attestation elsewhere
kubescape attest report.json --key signing-key.pem \
  --cluster prod --policy-version v2.0.301 --out evidence/report.att.json
```

---
## kubescape verify

Verify a report against its signed attestation.

### Synopsis

```bash
kubescape verify <report.json> --key <public-key.pem> [--attestation <path>]
```

### Description

Checks the DSSE signature of an attestation with the given public key, then
compares the report digest in the statement with the file on disk. The command
exits non-zero when the attestation was not signed by that key, when the
payload is not a Kubescape posture statement, or when the report changed after
it was signed. Public keys may be PKIX or PKCS#1 PEM, or a certificate.

The default attestation path is `<report>.att.json`.

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--key` | Path to a PEM public key or certificate (regular file, max 1 MiB) | - |
| `--attestation` | Path to the attestation (regular file) | `<report>.att.json` |
| `--max-report-size` | Maximum report size to read, in bytes (regular file) | 104857600 |
| `--max-attestation-size` | Maximum attestation size to read, in bytes (regular file) | 16777216 |
| `-h, --help` | Help for verify | - |

See [Input file restrictions](#input-file-restrictions) under `kubescape attest`
for the regular-file requirement, the 1 MiB key limit, and how to migrate FIFO
or process-substitution workflows.

### Examples

```bash
# Verify the sidecar that attest wrote
kubescape verify report.json --key signing-key.pub

# Verify a report with an attestation stored elsewhere
kubescape verify report.json --attestation evidence/report.att.json --key signing-key.pub
```

---
## kubescape list

List available frameworks, controls and control configuration.

### Synopsis

```bash
kubescape list <type> [flags]
```

### Types

| Type | Description |
|------|-------------|
| `frameworks` | List available security frameworks |
| `controls` | List available security controls |
| `controls-config` | Show the configurable inputs controls are evaluated against — see [control configuration](#control-configuration) |
| `exceptions` | List available exception policies |

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--account <id>` | Account ID for custom frameworks | - |
| `--access-key <key>` | Access key | - |
| `--controls-config <path>` | Show the inputs a scan would use with this controls-config file. Only applies to `controls-config` | downloaded |
| `--format <format>` | Output format: `pretty-print`, `json`, `yaml`, `csv` | `pretty-print` |
| `--framework <name>` | Only applies to `controls`. List the controls that belong to this framework (case-insensitive) | - |
| `--search <text>` | Only applies to `controls`. Case-insensitive match against control ID, name or framework | - |
| `--use-artifacts-from <dir>` | Read the local policy inventory. Applies to `frameworks` and `controls` | - |

### Offline policy listing

Download the bundle on a connected machine with `kubescape download artifacts --output ./artifacts`.
Copy the directory to the offline machine and run:

```bash
kubescape list frameworks --use-artifacts-from ./artifacts
kubescape list controls --use-artifacts-from ./artifacts
kubescape list controls --use-artifacts-from ./artifacts --framework NSA
kubescape list controls --use-artifacts-from ./artifacts --search container --format json
kubescape scan --use-artifacts-from ./artifacts
```

Listing reads the selected directory only. Use `--format` as usual and combine
`--framework` and `--search` for controls. The framework filter uses the local
catalog. `--account`, `--access-key`, and `--server` are incompatible with offline listing.

An unreadable directory, a file passed as the directory, or a directory with no
usable policies for the target returns an error. Listing skips unrelated and
invalid files in a mixed directory. A valid catalog with no matches returns an
empty result. Standalone control files are included in `list controls`, and
the synthetic `AllControls` descriptor does not add a framework association.

### Control configuration

Several controls are tunable: an allowlist of image repositories, the capabilities
considered insecure, CPU and memory bounds. A scan resolves those inputs from the
same sources it resolves policies from, but nothing printed them, so there was no
way to see what a control was actually evaluated against or to confirm that a
`--controls-config` override took effect.

```bash
# what the next scan will use
kubescape list controls-config

# what it would use with a local override
kubescape list controls-config --controls-config ./controls-inputs.json --format json
```

Each row pairs a configuration key with the controls that read it:

| Column | Meaning |
|--------|---------|
| `name` | The key as it appears in a controls-config file |
| `title` | The label the controls declare it by |
| `values` | The value in effect, empty when unset |
| `controls` | The control IDs that read it |

An input with no value is not an error — it is why a configurable control falls
back to the default written into its rule. A value no control reads is usually a
setting left behind by an older controls-config file.

#### Control input source precedence

When `--controls-config` is supplied, Kubescape reads control inputs
from that local file instead of merging them with another source.

Without an explicit file, air-gapped mode uses the local control
inputs artifact. Otherwise, a configured account selects the Kubescape
Cloud backend; eligible cluster scans try the in-cluster ControlInput
CRD before falling back to the released configuration, with cache
fallback where supported.

Inputs omitted from the selected local file are not inherited from
another source. Controls may therefore fall back to their rule defaults.

A source without any input, such as a file that contains only `{}`, counts as
unavailable. The scan then uses the defaults bundled with Kubescape and records
the degradation, and `list controls-config` warns and shows those defaults.

To preserve existing settings:

1. Start with a copy of the complete input map from the source your
   scan currently uses, or edit a copy of your existing local file.
2. Add or update only the required input keys, retaining all unrelated
   keys and their values. The file must remain a JSON object mapping
   input names to arrays of strings.
3. Inspect the selected values before scanning:

   ```bash
   kubescape list controls-config --controls-config ./controls-inputs.json --format json
   ```

The list command displays input metadata and values for inspection;
its JSON output is not itself a controls configuration file.

#### Image signature verification (C-0236)

C-0236 reads its signature policy from these controls-config inputs. The file is
a JSON object mapping each input name to an array of strings. The examples below show only C-0236 settings; merge the relevant keys into your existing input map manually to preserve other configured inputs:

| Input | Values |
|-------|--------|
| `trustedCosignPublicKeys` | PEM-encoded public keys accepted for key-signed images |
| `cosignRequireTransparencyLog` | `"true"` is the default and requires a Rekor entry. `"false"` accepts signatures without a Rekor entry, like `cosign verify --insecure-ignore-tlog`; the comparison is case-insensitive, and any other value keeps the entry required |
| `cosignRekorURL` | Rekor instance used to look up a signature without a Rekor bundle, like `cosign verify --rekor-url`; ignored when the transparency log is not required |
| `trustedCosignIdentities` | Keyless (Fulcio/OIDC) signers, one per entry: `<issuer-regexp><whitespace><identity-regexp>`, like `cosign verify --certificate-oidc-issuer-regexp --certificate-identity-regexp` |

Only the first value of `cosignRequireTransparencyLog` and `cosignRekorURL` is
used. Use `kubescape list controls-config` to check that the released C-0236
rule declares the inputs it should read; this confirms the scan's rule inputs
only when the scan uses that same released policy source (if the scan uses a
local policy or a pinned release, inspect the policy actually used by the scan).

##### Who controls signature policy?

By default, when a posture scan reads the cluster-scoped `ControlInput` named `default`,
anyone who can change that object can change the signature settings the
loaded rule consumes. A writer can change the accepted signers, whether
verification requires a transparency log entry, and where the scanner
sends Rekor lookups for signatures without a bundle. Selecting a private
Rekor endpoint does not by itself establish trust in its log key.

**Cluster-managed policy.** Reserve creation, updates, patches and deletion
of `controlinputs.kubescape.io` for trusted policy administrators. Review
automation accounts and broader grants too. For the input lookup alone,
the scanner needs only this [ClusterRole rule](https://kubernetes.io/docs/reference/access-authn-authz/rbac/).

```yaml
rules:
  - apiGroups: ["kubescape.io"]
    resources: ["controlinputs"]
    resourceNames: ["default"]
    verbs: ["get"]
```

**Independent policy administration.** To keep other inputs cluster-managed,
set `KUBESCAPE_COSIGN_POLICY_FILE` to an absolute path in the CLI or MCP
server environment. Mount the file read-only and protect the process
environment, policy file and rule source from cluster configuration writers.
For example, to trust one keyless signer and require a transparency log,
save the following JSON as `/etc/kubescape/signatures.json`.

```json
{
  "trustedCosignIdentities": ["^https://issuer[.]example[.]org$ ^release@example[.]org$"],
  "cosignRequireTransparencyLog": ["true"]
}
```

```sh
export KUBESCAPE_COSIGN_POLICY_FILE=/etc/kubescape/signatures.json
kubescape list controls-config --format json
```

Each posture scan and control input listing reads the file after normal
source selection and fallback, including when using `--controls-config`.
It replaces all four signature inputs above. Omitted entries are removed,
so a cluster cannot supply extra signers, select a different Rekor service
or disable the default transparency requirement. Other inputs are unchanged.

Use only the four keys above and supply at least one public key or identity.
If present, the log setting must contain one `"true"` or `"false"` string,
and the Rekor setting must contain one HTTPS URL without user information,
query or fragment. An unreadable file or invalid configuration stops the
scan or listing. The verifier still interprets keys and identity expressions
as described below. Only include public material because listings and the
results of MCP scans show the configured values.

This setting governs inputs to trusted rules. It does not enable C-0236,
replace fixed inputs embedded in a policy, or filter outbound connections.
Unset the variable to restore normal input selection.

**Network access.** Restrict outbound connections where the scanner runs.
Allow the registries and trust services the deployment requires, including
the approved private Rekor endpoint if applicable. For in-cluster scanners,
use an enforced [egress policy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
or gateway. For scanners outside the cluster, apply restrictions on the
host or network. Manage these controls independently of cluster writers
when duties are separated. Restricting network access alone cannot require
a transparency log entry or limit which signers a rule accepts.

##### Signature policy examples

Key-signed image with no transparency-log entry:

```json
{
  "trustedCosignPublicKeys": ["-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"],
  "cosignRequireTransparencyLog": ["false"]
}
```

Key-signed image with a Rekor lookup, for example against a private Rekor
instance. The Rekor log's public key must also be trusted; set
`SIGSTORE_REKOR_PUBLIC_KEY` to its PEM file when it is not in the Sigstore TUF
root:

```json
{
  "trustedCosignPublicKeys": ["-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"],
  "cosignRekorURL": ["https://rekor.example.com"]
}
```

When transparency is required, `SIGSTORE_REKOR_PUBLIC_KEY` replaces all Rekor
logs from the Sigstore trusted root for bundle verification. While the variable
is set, a bundle whose only log entry is in a Rekor v2 log fails to verify
unless the PEM contains that log's key (only the first PEM block is read) and
the Sigstore trusted root includes that log with that log ID, that ECDSA
public key, and a base URL. Kubescape verifies the bundle's embedded log entry
offline. `cosignRekorURL` applies to legacy online lookups. Fulcio and
certificate transparency trust for bundles comes from the configured Sigstore
trusted root.

Keyless image signed by a GitHub Actions workflow. Keyless verification
requires a loaded C-0236 rule that both declares `trustedCosignIdentities` and
calls `cosign.verify_keyless` (`kubescape list controls-config` confirms only
that the input is declared, not that the rule calls `cosign.verify_keyless`).
The issuer ends at the first
whitespace, so the identity may contain spaces. Both expressions are Go regular
expressions and are not anchored, so anchor them with `^` and `$` to avoid
matching a substring. An entry with a missing issuer or identity, or an invalid
expression, is ignored. Omit `cosignRequireTransparencyLog` to require a Rekor
entry, or set it to `"false"` for a signature signed with `--tlog-upload=false`:

```json
{
  "trustedCosignIdentities": [
    "^https://token\\.actions\\.githubusercontent\\.com$ ^https://github\\.com/acme/app/\\.github/workflows/release\\.ya?ml@refs/tags/v.+$"
  ],
  "cosignRequireTransparencyLog": ["false"]
}
```

### Examples

```bash
kubescape list frameworks
kubescape list frameworks --format csv
kubescape list controls
kubescape list controls --format json
kubescape list controls --format csv
```

---

## kubescape download

Download artifacts for offline/air-gapped use.

### Synopsis

```bash
kubescape download <type> [name] [flags]
```

### Types

| Type | Description |
|------|-------------|
| `artifacts` | Download all artifacts (frameworks, controls, config) |
| `framework` | Download a specific framework |
| `control` | Download a specific control |

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `-o, --output <path>` | Output path | `~/.kubescape` |
| `--account <id>` | Account ID | - |
| `--access-key <key>` | Access key | - |

### Examples

```bash
# Download all artifacts
kubescape download artifacts --output /path/to/offline

# Download specific framework
kubescape download framework nsa --output /path/to/nsa.json

# Use downloaded artifacts
kubescape scan --use-artifacts-from /path/to/offline
```

---

## kubescape config

Manage Kubescape configuration.

### Subcommands

| Subcommand | Description |
|------------|-------------|
| `view` | View current configuration |
| `validate` | Validate cached configuration and render diagnostics |
| `set` | Set configuration value |
| `delete` | Delete cached configuration |

### Flags

`config view`:

| Flag | Description | Default |
|------|-------------|---------|
| `-e, --include-empty` | Include keys with empty values in the rendered output | `false` |
| `-f, --format <format>` | Output format: `text`, `json` or `yaml` | `text` |
| `-o, --output <format>` | Alias for `--format`: `text`, `json` or `yaml`. It is a format, not a file path, so `-o out.json` fails with an unsupported-format error. Redirect stdout to write a file | `text` |

`config validate`:

| Flag | Description | Default |
|------|-------------|---------|
| `--include-ok` | Include passing validation checks in the rendered output | `false` |
| `--profile <profile>` | Validation profile: `cloud` or `offline` | `cloud` |
| `-f, --format <format>` | Output format: `text`, `json` or `yaml` | `text` |
| `-o, --output <format>` | Alias for `--format`: `text`, `json` or `yaml`. It is a format, not a file path, so `-o out.json` fails with an unsupported-format error. Redirect stdout to write a file | `text` |

### Examples

```bash
# View configuration
kubescape config view

# View configuration as JSON
kubescape config view --format json

# View configuration as YAML
kubescape config view -f yaml

# Set account ID
kubescape config set accountID <account-id>

# Set cloud report URL
kubescape config set cloudReportURL https://api.example.com

# Delete configuration
kubescape config delete
```

---

## kubescape operator

Interact with the in-cluster Kubescape operator.

### Synopsis

```bash
kubescape operator scan <type> [flags]
```

### Scan Types

| Type | Description |
|------|-------------|
| `configurations` | Trigger configuration scan |
| `vulnerabilities` | Trigger vulnerability scan |

### How it works

The command has up to 10 minutes to create all `OperatorCommand` objects (`kubescape.io/v1alpha1`), one per scan request in the operator's namespace. Once creation succeeds, it waits up to another 10 minutes for the operator to report that all commands have completed. It reports an error if the operator marks a command as failed. Your kubeconfig identity needs permission to create and get `operatorcommands.kubescape.io` in that namespace. No port-forward to the operator is used.

### Flags

`operator scan configurations`:

| Flag | Description | Default |
|------|-------------|---------|
| `--enable-host-scan` | Deploy the Kubescape host-sensor daemonset in the scanned cluster and delete it after the data is collected. Required to collect node data for certain controls | `false` |
| `--exclude-namespaces <ns>` | Namespaces to exclude from scanning, comma-separated. When set, cluster-scoped objects are not scanned. Cannot be combined with `--include-namespaces` | - |
| `--include-namespaces <ns>` | Scan these namespaces only, comma-separated. Cannot be combined with `--exclude-namespaces` | all |
| `--frameworks <names>` | Frameworks to load for the configuration scan, comma-separated | `all` |

### Examples

```bash
kubescape operator scan configurations
kubescape operator scan vulnerabilities
```

#### remediate

Act on scan findings through the operator. The actions are `annotate`, `patch`,
`quarantine` and `revert`. Every action is a dry-run preview unless `--confirm`
is given, which performs the cluster write.

```bash
kubescape operator remediate <action> [flags]
```

**Flags:**

| Flag | Description | Default |
|------|-------------|---------|
| `--confirm` | Perform the real cluster write; without it the action is a dry-run preview | `false` |
| `--kind <kind>` | Target workload kind: `Deployment`, `StatefulSet`, `DaemonSet` or `Pod`. Needs `--name` and `--target-namespace` | - |
| `--name <name>` | Name of the target workload | - |
| `--target-namespace <ns>` | Namespace of the target workload. Only for an explicit `--kind`/`--name` target: a `--control`/`--min-severity` findings selector is resolved cluster-wide and the operator cannot scope it to a namespace, so combining them is rejected | - |
| `--control <id>` | Act on workloads failing this control, e.g. `C-0016`, resolved from stored scan results. Cannot be combined with `--kind`/`--name` | - |
| `--min-severity <sev>` | Act on workloads with a failing finding at or above this severity: `Critical`, `High`, `Medium`, `Low` or `Unknown`. Cannot be combined with `--kind`/`--name` | - |
| `--reason <text>` | Human-readable justification recorded in the audit trail | - |
| `--finding-ref <ref>` | Scan-result reference that justifies the action, e.g. `workloadconfigurationscansummaries/payments/api` | - |
| `--patch <json>` | Patch body to apply, as a JSON object. Required for the `patch` action. Requires Kubescape Operator v0.2.240 or later | - |
| `--patch-type <type>` | Patch type for the `patch` action: `strategic` or `merge`. Requires Kubescape Operator v0.2.240 or later | `strategic` |
| `--namespace <ns>` | Namespace of the Kubescape Operator | `kubescape` |

```bash
# Preview quarantining a workload: creates a deny-all NetworkPolicy for its pods
kubescape operator remediate quarantine --kind Deployment --target-namespace payments --name api --reason C-0016

# Apply the quarantine
kubescape operator remediate quarantine --kind Deployment --target-namespace payments --name api --reason C-0016 --confirm

# Apply a JSON Merge Patch
kubescape operator remediate patch --kind Deployment --target-namespace payments --name api \
  --patch '{"metadata":{"labels":{"remediated":"true"}}}' --patch-type merge --confirm

# Undo a previously applied action
kubescape operator remediate revert --kind Deployment --target-namespace payments --name api --confirm
```

---

## kubescape webhook

Inspect `ValidatingWebhookConfiguration` and `MutatingWebhookConfiguration`
objects and check which workloads their rules match.

### Subcommands

| Subcommand | Description |
|------------|-------------|
| `coverage` | Analyze admission webhook matching coverage for workloads |

### coverage

```bash
kubescape webhook coverage [<path>...|-] [flags]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--cluster` | Collect webhook configurations, namespaces and workloads from the active Kubernetes cluster | `false` |
| `-w, --webhooks <path>` | Additional YAML or JSON files, or directories, that contain webhook configurations and `Namespace` manifests. Repeat for more than one | - |
| `-n, --namespace <ns>` | Filter workloads to one namespace | - |
| `--workload <name>` | Filter workloads by name, or by `kind/name` such as `Deployment/web` | - |
| `--webhook <name>` | Filter results by configuration name, webhook name, or `config/webhook` | - |
| `--verdict <verdict>` | Show only results with this verdict: `matched`, `not-matched` or `indeterminate`. Does not suppress the `--fail-on-*` gates | all |
| `--fail-on-not-matched` | Exit non-zero when any result in scope has the `not_matched` verdict, evaluated before `--verdict` filtering | `false` |
| `--fail-on-indeterminate` | Exit non-zero when any result in scope has the `indeterminate` verdict, evaluated before `--verdict` filtering | `false` |
| `-f, --format <format>` | Output format: `pretty-printer`, `table`, `json`, `markdown`, `junit` or `sarif` | `pretty-printer` |
| `-o, --output <path>` | Write the output to a file instead of stdout | stdout |
| `-v, --verbose` | Include the reasons a result matched and the resource kinds that were skipped | `false` |

```bash
# Check local manifests against the webhooks in ./webhooks
kubescape webhook coverage ./manifests --webhooks ./webhooks

# Cluster mode: workloads, namespaces and webhooks all come from the cluster,
# so --cluster cannot be combined with --webhooks
kubescape webhook coverage --cluster

# Fail CI when any result in scope has the not_matched verdict, in a workload
# that one webhook matches and another does not match as well
kubescape webhook coverage ./manifests --webhooks ./webhooks --fail-on-not-matched
```

---

## kubescape vap

Manage Kubernetes Validating Admission Policies.

### Subcommands

#### list-policies

List the ValidatingAdmissionPolicies in the library embedded in this binary,
alongside the Kubescape control each one implements. Use it to find the values
`create-policy-binding` accepts: control IDs for `--control`, policy names for
`--policy`.

```bash
kubescape vap list-policies
kubescape vap list-policies --controls-only --format json
```

**Flags:**

| Flag | Description | Default |
|---|---|---|
| `-f`, `--format` | Output format: `pretty-print`, `json`, `yaml` or `csv`. | `pretty-print` |
| `--controls-only` | Keep only the entries with a control ID, hiding the cluster-scoped helpers. | `false` |
| `-o`, `--output` | Write the output to a file instead of stdout. | - |

The `Params` column reports whether a policy reads a parameter object, which is
what `create-policy-binding --parameter-reference` supplies. The two duplicate
markers are independent and say which flag will be refused: a policy name shown
as `(duplicate name)` is claimed more than once, so `--policy` cannot resolve
it, while a control ID shown as `(duplicate)` is claimed by more than one
policy, so `--control` cannot. A name claimed twice by policies carrying
distinct control IDs is listed once per control, because each of those controls
still binds.

#### deploy-library

Deploy the Kubescape CEL admission policy library.

```bash
kubescape vap deploy-library | kubectl apply -f -
```

**Flags:**

| Flag | Description | Default |
|---|---|---|
| `--from-release <tag>` | Download the library from this [cel-admission-library](https://github.com/kubescape/cel-admission-library/releases) release tag, e.g. `v0.11`, instead of using the copy embedded in the binary | embedded copy |
| `--timeout <duration>` | HTTP request timeout per download, used only with `--from-release`. `0` disables the timeout | `30s` |

#### create-policy-binding

Create a ValidatingAdmissionPolicyBinding. The same validation is available to
AI assistants as the `create_admission_policy_binding` tool of the
[MCP server](mcp-server.md#admission-policy-tools).

```bash
kubescape vap create-policy-binding [flags]
```

**Flags:**

| Flag | Description | Required |
|------|-------------|----------|
| `-n, --name <name>` | Binding name | Yes |
| `-c, --control <id>` | Kubescape control ID, e.g. `C-0057`; binds that control's policy by its name in the library embedded in kubescape, which `vap deploy-library` installs by default. After `deploy-library --from-release`, check that the installed policy has the same name | One of `--control` or `--policy` |
| `-p, --policy <name>` | Exact name of an installed ValidatingAdmissionPolicy, e.g. `kubescape-c-0057-privileged-container-denied`. Not a control ID: a binding to a name no policy has enforces nothing | One of `--control` or `--policy` |
| `--namespace <ns>` | Namespace selector (repeatable) | No |
| `--resource-rule <group/version/resource>` | Restrict the binding to a group/version/resource the policy already matches, e.g. `apps/v1/deployments` or `/v1/pods` (repeatable). Omit to bind everything the policy matches | No |
| `--label <k=v>` | Label selector (repeatable) | No |
| `-a, --action <action>` | Action: `Deny`, `Audit`, `Warn` | No (default: `Deny`) |
| `-r, --parameter-reference <name>` | Parameter reference | No |

### Examples

```bash
# Deploy policy library
kubescape vap deploy-library | kubectl apply -f -

# Create binding
kubescape vap create-policy-binding \
  --name deny-privileged \
  --control C-0057 \
  --namespace production \
  --action Deny | kubectl apply -f -
```

---

## kubescape lsp

Start the Kubescape Language Server Protocol (LSP) server over stdio for editor integration.

### Synopsis

```bash
kubescape lsp [flags]
```

### Description

Starts an LSP server on standard input and output that scans local Kubernetes manifests (without contacting a cluster), publishes findings as inline diagnostics, and provides hover documentation and quick-fix code actions. Standard output carries only LSP JSON-RPC frames; logs are written to standard error.

See the [Language Server (LSP) Guide](lsp.md) for Neovim, Zed, and VS Code configuration examples.

### Flags

| Flag | Description |
|------|-------------|
| `--debounce <duration>` | Debounce duration before scanning after a save or change (for example `500ms`). |
| `--scan-on-change` | Trigger debounced scans on unsaved document edits in addition to saves. |
| `--frameworks <list>` | Comma-separated frameworks to evaluate. Defaults to `workloadscan,allcontrols` when neither `--frameworks` nor `--controls` is supplied. When `--controls` is supplied without `--frameworks`, only those controls are evaluated. When both are supplied, the listed frameworks and controls are evaluated. |
| `--controls <list>` | Comma-separated controls to evaluate. |
| `--exclude-controls <list>` | Comma-separated control IDs to exclude. |
| `--exceptions <path>` | Path to a Kubescape exceptions JSON file (enables exception loading, automatic rescanning on change, and per-workload exclude quick-fix code actions). |

### Examples

```bash
# Start the LSP server (save-triggered scanning)
kubescape lsp

# Scan unsaved edits as you type with a 300ms debounce
kubescape lsp --scan-on-change --debounce 300ms --frameworks nsa

# Enable scoped per-workload exceptions backed by a local exceptions file
kubescape lsp --exceptions exceptions.json
```

---

## kubescape mcpserver

Start the MCP (Model Context Protocol) server for AI assistant integration.

### Synopsis

```bash
kubescape mcpserver
```

### Description

Starts an MCP server that exposes Kubescape data to AI assistants. The server communicates via stdio by default. With `--transport sse` it serves SSE on `127.0.0.1` instead, on the port given by `--port` (default `8080`).

### Flags
| Flag | Description |
|------|-------------|
| `--workspace <path>` | Path to the allowed workspace root directory for local IaC scans (or `$KUBESCAPE_WORKSPACE_DIR`). |

### Prerequisites

- Kubescape operator installed in the cluster
- kubectl configured with cluster access

### Examples

```bash
# Start MCP server
kubescape mcpserver
```

### Claude Desktop Configuration

```json
{
  "mcpServers": {
    "kubescape": {
      "command": "kubescape",
      "args": ["mcpserver"]
    }
  }
}
```

---

## kubescape predict pss

Predict Kubernetes Pod Security Standards (PSS) compliance for workloads in a live cluster namespace or local manifest files without modifying cluster admission configurations.

### Synopsis

```bash
kubescape predict pss [<path>.../`-`] [flags]
```

### Description

Evaluates workloads against the official Kubernetes Pod Security Standards (Privileged, Baseline, Restricted) according to PSS v1.37 specifications. When invoked without path arguments, it connects to the cluster and evaluates all workloads in the specified namespace, automatically deduplicating child resources (e.g., ReplicaSets and Pods managed by Deployments). When given file paths or directories, it parses local YAML/JSON manifests and evaluates them directly. A single `-` reads the manifests from stdin; it cannot be combined with other paths.

This answers the critical hardening question: *"What would break if I enforced Baseline or Restricted on this namespace?"*

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `-n, --namespace <string>` | Namespace to evaluate (required in cluster mode unless `--all-namespaces` is set; filters by namespace if specified in local mode) | - |
| `-A, --all-namespaces` | Evaluate workloads in every namespace of the live cluster and report readiness per namespace, including each namespace's `pod-security.kubernetes.io/enforce` label. Cannot be combined with `--namespace` or file paths | `false` |
| `--level <string>` | Target PSS level to evaluate against: `Privileged`, `Baseline`, `Restricted` | `Restricted` |
| `--workload <string>` | Filter evaluation to a specific workload (`Kind/Name` or bare `Name`) | - |
| `-f, --format <string>` | Output format: `pretty-printer`, `json`, `table`, `sarif`, `junit`, `markdown`, `github-actions`, `gitlab-codequality`. See [output formats](pss-predictor.md#output-formats) | `pretty-printer` |
| `-o, --output <path>` | Write output to file instead of stdout | stdout |
| `-v, --verbose` | Show passing workloads in addition to failing ones | `false` |

### Examples

```bash
# Predict Restricted compliance for all workloads in production namespace
kubescape predict pss -n production

# Check if a namespace is ready for Baseline enforcement
kubescape predict pss -n staging --level Baseline

# Check a specific workload before applying hardening changes
kubescape predict pss -n production --workload Deployment/web-api

# Find which namespaces in the cluster are ready to enforce Restricted
kubescape predict pss --all-namespaces --level Restricted

# Predict compliance for local YAML manifest files
kubescape predict pss ./manifests/

# Predict compliance for manifests read from stdin, such as a rendered Helm chart
# (pipefail makes a failed helm template fail the pipeline)
set -o pipefail
helm template ./chart | kubescape predict pss -

# Output machine-readable JSON report
kubescape predict pss -n production -f json -o pss-report.json

# Generate JUnit XML report for CI/CD pipeline gating
kubescape predict pss ./deploy/ -f junit -o pss-results.xml

# Generate SARIF report for GitHub Code Scanning integration
kubescape predict pss ./k8s/ -f sarif -o pss.sarif
```

### Exit Codes

- `0`: All evaluated workloads pass at the target PSS level.
- `1`: One or more workloads fail the target PSS level, or an error occurred.

---

## kubescape prerequisites

Check prerequisites for installing the Kubescape Operator in a cluster.

### Synopsis

```bash
kubescape prerequisites [--kubeconfig <path>]
```

### Flags

| Flag | Short | Default | Description |
|---|---|---|---|
| `--kubeconfig` | - | - | Path to the kubeconfig file. If not set, in-cluster config is used when running inside a cluster; otherwise `$KUBECONFIG`, then `$HOME/.kube/config`. Ignored when running inside a cluster, where in-cluster configuration takes precedence. |
| `--kube-context` | - | - | Kubernetes context to use (global flag). Honored only outside a cluster; defaults to the context's current-context. |

### Examples

```bash
# Check prerequisites for installing Kubescape Operator in the current cluster
# (uses in-cluster config inside a cluster, or $KUBECONFIG / $HOME/.kube/config outside)
kubescape prerequisites

# Check prerequisites using a specific kubeconfig file
kubescape prerequisites --kubeconfig /path/to/kubeconfig

# Check prerequisites in another context of the kubeconfig
kubescape prerequisites --kube-context staging
```

---

## kubescape version

Display version information.

### Synopsis

```bash
kubescape version [--format text|json|yaml]
```

### Flags

| Flag | Short | Default | Description |
|---|---|---|---|
| `--format` | `-f` | `text` | Output format. Supported: `text`, `json`, `yaml` |

### Examples

```bash
# Default human-readable output
kubescape version

# Machine-readable JSON output (safe to pipe to jq)
kubescape version --format json
# {"version":"v3.x.x","commit":"abc123","date":"2024-01-15"}

# Machine-readable YAML output
kubescape version --format yaml
# commit: abc123
# date: "2024-01-15"
# version: v3.x.x
```

---

## kubescape completion

Generate shell completion scripts.

### Synopsis

```bash
kubescape completion <shell>
```

### Supported Shells

- `bash`
- `zsh`
- `fish`
- `powershell`

### Examples

```bash
# Bash
kubescape completion bash > /etc/bash_completion.d/kubescape

# Zsh
kubescape completion zsh > "${fpath[1]}/_kubescape"

# Fish
kubescape completion fish > ~/.config/fish/completions/kubescape.fish
```

---

## Environment Variables

Kubescape respects the following environment variables (the HTTP server reads [more of its own](../httphandler/README.md#environment-variables)):

| Variable | Description |
|----------|-------------|
| `KS_ACCOUNT_ID` | Default account ID |
| `KS_CACHE_DIR` | Cache directory path |
| `KS_LOGGER` | Log level |
| `KS_LOGGER_NAME` | Logger name |
| `KS_SKIP_UPDATE_CHECK` | Set to `true` to skip the version check that `scan` and `version` send to `version-check.ks-services.co` (see [Actors and actions](architecture.md#actors-and-actions) for what it sends). `update` checks regardless, since checking for a release is what it is for. `KUBESCAPE_SKIP_UPDATE_CHECK` is the deprecated name |
| `KUBECONFIG` | Path to kubeconfig file |
| `KUBESCAPE_MASTER_KEY` | Master key passphrase (at least 16 bytes) used to encrypt and decrypt report metadata. Set either this or `KUBESCAPE_MASTER_KEY_HEX`, not both |
| `KUBESCAPE_MASTER_KEY_HEX` | The same master key, hex-encoded (for example the output of `openssl rand -hex 32`). At least 16 bytes once decoded |
| `KUBESCAPE_MAX_FILE_SIZE` | Maximum file size in bytes for local manifest, Kustomize, Terraform, cache, and Helm chart reads (default: `33554432` / 32 MiB). In Helm chart directories, it applies to every regular file not excluded by `.helmignore` (including non-template assets and packaged `.tgz` dependencies). It also applies to top-level `.tgz` chart archives and each of their entries. Helm also enforces a separate 100 MiB limit on the total decompressed chart size, even when every entry meets the configured limit. Helm rejects non-ignored loose files in chart directories and entries inside packaged `charts/*.tgz` dependencies over 5 MiB regardless of this setting, so repackage any dependency containing an oversized entry |
| `HTTPS_PROXY` | HTTPS proxy URL |
| `HTTP_PROXY` | HTTP proxy URL |
| `NO_PROXY` | Hosts to exclude from proxy |
| `KUBESCAPE_PARTITION_STORE` | Partition store backend: `disk` (default) or `memory`. |
| `KUBESCAPE_SPILL_DIR` | Base directory for the on-disk partition store (spill files). When unset, the OS temporary directory is used. Must be writable; if the disk store cannot be created, Kubescape logs a warning and falls back to an in-memory store, which can OOM on large clusters. See [Resource Streaming Implementation](STREAMING_IMPLEMENTATION.md). |

---

## Exit Codes

| Code | Description |
|------|-------------|
| `0` | Success |
| `1` | Failure (threshold exceeded, scan failed, etc.) |
| `2` | `--kube-contexts` only: a cluster could not be scanned, or a report could not be written. See [scanning a fleet of clusters](fleet-scanning.md#exit-code). |

---

## See Also

- [Getting Started Guide](getting-started.md)
- [Architecture](architecture.md)
- [Troubleshooting](troubleshooting.md)
- [MCP Server Documentation](mcp-server.md)
- [Pod Security Standards Predictor](pss-predictor.md)

### Live network policy collection

Live cluster scans include `networkPolicySources` in posture JSON. Each
Cilium or Calico API group and kind has a collection `state` and an
`observed` count. A checked source was listed completely. An absent source
was missing from successful discovery. Forbidden, failed and incomplete
sources may contain additional policies. Both Calico APIs can expose the
same policy, so counts are per source. Collection identifies policies
whose semantics Kubescape cannot evaluate.
