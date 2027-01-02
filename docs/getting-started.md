# Getting started with Kubescape

Kubescape can run as a command line tool on a client, as an operator inside a cluster, as part of your CI/CD process, or more.  

The best way to get started with Kubescape is to download it to the machine you use to manage your Kubernetes cluster.

## Table of Contents

- [Install Kubescape](#install-kubescape)
- [Run your first scan](#run-your-first-scan)
- [Usage](#usage)
  - [Misconfigurations Scanning](#misconfigurations-scanning)
    - [Output Formats](#output-formats)
    - [Compliance Score](#compliance-score)
    - [Scan Coverage](#scan-coverage)
  - [Image Scanning](#image-scanning)
  - [Auto-Fix Misconfigurations](#auto-fix-misconfigurations)
  - [Image Patching](#image-patching)
  - [Validating Admission Policies (VAP)](#validating-admission-policies-vap)
  - [Pod Security Standards (PSS) Prediction](#pod-security-standards-pss-prediction)
  - [MCP Server (AI Integration)](#mcp-server-ai-integration)
  - [Configuration Management](#configuration-management)
- [Offline/Air-gapped Support](#offlineair-gapped-environment-support)
- [Other Ways to Use Kubescape](#other-ways-to-use-kubescape)
- [Tutorial Videos](#tutorial-videos)

## Install Kubescape

```bash
script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script"
```

(We're a security product; please read the file before you run it!)

You can also check [other installation methods](installation.md)

## Run your first scan

```bash
kubescape scan
```

You will see output like this:

```bash
Kubescape security posture overview for cluster: minikube

In this overview, Kubescape shows you a summary of your cluster security posture, including the number of users who can perform administrative actions. For each result greater than 0, you should evaluate its need, and then define an exception to allow it. This baseline can be used to detect drift in future.

Control plane
╭────┬─────────────────────────────────────┬──────────────────────────────────────────────╮
│    │ Control Name                        │ Docs                                         │
├────┼─────────────────────────────────────┼──────────────────────────────────────────────┤
│ ✅ │ API server insecure port is enabled │ https://kubescape.io/docs/controls/c-0005/   │
│ ❌ │ Anonymous access enabled            │ https://kubescape.io/docs/controls/c-0262/   │
│ ❌ │ Audit logs enabled                  │ https://kubescape.io/docs/controls/c-0067/   │
│ ✅ │ RBAC enabled                        │ https://kubescape.io/docs/controls/c-0088/   │
│ ❌ │ Secret/etcd encryption enabled      │ https://kubescape.io/docs/controls/c-0066/   │
╰────┴─────────────────────────────────────┴──────────────────────────────────────────────╯

Access control
╭─────────────────────────────────────────────────┬───────────┬────────────────────────────────────╮
│ Control Name                                    │ Resources │ View Details                       │
├─────────────────────────────────────────────────┼───────────┼────────────────────────────────────┤
│ Cluster-admin binding                           │     1     │ $ kubescape scan control C-0035 -v │
│ Data Destruction                                │     6     │ $ kubescape scan control C-0007 -v │
│ Exec into container                             │     1     │ $ kubescape scan control C-0002 -v │
│ List Kubernetes secrets                         │     6     │ $ kubescape scan control C-0015 -v │
│ Minimize access to create pods                  │     2     │ $ kubescape scan control C-0188 -v │
│ Minimize wildcard use in Roles and ClusterRoles │     1     │ $ kubescape scan control C-0187 -v │
│ Portforwarding privileges                       │     1     │ $ kubescape scan control C-0063 -v │
│ Validate admission controller (mutating)        │     0     │ $ kubescape scan control C-0039 -v │
│ Validate admission controller (validating)      │     0     │ $ kubescape scan control C-0036 -v │
╰─────────────────────────────────────────────────┴───────────┴────────────────────────────────────╯

Secrets
╭─────────────────────────────────────────────────┬───────────┬────────────────────────────────────╮
│ Control Name                                    │ Resources │ View Details                       │
├─────────────────────────────────────────────────┼───────────┼────────────────────────────────────┤
│ Applications credentials in configuration files │     1     │ $ kubescape scan control C-0012 -v │
╰─────────────────────────────────────────────────┴───────────┴────────────────────────────────────╯

Network
╭────────────────────────┬───────────┬────────────────────────────────────╮
│ Control Name           │ Resources │ View Details                       │
├────────────────────────┼───────────┼────────────────────────────────────┤
│ Missing network policy │    13     │ $ kubescape scan control C-0260 -v │
╰────────────────────────┴───────────┴────────────────────────────────────╯

Workload
╭─────────────────────────┬───────────┬────────────────────────────────────╮
│ Control Name            │ Resources │ View Details                       │
├─────────────────────────┼───────────┼────────────────────────────────────┤
│ Host PID/IPC privileges │     2     │ $ kubescape scan control C-0038 -v │
│ HostNetwork access      │     1     │ $ kubescape scan control C-0041 -v │
│ HostPath mount          │     1     │ $ kubescape scan control C-0048 -v │
│ Non-root containers     │     6     │ $ kubescape scan control C-0013 -v │
│ Privileged container    │     1     │ $ kubescape scan control C-0057 -v │
╰─────────────────────────┴───────────┴────────────────────────────────────╯

Highest-stake workloads
────────────────────────
High-stakes workloads are defined as those which Kubescape estimates would have the highest impact if they were to be exploited.

1. namespace: gadget, name: gadget, kind: DaemonSet
   '$ kubescape scan workload DaemonSet/gadget --namespace gadget'
2. namespace: kafka, name: my-cluster-kafka-0, kind: Pod
   '$ kubescape scan workload Pod/my-cluster-kafka-0 --namespace kafka'
3. namespace: kafka, name: my-cluster-zookeeper-0, kind: Pod
   '$ kubescape scan workload Pod/my-cluster-zookeeper-0 --namespace kafka'

Compliance Score
────────────────
The compliance score is calculated by multiplying control failures by the number of failures against supported compliance frameworks. Remediate controls, or configure your cluster baseline with exceptions, to improve this score.

* MITRE: 77.39%
* NSA: 69.97%

View a full compliance report by running '$ kubescape scan framework nsa' or '$ kubescape scan framework mitre'

What now?
─────────
* Run one of the suggested commands to learn more about a failed control failure
* Scan a workload with '$ kubescape scan workload' to see vulnerability information
* Install Kubescape in your cluster for continuous monitoring and a full vulnerability report: https://github.com/kubescape/helm-charts/tree/main/charts/kubescape-operator

```

# Usage

Capabilities
* Scan Kubernetes clusters for misconfigurations
* Scan Kubernetes YAML files/Helm charts for misconfigurations
* Scan container images for vulnerabilities

## Misconfigurations Scanning
Scan Kubernetes clusters, YAML files, Helm charts for misconfigurations.
Kubescape will highlight the misconfigurations and provide remediation steps.
The misconfigurations are based on multiple frameworks (including [NSA-CISA](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/2716980/nsa-cisa-release-kubernetes-hardening-guidance/), [MITRE ATT&CK®](https://www.microsoft.com/security/blog/2021/03/23/secure-containerized-environments-with-updated-threat-matrix-for-kubernetes/) and the [CIS Benchmark](https://www.cisecurity.org/benchmark/kubernetes)).

### Examples

#### Scan a running Kubernetes cluster:

```bash
kubescape scan
```

> **Note**  
> For certain controls, Kubescape collects node-level data from the cluster. By default it auto-detects node-agent CRDs and uses a CRD-based host sensor when available; run `kubescape scan --host-scan=false` to disable host data collection. The deprecated `--enable-host-scan` daemonset deployment is removed — use the [Kubescape operator](https://github.com/kubescape/helm-charts/tree/main/charts/kubescape-operator) for the managed alternative. [Read more about host scanning](https://kubescape.io/docs/components/host-sensor/).

#### Scan NSA framework
Scan a running Kubernetes cluster with the [NSA framework](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/2716980/nsa-cisa-release-kubernetes-hardening-guidance/):

```bash
kubescape scan framework nsa
```

#### Scan MITRE framework
Scan a running Kubernetes cluster with the [MITRE ATT&CK® framework](https://www.microsoft.com/security/blog/2021/03/23/secure-containerized-environments-with-updated-threat-matrix-for-kubernetes/):

```bash
kubescape scan framework mitre
```

#### Scan a control
Scan for a specific control, using the control name or control ID. [See the list of controls](https://kubescape.io/docs/controls/).

```bash
kubescape scan control c-0005 -v
```

#### Use an alternative kubeconfig file

```bash
kubescape scan --kubeconfig cluster.conf
```

#### Scan specific namespaces

```bash
kubescape scan --include-namespaces development,staging,production
```

#### Exclude certain namespaces

```bash
kubescape scan --exclude-namespaces kube-system,kube-public
```

#### Scan local YAML files
```sh
kubescape scan /path/to/directory-or-file
```

Take a look at the [example](https://youtu.be/Ox6DaR7_4ZI).

#### Scan git repository
Scan Kubernetes manifest files from a Git repository:

```bash
kubescape scan https://github.com/kubescape/kubescape
```

#### Scan with exceptions

```bash
kubescape scan --exceptions examples/exceptions/exclude-kube-namespaces.json
```

Objects matched by a `disable` exception are presented as passed with
exceptions instead of failed. For evaluated findings, an `alertOnly` exception
acknowledges a finding, but the object remains failed and continues
contributing to the compliance score. Manual-review controls have separate
status handling.

In SARIF output (`--format sarif`), a finding removed by a `disable` exception
stays in the report as a suppressed result: it keeps its rule, location and
fingerprint and carries an `external` suppression with status `accepted`, whose
justification is the exception's `reason` (or its name). Code-scanning
platforms that honor SARIF suppressions show it as dismissed. A finding
acknowledged by an `alertOnly` exception is not suppressed; the exception's
name and expiration date are added to the result's `properties`.

[See more examples about exceptions.](../examples/exceptions/README.md)

#### Scan Helm charts

Kubescape automatically detects a Helm chart directory by the 
presence of a `Chart.yaml` file.
 ```bash
    kubescape scan /path/to/helm/chart/directory
 ```
> **Note**  
> Kubescape will load the default `values.yaml` file. To use a 
> custom values file, use the `--values` flag. You can also set
> single values with `--set`, `--set-string` and `--set-file`.
 ```bash
    kubescape scan /path/to/helm/chart/directory --values my-values.yaml --set image.tag=1.2.3
 ```

Helm scans render only dependencies already vendored in `charts/` (unpacked
charts or `.tgz` archives). Kubescape does not fetch or update Helm dependencies,
resolve repository aliases or `file://` sources, or write `Chart.lock` or chart
files. This also applies when a lockfile is absent. Missing dependencies produce
a warning. Kubescape attempts to render the available templates, but a missing
dependency—for example, a library providing a required template helper—can
prevent the entire chart from rendering, leaving it without rendered workloads
to scan.

Vendored dependencies are rendered the way `helm template` renders them: a
dependency that its `condition` or `tags` disable in the values is not rendered
or scanned, a dependency with an `alias` is rendered under that alias and reads
the values under the alias's key, and `import-values` are applied. Resources
rendered for an alias are reported against the dependency's template file in
`charts/`.

To include dependencies, review their sources and explicitly prepare the chart
with Helm before scanning, for example `helm dependency build /path/to/chart/`.
That Helm command can access the network and modify the chart directory.

Every regular file in a scanned Helm chart directory that is not excluded by
`.helmignore`—including non-template assets and packaged `.tgz` dependencies—must
be within `KUBESCAPE_MAX_FILE_SIZE` (default 32 MiB). Top-level `.tgz` chart
archives and each of their entries must also fit within this limit. Helm also
enforces a separate 100 MiB limit on the total decompressed chart size. A chart
can exceed that limit even if every entry fits within `KUBESCAPE_MAX_FILE_SIZE`.
Helm rejects any non-ignored loose file in a chart directory or any
individual entry inside a packaged `charts/*.tgz` dependency larger than 5 MiB
regardless of `KUBESCAPE_MAX_FILE_SIZE`, so raising the environment variable
above 5 MiB does not allow oversized loose files or oversized `charts/*.tgz`
dependency entries; `KUBESCAPE_MAX_FILE_SIZE` only tightens those limits below
5 MiB or bounds top-level `.tgz` archives and their entries. Use `.helmignore`
to exclude large non-chart assets or whole dependencies; root `.helmignore` rules
do not exclude individual entries inside `charts/*.tgz` archives, so repackage a
dependency without the oversized entry when a scan fails for that reason.

#### Scan a Kustomize directory

Kubescape automatically detects a Kustomize directory by the 
presence of a `kustomization.yaml`, `kustomization.yml`, or `kustomization` file.
```bash
kubescape scan /path/to/kustomize/directory
```
> **Note**  
> Kubescape will generate Kubernetes YAML objects using the 
> `kustomization.yaml` file and scan them for security.
> A broader directory scan also builds nested Kustomizations.
> If a directory contains both `Chart.yaml` and 
> `kustomization.yaml`, Kubescape will treat it as a Helm chart.

A scanned Kustomization is untrusted input, so a scan confines the Kustomize
build:

- A Kustomization that sets `helmGlobals.configHome` (or the deprecated
  `helmHome`) is refused. Kustomize passes that value to Helm as its config and
  data home, which lets the scanned repository ship a Helm downloader plugin and
  have `helm pull` run it. With no `configHome`, Helm runs with a throwaway
  temporary home that no repository file can populate.
- Remote `resources`, `bases` and `components` (http(s) URLs or Git references),
  and remote `helmCharts[].repo` repositories, are not fetched. A nested
  Kustomization that needs one is skipped with a warning and the rest of the scan
  continues; an explicitly scanned Kustomization that needs one fails.

To allow a scan to fetch the remote resources, bases, components and Helm chart
repositories a Kustomization declares, pass
`--enable-kustomize-remote-resources`. Use it only on source you trust to build,
since the fetched content is rendered and scanned. `helmGlobals.configHome` stays
refused even with this flag.

#### Trigger in cluster components for scanning your cluster

If the [kubescape-operator](https://github.com/kubescape/helm-charts/tree/main/charts/kubescape-operator#readme) is installed in your cluster, you can trigger scanning of the in cluster components from the kubescape CLI.

Trigger configuration scanning:
```bash
kubescape operator scan configurations
```

Trigger vulnerabilities scanning:
```bash
kubescape operator scan vulnerabilities
```

#### Compliance Score

We offer two important metrics to assess compliance:

- Control Compliance Score: This score measures the compliance of individual controls within a framework. It is calculated by evaluating the ratio of resources that passed to the total number of resources evaluated against that control. To check against a threshold, use the resource or control view:
    ```bash
    kubescape scan --view resource  --compliance-threshold <SCORE_VALUE[float32]>
    kubescape scan --view control   --compliance-threshold <SCORE_VALUE[float32]>
    kubescape scan control <CONTROL_ID> --compliance-threshold <SCORE_VALUE[float32]>
    ```
- Framework Compliance Score: This score provides an overall assessment of your cluster's compliance with a specific framework. It is calculated by averaging the Control Compliance Scores of all controls within the framework.
    ```bash
    kubescape scan framework <FRAMEWORK_NAME> --compliance-threshold <SCORE_VALUE[float32]>
    ```

`--compliance-threshold` (compliance score) applies to the framework/control
subcommands and to `--view resource|control`. The default
`kubescape scan <path>` (security view) does not evaluate against
these score thresholds, so use one of the forms above when you want
the exit code to reflect the score.

### Output Formats

Kubescape supports various output formats for human consumption and CI/CD integration. All formats include or reflect [scan coverage and diagnostic skip reasons](scan-coverage.md) when controls cannot be evaluated.

#### JSON

```bash
kubescape scan --format json --output results.json
```

#### JUnit XML

```bash
kubescape scan --format junit --output results.xml
```

#### SARIF

SARIF is a standard format for the output of static analysis tools. It is supported by many tools, including GitHub Code Scanning and Azure DevOps. [Read more about SARIF](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support).

```bash
kubescape scan --format sarif --output results.sarif
```
> **Note**
> A resource read from a running cluster has no source file, so its SARIF location is a virtual resource identifier, `cluster/<namespace>/<kind>/<name>.yaml` (`_cluster` takes the place of the namespace for cluster-scoped resources). These identifiers are not files in your repository, every result points at line 1, and no fixes are included. To get findings on real file locations, with suggested fixes, scan the manifests instead.

#### Markdown

```bash
kubescape scan --format markdown --output report.md
```

#### HTML

```bash
kubescape scan --format html --output results.html
```

#### PDF

```bash
kubescape scan --format pdf --output report.pdf
```

#### CSV

```bash
kubescape scan --format csv --output report.csv
```

#### Scan Coverage

When controls cannot be evaluated (e.g., due to missing API resources, lack of RBAC permissions, or configuration rules), Kubescape surfaces scan coverage information alongside the compliance score across all output formats. For full details on coverage metrics, degraded scan indicators, and how each format presents skipped controls, see the [Scan Coverage documentation](scan-coverage.md).

## Offline/air-gapped environment support

It is possible to run Kubescape offline!  Check out our [video tutorial](https://youtu.be/IGXL9s37smM).

### Download all artifacts

1. Download the controls and save them in the local directory.  If no path is specified, they will be saved in `~/.kubescape`.

   ```bash
   kubescape download artifacts --output path/to/local/dir
   ```

2. Copy the downloaded artifacts to the offline system.

3. Inspect the local frameworks and controls, then scan with the same artifacts:

   ```bash
   kubescape list frameworks --use-artifacts-from path/to/local/dir
   kubescape list controls --use-artifacts-from path/to/local/dir
   kubescape list controls --use-artifacts-from path/to/local/dir --framework NSA --search container
   kubescape scan --use-artifacts-from path/to/local/dir
   ```

   See [offline policy listing](cli-reference.md#offline-policy-listing) for the supported flags.

### Download a single artifact

You can also download a single artifact, and scan with the `--use-from` flag:

1. Download and save in a file. If no file name is specified, the artifact will be saved as `~/.kubescape/<framework name>.json`.

    ```bash
    kubescape download framework nsa --output /path/nsa.json
    ```

2. Copy the downloaded artifacts to the offline system.

3. Scan using the downloaded framework:

    ```bash
    kubescape scan framework nsa --use-from /path/nsa.json
    ```
## Image scanning

Kubescape can scan container images for vulnerabilities.  It uses [Grype](https://github.com/anchore/grype) to scan the images.

### Examples

#### Scan image

```bash
kubescape scan image nginx:1.19.6
```

#### Scan image from a private registry

```bash
kubescape scan image --username myuser --password mypassword myregistry/nginx:1.19.6
```

#### Scan image and see full report
    
```bash
kubescape scan image nginx:1.19.6 -v
```

## Other ways to use Kubescape

### Scan periodically using Helm 

We publish [a Helm chart](https://github.com/kubescape/helm-charts) for our in-cluster components. [Please follow the instructions here](https://kubescape.io/docs/install-operator/)

### VS Code Extension 

![Visual Studio Marketplace Downloads](https://img.shields.io/visual-studio-marketplace/d/kubescape.kubescape?label=VScode) ![Open VSX](https://img.shields.io/open-vsx/dt/kubescape/kubescape?label=openVSX&color=yellowgreen)

Scan your YAML files while writing them using our [VS Code extension](https://github.com/kubescape/vscode-kubescape).

### Lens Extension

View Kubescape scan results directly in the [Lens IDE](https://k8slens.dev/) using the [Kubescape Lens extension](https://github.com/kubescape/lens-extension).

## Playground

Experiment with Kubescape in the [Kubescape playground](https://killercoda.com/saiyampathak/scenario/kubescape): this scenario will install a K3s cluster and Kubescape.  You can start with any of the `kubescape scan` commands in the [examples](#examples).

## Auto-Fix Misconfigurations

Kubescape can automatically fix misconfigurations found in your Kubernetes manifest files.

### Usage

```bash
# First, scan and save results to JSON
kubescape scan /path/to/manifests --format json --output results.json

# Then apply fixes based on the scan results
kubescape fix results.json
```

### Options

| Flag | Description |
|------|-------------|
| `--dry-run` | Preview changes without applying them |
| `--no-confirm` | Apply fixes without confirmation prompts |
| `-i`, `--interactive` | Show each resource's changes and ask before fixing it. With `--dry-run`, `--no-confirm`, `--output-dir`, `--output-patch` or a cluster scan, the changes are shown without asking |
| `--output-dir` | Write the fixes into this directory instead: fixed copies of the manifest files (originals untouched), or one patched manifest per resource for a cluster scan |
| `--output-patch` | Write the fixes for manifest files to this file as one unified diff instead of changing them. Apply it with `git apply` from the scanned directory. The manifests are never modified |
| `--skip-user-values` | Skip changes that require user-defined values (default: true) |

### Example

```bash
# Preview fixes without applying
kubescape fix results.json --dry-run

# Apply fixes without prompts (useful for CI/CD)
kubescape fix results.json --no-confirm

# Export the fixes as a patch to review first, leaving the manifests untouched
kubescape fix results.json --output-patch remediation.patch
git apply remediation.patch
```

You can also fix a cluster scan. There are no manifests to rewrite in that case,
so the patched YAML is printed for you to review and apply yourself:

```bash
kubescape scan --format json --output cluster.json
kubescape fix cluster.json | kubectl apply -f -
```

Scan reports redact container environment variables and Secret/ConfigMap data,
so resources carrying those are declined rather than emitted with placeholder
values — each is listed with its reason. See the
[CLI reference](cli-reference.md#cluster-scans) for the full list.

> **Warning**  
> When fixing manifest files, the fix command modifies them in-place. Always
> review changes or use `--dry-run` first. This includes
> [fields that are removed](cli-reference.md#removing-fields), such as
> `hostNetwork`. Fixing a cluster scan never writes to
> your files or your cluster — it only prints the manifests.

## Image Patching

Kubescape can patch container images to fix OS-level vulnerabilities using [Copacetic](https://github.com/project-copacetic/copacetic) and [BuildKit](https://github.com/moby/buildkit).

### Prerequisites

- Docker daemon installed and running
- BuildKit daemon installed

### Usage

```bash
# Start buildkitd (if not already running)
sudo buildkitd &

# Patch an image
sudo kubescape patch --image docker.io/library/nginx:1.22
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `-i, --image` | Image name to patch (required) | - |
| `-t, --tag` | Tag for the patched image | `<image>-patched` |
| `-a, --address` | BuildKit daemon address | none (auto-detects local docker daemon, falling back to `unix:///run/buildkit/buildkitd.sock`) |
| `--timeout` | Patching timeout | `5m` |
| `-u, --username` | Registry username | - |
| `-p, --password` | Registry password | - |
| `-v, --verbose` | Show detailed output | `false` |

### Example without sudo

```bash
export BUILDKIT_VERSION=v0.11.4
export BUILDKIT_PORT=8888

# Start BuildKit in Docker
docker run --detach --rm --privileged \
  -p 127.0.0.1:$BUILDKIT_PORT:$BUILDKIT_PORT/tcp \
  --name buildkitd \
  --entrypoint buildkitd \
  "moby/buildkit:$BUILDKIT_VERSION" \
  --addr tcp://0.0.0.0:$BUILDKIT_PORT

# Patch using TCP connection
kubescape patch -i nginx:1.22 -a tcp://0.0.0.0:$BUILDKIT_PORT
```

> **Note**  
> Image patching can only fix OS-level vulnerabilities, not application-level ones.

For more details, see the [Patch Command Documentation](../cmd/patch/README.md).

## Validating Admission Policies (VAP)

Kubescape can help manage Kubernetes [Validating Admission Policies](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/) using CEL (Common Expression Language).

### Deploy the Policy Library

Install the Kubescape CEL admission policy library:

```bash
kubescape vap deploy-library | kubectl apply -f -
```

This deploys:
- Policy configuration CRD
- Basic control configurations
- Kubescape validating admission policies

### Create Policy Bindings

Bind policies to specific resources:

```bash
kubescape vap create-policy-binding \
  --name my-policy-binding \
  --control C-0016 \
  --namespace my-namespace | kubectl apply -f -
```

### Options for `create-policy-binding`

| Flag | Description | Required |
|------|-------------|----------|
| `-n, --name` | Name of the policy binding | Yes |
| `-c, --control` | Kubescape control ID to bind, e.g. `C-0057`; binds that control's policy by its name in the library embedded in kubescape, which `vap deploy-library` installs by default. After `deploy-library --from-release`, check that the installed policy has the same name | One of `--control` or `--policy` |
| `-p, --policy` | Exact name of an installed ValidatingAdmissionPolicy, e.g. `kubescape-c-0057-privileged-container-denied`. Not a control ID: a binding to a name no policy has enforces nothing | One of `--control` or `--policy` |
| `--namespace` | Namespace selector (can be repeated) | No |
| `--label` | Label selector in `key=value` format | No |
| `-a, --action` | Action on failure: `Deny`, `Audit`, `Warn` (can be repeated; `Deny` and `Warn` cannot be combined) | No (default: `Deny`) |
| `-r, --parameter-reference` | Parameter reference object name | No |

### Example

```bash
# Report on non-compliant resources in production first
kubescape vap create-policy-binding \
  --name privileged-containers \
  --control C-0057 \
  --namespace production \
  --action Audit --action Warn | kubectl apply -f -

# Once the findings look right, switch the same binding to Deny
kubescape vap create-policy-binding \
  --name privileged-containers \
  --control C-0057 \
  --namespace production \
  --action Deny | kubectl apply -f -
```

## Pod Security Standards (PSS) Prediction

Predict which workloads would fail or break under Kubernetes Pod Security Standards (Privileged, Baseline, Restricted) enforcement without modifying admission control:

```bash
# Predict Restricted compliance for a namespace
kubescape predict pss -n production

# Check if a namespace is ready for Baseline enforcement
kubescape predict pss -n staging --level Baseline

# Scan local YAML manifests
kubescape predict pss ./manifests/

# Output machine-readable JSON or JUnit XML for CI/CD
kubescape predict pss ./manifests/ -f junit -o pss-results.xml
```

For more details, see the [PSS Predictor Guide](pss-predictor.md).

## MCP Server (AI Integration)

Kubescape provides an MCP (Model Context Protocol) server for AI assistant integration, allowing natural language queries about your cluster's security posture.

### Prerequisites

- Kubescape operator installed in your cluster
- kubectl configured with cluster access

### Start the Server

```bash
kubescape mcpserver
```

### Available Tools

The MCP server exposes these tools to AI assistants:

| Tool | Description |
|------|-------------|
| `list_vulnerability_manifests` | Discover vulnerability scan results |
| `list_vulnerabilities_in_manifest` | List CVEs in a specific manifest |
| `list_vulnerability_matches_for_cve` | Get details for a specific CVE |
| `list_configuration_security_scan_manifests` | List configuration scan results |
| `get_configuration_security_scan_manifest` | Get configuration scan details |
| `predict_pss_compliance` | Predict Pod Security Standards compliance |

### Integration with Claude Desktop

Add to your Claude Desktop configuration:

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

For more details, see the [MCP Server Documentation](mcp-server.md).

## Configuration Management

Manage Kubescape's cached configurations:

```bash
# View current configuration
kubescape config view

# Set account ID
kubescape config set accountID <your-account-id>

# Set cloud report URL
kubescape config set cloudReportURL <url>

# Delete cached configuration
kubescape config delete
```

## Tutorial videos

* [Kubescape overview](https://youtu.be/wdBkt_0Qhbg)
* [How to secure Kubernetes clusters with Kubescape](https://youtu.be/ZATGiDIDBQk)
* [Scan Kubernetes YAML files](https://youtu.be/Ox6DaR7_4ZI)
* [Scan container image registry](https://youtu.be/iQ_k8EnK-3s)
* [Scan Kubescape on an air-gapped environment (offline support)](https://youtu.be/IGXL9s37smM)
* [Managing exceptions in ARMO Platform](https://youtu.be/OzpvxGmCR80)
* [Configure and run customized frameworks](https://youtu.be/12Sanq_rEhs)
* Customize control configurations: 
  - [Kubescape CLI](https://youtu.be/955psg6TVu4) 
  - [ARMO Platform](https://youtu.be/lIMVSVhH33o)
