# Kubescape MCP Server

The Kubescape MCP (Model Context Protocol) Server enables AI assistants to query your Kubernetes cluster's security posture using natural language. It exposes Kubescape's vulnerability and configuration scan data through the [MCP protocol](https://modelcontextprotocol.io/).

## Overview

The MCP server allows AI assistants (like Claude, ChatGPT, or custom AI tools) to:

- List and query vulnerability manifests for images and workloads
- Retrieve CVE details and vulnerability matches
- Look up the packages in image SBOMs
- Access configuration security scan results
- Provide security recommendations based on real cluster data

## Prerequisites

Before using the MCP server, you need:

1. **Kubescape Operator installed in your cluster** - The MCP server reads data from Custom Resources created by the operator
2. **kubectl configured** - With access to the cluster running the Kubescape operator
3. **Kubescape CLI** - Version 3.x or later

### Installing the Kubescape Operator

```bash
helm repo add kubescape https://kubescape.github.io/helm-charts/
helm repo update

helm upgrade --install kubescape kubescape/kubescape-operator \
  --namespace kubescape \
  --create-namespace \
  --set capabilities.vulnerabilityScan=enable \
  --set capabilities.configurationScan=enable
```

Wait for the operator to complete initial scans:

```bash
kubectl -n kubescape get vulnerabilitymanifests
kubectl get workloadconfigurationscansummaries -A
```

Configuration scans are stored as summaries (`list_configuration_security_scan_summaries`, `failing_resources_by_control`). The full scan manifests (`list_configuration_security_scan_manifests`, `get_configuration_security_scan_manifest`) are stored only when continuous scanning is enabled with `--set capabilities.continuousScan=enable`.

*(Note: `scan_image` runs on-demand container image vulnerability scans against remote registries without requiring a Kubernetes cluster or the Kubescape Operator.)*

## Starting the MCP Server

```bash
kubescape mcpserver
```

The server starts and communicates via stdio, making it compatible with MCP-enabled AI tools.

To restrict local file and Infrastructure-as-Code (IaC) scans to an authorized root directory, use the `--workspace` flag or set the `KUBESCAPE_WORKSPACE_DIR` environment variable:

```bash
kubescape mcpserver --workspace /path/to/project
```

When workspace containment is enabled, local scanning tools (`scan_local_iac`, `scan_local_iac_controls`, and `scan_workload` with `path`) validate that all scanned files and targets remain within the workspace boundary. Any attempt to traverse out of the workspace via parent directory references (`../`) or escaping symlinks is immediately rejected with an `INVALID_ARGUMENT` error. If omitted, the server operates in unconstrained mode and logs a warning on startup.

### Windows workspace paths when upgrading

A workspace path that starts with a single slash or backslash and has no drive
letter is relative to the root of the process's current drive, not its current
directory. An older version could select a different directory for this
spelling. The MCP server warns at startup if it sees this setting.

Before upgrading, check which directory you intend to allow. Update
`--workspace` or `KUBESCAPE_WORKSPACE_DIR` to that directory's
drive-qualified absolute path, then restart the server. For example, in
PowerShell:

```powershell
kubescape mcpserver --workspace 'C:\Projects\my-app'
```

To serve clients over HTTP instead, use the SSE transport. It listens on `127.0.0.1` only, on port 8080 unless `--port` says otherwise, and answers `403` to a request whose `Origin` header names another site. Clients that send no `Origin`, such as CLIs, are unaffected:

```bash
kubescape mcpserver --transport sse --port 8080 --workspace /path/to/project
```

## Available Tools

The MCP server exposes the following tools to AI assistants:

### Paging completed scan results

`run_framework_security_scan`, `run_rbac_security_scan`,
`run_network_security_scan`, `scan_controls`, `scan_workload`,
`scan_local_iac`, and `scan_local_iac_controls` return at most 100 failed
resources in their initial response. When more findings exist, the server
retains the completed result and adds `scan_id`, `next_offset`, and
`expires_at`. Findings are ordered by highest failed control severity, with resource ID breaking ties.

Call `get_scan_results` in the **same MCP session** to retrieve subsequent
pages without rescanning:

```json
{"scan_id": "<scan_id from the initial response>", "offset": 100, "limit": 100}
```

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `scan_id` | string | Yes | Identifier returned by a scan |
| `offset` | integer | No | Previous response's `next_offset`; default 0 |
| `limit` | integer | No | Page size from 1 to 100; default 100 |

Every page preserves the original `total_failed`, compliance score, framework,
coverage metadata, and workload warnings. `returned_failed` counts entries on
the current page. `truncated` indicates that the page contains only part of the
complete scan, including on the final page. Follow `next_offset` until it is
absent; do not use `truncated` to decide whether another page exists. An offset
equal to `total_failed` returns an empty page; larger offsets are rejected.

Snapshots expire after 10 minutes. Storage is process-local, limited to 16
snapshots and 32 MiB of serialized scan JSON across sessions; older snapshots
can be evicted before expiry. Restarting the server also removes snapshots.
Expired, evicted, unknown, and other-session IDs all return
`SCAN_RESULTS_UNAVAILABLE`; run the scan again to obtain a new snapshot.

If a result exceeds the retention budget, or a client session is unavailable,
the initial response still returns the first 100 failed resources and a
`pagination_warning`, without continuation fields. Narrow the scan scope in
that case. Scans with at most 100 failures do not create snapshots.

Retention limits bound stored JSON, not peak scan memory or individual resource
size. Reading a snapshot does not refresh its expiry. Snapshot results describe
the completed scan and do not reflect later cluster or manifest changes.

### Vulnerability Tools

#### `list_vulnerability_manifests`

Discover available vulnerability manifests at image and workload levels.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Filter by namespace |
| `level` | string | No | Type of manifests: `"image"`, `"workload"`, or `"both"` (default) |

**Example Response:**
```json
{
  "vulnerability_manifests": {
    "manifests": [
      {
        "type": "workload",
        "namespace": "default",
        "manifest_name": "deployment-nginx-nginx",
        "image-level": false,
        "workload-level": true,
        "image-id": "sha256:abc123...",
        "image-tag": "nginx:1.21",
        "resource_uri": "kubescape://vulnerability-manifests/default/deployment-nginx-nginx"
      }
    ]
  }
}
```

#### `list_vulnerabilities_in_manifest`

List the vulnerabilities (CVEs) found in a specific manifest: one entry per CVE and affected package, most severe first. Results come in pages; long text fields are only included with `include_details`. The full records stay available through the `kubescape://vulnerability-manifests/{namespace}/{manifest_name}` resource.

A workload's filtered report (`list_vulnerability_manifests` with `level: workload`) holds only the vulnerabilities in packages loaded at runtime. For one, the tool also reads the full report of the same image and:
- counts every vulnerability of the image in `counts`, with how many are `loaded`, overall and per severity;
- marks each entry `loaded`: `yes` (in the filtered report), `no` (not in it, and the report was made from the container's completed profile) or `unknown` (otherwise). The report says so itself: `kubescape.io/completion: complete` (the container was watched from its start) and `kubescape.io/profile-status: completed` (the profile had finished learning when kubevuln made the report). The completion alone is not enough, because kubevuln also makes filtered reports while the profile is still learning. `runtime.profiling_complete` shows which case applies;
- names both reports in `runtime`, with a `note` when the image's report is not stored or cannot be listed.

`loaded_only` defaults to `true` for such a report, so the entries are the loaded ones, as before. `loaded_only: false` also lists the image's other vulnerabilities. On any other report, `loaded_only: true` fails with a message that points to the workload reports.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Namespace of the manifest (default: `"kubescape"`) |
| `manifest_name` | string | Yes | Name of the manifest |
| `min_severity` | string | No | Minimum severity: `Critical`, `High`, `Medium`, `Low` or `Negligible` (default: every severity) |
| `fixable_only` | boolean | No | Only vulnerabilities with a fixed version (default: `false`) |
| `loaded_only` | boolean | No | Only vulnerabilities in packages loaded at runtime. Needs a workload's filtered report, where it defaults to `true`; `false` also lists the image's other vulnerabilities |
| `include_details` | boolean | No | Add `description`, `cvss`, `urls`, `advisories` and `data_source` to each entry (default: `false`) |
| `limit` | number | No | Entries per page, 1–500 (default: `100`) |
| `offset` | number | No | Entries to skip; pass the previous `next_offset` (default: `0`) |
| `object_version` | string | No | The `object_version` from a previous page. If the manifest changed since, for example after a rescan, the tool returns `OBJECT_CHANGED` instead of mixing versions; to restart, call again with `offset: 0` and omit `object_version`, then use the `object_version` returned by the new first page |

**Example Response:**
```json
{
  "total": 48,
  "returned": 2,
  "truncated": true,
  "next_offset": 2,
  "vulnerabilities": [
    {
      "id": "CVE-2021-22945",
      "severity": "Critical",
      "package": "curl",
      "version": "7.74.0-1.3+deb11u1",
      "package_type": "deb",
      "fix": {"versions": ["7.74.0-1.3+deb11u2"], "state": "fixed"}
    },
    {
      "id": "CVE-2021-22945",
      "severity": "Critical",
      "package": "libcurl4",
      "version": "7.74.0-1.3+deb11u1",
      "package_type": "deb",
      "fix": {"versions": ["7.74.0-1.3+deb11u2"], "state": "fixed"}
    }
  ]
}
```

Successful responses include the shared [vulnerability summary](#vulnerability-summary).

#### `list_vulnerability_matches_for_cve`

Get detailed information about a specific CVE in a manifest, including affected packages and fix information. Results come in pages, ordered by package (name, version, type, PURL) and then by vulnerability namespace and data source. The response includes `cve_id`, `total`, `returned`, `truncated`, `matches`, `next_offset` when more matches remain, and `object_version`.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Namespace of the manifest (default: `"kubescape"`) |
| `manifest_name` | string | Yes | Name of the manifest |
| `cve_id` | string | Yes | CVE identifier (e.g., `"CVE-2023-12345"`) |
| `limit` | number | No | Matches per page, 1–100 (default: `20`) |
| `offset` | number | No | Matches to skip; pass the previous `next_offset` (default: `0`) |
| `object_version` | string | No | The `object_version` from a previous page. If the manifest changed since, for example after a rescan, the tool returns `OBJECT_CHANGED` instead of mixing versions; to restart, call again with `offset: 0` and omit `object_version`, then use the `object_version` returned by the new first page |

#### `analyze_vulnerability_exposure`

Correlate known image vulnerabilities (from already-scanned `VulnerabilityManifest` objects) with how reachable each workload is: its NetworkPolicy ingress exposure and its external exposure through a Service, Ingress, or Gateway API route. With `include_identity` it also reports the ServiceAccount each vulnerable workload runs as and what the existing RBAC escalation analysis finds for it.

A workload with no vulnerability report of its own (relevancy is off, or its runtime profile is not ready yet) is read from its image's full report, which its `VulnerabilityManifestSummary` names, as `what_to_fix_first` does; a warning lists these workloads, since such a report may include packages that are never loaded. When the summaries cannot be listed, or the report a summary names is missing, a warning says so.

Both `analyze_network_reachability` and `analyze_vulnerability_exposure` discover and list supported Cilium and Calico policy kinds, and the cluster-scoped `policy.networking.k8s.io` kinds (`AdminNetworkPolicy`, `BaselineAdminNetworkPolicy` and `ClusterNetworkPolicy`), which are detected but not evaluated. When an unsupported policy may affect an endpoint, or a policy source could not be fully checked, the affected direction reports `unknown`. The uncertainty contains a reason code and the providers involved. Vulnerability findings retain the Kubernetes NetworkPolicy classification in `network_policy_exposure` or `network_policy_egress_exposure` when the corresponding exposure is uncertain.

StatefulSets with at least one CVE meeting `min_severity` use the labels of live Pods matched by controller UID. Pods in the `Failed` or `Succeeded` phase are excluded; nonterminal Pods with a deletion timestamp remain included during scale-down. If the Pod list contains a different controller UID for the same StatefulSet name and namespace, the response warns that the controller may have changed during analysis and qualifies the finding's exposure reason as unconfirmed for the current controller. Pods with a different controller UID remain excluded. This requires permission to **list Pods** in the requested namespace, or cluster-wide when no namespace is supplied; a failed Pod list returns a tool error. StatefulSets whose CVEs are all below the threshold do not require that read.

If no owned nonterminal Pods are present, analysis uses the pod template and generated identity labels. When NetworkPolicy exposure depends on Pod index generation, it reports the widest result with an uncertainty warning. Fallback external exposure keeps the union of paths with and without index generation and warns if those path sets differ. Observed Pod labels determine Service matches directly, without an index-generation warning.

Results come in pages and carry `total`, `returned`, `truncated`, and `findings`; when `truncated` is `true`, `next_offset` is included for the next page. With `include_details`, each finding includes the CVE `description` when it is non-empty.

Each new analysis recomputes findings from workloads, vulnerability reports, and exposure resources such as Services and NetworkPolicies. Pages do not share a snapshot. Changes between pages can cause a finding to appear twice or be skipped. Identical concurrent requests share one analysis. Because the server matches requests by `offset` as well as the other arguments, even a later page can reuse data read before a change.

The response does not include an inventory version or snapshot identifier. Inventory changes may cause findings to be skipped or repeated even when `total` remains unchanged and no warnings are reported. Clients that require a consistent and complete traversal must establish inventory stability independently of the tool responses. Without such verification, the collected pages should be treated as best-effort results rather than a complete snapshot.

Check warnings on every page for incomplete reads, such as unresolved workloads or missing reports. If reads are incomplete, resolve the failures before retrying. If resources changed or reads were incomplete, wait for the resources to stabilize. At every offset you may request, wait for all matching requests that started before stabilization to finish. Then restart at `offset: 0`. Keep the resources stable and use the same filters throughout.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Restrict to one namespace (default: cluster-wide) |
| `min_severity` | string | No | Minimum severity: `Critical`, `High` (default), `Medium`, `Low`, `Negligible` |
| `limit` | number | No | Findings per page, 1–500 (default: `100`) |
| `offset` | number | No | Findings to skip; pass the previous `next_offset` (default: `0`) |
| `include_details` | boolean | No | Add the CVE `description` to each finding (default: `false`) |
| `include_identity` | boolean | No | Add the `identity` section described below (default `false`) |

When `include_identity` is omitted, `null`, or `false`, no identity keys are added: the response keeps its findings, paging fields, and warnings. A value that is not a boolean returns an `INVALID_ARGUMENT` error.

##### Identity context (`include_identity: true`)

The response gains two keys; `findings` is unchanged and no severity is altered.

- `identity`: one entry per workload that has at least one vulnerability at or above `min_severity`, sorted by namespace, kind, and name. Workloads are matched by their exact namespace, kind, and name from the manifest's workload ID, never by name alone.
- `identity_note`: a reminder of the limits described below.

Each entry has:

| Field | Meaning |
|-------|---------|
| `namespace`, `workload_kind`, `workload_name` | The workload |
| `vulnerabilities` | Its vulnerabilities at or above `min_severity` (`cve_id`, `severity`, `fix_available`), de-duplicated by CVE ID, keeping the highest severity any copy reports |
| `status` | See [Statuses](#statuses) |
| `reason` | Why the status is not `analyzed` (when applicable) |
| `service_account` | `namespace`, `name`, `origin` (`explicit`, `defaulted`, or `unknown`), and `object_collected` (`present`, `absent`, or `unknown`). Absent when the workload could not be resolved |
| `token` | `state` (`mounted`, `not-mounted`, or `unknown`) and a `reason` for the last two |
| `rbac` | `state`: `complete`, `partial`, or `unavailable` |
| `permissions` | The RBAC analysis of the ServiceAccount, described below. Present only when the analysis ran |

###### Statuses

| Status | Meaning | What it does not mean |
|--------|---------|-----------------------|
| `analyzed` | The workload resolved to a ServiceAccount, RBAC objects were collected completely, and the escalation analysis ran | That the ServiceAccount is safe, or that it gains no permissions |
| `token-not-mounted` | As `analyzed`, but the workload spec shows no ServiceAccount token reaching the pod. The RBAC analysis is still included | That the ServiceAccount's permissions are irrelevant |
| `workload-unresolved` | No ServiceAccount could be established (unsupported kind, object not found, an unreadable spec, or a static/mirror Pod, which the kubelet creates without a ServiceAccount). `reason` says why | Anything about the workload's identity or RBAC |
| `rbac-unavailable` | RBAC objects could not be listed, so no analysis ran | An empty analysis |
| `rbac-incomplete` | Some RBAC objects could not be decoded. The analysis covers only what was collected, and it is included | A complete analysis |

###### Direct and gained permissions

`permissions` keeps these separate, and none implies another:

| Field | Meaning |
|-------|---------|
| `direct_rules` | Rules the ServiceAccount holds through its own bindings, including bindings to the implicit groups `system:serviceaccounts`, `system:serviceaccounts:<namespace>`, and `system:authenticated` |
| `gained_rules`, `permission_gain` | The analysis's effective rules that are not direct rules. They can come from a finite `bind` or `escalate` grant, from the rules of an identity the ServiceAccount can reach (`identities_reached`), or from a wildcard rule the analysis derives from a namespace-scoped `unbounded` finding. A finite gain can appear while `identities_reached` and `unbounded` are empty and `cluster_admin` is false |
| `grants` | The finite `bind` and `escalate` grants the analysis applied: the subject that adopted each (the ServiceAccount itself, or an identity it can reach), the primitive (`bind-verb` or `escalate-verb`), the scope, and the target Role or ClusterRole. It does not explain every entry in `gained_rules`: a rule inherited from a reached identity, or a wildcard derived from an `unbounded` finding, has no entry here, so an empty `grants` is not evidence that `gained_rules` is empty |
| `identities_reached` | Other identities it can assume (impersonation, creating a pod as another ServiceAccount, minting a token), each with its path |
| `unbounded` | Grants that cannot be enumerated (for example an unrestricted `bind`), with their scope. An entry with `scope_unknown: true` is a warning about a Role that could not be found and grants nothing |
| `scope_unknown` | Whether any `unbounded` entry has an unresolved scope |
| `cluster_admin` | Whether cluster-admin-equivalent power is reachable by RBAC alone. When true, `gained_rules` and `identities_reached` are not complete enumerations |
| `truncated` | The search ran out of budget before reaching a verdict, so a missing path is not confirmed |
| `no_additional_reachability_found` | True only when RBAC was collected completely, the search was not truncated, and no other identity, unbounded grant, or unknown scope was found. It is not "safe" and says nothing about `gained_rules` |

###### Token states

The token state is the workload spec's static assessment of whether a ServiceAccount token reaches the pod. It is reported separately and never changes the RBAC analysis.

- `mounted`: the ServiceAccount admission plugin would inject a token (automounting is on and some container does not already mount something at `/var/run/secrets/kubernetes.io/serviceaccount`), or a container mounts a projected `serviceAccountToken` volume in a way that exposes the token file. A `subPath` exposes it when it is `.`, the token file, or a directory containing it, after path cleaning (`./token` is the token file); a sibling file does not.
- `not-mounted`: every such route is closed in the spec. It does not rule out a token mounted from a long-lived token Secret volume, which is not modelled.
- `unknown`: the spec cannot establish it, for example the ServiceAccount's own `automountServiceAccountToken` is unset and the ServiceAccount object was not collected, a `subPathExpr` refers to environment variables (`$(VAR)`), or part of the spec could not be read. `unknown` is never reported as `not-mounted`.

Kubernetes has no namespace-level automount setting; the pod spec's `automountServiceAccountToken` takes precedence over the ServiceAccount's, which defaults to true.

The assessment is made from the workload object as it is stored. For a controller it describes the pod template, not individual running Pods, and it does not model mutating admission webhooks or other controllers that change a pod after creation, tokens mounted from a long-lived token Secret, or processes that obtain a token another way. Ephemeral containers are considered only for mounting a token volume the pod already has.

###### Limits

- The identity section is static context. It does not establish that a vulnerability is exploitable, that a credential is usable, that admission control (Pod Security, Kyverno, Gatekeeper) would allow a step, or what the workload does at runtime.
- A missing, unresolved, incomplete, or truncated result is not evidence of safety.
- RBAC objects are always collected cluster-wide, whatever `namespace` is set to, because an escalation path can lead into any namespace. If they cannot be listed, the workloads are reported `rbac-unavailable` and the rest of the response is unaffected.
- The ServiceAccount is read from the live workload object: the pod spec for a Pod, or the pod template for Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, and CronJob. Other kinds are `workload-unresolved`.
- Vulnerabilities are attributed per workload from the manifest's workload ID, so an image-level manifest without one is not included.
- The workload objects and the RBAC objects are read by separate API calls, so they can reflect slightly different moments in a changing cluster.

**Example (abridged):**
```json
{
  "findings": [ ... ],
  "identity": [
    {
      "namespace": "prod",
      "workload_kind": "Deployment",
      "workload_name": "api",
      "status": "analyzed",
      "vulnerabilities": [{"cve_id": "CVE-2024-1", "severity": "Critical", "fix_available": false}],
      "service_account": {"namespace": "prod", "name": "api", "origin": "explicit", "object_collected": "present"},
      "token": {"state": "mounted"},
      "rbac": {"state": "complete"},
      "permissions": {
        "direct_rules": [ ... ],
        "gained_rules": [{"scope": "prod", "api_groups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}],
        "permission_gain": true,
        "grants": [{"subject": "ServiceAccount prod/api", "primitive": "bind-verb", "scope": "prod", "detail": "...", "target": {"kind": "Role", "namespace": "prod", "name": "secret-reader"}}],
        "identities_reached": [],
        "unbounded": [],
        "scope_unknown": false,
        "cluster_admin": false,
        "truncated": false,
        "no_additional_reachability_found": true
      }
    }
  ],
  "identity_note": "..."
}
```

#### `top_vulnerabilities`

Answer "what are the worst CVEs in the cluster?" from the vulnerability reports Kubescape has already stored. The tool returns one item per CVE, across workloads it can associate with stored reports, and is read-only: it never starts a scan. `what_to_fix_first` ranks workloads; this tool ranks CVEs.

If the tool cannot list `VulnerabilityManifestSummary` objects, it can still return a successful response with a `warnings` entry. Workloads with only an image report are omitted because their reports cannot be linked to them. Clients should check `warnings` on every page and surface this warning as partial coverage. `counts` and `total` describe the available matches, and `truncated` and `next_offset` paginate those matches. Even `truncated: false` can accompany partial coverage. If complete coverage is required, restore access to the summaries and rerun from `offset: 0`.

Items are ordered by severity, then by how many workloads load the vulnerable package at runtime, then by how many workloads have the CVE, fixable first, and then by ID, so the order is the same on every call. A CVE that one source rates Critical and another High is Critical. The findings, and whether each package is loaded (`yes`, `no` or `unknown`), are read as `what_to_fix_first` reads them (see below). A workload that has the CVE in several packages counts once, with the most certain value among them: `yes`, then `unknown`, then `no`. An item's `loaded` is the most certain value among its workloads.

Each item gives:
- `workloads`: how many workloads have the CVE (`total`), and how many of them load it (`loaded`), may load it (`unknown`) or do not (`not_loaded`).
- `example_workloads`: up to 3 of them, the ones that load it first.
- `packages`: up to 3 of the packages that carry it (name, version, type and `purl`), and `packages_total`. The package object omits `purl` when unavailable. Two packages that differ only in their PURL (two Maven artifacts in different groups, say) are two packages.
- `fixable`, and `fixed_in` with every fixed version the reports name.

`counts` cover every CVE that matched, not only the items returned: by severity, by `loaded`, how many are fixable, and how many workloads have at least one of them. `loaded_only` (which keeps `unknown`), `fixable_only`, `namespace` and `min_severity` work as in `what_to_fix_first`, and are applied to findings before they are grouped, so the counts describe the filtered result. `truncated` is `true` when entries remain after the current page, and `next_offset` gives the offset of the next item. The final page has `truncated: false` and omits `next_offset`, even if `total` exceeds `limit`. When `truncated` is `true` and `namespace` is unset, `narrow_with` gives the number of CVEs per namespace when they are in more than one namespace (as in `what_to_fix_first`, it is left out when all matching findings are confined to a single namespace). An agent should narrow the question rather than read the next page; `offset` is for programs that read every item. Each call reads the reports again, so if a report changes between two calls, a CVE can be listed twice or not at all, and `total` is the count at the latest call.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Only count workloads in this namespace (default: cluster-wide) |
| `min_severity` | string | No | Lowest severity to consider: `Critical`, `High` (default), `Medium`, `Low`, `Negligible` |
| `loaded_only` | boolean | No | Only count findings whose package is loaded; `unknown` is kept because it is not proof the package is unused |
| `fixable_only` | boolean | No | Only count findings with a fixed version |
| `limit` | number | No | CVEs to return, 1 to 100 (default 20) |
| `offset` | number | No | CVEs to skip (default 0) |

**Example response** (`{"limit": 1}` on a kind cluster, `note` left out):
```json
{
  "scope": {"min_severity": "High", "namespace": "all namespaces"},
  "counts": {"cves": 4602, "workloads": 27, "by_severity": {"Critical": 530, "High": 4072}, "by_loaded": {"unknown": 3748, "yes": 854}, "fixable": 4283},
  "total": 4602, "returned": 1, "truncated": true, "next_offset": 1,
  "narrow_with": {"namespace": {"bench": 4540, "default": 194, "demo": 206, "pr-explain": 198}},
  "items": [
    {
      "id": "CVE-2024-24790",
      "severity": "Critical",
      "loaded": "yes",
      "workloads": {"total": 12, "loaded": 12, "unknown": 0, "not_loaded": 0},
      "example_workloads": [
        {"namespace": "bench", "kind": "Deployment", "name": "caddy", "loaded": "yes"},
        {"namespace": "bench", "kind": "Deployment", "name": "grafana", "loaded": "yes"},
        {"namespace": "bench", "kind": "Deployment", "name": "mariadb", "loaded": "yes"}
      ],
      "packages": [
        {"name": "stdlib", "version": "go1.16.7", "type": "go-module", "purl": "pkg:golang/stdlib@1.16.7"},
        {"name": "stdlib", "version": "go1.18.2", "type": "go-module", "purl": "pkg:golang/stdlib@1.18.2"},
        {"name": "stdlib", "version": "go1.19.12", "type": "go-module", "purl": "pkg:golang/stdlib@1.19.12"}
      ],
      "packages_total": 8,
      "fixable": true,
      "fixed_in": ["1.21.11", "1.22.4"]
    }
  ]
}
```

#### `what_to_fix_first`

Answer "what should I fix first, and why?" from the vulnerability reports Kubescape has already stored. The tool ranks workloads by their most urgent vulnerability and says, for each one, why it is ranked where it is. It is read-only and never starts a scan.

Each finding gets points for five signals, as described in the [Fix What Matters proposal](https://github.com/kubescape/designs-and-proposals/blob/main/proposals/fix-what-matters.md):

| Signal | Where it comes from | Points |
|--------|---------------------|--------|
| Severity | The vulnerability report | Critical 40, High 30, Medium 15, Low 5 |
| Loaded | Whether the package is in the workload's filtered (relevancy) report | yes 30, unknown 15, no 0 |
| Exposure | Services, Ingresses and Gateway API routes (`external`), then NetworkPolicies (`open` or `isolated`) | external 25, open 15, unknown 10, isolated 0 |
| Blast radius | What the workload's ServiceAccount can do, from the RBAC analysis used by `include_identity` above | cluster 25, namespace 15, unknown 8, none 0 |
| Fixable | Whether a fixed version exists | 10 |

A workload's score is the score of its most urgent finding. Ties are broken by severity and then by namespace, kind and name, so the order is the same on every call. A signal that cannot be determined is `unknown`, gets middle points and carries a `reason`. It is never reported as safe. Known-exploited (KEV) and EPSS data are not stored in the cluster yet, so the response lists `exploited` under `signals_not_used`.

"Loaded" pairs each workload container's filtered report with the full report of its image. A vulnerability is `yes` when the filtered report has it, `no` when only the full report has it and the filtered report was made from the container's completed runtime profile, and `unknown` otherwise: when relevancy is turned off, when the container has only its image's report, or when the filtered report was written before runtime profiling completed. The filtered report shows that with `kubescape.io/completion: complete` (the container was watched from its start) and `kubescape.io/profile-status: completed` (the status of the profile kubevuln made it from, kubescape/kubevuln#1311). The completion alone is not enough: node-agent sets it as soon as it starts watching, and kubevuln makes filtered reports while the profile is still learning (`ready`), so a report without the profile status gives `unknown`. The report's own status is what counts: a filtered report written before runtime profiling completed stays `unknown` even after the live profile completes. A package is the same in both reports when its CVE, name, version, type and PURL match, so two packages that differ only in their PURL (two Maven artifacts in different groups, say) get their own findings. A vulnerability only the filtered report holds (from a scan with a newer database, say) is ranked as `yes`. If the two reports name a package with different PURLs, or one of them without a PURL, the filtered report's entry is `yes` and the full report's entry is `unknown`, because the reports may come from scans that write PURLs differently. With relevancy off, and before a container's runtime profile is ready, Kubescape stores only the image's report, which names no workload; the workload's `VulnerabilityManifestSummary` links it to that report, and its findings are `unknown`. An `unknown` finding carries `loaded_reason`, which says which of these cases applies.

Three filters narrow the answer to findings the caller can act on now. `loaded_only` keeps findings whose package is loaded (`yes`) and `unknown`, and drops `no`: a running profile is not proof the package is unused. `fixable_only` keeps findings with a fixed version. `exposure` keeps only workloads whose exposure is one of the given values. Findings are filtered before ranking and workloads after, so `counts`, `total` and `top_findings` all describe the filtered result, and a workload left without findings drops out. A filter that matches nothing is an empty, successful answer. `scope` lists the filters that were used.

`include_controls: true` also ranks each workload's failing configuration controls (proposal section 7.12), read from the WorkloadConfigurationScanSummaries every install stores, so it works without continuous scanning. A failing control is a finding with `kind: "control"`, its control ID as `id` and no package. It is scored like a vulnerability: the control's severity, `loaded: yes` (the setting is part of the running workload), fixable (every control has a remediation), and the workload's own exposure and blast radius. `min_severity`, `loaded_only` and `fixable_only` apply to controls too. The workload's `findings.controls` says how many of `findings.total` are controls; `loaded` and `loaded_fixable` count vulnerabilities only. A workload with failing controls and no vulnerability report is ranked as well. A control that posture exceptions cover in every framework it was scanned with (status `passed` with subStatus `w/exceptions`, or status `excluded` in summaries from older scans) is accepted risk: it is not ranked, and the answer's `accepted_controls` gives how many there are in scope at or above `min_severity`. A control with status `failed` and subStatus `w/exceptions` is still ranked: an exception covers it in one framework while another framework still fails it. If the summaries cannot be listed, the vulnerabilities are ranked alone and `warnings` says so. A summary is matched to a workload by namespace, kind and name. If the scan that last wrote it (`kubescape.io/report-created-at`) ran before the live workload was created, the summary describes an earlier workload with the same name: its controls are not ranked or counted, and `warnings` names the workload until a new configuration scan updates the summary. Without `include_controls` the answer is unchanged and the summaries are not read.

Both tools check freshness even when a workload contributes only accepted controls. If the scan time is available and ranking did not already read the workload, this requires one additional workload GET. If the scan time or the live workload's creation time is unavailable, the count is retained and `warnings` identifies the workloads whose counts could not be verified.

Exposure is `unknown`, with a `reason`, when a source of external exposure could not be read (for example, no permission to list Services), or when a Gateway API route in another namespace points at one of the workload's Services and its ReferenceGrant could not be checked, or when a route mirrors requests to one of them from a backend in another namespace and the grant for that backend could not be checked, or when a Gateway API route to one of them has a route or listener hostname that is not valid as written. A workload with a confirmed external path is `external` in all of these cases.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Only rank workloads in this namespace (default: cluster-wide) |
| `min_severity` | string | No | Lowest severity to consider: `Critical`, `High` (default), `Medium`, `Low`, `Negligible` |
| `exposure` | string | No | Only rank workloads with these exposure values, comma-separated: `external`, `open`, `unknown`, `isolated` |
| `loaded_only` | boolean | No | Only count findings whose package is loaded; `unknown` is kept because it is not proof the package is unused |
| `fixable_only` | boolean | No | Only count findings with a fixed version |
| `include_controls` | boolean | No | Also rank the workloads' failing configuration controls (default `false`) |
| `limit` | number | No | Workloads to return, 1 to 50 (default 10) |
| `top_findings` | number | No | Findings to list per workload, 0 to 20 (default 3). The `findings` counts always cover every finding. |

When the ranking has more workloads than `limit`, `truncated` is `true` and `narrow_with` gives the number of workloads per namespace, so a client can ask about one namespace instead of raising `limit`.

**From the command line:** `kubescape prioritize` gives the same answer as this tool, as a table or as JSON, without an MCP client. It reads the same stored reports, so it needs the same access to the cluster, and it never starts a scan.

```sh
kubescape prioritize --namespace shop --min-severity Critical --loaded-only --fixable-only
kubescape prioritize --exposure external,open --format json
kubescape prioritize --format json -o report.json
kubescape prioritize --output report.txt
kubescape prioritize --fail-on-score 100
kubescape prioritize --format sarif -o prioritize.sarif
```

| Flag | Tool parameter |
|------|----------------|
| `--namespace`, `-n` | `namespace` |
| `--min-severity` | `min_severity` |
| `--exposure` | `exposure` (comma-separated) |
| `--loaded-only` | `loaded_only` |
| `--fixable-only` | `fixable_only` |
| `--include-controls` | `include_controls` |
| `--limit` | `limit` |
| `--top-findings` | `top_findings` |
| `--format`, `-f` | `table` (default), `json`, which prints the whole answer shown below, or `sarif` |
| `--fail-on-score` | none: the command's own check, described below |
| `--sarif-category` | none: with `--format sarif`, a name added to the category, described below |

With `--include-controls`, the findings total includes failing configuration controls. The table shows their count alongside the total and prints `control` in the package column for each control ID.

The table lists one row per workload and then its top findings, and says why a signal is `unknown`. Both formats go to standard output by default. Use `--output <path>` (`-o`) to save the report to a file. Warnings go to standard error, and JSON also includes them in its `warnings` field.

`--fail-on-score <n>` is for CI pipelines. The command prints (or saves) the report as usual, then exits with code 1 if a ranked workload scores `n` or more, and says how many workloads do and which one scores highest. Workloads are ranked by score, so the check covers the workloads that `--limit` leaves out too, and the other flags (`--namespace`, `--min-severity`, `--loaded-only` and so on) decide which findings count. `n` is 1 to 130, the highest score a finding can get. The default, 0, turns the check off. An error in reading the reports exits with code 1 too, so the message tells the two cases apart.

The JSON report and `what_to_fix_first` answer include `"incomplete": true` when a requested summary list could not be read, a referenced image report was missing, or a workload's live pod template could not be resolved. The warnings describe the gaps. With the gate enabled, a known threshold breach still takes precedence. Otherwise an incomplete ranking exits with code 1 and an inconclusive message after writing the report. With the gate disabled, these gaps remain warnings. Truncation by `--limit` and warnings about unknown exposure alone do not make the ranking incomplete. Two more fields are set only when they apply: `"exposure_incomplete": true` when a failed read (a Service, Ingress or Gateway API route list, the ReferenceGrants a cross-namespace route needs, or a network policy source) left some workload's exposure `unknown`; a route hostname that is not valid, or a policy kind that is not modelled, also gives `unknown` but does not set it, as the next run gives the same answer, and, with `include_controls`, `"controls_pending_scan"`, the number of workloads whose controls are not ranked because they were created after their last configuration scan.

`--format sarif` writes a SARIF 2.1.0 report, for GitHub Code Scanning and other SARIF readers. Code Scanning treats an alert that is missing from the next upload of the same category as fixed, so the report always holds every finding in scope: every ranked workload and all of its findings, not the top of the ranking. `--limit` and `--top-findings` are refused with this format; narrow the scope with `--namespace`, `--min-severity`, `--exposure`, `--loaded-only` or `--fixable-only` instead. For the same reason an incomplete ranking (`"incomplete": true` in the JSON format) is an error with this format and writes no report: its warnings say what is missing, and `--namespace` can leave the gaps out. Two other gaps are errors too, as they would leave findings out: `--exposure` when a failed read left some workload's exposure unknown (`"exposure_incomplete": true`), as the filter could then keep or drop a workload by mistake, and `--include-controls` when a workload's controls wait for a new configuration scan (`"controls_pending_scan"`). GitHub accepts up to 25,000 results in a run but keeps only the top 5,000 by severity and drops the rest without an error, so a report with more than 5,000 results is an error that says how many it would have. On a kind cluster with 28 ranked workloads, the default scope (High and above) is 17,326 results, so it is narrowed: the `bench` namespace at Critical is 2,116 results.

In each result:
- the rule is the CVE or control ID, with GitHub's `security-severity` and default level set from its highest severity as in grype's SARIF output (Critical 9.0, High 7.0, Medium 4.0, Low 1.0; error for Critical and High, warning for Medium, note otherwise); the result's own level is set from its finding's severity;
- the location is `cluster/<namespace>/<kind>/<name>.yaml`, as in the SARIF of a cluster scan, because a workload is not a file and GitHub drops results without a location;
- the message and the properties give the score, the workload's rank, and the signals;
- the partial fingerprints identify the finding by its workload, container, ID, package, version, type and PURL, not its score or rank. GitHub matches alerts across uploads on `primaryLocationLineHash` and computes it from the source file when it is missing; a workload is not a file, so the report gives the finding's fingerprint there (as `<hash>:1`) and also as `kubescapePrioritizeFinding/v1` for other readers. The same CVE in two containers of one workload has two fingerprints, so it is two alerts.

The warnings are the run's tool notifications. The category is `kubescape-prioritize/` followed by the scope, one part per filter with the defaults written out, for example `kubescape-prioritize/namespace=*/min-severity=High/exposure=any/loaded-only=false/fixable-only=false/include-controls=false/` for the whole cluster (`*`, which no namespace can be named). So an upload does not replace the alerts of `kubescape scan`, and reports of different scopes keep their own alerts. The report sets the category itself, so the `category` input of `github/codeql-action/upload-sarif` does not change it. When one repository gets reports from more than one cluster, give each cluster a name with `--sarif-category`, such as `--sarif-category prod-eu`, which gives `kubescape-prioritize/prod-eu/namespace=*/...`: without it, the report of one cluster closes the alerts of the other. The name cannot contain a slash.

**Example response (shortened):**
```json
{
  "scope": {"namespace": "all namespaces", "min_severity": "High"},
  "total": 23, "returned": 1, "truncated": true,
  "narrow_with": {"namespace": {"bench": 21, "demo": 2}},
  "items": [
    {
      "rank": 1,
      "score": 130,
      "workload": {"namespace": "bench", "kind": "Deployment", "name": "grafana"},
      "exposure": {"value": "external", "via": ["NodePort bench/grafana"]},
      "blast_radius": {"value": "cluster", "via": ["ServiceAccount bench/sa-admin"], "reason": "can act as cluster-admin"},
      "findings": {"total": 271, "critical_high": 271, "loaded": 196, "loaded_fixable": 169},
      "top_findings": [
        {"id": "CVE-2023-24531", "package": "stdlib", "version": "go1.20.4", "severity": "Critical", "fixable": true, "fixed_in": "1.21.0-0", "loaded": "yes", "container": "grafana", "score": 130}
      ]
    }
  ],
  "signals_not_used": [{"signal": "exploited", "reason": "..."}]
}
```

#### `find_workloads_by_cve`

Find every workload whose stored vulnerability reports contain a given CVE, and report whether the vulnerable package is loaded at runtime (`yes`, `no`, or `unknown`). It is read-only and never starts a scan.

`loaded` uses the same report-pairing logic as `what_to_fix_first` (comparing each workload container's filtered relevancy report against its image's full report, and falling back to `VulnerabilityManifestSummary` links when only the image report exists). Counts (`total` workloads found, and how many are `loaded`) come first; `items` is capped at `limit` with `truncated: true` and `narrow_with` namespace counts when cluster-wide. A CVE not present in any report returns a successful response with zero counts. A finding matches by its own ID or by one of its `aliases`: for packages matched through the GitHub advisory database the report names the GHSA advisory and lists the CVE as related, so the finding shows the GHSA as `id` and the CVE in `aliases`.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `cve_id` | string | Yes | CVE identifier to search for (case-insensitive, e.g. `CVE-2023-24531`) |
| `namespace` | string | No | Only return workloads in this namespace (default: cluster-wide) |
| `limit` | number | No | Workloads to return, 1 to 50 (default 10) |
| `offset` | number | No | Non-negative number of matching workloads to skip (default 0) |

When `truncated` is true, pass `next_offset` as `offset` with the same filters. For example, if 52 workloads match in one namespace, `limit: 50` returns the first 50 and `next_offset: 50`. Adding `offset: 50` returns the last two. `total` and `loaded` count all matches. Each request reads current reports, so changes between calls can cause repeated or missing workloads.

**Example response:**
```json
{
  "scope": {"cve_id": "CVE-2023-24531", "namespace": "all namespaces"},
  "total": 1,
  "loaded": 1,
  "returned": 1,
  "truncated": false,
  "items": [
    {
      "workload": {"namespace": "bench", "kind": "Deployment", "name": "grafana"},
      "loaded": "yes",
      "findings": [
        {
          "id": "CVE-2023-24531",
          "package": "stdlib",
          "version": "go1.20.4",
          "severity": "Critical",
          "fixable": true,
          "fixed_in": "1.21.0-0",
          "loaded": "yes",
          "container": "grafana"
        }
      ]
    }
  ]
}
```

#### `explain_workload_risk`

Answer "why is this workload ranked here, and what can I do about it?" for one workload. It ranks the workload exactly as `what_to_fix_first` does and then explains the result. To explain a rank from a filtered `what_to_fix_first` answer, pass the same `exposure`, `loaded_only` and `fixable_only` values. It is read-only, never starts a scan and never applies a suggestion.

The response contains:
- `rank`, `ranked_workloads` and `score`, the same values `what_to_fix_first` gives for the same scope.
- `score_breakdown`: the points of the workload's most urgent finding for each signal. They add up to `score`.
- `exposure` and `blast_radius`, each with `via`, which names the objects that decided it (for example `LoadBalancer prod/web` or `ServiceAccount prod/api`).
- `evidence.vulnerability_reports`: the stored reports that were read. `filtered` is the per-container report of loaded packages, `image` is the full image report it was paired with, and `not_filtered` is a workload report that is not filtered. When a container has no report of its own (relevancy is off, or its runtime profile is not ready yet), its `image` report has `via`, naming the `VulnerabilityManifestSummary` that links the workload to it, and `missing: true` if that report is not stored.
- `findings.counts` and `findings.by_loaded`, which cover every finding (`by_loaded` counts vulnerabilities only; with `include_controls`, `counts.controls` gives the failing controls), and `items`, which holds one page of findings with their scores, most urgent first.
- `hardening`: for each container profile of the workload (at most 20), the changes `get_configuration_drift` suggests (for example `readOnlyRootFilesystem: true`). While a profile is not complete, a read-only root filesystem and dropping ALL capabilities are not suggested, the capabilities suggested for dropping are those the container has not used so far, and `note` says so.

A workload that has stored reports but no rank returns `rank: null` and `not_ranked_because` (for example, none of its vulnerabilities reaches `min_severity`, a filter leaves it out, it no longer exists in the cluster, or the image report its summary names is not stored). A workload that no stored report or `VulnerabilityManifestSummary` names returns a `RESOURCE_NOT_FOUND` error.

Container profiles are found by the `kubescape.io/workload-kind` and `kubescape.io/workload-name` labels that node-agent sets. During a rollout, the profiles of the old and the new pod template can both be stored. A profile is used only when it was recorded for the image its container runs now: node-agent records the image in the profile's `spec.imageTag` (with its registry and tag, for example `docker.io/library/nginx:1.27` for `nginx:1.27`), and both are compared in that form. A profile of another image, or one that does not record its image, gets no suggestions, and its `note` says why; each entry names its profile and `image`. An image pinned by digest is compared by its digest alone (with the digest in the profile's `spec.imageID`, or in its recorded image when it has no `imageID`), whatever name it has. For any other image, the `imageID` that running pods of the workload report is compared with the profile's too, so a tag that was pushed again with new content is detected once a pod runs it. If the pods cannot be listed, only the names are compared, and a warning says so. node-agent versions before kubescape/node-agent#1286 record "index.docker.io" anywhere in an image name as "docker.io", so two images can have the same recorded name; a recorded image with "docker.io" in it is compared only when it starts with `docker.io/` (Docker Hub), or when the container's image is pinned by digest. A workload with more than 20 profiles gets suggestions for the first 20, and a warning. A profile is compared with the container its `kubescape.io/workload-container-name` label names. A profile without that label is compared only when the workload has exactly one regular container. When a profile cannot be compared, its `note` says why and its `suggestions` list is empty. If the profiles cannot be read (for example, without permission to list `containerprofiles` in the workload's namespace), the workload is still ranked, and `hardening.note` says why there are no suggestions.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | Yes | Namespace of the workload |
| `kind` | string | Yes | Kind of the workload, as `what_to_fix_first` names it, for example `Deployment` (case-insensitive) |
| `name` | string | Yes | Name of the workload |
| `min_severity` | string | No | Lowest severity to consider: `Critical`, `High` (default), `Medium`, `Low`, `Negligible` |
| `rank_among` | string | No | `cluster` (default) ranks the workload among all workloads, as `what_to_fix_first` does with no namespace. `namespace` ranks it among the workloads of its own namespace. |
| `exposure` | string | No | Rank only workloads with these exposure values, comma-separated: `external`, `open`, `unknown`, `isolated`, as in `what_to_fix_first` |
| `loaded_only` | boolean | No | Count only findings whose package is loaded; `unknown` is kept, as in `what_to_fix_first` |
| `fixable_only` | boolean | No | Count only findings with a fixed version, as in `what_to_fix_first` |
| `include_controls` | boolean | No | Also rank failing configuration controls, as in `what_to_fix_first`. A workload known only from its configuration scan summary can then be explained too, and `accepted_controls` gives that workload's own count of controls an exception covers. If it is not ranked, `not_ranked_because` says why. |
| `limit` | number | No | Findings to return, 1 to 200 (default 20) |
| `offset` | number | No | Findings to skip. Pass the previous response's `next_offset` to get the next page. |

Every call ranks the stored reports again; nothing is kept between calls. If a report changes between two pages (a rescan, for example), a finding can appear on both pages or on neither, and `total` gives the count at the time of the latest call.

**Example response** (shortened: `weights`, `note`, `signals_not_used` and `scope` are left out). The workload is exposed through a NodePort, its ServiceAccount can read Secrets in every namespace, and two Maven packages named `parser` share a CVE, but only one of them is loaded:
```json
{
  "workload": {"kind": "Deployment", "name": "web", "namespace": "pr-explain"},
  "rank": 1, "ranked_workloads": 3, "score": 130,
  "score_breakdown": {
    "finding": {"id": "CVE-2026-0101", "package": "libxml2", "version": "2.9.14+dfsg-1.3~deb12u1", "package_type": "deb", "purl": "pkg:deb/debian/libxml2@2.9.14%2Bdfsg-1.3~deb12u1?arch=amd64&distro=debian-12", "container": "nginx"},
    "points": {"severity": 40, "loaded": 30, "exposure": 25, "blast_radius": 25, "fixable": 10, "total": 130}
  },
  "exposure": {"value": "external", "via": ["NodePort pr-explain/web"]},
  "blast_radius": {"value": "cluster", "via": ["ServiceAccount pr-explain/web", "can get secrets in every namespace"], "reason": "holds a sensitive permission in every namespace"},
  "findings": {"counts": {"total": 5, "critical_high": 5, "loaded": 2, "loaded_fixable": 2}, "by_loaded": {"no": 3, "yes": 2}},
  "evidence": {"vulnerability_reports": [
    {"namespace": "kubescape", "name": "pr-explain-deployment-web-nginx", "kind": "filtered", "container": "nginx", "completion": "complete"},
    {"namespace": "kubescape", "name": "pr-explain-image-nginx-1.27", "kind": "image"}
  ]},
  "hardening": {"profiles": [
    {"container": "nginx", "profile": "replicaset-web-pr-explain-nginx", "image": "docker.io/library/nginx:1.27", "status": "completed", "completion": "complete", "suggestions": [{"path": "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem", "value": "true"}, {"path": "spec.template.spec.containers[0].securityContext.capabilities.drop", "value": "[\"ALL\"]"}]}
  ]},
  "total": 5, "returned": 3, "truncated": true, "next_offset": 3,
  "items": [
    {"id": "CVE-2026-0101", "package": "libxml2", "version": "2.9.14+dfsg-1.3~deb12u1", "package_type": "deb", "purl": "pkg:deb/debian/libxml2@2.9.14%2Bdfsg-1.3~deb12u1?arch=amd64&distro=debian-12", "severity": "Critical", "fixable": true, "fixed_in": "2.9.14+dfsg-1.3~deb12u2", "loaded": "yes", "container": "nginx", "score": 130},
    {"id": "CVE-2026-0110", "package": "parser", "version": "1.0", "package_type": "java-archive", "purl": "pkg:maven/org.second/parser@1.0", "severity": "Critical", "fixable": true, "fixed_in": "1.1", "loaded": "yes", "container": "nginx", "score": 130},
    {"id": "CVE-2026-0110", "package": "parser", "version": "1.0", "package_type": "java-archive", "purl": "pkg:maven/org.first/parser@1.0", "severity": "Critical", "fixable": true, "fixed_in": "1.1", "loaded": "no", "container": "nginx", "score": 100}
  ]
}
```

#### `find_workloads_by_package`

Answer "which workloads run package X, and is it loaded?" when a new advisory lands for a widely used library, using the vulnerability reports Kubescape has already stored. The tool is read-only and never starts a scan.

It returns one row per workload container, installed package and package version: a workload that runs two versions of the same package, runs it in more than one container, or runs two packages that share a source (such as `openssl` and `libssl3`) has more than one row. Each row names the installed package in `package`. `vulnerabilities` counts each vulnerability Kubescape stored for the package in that container once, whatever its severity, so the row shows how much of a fresh advisory applies. Other packages are ignored.

A package also matches under a source (upstream) package name: kubevuln records the source package in `artifact.upstreams`, so `openssl` finds the `libssl3` package that Debian and Ubuntu build from it. Matches are keyed by artifact identity (installed name, package type and PURL), so a source recorded for one package does not match an unrelated package that only shares its name, while a copy of the same artifact that omits its upstream metadata still matches. The row still describes the installed package, and `version` narrows its installed version.

The tool reads vulnerability reports, which list packages with a recorded vulnerability, not every installed package. A package version with no recorded vulnerability has no row, including one whose advisory is not in the scanner database yet, and an empty answer does not prove that no workload runs the package. Every response, including an empty one, carries this in its `note` and lists only what the reports contain.

`loaded` collapses the loaded signal of those vulnerabilities the same way [`what_to_fix_first`](#what_to_fix_first) pairs the workload's filtered report with its image's full report: `yes` when at least one is in the filtered (relevancy) report, `no` when none is and that report was made from the container's completed runtime profile, and `unknown` when relevancy is off, the container has only its image's report through a `VulnerabilityManifestSummary`, the filtered report was written before runtime profiling completed, or the only evidence that the package may be loaded comes from a finding excluded as ambiguous (see below). A vulnerability that only the filtered report names, because that report is newer than the image's full report, counts as `yes`. A package that is loaded somewhere scores the advisory's impact far higher, so filter on it before raising the priority of a workload.

A finding whose PURL has no namespace (`pkg:maven/common@1`) cannot always be tied to one package. It is left out of `vulnerabilities` only when all of these hold: the query does not match it by its own installed name or by one of its own source (upstream) names, so it reaches the row only through that shared copy; the container holds a selected package with the same name, version and ecosystem; and that copy is recorded under more than one PURL namespace (`group-a` and `group-b`, say), so the finding could belong to any of them. A namespace-less finding that the query matches by its own name or upstream is counted as usual, and its loaded state applies to the row. When a finding is excluded, the response carries a warning, and each row that may be missing it has `ambiguous_findings_excluded: true`, whatever the excluded finding's loaded state; the flag does not say the finding belongs to the row's package, only that it might. An excluded finding never makes a row `loaded: yes`: if it may be loaded and the row has no evidence of its own, the row is `unknown`, and a row with confirmed evidence of its own stays `yes`.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `package` | string | Yes | Package name to look for, case-insensitive: the installed name or a source (upstream) package name, e.g. `openssl` also matches `libssl3` on Debian/Ubuntu |
| `version` | string | No | Only this version or versions in the same release line, e.g. `3.0` matches `3.0.7` but `3.1` does not match `3.10.2`. A prefix that ends at a separator, like `3.0.`, also matches; a Debian epoch (`1:`) and a leading `v` or `go` are ignored, so `3.0` matches `1:3.0.11` and `0.17` matches `v0.17.0` |
| `namespace` | string | No | Only search workloads in this namespace (default: cluster-wide) |
| `limit` | number | No | Workload rows to return, 1 to 100 (default 20) |
| `offset` | number | No | Non-negative number of matching rows to skip (default 0) |

When `truncated` is true, pass `next_offset` as `offset` with the same filters to read the next page. Offsets count rows, so one workload can span pages. `counts` and `total` cover all matches. Each request reads current reports, so changes between calls can cause repeated or missing rows.

On truncated pages, `narrow_with` gives the number of rows per namespace, so a client can ask about one namespace instead of raising `limit`. `narrow_with` is absent when a namespace was given or every row is in one namespace, because then there is nothing to narrow to.

**Example response (shortened):**
```json
{
  "scope": {"package": "openssl", "version": "3.0", "namespace": "all namespaces"},
  "counts": {"workloads": 2, "rows": 3, "by_loaded": {"yes": 2, "no": 1, "unknown": 0}},
  "total": 3, "returned": 3, "truncated": false,
  "items": [
    {"namespace": "prod", "kind": "Deployment", "name": "grafana", "container": "grafana", "package": "libssl3", "version": "3.0.7", "loaded": "yes", "vulnerabilities": 4},
    {"namespace": "prod", "kind": "Deployment", "name": "grafana", "container": "sidecar", "package": "libssl3", "version": "3.0.7", "loaded": "no", "vulnerabilities": 4},
    {"namespace": "staging", "kind": "DaemonSet", "name": "agent", "container": "agent", "package": "openssl", "version": "3.0.2", "loaded": "yes", "vulnerabilities": 2}
  ]
}
```

#### `fix_plan`

Answer "which few changes remove the most risk?" from the vulnerability reports Kubescape has already stored. `what_to_fix_first` ranks workloads; `fix_plan` turns the same findings into actions, as described in section 7.10 of the [Fix What Matters proposal](https://github.com/kubescape/designs-and-proposals/blob/main/proposals/fix-what-matters.md). It is read-only, never starts a scan and never applies anything.

Each action upgrades the packages of one image: the image the container's report was made for (its `kubescape.io/image-tag` annotation, or that of the image report the workload's `VulnerabilityManifestSummary` names). Images are written with their registry, in lower case (also when the reference names the registry in upper case, such as `INDEX.DOCKER.IO`), so `docker.io/library/nginx:1.25` and `nginx:1.25` are one action, and one action clears its findings in every workload that runs the image. Reports with the same tag but different digests (`image_id`, from the report's `kubescape.io/image-id`) are different actions, because a tag such as `latest` can name images with different packages over time.

- A workload whose pod template now names another image stays in the action, gives that image per container in `runs_now`, and is named in `warnings`, because its report may be out of date. A pod template that pins the report's digest (`nginx:1.25@sha256:...`) names the same image.
- A report without a tag falls back to the image in the live pod template. If the report gives a digest and the pod template pins another one, the container's findings are left out of the plan and `warnings` names it. If the pod template names a tag, which cannot be checked against the report's digest, the container is listed in `image_unverified` and in `warnings`.

A CVE can be fixed in several release lines, so it can list several fixed versions above the installed one. For the package, `fix_version` is the lowest version known to fix every CVE it lists. A version fixes a CVE when it is one of the CVE's fixed versions, when it is at or above all of them, or when it is on the release line of the nearest fix below it, that is, it shares more leading numbers with that fix than with the nearest fix above it. With fixes 1.26.10 and 1.27.3, 1.26.11 fixes the CVE; with fixes 20.20.2, 22.22.2 and 24.14.1, 22.23.5 does (node's release lines are its major versions). A version on a line whose fix is still above it does not: with the package at 1.2.3, CVE-A fixed in 1.2.5 and 1.3.1, and CVE-B fixed in 1.3.0, `fix_version` is 1.3.1, since 1.3.0 is on the 1.3 line that CVE-A still affects. A version as close to the fix below as to the fix above is not counted. Versions are compared the way grype compares them for the package's type (Debian, RPM, Alpine, Go, Maven, Python, and so on). The fixed version is compared with the version grype matched the CVE on (the match's `searchedBy`), which for a Debian binary package is often its source package: `bsdutils 1:2.38.1-5+b1` is matched as `util-linux 2.38.1-5`, and its fix `2.38.1-5+deb12u1` is for that version. The package then gives `matched_as` (name and version), and its `fix_version` can look lower than its own `version`. Without `searchedBy`, the package's own version is used. A version at or below the compared one is not an upgrade. A CVE whose fixed versions are all at or below it, or cannot be compared, is not cleared by the action: it stays in `score_after`, is listed under the action's `unresolved` with the fixed versions and the reason, and is counted in `counts.unresolved`. An image with no package that has a known upgrade is not an action, and `warnings` names it.

Each finding belongs to the image whose report lists it, by digest, and gets the fixed versions that report gives. After a rollout, one container can have reports for two images (kubevuln names reports by ReplicaSet, and the old report stays until storage removes it), and `what_to_fix_first` counts the findings of both. A finding only one of them lists is planned for that image. A finding both list is an upgrade of each, so it is listed under both actions, but neither action clears it alone: the other report still has it. `counts.in_several_images` counts these findings, and `warnings` names each container with its images. The `searchedBy` version is read from the finding's own report.

Actions are ranked by `score_cleared`: over the workloads that run the image, the sum of the score (as in `what_to_fix_first`) of the most urgent finding the action clears in each. Ties are broken by the loaded Critical and High findings the action clears, then by all the findings it clears, then by the highest severity it clears, then by image name and digest. Each workload also gives `score_before` (its score in `what_to_fix_first`) and `score_after` (the score of its most urgent finding the action does not clear), so a client can see when a workload stays urgent because of findings with no fix or no known upgrade. A workload that runs the image is listed even when the action clears none of its findings, with `score_after` equal to `score_before`.

The image tag that contains the fixed packages is not known to Kubescape: the action says which packages to upgrade, and the image's maintainer provides the tag.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Only plan for workloads in this namespace (default: cluster-wide) |
| `min_severity` | string | No | Lowest severity to consider: `Critical`, `High` (default), `Medium`, `Low`, `Negligible` |
| `exposure` | string | No | Only plan for workloads with these exposure values, comma-separated: `external`, `open`, `unknown`, `isolated` |
| `loaded_only` | boolean | No | Only count findings whose package is loaded; `unknown` is kept because it is not proof the package is unused |
| `limit` | number | No | Actions to return, 1 to 50 (default 10) |
| `top_packages` | number | No | Packages to list per action, 1 to 50 (default 5), and as many `unresolved` entries. `packages_total` and `unresolved_total` count all of them. Each lists up to 5 CVEs, most severe first; `cves_total` counts all of them. |

When there are more actions than `limit`, `truncated` is `true` and `narrow_with` gives the number of actions per namespace. If neither the report nor the live workload gives the image of a container, its findings are left out of the plan and `warnings` names the container.

### Configuration Tools

#### `list_configuration_security_scan_manifests`

Discover available security configuration scan results at the workload level.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Filter by namespace (default: all namespaces). A workload's scan is stored in the workload's namespace; scans of cluster-scoped resources are in `kubescape` |
| `continue` | string | No | Continuation token from the previous response |

**Example Response:**
```json
{
  "configuration_manifests": {
    "manifests": [
      {
        "namespace": "default",
        "manifest_name": "deployment-nginx",
        "resource_uri": "kubescape://configuration-manifests/default/deployment-nginx"
      }
    ]
  }
}
```

#### `get_configuration_security_scan_manifest`

Get detailed configuration scan results for a specific workload, including failed controls and remediation guidance. Most controls in a result usually passed, so use `status: "failed"` to get only the ones that need fixing. Without filters every control is returned.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Namespace of the manifest. If omitted, the manifest is looked up by name in every namespace; a name found in more than one namespace returns `AMBIGUOUS_RESOURCE` with the namespaces |
| `manifest_name` | string | Yes | Name of the configuration manifest |
| `status` | string | No | Only controls with these statuses, comma-separated: `failed`, `passed`, `skipped` |
| `min_severity` | string | No | Only controls at or above this severity: `Critical`, `High`, `Medium` or `Low` |

#### `list_configuration_security_scan_summaries`

List configuration scan results per resource: the failed controls, most severe first, and the number of controls by status. Summaries are stored on every install; the full manifests read by the two tools above are stored only with `capabilities.continuousScan=enable`. Summaries of RBAC and cluster-scoped resources are stored in the `kubescape` namespace; `workload_namespace` is the namespace of the resource itself. `name` is the exact resource name, read from the summary's WLID annotation. RBAC summaries carry the WLID of the binding, so for an RBAC subject `name` is left out and `name_label` holds the name label instead. That is the name made into a valid label value (characters other than letters, digits, `-`, `_` and `.` replaced, lowercased, cut to 63 characters), so it can differ from the real name. Use `list_controls` to learn what a failed control checks.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Namespace to list (default: all namespaces) |
| `min_severity` | string | No | Only failed controls at or above this severity, and only resources that have one: `Critical`, `High`, `Medium` or `Low`. A page can then be empty while `continue` is set |
| `continue` | string | No | Continuation token from the previous response |

**Example Response:**
```json
{
  "summaries": [
    {
      "namespace": "default",
      "manifest_name": "deployment-web",
      "kind": "Deployment",
      "name": "web",
      "workload_namespace": "default",
      "failed_controls": [
        {"id": "C-0270", "severity": "High"},
        {"id": "C-0271", "severity": "High"},
        {"id": "C-0013", "severity": "Medium"},
        {"id": "C-0016", "severity": "Medium"},
        {"id": "C-0030", "severity": "Medium"},
        {"id": "C-0034", "severity": "Medium"},
        {"id": "C-0055", "severity": "Medium"},
        {"id": "C-0017", "severity": "Low"}
      ],
      "status_counts": {"failed": 8, "passed": 7}
    }
  ]
}
```

#### `failing_resources_by_control`

List the resources that fail one control, such as `C-0016`, read from the same configuration scan summaries. The answer starts with `counts` over every resource whose summary includes the control: `scanned`, `by_status`, and the failing ones by kind (`failed_by_kind`). Then it lists up to `limit` failing resources, sorted by kind, namespace and name, with the same identity fields as `list_configuration_security_scan_summaries`. When the list is cut (`truncated: true`), `narrow_with.kind` gives how many failing resources each kind would leave. A control that no summary includes is answered with zero counts and a `note`. Use `list_controls` to learn what the control checks.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `control_id` | string | Yes | The control's ID, for example `C-0016` (case is ignored) |
| `namespace` | string | No | Namespace to read (default: all namespaces). Summaries of RBAC and cluster-scoped resources are in `kubescape` |
| `kind` | string | No | Only list failing resources of this kind, for example `Deployment` (case is ignored). The counts still cover every kind |
| `limit` | number | No | Failing resources to list, 1 to 500 (default: `50`) |

**Example Response:**
```json
{
  "control": {"id": "C-0016", "severity": "Medium"},
  "counts": {
    "scanned": 2,
    "by_status": {"failed": 2},
    "failed_by_kind": {"Deployment": 2}
  },
  "total": 2,
  "returned": 2,
  "truncated": false,
  "resources": [
    {"namespace": "default", "manifest_name": "deployment-cache", "kind": "Deployment", "name": "cache", "workload_namespace": "default"},
    {"namespace": "default", "manifest_name": "deployment-web", "kind": "Deployment", "name": "web", "workload_namespace": "default"}
  ]
}
```

### Runtime Profile Tools

These tools read the ContainerProfiles that node-agent records for each container at runtime: what it executed, the files it opened, the system calls and capabilities it used, and its network traffic. They need the Kubescape operator, whose node-agent records the profiles.

#### `list_container_profiles`

List the container profiles stored in the cluster, without their content. Use `get_container_profile` to read one.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Namespace to list (default: all namespaces). A container's profile is stored in its workload's namespace |
| `continue` | string | No | Continuation token from the previous response |

**Example Response:**

```json
{
  "container_profiles": {
    "profiles": [
      {
        "namespace": "docs-demo",
        "profile_name": "replicaset-web-5cbd456577-nginx",
        "resource_uri": "kubescape://container-profiles/docs-demo/replicaset-web-5cbd456577-nginx"
      }
    ]
  },
  "available_templates": {
    "container_profile_details": "kubescape://container-profiles/{namespace}/{profile_name}"
  }
}
```

#### `get_container_profile`

Get one container profile. By default the whole profile is returned. A busy container's profile can be large, so set `section` to read one of its lists a page at a time.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `profile_name` | string | Yes | Name of the profile, as returned by `list_container_profiles` |
| `namespace` | string | No | Namespace of the profile. If omitted, the profile is looked up by name in every namespace |
| `section` | string | No | Return only this list: `execs`, `opens`, `syscalls`, `capabilities`, `endpoints`, `identifiedCallStacks`, `ingress` or `egress` |
| `limit` | number | No | With `section`: maximum number of entries to return (default: 100, maximum: 500) |
| `offset` | number | No | With `section`: number of entries to skip; pass the previous response's `next_offset` to get the next page (default: 0) |

**Example Response** (`"section": "execs", "limit": 1`):

```json
{
  "namespace": "docs-demo",
  "profile_name": "replicaset-web-5cbd456577-nginx",
  "status": "completed",
  "section": "execs",
  "total": 2,
  "returned": 1,
  "truncated": true,
  "next_offset": 1,
  "entries": [
    {
      "path": "/docker-entrypoint.sh",
      "args": ["/docker-entrypoint.sh", "nginx", "-g", "daemon off;"]
    }
  ]
}
```

#### `get_configuration_drift`

Compare a workload's container profile with the workload's manifest in the cluster, and suggest hardening patches such as `readOnlyRootFilesystem` or dropping capabilities. The suggestions come from what the profile did not record, so they are only as reliable as the profile:

- A read-only root filesystem, and dropping `ALL` capabilities when the profile recorded none, are suggested only when the profile is not marked incomplete by its `kubescape.io/status` or `kubescape.io/completion` annotation. A profile without these annotations is treated as complete.
- Dropping `SYS_ADMIN` and `NET_ADMIN`, when the profile recorded other capabilities but not these, is suggested even when the profile is incomplete.

If the profile has `kubescape.io/workload-kind` or `kubescape.io/workload-name` labels that name a different workload than the arguments, the tool returns `INVALID_ARGUMENT`. A profile without these labels is compared with the named workload as given.

The tool also returns `INVALID_ARGUMENT` when the profile was recorded for another image than the container runs now, naming both images, or when the profile does not record its image. During a rollout, the profiles of the old and the new image can both be stored. Images are compared as in [`explain_workload_risk`](#explain_workload_risk): an image pinned by digest by its digest, any other by its name and by the digest its running pods report.

The profile's `kubescape.io/workload-container-name` label says which container it describes. Without that label, the tool can only compare a workload that has exactly one regular container. If no eligible container matches, the tool returns `null` without performing a comparison. It also returns `null` when a comparison produces no suggestions. `null` alone cannot distinguish these outcomes. A future structured response could report whether a comparison was performed alongside the list of suggestions.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `profile_name` | string | Yes | Name of the container profile |
| `workload_kind` | string | Yes | Kind of the workload: `Pod`, `Deployment`, `DaemonSet`, `StatefulSet`, `ReplicaSet`, `Job` or `CronJob` |
| `workload_name` | string | Yes | Name of the workload |
| `namespace` | string | No | Namespace of the profile and the workload (default: `default`) |

**Example Response:**

```json
[
  {
    "YamlExpression": "select(di==0).spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem |= true",
    "FixPath": {
      "path": "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem",
      "value": "true"
    }
  },
  {
    "YamlExpression": "select(di==0).spec.template.spec.containers[0].securityContext.capabilities.drop |= [\"NET_ADMIN\",\"SYS_ADMIN\"]",
    "FixPath": {
      "path": "spec.template.spec.containers[0].securityContext.capabilities.drop",
      "value": "[\"NET_ADMIN\",\"SYS_ADMIN\"]"
    }
  }
]
```

### Policy Tools

#### `list_frameworks`

List the names of the frameworks available for scanning in natural numerical order (for example `NSA`, `MITRE`, `cis-v1.2.0`, `cis-v1.12.0`).

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `search` | string | No | Optional case-insensitive substring to filter framework names (e.g. `cis`) |

#### `list_controls`

List the security controls with their IDs, names and the frameworks they belong to, naturally sorted by ID. Results are paginated to keep responses manageable. Use `framework` to filter to one framework, or `search` to match keywords across control IDs, names, and frameworks.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `framework` | string | No | Only controls of this framework, case-insensitive (see `list_frameworks`). An unknown name returns an error listing the valid ones |
| `search` | string | No | Substring to search for in control IDs, names, or frameworks, case-insensitive (e.g. `"privileged"`, `"container"`, `"CIS-1.1"`) |
| `limit` | number | No | Maximum number of controls per page (default 100, maximum 500) |
| `offset` | number | No | Number of controls to skip (default 0); use the previous response's `next_offset` to fetch the next page |

**Example Response** (`framework: "NSA"`, first page):
```json
{
  "total": 2,
  "returned": 2,
  "truncated": false,
  "controls": [
    {"id": "C-0002", "name": "Prevent containers from allowing command execution", "frameworks": ["MITRE", "ArmoBest", "NSA", "AllControls", "ClusterScan"]},
    {"id": "C-0005", "name": "API server insecure port is enabled", "frameworks": ["ArmoBest", "NSA", "AllControls", "ClusterScan", "security"]}
  ]
}
```

#### `list_controls_config`

List configurable control parameters, their resolved values (from cluster CRDs or policy defaults), descriptions, and the security controls that consume them. Useful for discovering which settings govern a failed control (e.g. `C-0016`) or inspecting active configuration values.

**Live scan trust boundary.** By default, even a read-only MCP server can use signature
settings supplied by writers of the cluster's `default` `ControlInput`.
For rules that consume those settings, these writers can select trusted
signers, change transparency log requirements and direct Rekor lookups.
Restrict writes to policy administrators and enforce outbound access controls
where the server runs. To administer signature settings independently, set
`KUBESCAPE_COSIGN_POLICY_FILE` in the server environment to an absolute path
to an operator-managed JSON file. This applies to live and local posture
scans and `list_controls_config`. A missing configured file stops the request.
See [Who controls signature policy?](cli-reference.md#who-controls-signature-policy).

A source that sets no input at all, for example a `ControlInput` resource with empty `spec.controls`, is listed with the bundled defaults, because a scan that reads this source falls back to them. An input the source sets is listed as it is, also when it is set to an empty list. `set_by_source` tells the two apart: it is `false` for a parameter the source does not set, also when `values` shows a bundled default. For the signature settings of a configured `KUBESCAPE_COSIGN_POLICY_FILE` it tells whether that file sets them.

The listing shows the inputs at the time of the call. The source can change, or fail to answer, between a scan and the listing, so the listing is not evidence of what a scan used. The [`control_inputs`](#control-inputs-of-a-scan) field of the scan result is.

Scans of the live cluster, such as `scan_controls`, use the same source: the `ControlInput` resource named `default` when the cluster has one, otherwise the policy source. Scans of local files, manifests and charts always use the policy source, so the listed values can differ from theirs when the cluster has a `ControlInput` resource. A scan that falls back to the bundled defaults, because its source sets no input at all, reports `degraded: true`. When the resource exists but cannot be read, for example because of missing RBAC permissions, or does not answer in time, this tool returns an error, while a scan uses the policy source and reports `degraded: true`.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `control_id` | string | No | Optional control ID (e.g. `C-0016`) to only list configuration inputs read by that control |
| `search` | string | No | Optional case-insensitive keyword to filter configuration entries by name, title, description, or control ID |

**Response Fields:**
| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Configuration key name (as used in controls-config files and CRDs) |
| `title` | string | Human-readable label declared by the controls |
| `description` | string | Description of the configurable parameter and its effect |
| `values` | array of strings | Current resolved values for the parameter |
| `controls` | array of strings | Control IDs that evaluate this configuration parameter |
| `set_by_source` | boolean | Whether the source sets this parameter. With empty `values`, `true` means an empty list and `false` means that the parameter is absent |

**Example Response** (`control_id: "C-0016"`):
```json
[
  {
    "name": "imageRepositoryAllowList",
    "title": "Allowed image repositories",
    "description": "Repositories images may come from.",
    "values": ["docker.io", "quay.io"],
    "controls": ["C-0016", "C-0048"],
    "set_by_source": true
  }
]
```

#### `explain_control`

Explain a Kubescape security control by ID, returning its metadata (name, description, severity, remediation guidance, and whether it has an auto-fix available through `kubescape fix`) and optionally including failing resources and specific failed paths from a local manifest (`path`) or an existing posture report JSON (`report_path`).

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `control_id` | string | Yes | The control ID to explain (e.g. `C-0017`) |
| `path` | string | No | Path to a local YAML manifest file or directory to scan for control failures. Mutually exclusive with `report_path` |
| `report_path` | string | No | Path to an existing Kubescape posture report JSON file to extract control failures from. Mutually exclusive with `path` |
| `base_path` | string | No | Optional base directory that files referenced in `report_path` must stay inside |

**Response Fields:**
| Field | Type | Description |
|-------|------|-------------|
| `control_id` | string | Canonical ID of the control |
| `name` | string | Control name |
| `severity` | string | Control severity (`Low`, `Medium`, `High`, `Critical`) |
| `description` | string | Detailed explanation of what the control checks |
| `remediation` | string | Actionable guidance on how to fix failures |
| `auto_fix_available` | boolean | Whether Kubescape provides automatic remediation via `kubescape fix` |
| `failing_resources` | array | Present when scan context is provided (`path` or `report_path`). Lists failing resources and specific failed paths |
| `degraded` | boolean | Present only when true: indicates the scan did not fully complete or rule processing partially failed |
| `not_evaluated` | boolean | Present only when true: indicates this control could not be evaluated during the scan or falls outside the report's scope; check `not_evaluated_reason` for details (rerunning the same selection will not help when the control is outside report scope) |
| `not_evaluated_reason` | string | Diagnostic reason why the control was not evaluated |
| `excluded_resources` | integer | Present only when positive: count of failing resources excluded because their file paths fall outside `base_path` |
| `warning` | string | Informational warning message (e.g., when failures were excluded by `base_path`) |

**Example Response** (`control_id: "C-0017"`):
```json
{
  "control_id": "C-0017",
  "name": "Immutable container filesystem",
  "severity": "Low",
  "description": "Mutable container filesystem can be abused to inject malicious code or data into containers. Use immutable (read-only) filesystem to limit potential attacks.",
  "remediation": "Set the filesystem of the container to read-only when possible (pod securityContext, readOnlyRootFilesystem: true). If containers application needs to write into the filesystem, it is recommended to mount secondary filesystems for specific directories where application require write access.",
  "auto_fix_available": true
}
```

**Example Response with scan context** (`control_id: "C-0017", path: "deployment.yaml"`):
```json
{
  "control_id": "C-0017",
  "name": "Immutable container filesystem",
  "severity": "Low",
  "description": "Mutable container filesystem can be abused to inject malicious code or data into containers. Use immutable (read-only) filesystem to limit potential attacks.",
  "remediation": "Set the filesystem of the container to read-only when possible (pod securityContext, readOnlyRootFilesystem: true). If containers application needs to write into the filesystem, it is recommended to mount secondary filesystems for specific directories where application require write access.",
  "auto_fix_available": true,
  "failing_resources": [
    {
      "resource_id": "path=4057414033/api=apps/v1/default/Deployment/nginx",
      "kind": "Deployment",
      "name": "nginx",
      "namespace": "default",
      "file_path": "deployment.yaml",
      "failed_paths": [
        "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem"
      ]
    }
  ]
}
```

#### `validate_scan_selection`

Check, without running a scan, whether control identifiers resolve the way `scan_controls` resolves them. Run it before an expensive scan to find typos and ambiguous section numbers in one pass. It is read-only and needs no cluster access.

Each identifier is a control ID (`C-0286`) or a framework section number (`CIS-3.1.1`). Matching is case-insensitive and ignores surrounding whitespace. An identifier is reported as one of:

- **resolved**: it names exactly one control; `control_id` is that control's canonical ID.
- **unknown**: no control carries it.
- **ambiguous**: it is a section number shared by several controls; `matches` lists their control IDs. Use one of those IDs instead.
- **duplicate**: it names a control that an earlier identifier already named. This does not make the selection invalid; `scan_controls` scans the control once.

`valid` is `true` when nothing is unknown or ambiguous. Unlike `scan_controls`, which stops at the first identifier it cannot resolve, this reports every identifier.

The tool checks identifiers only. It does not check that a control belongs to a framework, because `scan_controls` does not either, and it does not report whether a control would find anything in your cluster.

If the policy bundle is still loading, the call fails with a `TIMEOUT` error; retry shortly. If the bundle cannot be read, the call fails with an error. Neither is reported as an unknown identifier, because neither says anything about your selection.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `control_ids` | string or array of strings | Yes | Control IDs or section numbers, as a comma-separated string or an array. Same format as `scan_controls` |

**Example Response** (`control_ids: ["CIS-3.1.1", "C-0286", "C-9999"]`):
```json
{
  "valid": false,
  "resolved": [
    {"input": "CIS-3.1.1", "control_id": "C-0286"}
  ],
  "unknown": ["C-9999"],
  "ambiguous": [],
  "duplicates": [
    {"input": "C-0286", "matches_input": "CIS-3.1.1", "control_id": "C-0286"}
  ]
}
```

### Local IaC Scanning Tools

#### `scan_local_iac`

Scan local Infrastructure-as-Code (Helm charts, Kustomize directories, YAML manifests) for security misconfigurations. When `--workspace` is configured on the server, `path` must resolve within the allowed workspace boundary.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `path` | string | Yes | Absolute or relative path to the local directory or file |
| `framework` | string | No | Security framework to scan against (optional, e.g., `'nsa'` (default) or `'mitre'`) |
| `min_severity` | string | No | Minimum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `max_severity` | string | No | Maximum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `include_kinds` | string | No | Comma-separated Kubernetes resource kinds to include (optional, case-insensitive; e.g. `"Deployment,DaemonSet"`) |
| `exclude_kinds` | string | No | Comma-separated Kubernetes resource kinds to exclude (optional, case-insensitive; e.g. `"Job,CronJob"`) |
| `exclude_controls` | string, array of strings, or `null` | No | Control IDs to exclude from scan, as comma-separated string or array (optional, e.g. `"C-0012,C-0017"`) |
| `limit` | number | No | Maximum number of failed resources to return on the initial page, 1–100 (optional, default 100). Use `get_scan_results` to retrieve subsequent pages |

#### `scan_local_iac_controls`

Scan local Infrastructure-as-Code files against specific control IDs rather than an entire framework. When `--workspace` is configured on the server, `path` must resolve within the allowed workspace boundary.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `path` | string | Yes | Path to local directory or manifest file |
| `control_ids` | string or array of strings | Yes | Control IDs to check, as a comma-separated string or an array, e.g. `"C-0012,C-0057"` or `["C-0012", "C-0057"]` |
| `min_severity` | string | No | Minimum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `max_severity` | string | No | Maximum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `include_kinds` | string | No | Comma-separated Kubernetes resource kinds to include (optional, case-insensitive; e.g. `"Deployment,DaemonSet"`) |
| `exclude_kinds` | string | No | Comma-separated Kubernetes resource kinds to exclude (optional, case-insensitive; e.g. `"Job,CronJob"`) |
| `exclude_controls` | string, array of strings, or `null` | No | Control IDs to exclude from scan, as comma-separated string or array (optional, e.g. `"C-0012,C-0017"`) |
| `limit` | number | No | Maximum number of failed resources to return on the initial page, 1–100 (optional, default 100). Use `get_scan_results` to retrieve subsequent pages |

#### `scan_manifest`

Scan a Kubernetes YAML or JSON manifest string in memory for security misconfigurations, without requiring a file path on disk. Supports multi-document YAML manifests separated by `---`.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `manifest` | string | Yes | Raw YAML or JSON Kubernetes manifest content (capped at 2 MiB) |
| `framework` | string | No | Security framework to scan against (optional, e.g., `'nsa'` (default) or `'mitre'`) |
| `control_ids` | string or array of strings | No | Specific control IDs to check, as a comma-separated string or an array (e.g. `"C-0012,C-0057"` or `["C-0012", "C-0057"]`). Overrides `framework` when provided |
| `min_severity` | string | No | Minimum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `max_severity` | string | No | Maximum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `include_kinds` | string | No | Comma-separated Kubernetes resource kinds to include (optional, case-insensitive; e.g. `"Deployment,DaemonSet"`) |
| `exclude_kinds` | string | No | Comma-separated Kubernetes resource kinds to exclude (optional, case-insensitive; e.g. `"Job,CronJob"`) |
| `exclude_controls` | string, array of strings, or `null` | No | Control IDs to exclude from scan, as comma-separated string or array (optional, e.g. `"C-0012,C-0017"`) |
| `limit` | number | No | Maximum number of failed resources to return on the initial page, 1–100 (optional, default 100). Use `get_scan_results` to retrieve subsequent pages |

#### `scan_image`

Run an on-demand container image vulnerability scan against a remote registry image without requiring a running Kubernetes cluster or the Kubescape Operator. Local filesystem paths and non-registry archive/SBOM/PURL/CPE inputs are rejected. Explicit registry credentials from server environment variables (`KUBESCAPE_REGISTRY_USERNAME`, `KUBESCAPE_REGISTRY_PASSWORD`, `KUBESCAPE_REGISTRY_TOKEN`) are only applied when bound to `KUBESCAPE_REGISTRY_AUTHORITY`; other registries use the Docker keychain or anonymous access. `KS_GRYPE_LISTING_URL` / `GRYPE_DB_LISTING_URL` can point to an air-gapped vulnerability DB mirror.

During shared image scanner initialization, the mirror has up to 30 seconds to return `latest.json`. An earlier initialization deadline shortens that window. An individual scan can stop waiting without canceling the shared request. The entire listing body, including any bytes after the first JSON value, must fit in 4 MiB. The database archive has a separate download timeout and is exempt from this size limit.

If the mirror check fails, Grype can still use a cached database. The server logs the update failure and reuses the initialized scanner. After repairing the mirror, restart the MCP server to retry the check on the next image scan. The scan's `degraded` flag reflects database age, so a recent cache can be used without setting that flag.

When `async` is `true` (or when a scan exceeds the short synchronous wait window), `scan_image` returns `"status": "running"` with a `scan_id`. Pass that `scan_id` to `get_scan_results` with `offset` and `limit` to poll for completion and page through filtered vulnerabilities. Explicit `async: true` requests require an active MCP session (ownerless callers receive `INVALID_ARGUMENT` when `async` is `true`). If a scan result exceeds the 32 MiB result cache budget, `get_scan_results` returns summary totals and `pagination_warning` without vulnerability pages or `next_offset`; retry with a higher `min_severity` or with `only_fixable` enabled to narrow the result set.

| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `image` | string | Yes | Registry image reference (e.g. `"python:3.11-slim"`) |
| `platform` | string | No | Target OCI platform (e.g. `"linux/amd64"`, `"linux/arm64"`, `"arm64"`) |
| `min_severity` | string | No | Minimum vulnerability severity: `Critical`, `High`, `Medium`, `Low`, `Negligible` (default `High`) |
| `only_fixable` | boolean | No | Only include vulnerabilities that have a fixed version (default `false`) |
| `limit` | number | No | Maximum number of vulnerabilities to return in `scan_image`'s initial completed response, 1–100 (default `100`). When polling via `get_scan_results`, pass `limit` separately on every `get_scan_results` call (omitting it defaults to `100`). |
| `async` | boolean | No | Return a `scan_id` immediately and retrieve results via `get_scan_results` (default `false`) |

### Live Scanning Tools

The live scanning tools run on-demand scans against the cluster or local files.
Live scan tools (`run_framework_security_scan`, `scan_controls`, `run_rbac_security_scan`, `run_network_security_scan`) support optional filtering parameters (`min_severity`, `max_severity`, `include_kinds`, `exclude_kinds`, `label_selector`, `exclude_namespaces`, `exclude_controls`), exception parameters (`honor_inline_exceptions`, `exceptions`), and an optional initial page size (`limit`). `scan_workload` supports severity filters (`min_severity`, `max_severity`), `exclude_controls`, exception parameters (`honor_inline_exceptions`, `exceptions`), and `limit` (resource kind, label selector, and namespace exclusion filters are not applicable to single-workload scans). Local scan tools (`scan_local_iac`, `scan_local_iac_controls`, `scan_manifest`) also support `honor_inline_exceptions` and `exceptions` (validated against `--workspace` when configured). Omitting `exclude_controls` or passing `null` leaves all controls eligible for the scan.
Returned `failed_resources` are prioritized by severity rank descending (`Critical` > `High` > `Medium` > `Low`, with alphabetical resource ID as tie-breaker) before truncation. When more results remain, `truncated` is `true`, and `scan_id` and `next_offset` are returned. Subsequent pages should be fetched using `get_scan_results` with `scan_id` and `offset` set to `next_offset`.

##### Control inputs of a scan

Every scan of the live cluster returns a `control_inputs` object, which tells which control inputs that scan used. It is also on each page of `get_scan_results`. Scans of local files, manifests and charts leave it out.

| Field | Description |
| --- | --- |
| `source` | `control_input` (the `ControlInput` resource named `default`), `policy_source` or `bundled_defaults` |
| `fallbacks` | The sources the scan could not use, in the order it tried them, each with `source`, `reason` and `message`. Left out when there was no fallback |
| `cosign_policy_file` | The inputs that the selected controls declare and that come from the file in `KUBESCAPE_COSIGN_POLICY_FILE`, not from `source`. An input that this file does not set is listed here and has no value. Left out when there is no such input |
| `values` | The values from that source, or from the `KUBESCAPE_COSIGN_POLICY_FILE` for the inputs in `cosign_policy_file`, limited to the inputs that the selected controls declare. A control that did not run, for example after a timeout, or that found no resource to check, is included, so a value here does not mean that a rule read it. An input that is not set is left out; one set to an empty list is kept. An input whose value a control fixes itself is left out for that control |

| `reason` | Meaning |
| --- | --- |
| `timeout` | The `ControlInput` resource could not be read in time |
| `forbidden` | There is no permission to read the `ControlInput` resource |
| `unreadable` | Reading the `ControlInput` resource failed in another way. The server log has the error |
| `empty` | The `ControlInput` resource sets no input |
| `unavailable` | The policy source sets no input, or its inputs could not be read. The server log has the error |

A scan with a fallback also reports `degraded: true`, except `analyze_admission_webhook_coverage`, which has no such field.

```json
"control_inputs": {
  "source": "policy_source",
  "fallbacks": [
    {"source": "control_input", "reason": "timeout", "message": "the ControlInput resource could not be read in time"}
  ],
  "values": {"insecureCapabilities": ["NET_RAW"]}
}
```

##### Vulnerability summary

Completed `scan_image` and image `get_scan_results` responses and successful
`list_vulnerabilities_in_manifest` responses from Kubescape's MCP server include
a `vulnerability_summary` object:

| Field | Scope |
| --- | --- |
| `whole_total` | Findings before severity and fixability filters. |
| `filtered_total` | Matching findings before pagination. |
| `returned` | Findings in this page. |
| `severity_counts` | Whole-result counts with lowercase severity keys. `unknown` appears when nonzero. |
| `fixable_count` | Whole-result count with a known fix. |

Legacy fields remain available with the same meanings. Storage counts its
deduplicated manifest entries, and image scans count scanner matches. Pending
scans and errors omit the summary. An oversized image result retains its whole
and filtered counts even when the cache omits the page rows.

#### `run_framework_security_scan`

Run an on-demand, live Framework security scan (e.g. nsa, mitre) and return the failed resources along with the compliance score. Check the `degraded` flag in the response to ensure the scan fully completed (e.g. no control timeouts). Note that `compliance_score` is optional and may be omitted if the scan produces no framework summary. The `failed_resources` array is sorted by severity and capped at `limit` (default 100 entries); check `truncated`, `total_failed`, `returned_failed`, and `next_offset` to understand if the list is partial and use `get_scan_results` to fetch subsequent pages.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `framework_name` | string | Yes | Name of the framework to scan (e.g. nsa, mitre, cis-v1.23-t1.0.1) |
| `namespace` | string | No | Namespace to scope the Framework scan (optional, defaults to cluster-wide if omitted) |
| `min_severity` | string | No | Minimum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `max_severity` | string | No | Maximum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `include_kinds` | string | No | Comma-separated Kubernetes resource kinds to include (optional, case-insensitive; e.g. `"Deployment,DaemonSet"`) |
| `exclude_kinds` | string | No | Comma-separated Kubernetes resource kinds to exclude (optional, case-insensitive; e.g. `"Job,CronJob"`) |
| `label_selector` | string | No | Kubernetes label selector to filter collected resources (optional, e.g. `"app=web,env!=dev"`) |
| `exclude_namespaces` | string | No | Comma-separated namespaces to exclude from scan (optional; mutually exclusive with `namespace`) |
| `exclude_controls` | string, array of strings, or `null` | No | Control IDs to exclude from scan, as comma-separated string or array (optional, e.g. `"C-0012,C-0017"`) |
| `limit` | number | No | Maximum number of failed resources to return on the initial page, 1–100 (optional, default 100). Use `get_scan_results` to retrieve subsequent pages |

**Example Response:**
```json
{
  "compliance_score": 0,
  "framework_name": "nsa",
  "degraded": true,
  "not_evaluated_controls": 8,
  "total_controls": 24,
  "total_failed": 5,
  "returned_failed": 5,
  "truncated": false,
  "failed_resources": [{}, {}, {}, {}, {}]
}
```

#### `scan_controls`

Run an on-demand, live security scan restricted to a given set of controls by control ID (e.g. C-0012, C-0017) and return the failed resources. Use `list_controls` to discover valid IDs first.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `control_ids` | string or array of strings | Yes | Control IDs to scan: comma-separated string (e.g. `"C-0012,C-0017"`) or array of strings |
| `namespace` | string | No | Namespace to scope the scan (optional, defaults to cluster-wide if omitted) |
| `min_severity` | string | No | Minimum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `max_severity` | string | No | Maximum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `include_kinds` | string | No | Comma-separated Kubernetes resource kinds to include (optional, case-insensitive; e.g. `"Deployment,DaemonSet"`) |
| `exclude_kinds` | string | No | Comma-separated Kubernetes resource kinds to exclude (optional, case-insensitive; e.g. `"Job,CronJob"`) |
| `label_selector` | string | No | Kubernetes label selector to filter collected resources (optional, e.g. `"app=web,env!=dev"`) |
| `exclude_namespaces` | string | No | Comma-separated namespaces to exclude from scan (optional; mutually exclusive with `namespace`) |
| `exclude_controls` | string, array of strings, or `null` | No | Control IDs to exclude from scan, as comma-separated string or array (optional) |
| `limit` | number | No | Maximum number of failed resources to return on the initial page, 1–100 (optional, default 100). Use `get_scan_results` to retrieve subsequent pages |

#### `run_rbac_security_scan`

Run an on-demand, live RBAC security scan (evaluating RBAC-related controls) and return the failed resources. The `failed_resources` array is sorted by severity and capped at `limit` (default 100 entries); check `truncated`, `total_failed`, `returned_failed`, and `next_offset` to understand if the list is partial and use `get_scan_results` to paginate.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Namespace to scope the RBAC scan (optional, defaults to cluster-wide if omitted) |
| `min_severity` | string | No | Minimum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `max_severity` | string | No | Maximum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `include_kinds` | string | No | Comma-separated Kubernetes resource kinds to include (optional, case-insensitive; e.g. `"ClusterRole,RoleBinding"`) |
| `exclude_kinds` | string | No | Comma-separated Kubernetes resource kinds to exclude (optional, case-insensitive) |
| `label_selector` | string | No | Kubernetes label selector to filter collected resources (optional) |
| `exclude_namespaces` | string | No | Comma-separated namespaces to exclude from scan (optional; mutually exclusive with `namespace`) |
| `exclude_controls` | string, array of strings, or `null` | No | Control IDs to exclude from scan, as comma-separated string or array (optional) |
| `limit` | number | No | Maximum number of failed resources to return on the initial page, 1–100 (optional, default 100). Use `get_scan_results` to retrieve subsequent pages |

**Example Response:**
```json
{
  "degraded": false,
  "not_evaluated_controls": 0,
  "total_controls": 2,
  "total_failed": 1,
  "returned_failed": 1,
  "truncated": false,
  "failed_resources": [{}]
}
```

#### `run_network_security_scan`

Run an on-demand, live Network security scan (evaluating network-related controls) and return the failed resources. The `failed_resources` array is sorted by severity and capped at `limit` (default 100 entries); check `truncated`, `total_failed`, `returned_failed`, and `next_offset` to understand if the list is partial and use `get_scan_results` to paginate.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Namespace to scope the Network scan (optional, defaults to cluster-wide if omitted) |
| `min_severity` | string | No | Minimum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `max_severity` | string | No | Maximum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `include_kinds` | string | No | Comma-separated Kubernetes resource kinds to include (optional, case-insensitive; e.g. `"NetworkPolicy,Pod"`) |
| `exclude_kinds` | string | No | Comma-separated Kubernetes resource kinds to exclude (optional, case-insensitive) |
| `label_selector` | string | No | Kubernetes label selector to filter collected resources (optional) |
| `exclude_namespaces` | string | No | Comma-separated namespaces to exclude from scan (optional; mutually exclusive with `namespace`) |
| `exclude_controls` | string, array of strings, or `null` | No | Control IDs to exclude from scan, as comma-separated string or array (optional) |
| `limit` | number | No | Maximum number of failed resources to return on the initial page, 1–100 (optional, default 100). Use `get_scan_results` to retrieve subsequent pages |

**Example Response:**
```json
{
  "degraded": false,
  "not_evaluated_controls": 0,
  "total_controls": 1,
  "total_failed": 0,
  "returned_failed": 0,
  "truncated": false,
  "failed_resources": []
}
```

#### `analyze_admission_webhook_coverage`

Run an on-demand, live scan and report which validating and mutating admission webhooks would match a synthetic `CREATE` request for each workload the scan collected. Use it to see how webhook matching rules, namespace selectors, object selectors and `matchPolicy` apply to your workloads. It reads the cluster's `ValidatingWebhookConfiguration` and `MutatingWebhookConfiguration` objects, so it needs list permission on both.

Only `CREATE` is analyzed, for `Pod`, `ReplicationController`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Job` and `CronJob`. `UPDATE`, `DELETE` and `CONNECT` are not analyzed, and the tool has no argument for them. The tool reports no findings and does not change any control result.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `limit` | number | No | Maximum number of workloads whose per-webhook results are returned, 1–1000 (optional, default 100). `webhooks` always summarizes every analyzed workload |

**What the verdicts mean:**

- `Matched`: the synthetic request satisfies the webhook's matching criteria. It does not prove the webhook is called, healthy or available, or that it enforces any policy.
- `NotMatched`: the synthetic request does not satisfy the webhook's matching criteria. It does not prove the workload is unprotected or bypassed: other webhooks, admission policies and built-in admission plugins are not evaluated.
- `Indeterminate`: the available information could not decide the match. `reasons` says why (for example `MatchConditions`, `NamespaceLabelsUnknown`). It is neither `Matched` nor `NotMatched`.

**Completeness:**

The scan is scoped to one control, so it may not collect every workload kind. The response never presents that as full coverage.

- `status` is `complete` only when `validating_source`, `mutating_source` and `workloads_complete` are all complete; otherwise it is `incomplete`. A `complete` status does not mean every verdict is definite.
- `validating_source` and `mutating_source` say whether each kind of configuration could be read (`available`, `complete`, `error`, `error_kind` of `unsupported`, `forbidden` or `other`, and any `decode_errors`). When one is unavailable, no result mentions that kind, which says nothing about whether such webhooks exist. The other kind's results are still returned.
- `workloads_complete` is `false` when the scan did not list every analyzable workload kind across the whole cluster. A workload missing from `workloads` may exist.
- `namespace_labels_known` is `false` for a workload whose namespace labels were not collected. They are read from `Namespace` objects in the scan, and the control-scoped scan this tool runs does not collect them, so expect `false` on every workload. A `namespaceSelector` is then decided only where the namespace name is enough: Kubernetes sets `kubernetes.io/metadata.name` on every namespace, so a selector on that label alone is still evaluated. A selector that needs any other label is never matched against empty labels. It rejects the request if a requirement on the name already fails; otherwise it stays undecided and reports `NamespaceLabelsUnknown`, unless another filter rejects the request.
- `skipped` counts collected resources that were not analyzed, by kind and reason.
- `configuration_issues` lists malformed parts of webhook configurations.
- `truncated` is `true` when `workloads` was cut to `limit`; `total_workloads` is the full count.

If the scan finishes without an analysis (for example the webhook configurations could not be collected at all), the tool returns an `ANALYSIS_UNAVAILABLE` error rather than an empty result. Scan failures use the same error codes as the other scan tools.

`ANALYSIS_UNAVAILABLE` is not returned when only one kind of configuration can't be read. If, say, the caller may list `ValidatingWebhookConfiguration` but not `MutatingWebhookConfiguration`, the tool returns a normal `incomplete` result: `mutating_source` has `available: false` and `error_kind: forbidden`, and the validating results are still there.

**Example Response:**
```json
{
  "status": "incomplete",
  "complete": false,
  "operation": "CREATE",
  "validating_source": {"available": true, "complete": true, "configurations": 1},
  "mutating_source": {"available": false, "complete": false, "configurations": 0, "error": "not permitted to list admission webhook configurations", "error_kind": "forbidden"},
  "workloads_complete": false,
  "configuration_issues": [],
  "webhooks": [
    {"type": "Validating", "configuration": "policy-webhook", "webhook": "validate.example.com", "matched": 1, "not_matched": 0, "indeterminate": 0}
  ],
  "total_workloads": 1,
  "returned_workloads": 1,
  "truncated": false,
  "workloads": [
    {
      "api_version": "apps/v1",
      "kind": "Deployment",
      "namespace": "prod",
      "name": "web",
      "namespace_labels_known": false,
      "results": [
        {"type": "Validating", "configuration": "policy-webhook", "webhook": "validate.example.com", "verdict": "Matched", "reasons": []}
      ]
    }
  ],
  "skipped": [],
  "limitations": ["..."]
}
```

#### `scan_workload`

Scan a single named Kubernetes workload for misconfigurations and return its failed controls. Prefer this over `scan_controls` or `run_framework_security_scan` once you know which workload you care about: only the rules whose match criteria cover that resource's kind are evaluated, and the queries they need are scoped to the workload's namespace, so the scan is much cheaper and the response much smaller than a namespace-wide one.

By default the workload is fetched from the live cluster. Pass `path` to resolve it from local manifests instead. The two modes differ in how the workload is located:

* **Live cluster** — the kind is resolved through Kubernetes discovery, so a bare kind such as `Deployment/nginx` is enough for built-in types. A custom resource must spell out its version and group (`Widget.v1.example.com/my-widget`), because discovery cannot disambiguate it otherwise. Scanning a `Secret` is refused.
* **Local manifests** — resources are matched on kind and name (plus namespace and apiVersion when given) with no cluster involved, so no discovery and no CRD resolution. If more than one manifest matches, the scan reports the ambiguity rather than picking one; add a namespace to disambiguate.

A workload that is owned by another resource — a Pod belonging to a ReplicaSet, say — is rejected. Scan the owner instead.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `workload` | string | Yes | Workload identifier as `<kind>[.<version>[.<group>]]/<name>`, optionally namespace-qualified: `"Deployment/nginx"`, `"default/Deployment/nginx"`, or `"Deployment.v1.apps/nginx"` |
| `namespace` | string | No | Namespace of the workload (optional; defaults to `'default'` for live-cluster scans, or unconstrained when `path` is given). Pass `"*"` to search across all namespaces in a live cluster (requires cluster-wide list permissions). Must not conflict with a namespace prefix in the workload identifier |
| `path` | string | No | Path to local YAML manifests. When set, the workload is resolved from those files instead of the live cluster (must resolve within `--workspace` if configured) |
| `framework` | string | No | Framework to scan against (optional, defaults to the full workload control set) |
| `min_severity` | string | No | Minimum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `max_severity` | string | No | Maximum control severity to include: Critical, High, Medium, Low (optional, case-insensitive) |
| `exclude_controls` | string, array of strings, or `null` | No | Control IDs to exclude from scan, as comma-separated string or array (optional) |
| `limit` | number | No | Maximum number of failed resources to return on the initial page, 1–100 (optional, default 100). Use `get_scan_results` to retrieve subsequent pages |

**Example Response:**
```json
{
  "degraded": false,
  "not_evaluated_controls": 0,
  "total_controls": 16,
  "total_failed": 1,
  "returned_failed": 1,
  "truncated": false,
  "failed_resources": [{}]
}
```

### Cluster Analysis Tools

These tools read the live cluster and answer one question each. They need cluster access, but not the Kubescape operator.

#### `scan_resource_slice`

Fetch one page of workloads of one kind, simplified to `apiVersion`, `kind`, `metadata` (name, namespace, labels, annotations without `kubectl.kubernetes.io/last-applied-configuration`, creation time, owner references) and `spec`. Use it to read a large cluster in small pieces. It does not evaluate controls.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `resource_kind` | string | Yes | One of `pods`, `deployments`, `daemonsets`, `statefulsets`, `replicasets`, `jobs`, `cronjobs`. Other kinds return `UNSUPPORTED_RESOURCE_KIND` |
| `namespace` | string | No | Namespace to read (default: all namespaces) |
| `limit` | number | No | Number of resources in this page (default: 10, values above 500 are lowered to 500) |
| `continue` | string | No | Continuation token from the previous response |
| `include_status` | boolean | No | Also return each resource's `status` (default: `false`; makes the response larger) |

**Example Response** (`spec` shortened):

```json
{
  "continue": "",
  "count": 1,
  "resources": [
    {
      "apiVersion": "apps/v1",
      "kind": "Deployment",
      "metadata": {
        "annotations": { "deployment.kubernetes.io/revision": "1" },
        "creationTimestamp": "2026-12-10T10:24:19Z",
        "name": "web",
        "namespace": "docs-demo"
      },
      "spec": {
        "replicas": 1,
        "selector": { "matchLabels": { "app": "web" } }
      }
    }
  ]
}
```

#### `list_attack_scenarios`

List Kubescape's built-in multi-step Kubernetes attack scenarios from the embedded catalog. Read-only and requires no cluster access.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `impact` | string | No | Filter scenarios by impact category: `cluster-control`, `node-control`, `code-execution`, `service-availability`, `restricted-read-modify`, `audit-tampering`, or `recon` |
| `search` | string | No | Case-insensitive substring matched against scenario name and description |

**Example Response:**

```json
{
  "returned": 2,
  "scenarios": [
    {
      "description": "A subject can directly bind a Role or ClusterRole that grants Secret read permission it does not already hold.",
      "impact": "restricted-read-modify",
      "name": "high-privilege-binding-to-secret-read",
      "reviewed": true,
      "source": "embedded",
      "steps": ["role-binding-grants-secret-read"]
    }
  ],
  "total": 29
}
```

#### `analyze_attack_scenarios`

Evaluate live cluster Kubernetes resources against Kubescape's built-in multi-step attack scenario catalog (RBAC escalation, admission/webhook abuse, workload and node breakouts, service exposure, and identity pivots) using Strong Kleene truth semantics (`TRUE`, `FALSE`, `UNKNOWN`). Optional CRDs (Gateway API, `MutatingAdmissionPolicy`) that are not installed are treated as empty, while `Forbidden` responses on optional resources are surfaced as `coverage_gaps` (`"complete": false`) rather than false negatives.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `scenario` | string | No | Evaluate only a single scenario by exact name (use `list_attack_scenarios` to discover valid names) |
| `impact` | string | No | Filter evaluated scenarios by impact category: `cluster-control`, `node-control`, `code-execution`, `service-availability`, `restricted-read-modify`, `audit-tampering`, or `recon` |
| `include_negative` | boolean | No | When `true`, include `FALSE` and `UNKNOWN` results in addition to confirmed `TRUE` findings (default: `false`) |
| `limit` | number | No | Maximum number of result items to return, `1` to `500` (default: `50`). `summary` counts always cover all evaluated bindings |

**Example Response:**

```json
{
  "complete": true,
  "coverage_gaps": [],
  "execution_verified": false,
  "format": "kubescape.attackscenario-report.v1alpha1",
  "provider_readiness": [],
  "results": [
    {
      "bindings": { "actor": "ServiceAccount prod/binder", "scope": "prod" },
      "impact": "restricted-read-modify",
      "reason": "...",
      "scenario": "high-privilege-binding-to-secret-read",
      "status": "vulnerable",
      "verdict": "TRUE"
    }
  ],
  "returned": 1,
  "summary": { "false": 0, "true": 1, "unknown": 0 },
  "total_matching": 1,
  "truncated": false
}
```

#### `analyze_rbac_escalation_paths`

Find privilege-escalation paths that start from a ServiceAccount, User or Group, by following the cluster's Roles, ClusterRoles and their bindings. It detects impersonation, the `escalate` and `bind` verbs, gaining a ServiceAccount's token by running a workload as it (creating a Pod or a controller such as a Deployment, or updating one), and requesting a ServiceAccount token directly, chained across several steps. It reports the identities it reached and how, and whether cluster-admin-equivalent power is reachable.

The search has two stopping points, so the result is not always a full list:

- It stops as soon as it confirms cluster-admin-equivalent power (`"cluster_admin_equivalent": true`); `reached` then lists only what was found up to that point.
- It stops after 20,000 steps. The response then has a `truncated` field, and `"cluster_admin_equivalent": false` is not conclusive.

A path can also depend on creating a binding under a specific name. If that name cannot be confirmed as available, because another step needs it or some bindings could not be read, the step is listed in `unbounded_findings` with `permissions_unconfirmed`. When cluster-admin could be reached if the name were available, the response has an `undecided` field, and `"cluster_admin_equivalent": false` is not conclusive.

It also records one path to each identity it reaches: the first one it finds. Other routes to the same identity are not listed. For example, if Alice can impersonate Charlie both directly and through Bob, only one of these routes is shown, and removing it can leave the other one open.

RBAC objects that could not be read are listed in `decode_warnings`.

The response also includes an `effective_access` field with direct, scope-aware, evidence-backed RBAC access (`Subject -> Binding -> Role -> Scope -> Permissions`). It separates raw binding provenance (`grants`, including resolved role rules, `applicability`, and per-rule totals at `grants[].rules[].field_totals`) from permissions demonstrably usable at the binding scope (`permissions`), placing unusable namespace-bound rules (cluster-scoped resources such as `nodes`, namespace collection verbs, and `nonResourceURLs`) in `inapplicable_permissions` and unresolvable-scope rules (wildcards, non-built-in/CRD groups, truncated group/resource lists, or missing discovery metadata) in `unknown_permissions`. For a `RoleBinding` targeting the core `namespaces` resource, object-scoped verbs (`get`, `update`, `patch`, `delete`) on the binding's own namespace remain `applicable`, as does the legacy named `watch` on the Namespace itself. Collection operations and mismatched `resourceNames` are `inapplicable`, and `*` or unknown verbs are `unknown`. Default scope resolution is limited to immutable built-in Kubernetes API groups so cached CRD discovery cannot misclassify recreated custom resources. It preserves `direct` vs implicit Kubernetes `group` provenance (`system:serviceaccounts`, `system:serviceaccounts:<namespace>`, `system:authenticated`, `system:unauthenticated`), wildcard indicators (`wildcard_api_groups`, `wildcard_resources`, `wildcard_verbs`; `resourceNames: ["*"]` stays literal), and missing/invalid role refs (`resolved: false`, `resolution_status`). Both evaluation and output enforce shared bounds (`1000` bindings examined, `10000` binding subject entries examined, `100` grants, `1000` rules examined, `100` permission entries across all three buckets, `20` evidence refs per permission, `64` values per rule field, and `2000` total retained rule values) and honor request cancellation; incomplete results set `evaluation_truncated`, `output_truncated`, and `truncation: {truncated, reasons}`, report per-field raw pre-deduplication input lengths in `field_totals` / `truncated_field_totals` (captured in O(1) without scanning omitted values), and omit `total_grants`/`total_permissions` instead of claiming exact totals. `effective_access` is static analysis only: it does not infer external identity-provider or employee-directory relationships or evaluate admission controllers.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `subject_kind` | string | Yes | Kind of the starting identity: `ServiceAccount`, `User` or `Group` |
| `name` | string | Yes | Name of the starting identity |
| `namespace` | string | No | Namespace of the ServiceAccount (required when `subject_kind` is `ServiceAccount`, ignored otherwise) |

**Example Response** (a ServiceAccount that may create and update Deployments in its namespace):

```json
{
  "cluster_admin_equivalent": false,
  "grants": [],
  "reached": [
    {
      "path": [
        {
          "detail": "can assign spec.serviceAccountName=\"default\" to workloads in namespace \"docs-demo\" (create apps/deployments, update apps/deployments), inheriting its mounted token",
          "primitive": "assign-serviceaccount"
        }
      ],
      "subject": "ServiceAccount docs-demo/default"
    }
  ],
  "subject": "ServiceAccount docs-demo/deployer",
  "unbounded_findings": []
}
```

#### `analyze_network_reachability`

Check whether one pod can reach another, optionally on a given port and protocol, by evaluating every NetworkPolicy in the cluster together. The answer is `allowed`, `denied` or `unknown`, for the source's egress, the destination's ingress and overall, with the policy responsible. `unknown` means a rule cannot be resolved without running traffic, for example a named container port, an IP block, or a pod on the host network.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `source_namespace` | string | Yes | Namespace of the source pod |
| `source_pod` | string | Yes | Name of the source pod |
| `destination_namespace` | string | Yes | Namespace of the destination pod |
| `destination_pod` | string | Yes | Name of the destination pod |
| `port` | number | No | Destination port. If omitted, the tool checks whether any port and protocol is allowed |
| `protocol` | string | No | `TCP`, `UDP` or `SCTP` (default: `TCP` when `port` is set) |

**Example Response** (a pod that a NetworkPolicy does not allow in):

```json
{
  "egress": {
    "matched_policy": "",
    "reason": "source is not egress-isolated by any NetworkPolicy (default allow)",
    "verdict": "allowed"
  },
  "ingress": {
    "matched_policy": "",
    "reason": "destination is ingress-isolated and no matching policy rule allows this traffic",
    "verdict": "denied"
  },
  "verdict": "denied"
}
```

#### `analyze_service_exposure`

Report whether a Service, or every Service in a namespace, can be reached from outside the cluster, and how: the Service's own type (`LoadBalancer` or `NodePort`), `spec.externalIPs`, an Ingress that names it as a backend, or a Gateway API `HTTPRoute` or `GRPCRoute` attached to a Gateway. An exposing object is treated as intent to expose: the tool does not check that an Ingress controller or Gateway implementation is running.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | Yes | Namespace to analyze |
| `service_name` | string | No | A specific Service. If omitted, every Service in the namespace is reported |

**Example Response:**

```json
{
  "namespace": "docs-demo",
  "reference_grants_unavailable": "the ReferenceGrant API is not served by this cluster, so grants could not be collected",
  "services": {
    "web": {
      "paths": [
        { "host": "", "kind": "NodePort", "source": "docs-demo/web" }
      ]
    }
  }
}
```

#### `analyze_mutating_admission_policy_impact`

List the cluster's MutatingAdmissionPolicies that would change a given resource on a given operation, with each policy's CEL mutation expression. The tool does not evaluate the expressions, so it does not compute the resulting object. A match whose conditions cannot be decided in advance is reported as one that might apply, with the conditions the API server still checks in `match_conditions`.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `name` | string | Yes | Name of the resource |
| `api_version` | string | Yes | API version of the resource, for example `v1` |
| `resource` | string | Yes | Plural resource name, for example `pods` or `deployments` |
| `api_group` | string | No | API group of the resource (empty for the core group) |
| `namespace` | string | No | Namespace of the resource (omit for a cluster-scoped resource) |
| `cluster_scoped` | boolean | No | Set to `true` for a cluster-scoped resource |
| `operation` | string | No | `CREATE`, `UPDATE` or `CONNECT` (default: `CREATE`) |
| `subresource` | string | No | Subresource the request targets, for example `status` or `scale` |

**Example Response** (a cluster that does not serve MutatingAdmissionPolicy, such as Kubernetes 1.33 without the alpha API enabled):

```json
{
  "supported": false,
  "reason": "cluster does not serve MutatingAdmissionPolicy resources"
}
```

### Report Comparison Tools

#### `diff_reports`

Compare two already-produced Kubescape scan report files (JSON) and return what changed, reusing the same comparison engine as `kubescape diff`/`--baseline`. Works for posture reports (`kubescape scan --format json`), reporting new, resolved, unchanged, and incomparable control failures, and for image vulnerability reports (`kubescape scan image --format json`), reporting new, resolved, and unchanged CVEs. Unchanged findings are only counted unless `include_unchanged` is true. Both reports must be the same kind; comparing a posture report against a vulnerability report is rejected rather than silently treated as comparable.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `base_report` | string | Yes | Path to the baseline/base Kubescape scan report JSON file |
| `head_report` | string | Yes | Path to the current/head Kubescape scan report JSON file |
| `include_unchanged` | boolean | No | Also list the findings that are the same in both reports (default false). `counts` always gives the number of new, resolved, unchanged and incomparable findings |
| `min_severity` | string | No | Minimum finding severity to include: `Critical`, `High`, `Medium`, `Low` |
| `limit` | number | No | Maximum changes returned per bucket (new, resolved, incomparable, and unchanged when included). Default 100, maximum 500. `counts` always gives the full size of every bucket |
| `offset` | number | No | Number of changes to skip in every bucket. Pass the previous response's `paging.next_offset` to get the next page. Default 0 |

**Example use case:** "What changed between these two Kubescape reports?"

**Example Response (posture reports, without `include_unchanged`):**
```json
{
  "kind": "posture",
  "base_report": "base.json",
  "head_report": "head.json",
  "counts": {"new": 1, "resolved": 0, "unchanged": 12, "incomparable": 0},
  "posture": {
    "new": [{"resourceID": "...", "controlID": "C-0001", "severity": "High", "baseStatus": "passed", "headStatus": "failed"}],
    "resolved": []
  }
}
```

**Example Response (image vulnerability reports, without `include_unchanged`):**
```json
{
  "kind": "vulnerability",
  "base_report": "base-image.json",
  "head_report": "head-image.json",
  "counts": {"new": 1, "resolved": 1, "unchanged": 0, "incomparable": 0},
  "vulnerability": {
    "baseImages": ["app:1.0"],
    "headImages": ["app:1.1"],
    "new": [{"id": "CVE-NEW-HIGH", "severity": "High", "package": "curl", "version": "1.0"}],
    "resolved": [{"id": "CVE-OLD", "severity": "High", "package": "openssl", "version": "3.0.1"}]
  }
}
```

### Remediation Tools

#### `apply_remediation`

Compute the deterministic YAML patch Kubescape's fixer plans for failed controls, from either local IaC (`path`) or an existing posture report (`report_path`), which may be a live-cluster report. It reuses the same fixer as `kubescape fix`; it does not implement a second remediation engine.

This tool only plans. It does not modify any file, and it does not change the cluster. The patched YAML it returns is for the caller to write or apply.

**Parameters:**

| Parameter     | Type            | Required                                    | Description                                                                         |
| ------------- | --------------- | ------------------------------------------- | ----------------------------------------------------------------------------------- |
| `path`        | string          | One of `path` / `report_path`               | Local YAML file or directory to scan and remediate                                  |
| `report_path` | string          | One of `path` / `report_path`               | Path to a posture report JSON file (`kubescape scan --format json`). No scan is run |
| `base_path`   | string          | With `report_path`, for file-backed reports | Directory the report's files must stay inside. Not allowed with `path`              |
| `control_ids` | string or array | Yes                                         | Control IDs to remediate, e.g. `"C-0013,C-0017"` or `["C-0013"]`                    |

Exactly one of `path` and `report_path` must be given. Existing callers that pass `path` and `control_ids` are unaffected.

**Report input and `base_path`:**

- A report of a file, directory or git scan names, inside itself, where its manifests are. Because a report may come from another party, `base_path` is required for these and every file the fixer reads must resolve inside it. `base_path`, the report's own recorded location and symlinks are all resolved before they are compared, so `..` and symlinks cannot widen it. The report's own directory is not used as a default, because a report is routinely written somewhere other than the tree it scanned.
- A cluster report has no files, so `base_path` is not used and is ignored if given.
- The report is read once, and must be a regular file of at most 64 MiB.
- Findings that are not for the controls in `control_ids` are left out.

**Response fields:**

| Field                     | Description                                                                                                                                                                                    |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `files`                   | Patched YAML per manifest file. Always `[]` for a cluster report                                                                                                                               |
| `rendered_manifests`      | Patched manifest per live-cluster resource, sorted by `resource_id`. Always `[]` for a file-backed report. These are rendered from the scanned object; nothing has been applied to the cluster |
| `fixed_control_instances` | Count of (resource, control) pairs the fixer remediated                                                                                                                                        |
| `unfixed_controls`        | Controls with no automatic fix, with the fixer's reason, plus any requested control the scan did not evaluate                                                                                  |
| `degraded`                | The scan behind the report did not fully complete. An empty result on a degraded run is not "everything is compliant"                                                                          |
| `items`                   | One entry per failed (resource, control) pair, sorted by `resource_id` then control ID. Always present                                                                                         |
| `report`                  | Bounded summary of the report's scan coverage                                                                                                                                                  |
| `warnings`                | Notes about the run, for example that the report carries no coverage information                                                                                                               |

**Each entry in `items`:**

| Field            | Description                                                                                                                                                                                                                                                    |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `resource_id`    | The report's opaque resource identifier. It is the identity of the item and must not be parsed: it can be a composite RBAC chain. Empty for `not_evaluated`                                                                                                    |
| `resource`       | `kind`, `name` and `namespace` from the report, when it has the resource. `namespace` is `""` when the object has none. Two resources can share these three values and still be distinct                                                                       |
| `control`        | `id` and `name`                                                                                                                                                                                                                                                |
| `evidence`       | The report's own rule results for the control: rule name, status, and the paths as recorded (`failed_path`, `review_path`, `delete_path`, `fix_path`, `fix_value`). Bounded to 20 rules and 20 paths per rule; `evidence_truncated` / `paths_truncated` say so |
| `classification` | See below                                                                                                                                                                                                                                                      |
| `reason`         | The fixer's reason, verbatim, for anything other than `patch_available`                                                                                                                                                                                        |
| `file_path`      | The manifest the resource was read from. Absent for a cluster resource                                                                                                                                                                                         |

**`classification`:**

| Value             | Meaning                                                                                                                        |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `patch_available` | The fixer counted the control as remediated by the patch it planned for the resource                                           |
| `partial_patch`   | Some of the control's failed paths are covered by the resource's patch and others are not. The control still needs manual work |
| `manual`          | The fixer produced no remediation. `reason` says why                                                                           |
| `not_evaluated`   | The control was requested but the scan never evaluated it, so nothing is known about the resources it would flag               |

Classification comes from the fixer, never from whether a `fix_path` is present. A control can carry a `fix_path` and still be `manual`: the fixer declines a resource it cannot patch faithfully, for example one owned by another resource (fix its owner), a workload whose container environment the scan redacted (a rendered manifest would overwrite the real values), a Secret or ConfigMap, a finding that spans several objects such as an RBAC chain, or a fix that needs a value only the caller can supply.

`patch_available` is a statement about the resource's patch as a whole. The fixer plans one patch per resource and may count a control as covered because another control's expression changes the same path, so it does not mean an expression exists that is specific to that control.

A fix whose value is a `YOUR_...` placeholder is still planned and counted, because the calling agent is the party that can substitute a real value. Check `applied_expressions` (file-backed) or the rendered manifest (cluster) before applying anything.

**`report`:**

| Field                                                             | Description                                                                                           |
| ----------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `kind`                                                            | `cluster`, `directory`, `file`, `git` or `unknown`                                                    |
| `coverage_available`                                              | `false` when the report has no `scanCoverage`; the counters below then say nothing about completeness |
| `degraded`                                                        | The report's own degraded flag                                                                        |
| `evaluated_controls`, `total_controls`                            | Controls evaluated, and in scope                                                                      |
| `not_evaluated_control_ids`, `not_evaluated_control_count`        | At most 50 sorted IDs, and the full count                                                             |
| `failed_gvr_pulls`, `silent_failed_gvr_count`, `unexamined_kinds` | Counts only; the lists are not copied                                                                 |

A report file does not carry the `truncated` flag of the `run_framework_security_scan` response, so this tool cannot tell whether a failed-resource list was truncated before the report was written. Do not read an absent flag as completeness.

**Example Response (cluster report, `control_ids` = `C-0057,C-0041`):**

```json
{
  "files": [],
  "fixed_control_instances": 1,
  "degraded": true,
  "unfixed_controls": [
    {
      "ControlID": "C-0041",
      "ControlName": "HostNetwork access",
      "ResourceName": "nginx",
      "ResourceKind": "Deployment",
      "FilePath": "cluster",
      "ResourceID": "apps/v1/default/Deployment/nginx",
      "DocumentIndex": 0,
      "Reason": "no auto-fix available for this control"
    }
  ],
  "items": [
    {
      "resource_id": "apps/v1/default/Deployment/nginx",
      "resource": {
        "kind": "Deployment",
        "name": "nginx",
        "namespace": "default"
      },
      "control": { "id": "C-0041", "name": "HostNetwork access" },
      "evidence": [
        {
          "rule": "rule-no-fix",
          "status": "failed",
          "paths": [{ "failed_path": "spec.hostNetwork" }]
        }
      ],
      "classification": "manual",
      "reason": "no auto-fix available for this control"
    },
    {
      "resource_id": "apps/v1/default/Deployment/nginx",
      "resource": {
        "kind": "Deployment",
        "name": "nginx",
        "namespace": "default"
      },
      "control": { "id": "C-0057", "name": "Privileged container" },
      "evidence": [
        {
          "rule": "rule-spec.template.spec.containers[0].securityContext.privileged",
          "status": "failed",
          "paths": [
            {
              "fix_path": "spec.template.spec.containers[0].securityContext.privileged",
              "fix_value": "false"
            }
          ]
        }
      ],
      "classification": "patch_available"
    }
  ],
  "rendered_manifests": [
    {
      "resource_id": "apps/v1/default/Deployment/nginx",
      "manifest": "apiVersion: apps/v1\nkind: Deployment\n..."
    }
  ],
  "report": {
    "kind": "cluster",
    "coverage_available": true,
    "degraded": true,
    "evaluated_controls": 20,
    "total_controls": 22,
    "not_evaluated_control_ids": ["C-0069"],
    "not_evaluated_control_count": 1,
    "failed_gvr_pulls": 1,
    "silent_failed_gvr_count": 3,
    "unexamined_kinds": 2
  }
}
```

**Errors:** `INVALID_ARGUMENT` for a missing, conflicting, unreadable, oversized or non-report input, or a report whose recorded scan location is outside `base_path`. A single resource whose manifest resolves outside `base_path` is not an error: it is skipped and reported as `manual`.

#### `verify_remediation`

Check whether the findings listed by `apply_remediation` are fixed, after the caller has applied the changes to local IaC. It scans `path` once, in memory, for the controls in `items`, and returns one verdict per item. It is read-only: it does not apply patches and does not modify any file. Local IaC only; cluster resources are not supported. The verdict rules are shared with `kubescape fix --verify`, which applies them to fixes the CLI writes itself, so the two cannot disagree about what counts as resolved.

**Parameters:**

| Parameter | Type   | Required | Description                                                                                                                     |
| --------- | ------ | -------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `path`    | string | Yes      | The same file or directory root that was passed to `apply_remediation`, now holding the applied changes                         |
| `items`   | array  | Yes      | The `items` array returned by `apply_remediation`, unchanged. Only `resource_id` and `control.id` are read, the rest is ignored |

An item that is not an object, or lacks a string `resource_id` or a non-empty `control.id`, fails the whole call with `INVALID_ARGUMENT` and names the item, so the results always line up with the input. A `not_evaluated` item has an empty `resource_id`; it is accepted and comes back `unverified`. An empty `items` array returns an empty result without scanning.

**Response fields:**

| Field      | Description                                                                                                                         |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `results`  | One entry per input item, in input order: `index`, `resource_id`, `control_id`, `verdict`, `reason`, and `message` for `unverified` |
| `summary`  | Count of `resolved`, `still_failing` and `unverified` verdicts                                                                      |
| `degraded` | The fresh scan did not fully complete or carries no coverage information. No item is `resolved` then                                |

**`verdict`:**

| Value           | Meaning                                                                                                                                 |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `resolved`      | The resource is in the fresh scan, exactly one result for the control is reported `passed` with no sub-status, and the scan is complete |
| `still_failing` | The resource is in the fresh scan and the control is reported `failed`                                                                  |
| `unverified`    | Neither can be established; `reason` says why                                                                                           |

**`reason`:** `control_passed` and `control_failed` accompany the first two verdicts. For `unverified`:

| Value                        | Meaning                                                                                             |
| ---------------------------- | --------------------------------------------------------------------------------------------------- |
| `resource_id_missing`        | The item has no `resource_id`                                                                       |
| `resource_not_found`         | The `resource_id` is not in the fresh scan                                                          |
| `ambiguous_resource`         | More than one result has the `resource_id`                                                          |
| `control_not_found`          | The resource is in the scan but the control was not reported for it                                 |
| `ambiguous_control`          | The control is reported more than once for the resource                                             |
| `control_not_evaluated`      | The control was skipped, is marked not evaluated, or is listed in the scan's not-evaluated controls |
| `control_substatus_present`  | The control passed with a sub-status such as an exception, which is not a conclusive pass           |
| `control_status_unknown`     | The control has a status other than `passed`, `failed` or `skipped`                                 |
| `scan_coverage_insufficient` | The scan is degraded, skipped manifests, pulled resources partially, or has no coverage information |

**Example request** (`items` is copied from the `apply_remediation` response; extra fields are ignored):

```json
{
  "path": "/workspace/manifests",
  "items": [
    {
      "resource_id": "path=1529290419/api=apps/v1/default/Deployment/nginx",
      "control": { "id": "C-0057", "name": "Privileged container" },
      "classification": "patch_available"
    }
  ]
}
```

**Example response:**

```json
{
  "results": [
    {
      "index": 0,
      "resource_id": "path=1529290419/api=apps/v1/default/Deployment/nginx",
      "control_id": "C-0057",
      "verdict": "resolved",
      "reason": "control_passed"
    }
  ],
  "summary": { "resolved": 1, "still_failing": 0, "unverified": 0 },
  "degraded": false
}
```

A `still_failing` entry has `"reason": "control_failed"`. An `unverified` entry adds a `message`:

```json
{
  "index": 0,
  "resource_id": "path=1529290419/api=apps/v1/default/Deployment/nginx",
  "control_id": "C-0057",
  "verdict": "unverified",
  "reason": "resource_not_found",
  "message": "the resource_id is not in the fresh scan; the resource may have been renamed, moved, reordered or deleted, or path is a different root than the original scan, so this does not show the finding is fixed"
}
```

A missing resource, a missing control or the absence of a finding is never treated as a fix. IaC resource IDs include a hash of the file path relative to the scan root and the document's position in its file, so a renamed or moved file, a reordered document, a different `path` root, or an edit to the resource's name, namespace, kind or API version all come back as `resource_not_found`. The tool cannot tell these apart from a deletion, and does not try.

**Errors:** `INVALID_ARGUMENT` for malformed arguments. A failed scan, or a report that cannot be parsed, is a tool error (`SCAN_EXECUTION_FAILED`, `TIMEOUT`, ...), never a list of `unverified` verdicts.

#### `suggest_fix`

Preview the fixes for failed controls as a unified diff and a structured plan, without changing any file. It works from local files (`path`) or from an existing posture report (`report_path`). Findings it cannot fix automatically are listed with `"classification": "manual"` and in `unfixed_controls`.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `path` | string | One of `path` or `report_path` | Local YAML file or directory to scan |
| `report_path` | string | One of `path` or `report_path` | Kubescape posture report JSON (`kubescape scan --format json`) |
| `base_path` | string | With `report_path` for a file, directory or git scan | Directory the report's files must stay inside. Not allowed with `path` |
| `control_ids` | string or array | No | Controls to fix, as `"C-0013,C-0017"` or `["C-0013"]` (default: every failed control) |
| `skip_control_ids` | string or array | No | Controls to leave out; takes precedence over `control_ids` |

**Example Response** (`"control_ids": "C-0016"` on a Pod with no `securityContext`; shortened to the main fields):

```json
{
  "diff": "diff --git a/web.yaml b/web.yaml\n--- a/web.yaml\n+++ b/web.yaml\n@@ -6,3 +6,6 @@\n   containers:\n     - name: web\n       image: nginx:1.27\n+      securityContext:\n+        allowPrivilegeEscalation: false\n+        privileged: false\n",
  "files_changed": 1,
  "resources_changed": 1,
  "fixed_control_instances": 1
}
```

#### `dry_run_remediation`

Send a patch you provide for a workload to the API server as a dry run, and return the object as it would be after the patch. Nothing is changed in the cluster. Only workload kinds can be patched.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `resource_kind` | string | Yes | One of `pods`, `deployments`, `daemonsets`, `statefulsets`, `replicasets`, `jobs`, `cronjobs` |
| `resource_name` | string | Yes | Name of the resource |
| `patch_json` | string | Yes | The patch, as JSON |
| `namespace` | string | No | Namespace of the resource |
| `patch_type` | string | No | `strategic-merge-patch` (default), `merge-patch` or `json-patch` |

**Example:** with `"patch_json": "{\"spec\":{\"template\":{\"spec\":{\"containers\":[{\"name\":\"nginx\",\"securityContext\":{\"allowPrivilegeEscalation\":false}}]}}}}"`, the response is the whole Deployment as the API server would store it, including:

```json
{
  "name": "nginx",
  "securityContext": { "allowPrivilegeEscalation": false }
}
```

### Admission Policy Tools

These tools read only the CEL admission policy library embedded in the Kubescape binary. They make no cluster, file or network access, and none applies anything to a cluster. Kubescape's ValidatingAdmissionPolicy support is experimental.

#### `list_admission_policies`

List the ValidatingAdmissionPolicies in the embedded library, with the Kubescape control each one implements (`controlID`), whether it reads parameters (`takesParams`), its `failurePolicy` and the `resources` it matches. It takes no arguments. The output is the same as `kubescape vap list-policies --format json`.

#### `generate_vap`

Generate a `ValidatingAdmissionPolicy` manifest for a control or policy in the embedded library. The tool runs the same validation as `kubescape vap generate-policy` and returns the YAML for you to review; it does **not** apply it to a cluster.

Only controls that already have a CEL/VAP implementation in the embedded library are supported. Requesting a control or policy without a CEL implementation returns an error stating no CEL equivalent exists yet.

**Arguments:**

| Argument | Type | Description |
|----------|------|-------------|
| `control_id` | string | Kubescape control ID whose policy to generate, in any casing (e.g. `C-0016`). Exactly one of `control_id` or `policy_name` is required |
| `policy_name` | string | Name of the ValidatingAdmissionPolicy to generate (see `list_admission_policies`). Exactly one of `control_id` or `policy_name` is required |

**Response:**

```json
{
  "policy_name": "kubescape-c-0016-allow-privilege-escalation",
  "control_id": "C-0016",
  "manifest": "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\n...",
  "takes_params": false
}
```

- `policy_name` is the resolved ValidatingAdmissionPolicy name.
- `control_id` is the associated Kubescape control ID (if applicable).
- `manifest` is the generated ValidatingAdmissionPolicy YAML.
- `takes_params` indicates whether the policy declares a `spec.paramKind`.

**Errors:** `INVALID_ARGUMENT` if neither or both arguments are specified, or if the requested control/policy has no CEL equivalent yet.

#### `create_admission_policy_binding`

Generate a `ValidatingAdmissionPolicyBinding` manifest. The tool runs the same validation as `kubescape vap create-policy-binding` and returns the YAML for you to review; it does **not** apply it to a cluster. Pipe the `manifest` to `kubectl apply -f -` yourself once you are happy with it.

**Arguments:**

| Argument | Type | Description |
|----------|------|-------------|
| `binding_name` | string, required | Name of the binding (a DNS-1123 subdomain) |
| `policy_name` | string | Name of the policy to bind. Exactly one of `policy_name` or `control_id` is required |
| `control_id` | string | Kubescape control ID whose policy to bind, in any casing (e.g. `C-0016`) |
| `validation_actions` | string array | `Deny`, `Warn` and/or `Audit`. `Deny` and `Warn` cannot be combined. Default: `["Deny"]` |
| `parameter_reference` | string | Name of the object the policy reads as params. Required for a policy that declares a `paramKind`, rejected for one that declares none |
| `namespaces` | string array | Narrow the binding to these namespaces. Only namespaced resources are narrowed |
| `labels` | string array | Object label selector, as `key=value` or `key==value` |
| `resource_rules` | string array | Restrict the binding to `group/version/resource` entries the policy already matches, e.g. `apps/v1/deployments` or `/v1/pods` |

**Response:**

```json
{
  "policy": "kubescape-c-0016-allow-privilege-escalation",
  "controlID": "C-0016",
  "manifest": "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\n...",
  "warnings": []
}
```

- `policy` is the resolved policy name; `controlID` is present only when the binding was requested by control.
- `manifest` is the generated YAML. The same inputs always produce the same manifest.
- `warnings` is always an array. It lists scope findings that do not block the binding, such as a `namespaces` selector on a policy that matches both namespaced and cluster-scoped resources (the selector narrows only the namespaced ones, and the binding still applies to the matching cluster-scoped resources cluster-wide), or a resource rule that names another API group or version than the policy constrains.

A policy name that is not in the embedded library is accepted as is; its parameter and scope checks are skipped, as in the CLI.

**Errors:** `INVALID_ARGUMENT` for any rejected input: a missing `binding_name`; neither or both of `policy_name` and `control_id`; an unknown control ID; an invalid binding name or namespace; a repeated action or `Deny` combined with `Warn`; a malformed label or resource rule; a resource rule outside the policy's match constraints; `namespaces` that narrow nothing because every covered resource is cluster-scoped; a missing `parameter_reference` for a policy with a `paramKind` (the message names the required kind); or a `parameter_reference` for a policy that takes none. Messages are the CLI's, so they may refer to the matching flag, for example `--parameter-reference`. `MARSHAL_ERROR` if the manifest or the response cannot be serialized.

#### `evaluate_cel_rule`

Evaluate a CEL expression against a JSON object, available in the expression as `object`. It returns the result as text, for example `true` or `false`. Use it to try a rule before turning it into a ValidatingAdmissionPolicy.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `cel_expression` | string | Yes | The CEL expression, for example `object.metadata.name == "test"` (at most 10,000 bytes) |
| `resource_json` | string | Yes | The object, as JSON (at most 1,000,000 bytes) |

**Example:** `object.spec.containers.all(c, has(c.securityContext) && c.securityContext.privileged == false)` evaluated against a Pod with a privileged container returns `false`.

### Compliance & Hardening Tools

#### `predict_pss_compliance`

Predict which workloads in a namespace would fail Pod Security Standards (PSS v1.37) enforcement at a given level (`Privileged`, `Baseline`, or `Restricted`) and report exactly what violates per container. Use this to assess blast radius before enabling PSS admission enforcement — answers *"what would break if I enforced Baseline/Restricted on this namespace?"* without touching the cluster's admission configuration.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | Yes | Namespace to analyze |
| `level` | string | No | Target PSS level: `Privileged`, `Baseline`, or `Restricted` (default: `Restricted`) |
| `workload_name` | string | No | Specific workload to check (`Kind/Name` or bare `Name`). Omit to evaluate all workloads in the namespace |

**Example Response:**

```json
{
  "namespace": "production",
  "target_level": "Restricted",
  "summary": {
    "total_workloads": 12,
    "passing": 11,
    "failing": 1,
    "current_effective_level": "Baseline"
  },
  "failing_workloads": [
    {
      "kind": "Deployment",
      "name": "legacy-api",
      "passes_at": "Baseline",
      "violations": [
        {
          "check": "Capabilities",
          "container": "main",
          "level": "Restricted",
          "description": "container 'main' must drop ALL capabilities; securityContext.capabilities is unset"
        },
        {
          "check": "RunAsNonRoot",
          "container": "main",
          "level": "Restricted",
          "description": "container 'main' must set runAsNonRoot to true"
        }
      ]
    }
  ]
}
```

#### `detect_secret_exposure`

Detect potential secret exposure in Kubernetes workloads and ConfigMaps within a namespace. Analyzes container environment variables, `envFrom` configurations, and `ConfigMap` data for exposed plain-text credentials and high-confidence secret patterns (such as AWS keys, GitHub tokens, Slack tokens, private keys, JWTs, and database URIs with credentials). Masked previews are provided to prevent credential leakage. The same tool is also served as `analyze_secret_exposure`. If listing ConfigMaps is forbidden (RBAC) during a workload-scoped scan, `configMapReferencesResolved` is set to `false` and a warning indicates that `envFrom` and `configMapKeyRef` references could not be evaluated. Other ConfigMap list errors return a tool error.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | Yes | Namespace to analyze |
| `resource_kind` | string | No | Filter by resource kind: `Deployment`, `DaemonSet`, `StatefulSet`, `ReplicaSet`, `Job`, `CronJob`, `Pod`, `ConfigMap` |
| `resource_name` | string | No | Specific resource name to check. Omit to evaluate all supported resources in the namespace |

**Example Response:**

```json
{
  "namespace": "production",
  "totalWorkloads": 5,
  "totalConfigMaps": 3,
  "findingsCount": 2,
  "findings": [
    {
      "resourceKind": "Deployment",
      "resourceName": "backend-api",
      "namespace": "production",
      "container": "api-server",
      "location": "env.DB_PASSWORD",
      "key": "DB_PASSWORD",
      "ruleId": "ENV_CREDENTIAL_KEYWORD",
      "description": "Plain-text credential configured directly in configuration data",
      "maskedValue": "supe****123!",
      "severity": "High"
    },
    {
      "resourceKind": "ConfigMap",
      "resourceName": "app-config",
      "namespace": "production",
      "location": "data.id_rsa",
      "key": "id_rsa",
      "ruleId": "CONFIGMAP_SENSITIVE_KEY",
      "description": "ConfigMap data key indicates credential or sensitive secret file",
      "maskedValue": "-----BEGIN PRIVATE KEY...[REDACTED]-----",
      "severity": "High"
    }
  ],
  "configMapReferencesResolved": true
}
```

##### Relationship to Control C-0012 (`Applications credentials in configuration files`)

`detect_secret_exposure` complements Kubescape posture control C-0012 with interactive, live-cluster secret exposure detection. While both share the core objective of identifying exposed credentials in Kubernetes configurations, the MCP tool deliberately differs in several areas to improve signal quality and detection depth for AI assistants:

| Capability / Behavior | Posture Control C-0012 | `detect_secret_exposure` MCP Tool |
|-----------------------|------------------------|-----------------------------------|
| **Workload & ConfigMap Cross-Referencing** | Evaluates resources in isolation. Skips `envFrom` and ignores `valueFrom.configMapKeyRef` references (`is_not_reference` check). | **Actively resolves references across resources.** Traces container `envFrom.configMapRef` to ConfigMaps containing exposed secrets (`ENVFROM_EXPOSED_CONFIGMAP`) and validates `configMapKeyRef` targets (`CONFIGMAP_KEY_REF_CREDENTIAL`). |
| **High-Confidence Value Detection** | Generic substring matching (`_key_`, `_secret_`, `Bearer`, `JWT`, `PRIVATE KEY`). | **Dedicated regex patterns for concrete credentials**: AWS Access Keys (`AKIA...`), GitHub personal access tokens (`ghp_...`), Slack tokens (`xoxb-...`), full JSON Web Tokens, PEM private keys, and connection strings with embedded credentials (`protocol://user:pass@host`). |
| **Connection String Credentials** | Flags key names matching `database_url`, but does not inspect URIs without keyword matches. | Detects embedded credentials directly in connection URIs (`URI_CREDENTIALS`), even when configured under generic variable names. |
| **Key Name Matching Heuristics** | Unanchored substring matching on keywords (e.g. `key`, `pwd`, `token`), which can produce false positives on non-secret variables (e.g. `KEYBOARD_LAYOUT`, `PKEY_TYPE`). | Uses bounded, delimited regexes (`(?:^\|_\|-)KEYWORD(?:$\|_\|-)`) combined with non-secret suffix exclusions (`_NAME`, `_FILE`, `_PATH`, `_DIR`, `_REF`, `_TTL`, `_TIMEOUT`, etc.) and path exclusions for `PWD` / `*_PWD`. |
| **Safe Placeholders & Templates** | Requires custom configuration in `sensitiveValuesAllowed` (defaults to empty). | Automatically recognizes common placeholder values (`true`, `false`, `none`, `dummy`, `changeme`, etc.) and dynamic runtime expressions (`$(...)`, `${...}`, `{{...}}`). |
| **Configuration Files & Binary Data** | Scans ConfigMap `data` strings only. | Specifically identifies sensitive credential files (`.env`, `credentials.json`, `id_rsa`, `jwt.key`), scans both `data` and `binaryData`, and provides safe, fully redacted previews (`******`) to prevent credential leakage in responses. |

### SBOM Tools

#### `list_sboms`

List the image SBOMs stored in the cluster, without their content.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Namespace to list (default: all namespaces) |
| `continue` | string | No | Continuation token from the previous response |

**Example Response:**
```json
{
  "sboms": [
    {
      "namespace": "kubescape",
      "sbom_name": "docker.io-library-nginx-1.21-65e514",
      "image_id": "docker.io/library/nginx@sha256:2bcabc23b45489fb0885d69a06ba1d648aeda973fae7bb981bafbb884165e514",
      "image_tag": "docker.io/library/nginx:1.21",
      "status": "ready"
    }
  ]
}
```

#### `list_sbom_packages`

List the packages in an SBOM, sorted by name. File locations, CPEs and cataloger metadata are left out; the same package found in several places is listed once. `status` is the SBOM's status in storage: an SBOM that was too large to store has no packages.

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `namespace` | string | No | Namespace of the SBOM (default: `"kubescape"`) |
| `sbom_name` | string | Yes | Name of the SBOM (see `list_sboms`) |
| `name` | string | No | Only packages whose name contains this text, case-insensitive |
| `package_type` | string | No | Only packages of this type, e.g. `deb`, `rpm`, `apk`, `npm`, `python`, `go-module`, `java-archive` |
| `limit` | number | No | Maximum number of packages to return (default 100, max 500) |
| `offset` | number | No | Number of packages to skip; use `next_offset` from the previous response |

**Example Response** (`name: "ssl"`):
```json
{
  "sbom_name": "docker.io-library-nginx-1.21-65e514",
  "status": "ready",
  "distro": "debian 11",
  "total": 2,
  "returned": 2,
  "truncated": false,
  "packages": [
    {"name": "libssl1.1", "version": "1.1.1n-0+deb11u2", "type": "deb", "purl": "pkg:deb/debian/libssl1.1@1.1.1n-0%2Bdeb11u2?arch=amd64&distro=debian-11&upstream=openssl", "licenses": ["OpenSSL"]},
    {"name": "openssl", "version": "1.1.1n-0+deb11u2", "type": "deb", "purl": "pkg:deb/debian/openssl@1.1.1n-0%2Bdeb11u2?arch=amd64&distro=debian-11", "licenses": ["OpenSSL"]}
  ]
}
```

## Resource Templates

The MCP server also exposes resource templates for direct access to data:

### Vulnerability Manifest
```
kubescape://vulnerability-manifests/{namespace}/{manifest_name}
```

### Configuration Manifest
```
kubescape://configuration-manifests/{namespace}/{manifest_name}
```

## Integration with AI Assistants

### Claude Desktop

Add to your Claude Desktop configuration (`~/.config/claude/config.json` on Linux or `~/Library/Application Support/Claude/claude_desktop_config.json` on macOS):

```json
{
  "mcpServers": {
    "kubescape": {
      "command": "kubescape",
      "args": ["mcpserver", "--workspace", "/path/to/project"]
    }
  }
}
```

### Custom Integration

For custom AI applications using the MCP SDK:

```python
from mcp import Client

async with Client("kubescape", ["kubescape", "mcpserver"]) as client:
    # List vulnerability manifests
    result = await client.call_tool(
        "list_vulnerability_manifests",
        {"level": "workload"}
    )
    print(result)
```

## Example AI Queries

Once connected, you can ask your AI assistant questions like:

- "What vulnerabilities exist in my production namespace?"
- "Show me all critical CVEs affecting my nginx deployments"
- "What configuration issues does my cluster have?"
- "Which workloads have the most security issues?"
- "Give me details about CVE-2023-12345 in my cluster"
- "What changed between these two Kubescape reports?"

## Troubleshooting

### No vulnerability manifests found

Ensure the Kubescape operator has completed vulnerability scanning:

```bash
kubectl -n kubescape get vulnerabilitymanifests
```

If empty, check operator logs:

```bash
kubectl -n kubescape logs -l app=kubescape
```

### Connection issues

Verify your kubeconfig is correctly configured:

```bash
kubectl get nodes
```

### MCP server not responding

Check that you're running Kubescape v3.x or later:

```bash
kubescape version
```

## Security Considerations

- The MCP server runs with the same Kubernetes permissions as your kubeconfig
- It provides read-only access to vulnerability and configuration data
- No cluster modifications are made through the MCP server
- Consider running with a service account that has limited permissions in production
- **SSE Transport**: `kubescape mcpserver -t sse` listens on `127.0.0.1` only and answers `403 Forbidden` to any request whose `Origin` header names a site other than this machine, so web pages open in your browser cannot reach the server. MCP clients that are not browsers send no `Origin` header and are not affected; browser-based clients must be served from `localhost` or a loopback address.
- **SSE Shutdown**: on the first `SIGINT` or `SIGTERM` the SSE server stops accepting connections and new tool calls (answered with `SERVER_SHUTTING_DOWN`), lets running tool calls finish for up to 20 seconds with their streams still open, then cancels what is left, closes the sessions, and exits with status 0 once the work has finished and cleanup succeeded. If tracked work has not finished by the 25-second bound, or cleanup fails, the server reports an error and the process may exit with a non-zero status. Stdio transport is unchanged.

## Related Documentation

- [Kubescape Operator Installation](https://kubescape.io/docs/operator/)
- [Vulnerability Scanning](https://kubescape.io/docs/operator/vulnerabilities/)
- [Configuration Scanning](https://kubescape.io/docs/scanning/)
- [MCP Protocol Specification](https://modelcontextprotocol.io/)
