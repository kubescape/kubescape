# Kubescape HTTP Handler

The HTTP Handler provides a REST API for running Kubescape scans programmatically. This enables integration with CI/CD pipelines, custom dashboards, and automation workflows.

## Table of Contents

- [Overview](#overview)
- [API authentication](#api-authentication)
- [Graceful shutdown](#graceful-shutdown)
- [API Reference](#api-reference)
  - [Trigger Scan](#trigger-scan)
  - [Get Results](#get-results)
  - [Check Status](#check-status)
  - [Delete Results](#delete-results)
- [Request/Response Objects](#requestresponse-objects)
- [API Examples](#api-examples)
- [Environment Variables](#environment-variables)
- [Deployment Examples](#deployment-examples)
- [Debugging](#debugging)

---

## Overview

When running Kubescape as a service, it starts a web server on port `8080` that exposes REST APIs for:

- Triggering security scans (async or sync)
- Retrieving scan results
- Checking scan status
- Managing cached results

---

## API authentication

Every `/v1/*` route except `/v1/metrics` requires a Kubernetes service-account token in `Authorization: Bearer <token>`. The server validates it with a TokenReview (audience `kubescape.io`, or `KS_API_AUDIENCE`) and authorizes it with a SubjectAccessReview against RBAC in the `kubescape.io` API group:

| Route | Resource | Verb |
|-------|----------|------|
| `POST /v1/scan` | `scans` | `create` |
| `DELETE /v1/scan` | `scans` | `delete` |
| `GET /v1/status` | `scans` | `get` |
| `GET /v1/results?keep=true` | `scanresults` | `get` |
| `GET /v1/results` (without `keep=true`) | `scanresults` | `get` and `delete` |
| `DELETE /v1/results` | `scanresults` | `delete` |

`GET /v1/results` removes the result after returning it unless `keep=true`, so a GET that removes the result needs both `get` and `delete`. Read-only callers, with only `get`, must pass `keep=true`; a caller with only `delete` can use `DELETE /v1/results` but cannot read results.

Missing or invalid tokens get `401`, tokens without the RBAC permission get `403`. `/livez`, `/readyz`, the OpenAPI UI and `/v1/metrics` are open.

The server's own service account needs permission to create `tokenreviews` and `subjectaccessreviews` (the `system:auth-delegator` ClusterRole); it checks this at startup and exits if it is missing. Set `POD_NAMESPACE` (for example from the downward API) or, to turn authentication off, `KS_API_AUTH_DISABLED=true`.

Set `SERVICE_ACCOUNT` to the service account name. If the server uses a custom `KS_API_AUDIENCE`, set the same value in your shell before creating the token.

```bash
TOKEN=$(kubectl create token "$SERVICE_ACCOUNT" --audience "${KS_API_AUDIENCE:-kubescape.io}")
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/v1/status
```

The service account needs a Role or ClusterRole granting the verbs above on `scans` and `scanresults`.

## Graceful shutdown

On SIGTERM or SIGINT, the server stops accepting connections and new scans.
Scan requests already being parsed, including metrics scans, receive `503` if
shutdown closes admission before they enqueue. Accepted scans drain for up to
20 seconds, including result handling and persistence. Remaining scans are then
cancelled using the same cancellation mechanism as `DELETE /v1/scan`.

Successful shutdown waits for the scan worker to exit. If HTTP draining or the
worker has not finished within 25 seconds, shutdown reports an error, closes
remaining connections and exits unsuccessfully after attempting an OpenTelemetry
flush (up to five additional seconds). This failure path may interrupt work;
it does not guarantee persistence. Size the pod termination grace period for
your workload; Kubernetes can forcibly terminate the process before cleanup
finishes. Completion callbacks retain their existing best-effort behavior and
are not included in the worker-join guarantee.

## API Reference

### Trigger Scan

**Endpoint:** `POST /v1/scan`

Triggers a Kubescape scan. By default, scans run asynchronously and return a scan ID immediately.

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `wait` | bool | `false` | Wait for scan to complete (synchronous mode) |
| `keep` | bool | `false` | Keep results in cache after returning |

**Request Body:** See [Trigger Scan Object](#trigger-scan-object)

**Response (async):**

```json
{
  "id": "scan-12345",
  "type": "busy",
  "response": "scanning in progress"
}
```

**Response (sync with `wait=true`):** Same as [Get Results](#get-results) response.

The service accepts a bounded number of pending scans. If the queue is full,
the endpoint returns `429 Too Many Requests` with a `Retry-After` header. A
request body larger than the configured limit returns `413 Request Entity Too
Large` before the scan is admitted.

---

### Get Results

**Endpoint:** `GET /v1/results`

Retrieve scan results.

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `id` | string | - | Scan ID. Required unless the server runs with `KS_OFFLINE=true`, where an empty ID returns the latest scan's results |
| `keep` | bool | `false` | Keep results in cache after returning |

**Response (success):**

```json
{
  "id": "scan-12345",
  "type": "v1results",
  "response": { /* scan results object */ }
}
```

**Response (error):**

```json
{
  "id": "scan-12345",
  "type": "error",
  "response": "error message"
}
```

**Response (in progress):**

```json
{
  "id": "scan-12345",
  "type": "busy",
  "response": "scanning in progress"
}
```

---

### Check Status

**Endpoint:** `GET /v1/status`

Check if a scan is still in progress. Useful for polling without retrieving full results.

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `id` | string | - | Scan ID. If empty, checks if any scan is in progress |

**Response (in progress):**

```json
{
  "id": "scan-12345",
  "type": "busy",
  "response": "scanning in progress"
}
```

**Response (complete):**

Once the scan is no longer running, the response reports its ID and `outcome`:

```json
{
  "id": "scan-12345",
  "type": "notBusy",
  "outcome": "succeeded"
}
```

A failed or cancelled scan also returns its error message, with file paths redacted:

```json
{
  "id": "scan-12345",
  "type": "notBusy",
  "outcome": "failed",
  "error": "open <path>: file does not exist"
}
```

| `outcome` | Meaning |
|-----------|---------|
| `succeeded` | The scan finished without an error |
| `failed` | The scan returned an error or panicked |
| `cancelled` | The scan was cancelled with `DELETE /v1/scan` |
| `unknown` | The server has no outcome for this ID: it never ran here, or its outcome was dropped (only the most recent scans keep their outcome, and a restart clears them) |

Without an `id`, and before any scan has run, the response is `{"id": "", "type": "notBusy"}`.

---

### Delete Results

**Endpoint:** `DELETE /v1/results`

Delete cached scan results. If any removal fails, both single and bulk requests return HTTP 500. Some files may already have been removed. Correct the storage problem and retry. Before retrying `all=true`, check for newer reports that the retry would also delete.

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `id` | string | - | Scan ID to delete. Required unless `all=true` |
| `all` | bool | `false` | Delete all cached results |

---

## Request/Response Objects

### Trigger Scan Object

```json
{
  "format": "json",
  "excludedNamespaces": ["kube-system", "kube-public"],
  "excludeControls": ["C-0069", "C-0070"],
  "includeNamespaces": ["production", "staging"],
  "useCachedArtifacts": false,
  "keepLocal": true,
  "targetType": "framework",
  "targetNames": ["nsa", "mitre"]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `format` | string | Output format (default: `json`) |
| `excludedNamespaces` | []string | Namespaces to exclude from scan |
| `excludeControls` | []string | Control IDs or legacy CIS section numbers omitted before evaluation and scoring |
| `includeNamespaces` | []string | Namespaces to include in scan |
| `useCachedArtifacts` | bool | Use cached artifacts (offline mode) |
| `keepLocal` | bool | Don't submit results to backend |
| `targetType` | string | `"framework"` (default) or `"control"` |
| `targetNames` | []string | Frameworks/controls to scan |

`excludeControls` uses the existing CLI `--exclude-controls` filter. An absent,
null, or empty list preserves the selected assessment scope. Wrong types and
blank identifiers are rejected. Unknown IDs produce the existing warning;
excluding every selected control fails the scan. Excluded controls are not
marked as passing. These requests narrow the assessment rather than improve
cluster security. The scanner uses only the supplied list; installation-wide
settings are added by a compatible operator before forwarding.

> **`account` / `accessKey` are ignored.** The server never takes its Kubescape
> SaaS identity from the request body — otherwise any caller allowed to start a
> scan could redirect results to an account they control. The
> identity comes from the server's own configuration (`KS_ACCOUNT_ID` /
> `KS_ACCESS_KEY`, or the credentials loaded at startup). The fields are still
> accepted in the payload for backward compatibility, but have no effect.

### Response Object

```json
{
  "id": "scan-12345",
  "type": "v1results",
  "response": { /* payload */ }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Scan identifier |
| `type` | string | Response type (see below) |
| `response` | any | Response payload |

**Response Types:**

| Type | Description |
|------|-------------|
| `v1results` | Scan results object |
| `busy` | Scan in progress |
| `notBusy` | No scan in progress |
| `ready` | Scan complete, results ready |
| `error` | Error occurred |

---

## API Examples

These examples send a service-account token in `$TOKEN`; see [API authentication](#api-authentication) for how to create one and which RBAC verbs it needs.

### Basic Scan (Async)

Before starting scans, configure the server to log cleanup warnings. For example, use the default logger (`KS_LOGGER_NAME=zap`) with `KS_LOGGER_LEVEL=info`. Either `KS_LOGGER_NAME=none` or `KS_LOGGER_LEVEL=error` suppresses these warnings.

The server reads these settings at startup. The [example deployment](examples/microservice/ks-deployment.yaml) stores reports locally in the pod. Before replacing the pod to change logging, follow these steps to preserve reports.

1. Pause new scan submissions and metrics scrapes to the pod. Keep the status and results APIs available.
2. Wait for the server to finish handling all in-flight `POST /v1/scan` requests and metrics scrapes. A request still reading its body can queue a scan later.
3. Wait for all queued and running scans to finish.
4. Have callers download and verify all retained reports or back up the reports outside the pod.
5. Replace the pod. Resume submissions and scrapes only after the replacement pod is ready.

```bash
# 1. Trigger scan, and save the "id" from the response as SCAN_ID
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/v1/scan \
  -H "Content-Type: application/json" \
  -d '{"targetType": "framework", "targetNames": ["nsa"]}'

# 2. Repeat until "type" is "notBusy", then check that "outcome" is "succeeded"
curl -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8080/v1/status?id=$SCAN_ID"

# 3. Get results, using the ID from step 1
curl -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8080/v1/results?id=$SCAN_ID" -o results.json
```

By default, step 3 schedules the cached report for deletion even if the download is interrupted. For retryable downloads, **replace step 3** with the following request. It requires only `get` on `scanresults` and leaves the report in the cache.

```bash
curl --fail -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8080/v1/results?id=$SCAN_ID&keep=true" -o results.json
```

Verify that the saved `results.json` contains a complete report for the requested scan ID. Retry the same request if needed.

Once you have verified the report, a caller with `delete` on `scanresults` can remove the cached copy to free space.

```bash
curl --fail -X DELETE -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8080/v1/results?id=$SCAN_ID"
```

If DELETE returns HTTP 500, `curl --fail` exits with an error. Check the server logs for `failed to remove result file` and the scan ID in the file path. Correct the underlying problem and retry the DELETE request with the same ID.

### Synchronous Scan

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8080/v1/scan?wait=true" \
  -H "Content-Type: application/json" \
  -d '{"targetType": "framework", "targetNames": ["nsa"]}' \
  -o results.json
```

### Scan Specific Namespaces

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/v1/scan \
  -H "Content-Type: application/json" \
  -d '{
    "includeNamespaces": ["production"],
    "targetType": "framework",
    "targetNames": ["nsa", "mitre"]
  }'
```

### Scan with Account Integration

The account and access key are configured on the server, not sent per request
(see the note under [Trigger Scan Object](#trigger-scan-object)):

```bash
# on the server / in the Helm values
export KS_ACCOUNT_ID="YOUR-ACCOUNT-ID"
export KS_ACCESS_KEY="YOUR-ACCESS-KEY"
```

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/v1/scan \
  -H "Content-Type: application/json" \
  -d '{
    "submit": true,
    "targetType": "framework",
    "targetNames": ["nsa"]
  }'
```

### Delete All Cached Results

```bash
curl -X DELETE -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8080/v1/results?all=true"
```

---

## Environment Variables

Configure the HTTP handler using environment variables:

| Variable | Description | Example |
|----------|-------------|---------|
| `KS_PORT` | Port the HTTP listener binds to | `8080` |
| `KS_CERT_FILE` | TLS certificate file for the HTTPS listener | `/etc/tls/tls.crt` |
| `KS_KEY_FILE` | TLS private key file for the HTTPS listener | `/etc/tls/tls.key` |
| `KS_OFFLINE` | Run in offline mode (no artifact downloads) | `true`, `false` |
| `KS_CREDENTIALS_SECRET_PATH` | Path to the credentials file holding the account ID and access key | `/etc/credentials` |
| `KS_SERVICE_DISCOVERY_FILE_PATH` | Optional JSON file supplying service-discovery endpoints | `/etc/services.json` |
| `KS_CONTEXT` | Kubernetes context/cluster name override | `my-cluster` |
| `CLUSTER_NAME` | Cluster name used for telemetry and scan identity | `my-cluster` |
| `NAMESPACE` | Namespace used for server storage. Overrides the namespace from the configuration file. Independent of `POD_NAMESPACE` | `kubescape` |
| `KS_SWEEP_ORPHANED_POSTURE_RESULTS` | Enable sweeping of orphaned posture results | `true`, `false` |
| `OTEL_COLLECTOR_SVC` | OpenTelemetry collector endpoint (host:port) enabling OTLP export | `otel-collector:4317` |
| `KS_SUBMIT` | Submit scan results to the Kubescape SaaS backend | `true`, `false` |
| `KS_KEEP_LOCAL` | Default for keeping scan results local. A scan request can override this (`keepLocal: false` may submit when other submission conditions are satisfied, such as a configured report endpoint and `KS_SUBMIT` not set to `false`) | `true`, `false` |
| `KS_ACCOUNT_ID` | Kubescape SaaS account ID used for every scan | `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` |
| `KS_ACCESS_KEY` | Kubescape SaaS access key used for every scan | `your-access-key` |
| `KS_EXCLUDE_NAMESPACES` | Default namespaces to exclude | `kube-system,kube-public` |
| `KS_INCLUDE_NAMESPACES` | Default namespaces to include | `production,staging` |
| `KS_NAMESPACE_FILTERS_FILE` | Optional JSON file supplying live namespace defaults for scan and metrics requests | `/etc/namespace-filters/namespaceFilters.json` |
| `KS_FORMAT` | Default output format | `json` |
| `KS_FORMAT_VERSION` | Results format version (scan requests currently return v2; the scan handler forces v2) | `v2` |
| `KS_LOGGER_NAME` | Logger name | `kubescape` |
| `KS_LOGGER_LEVEL` | Log level | `info`, `debug`, `warning`, `error` |
| `KS_REGO_PRINT` | Print rego rule evaluation output (logged at debug level; requires `KS_LOGGER_LEVEL=debug`) | `true`, `false` |
| `KS_DOWNLOAD_ARTIFACTS` | Download artifacts on each scan | `true`, `false` |
| `KS_ENABLE_HOST_SCANNER` | Default host-scanner setting (`true`/`false`). A scan request can override it with `hostScanner`. When unset, the CRD-based host sensor is used if a dynamic client can be created and the cluster lists at least one node | `true`, `false` |
| `KS_HOST_SCAN_YAML` | Path to a host-sensor YAML manifest (checked only for output-path collisions if set; a nonexistent path is accepted; not used by the current CRD-based host sensor) | `/path/to/host-scanner.yaml` |
| `KS_SCAN_QUEUE_CAPACITY` | Maximum number of scans waiting behind the active scan | `10` |
| `KS_SCAN_REQUEST_MAX_BYTES` | Maximum size in bytes of a `POST /v1/scan` request body | `1048576` |
| `KS_PPROF_ENABLED` | Enable the pprof debug server (off by default; binds to loopback only) | `true`, `false` |
| `KS_PPROF_ADDR` | Address the pprof debug server binds to when enabled | `127.0.0.1:6060` |
| `KS_API_AUDIENCE` | Audience the service-account token must be issued for (see [API authentication](#api-authentication)) | `kubescape.io` (default) |
| `KS_API_AUTH_DISABLED` | Turn off `/v1/*` authentication and authorization. Only for clusters where the service is not reachable by untrusted workloads | `true` |
| `POD_NAMESPACE` | Namespace the server runs in; used for RBAC checks. Required unless `KS_API_AUTH_DISABLED=true`, otherwise the server refuses to start | `kubescape` |

---

## Deployment Examples

### Live namespace defaults

Set `KS_NAMESPACE_FILTERS_FILE` to a JSON file mounted from a ConfigMap to change
namespace defaults without restarting Kubescape. For example:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: kubescape-namespace-filters
data:
  namespaceFilters.json: |
    {
      "includeNamespaces": ["production", "payments"],
      "excludeNamespaces": []
    }
```

Add the following environment variable and directory mount to the Kubescape
container, and the volume to its Pod specification:

```yaml
# Container configuration
env:
  - name: KS_NAMESPACE_FILTERS_FILE
    value: /etc/namespace-filters/namespaceFilters.json
volumeMounts:
  - name: namespace-filters
    mountPath: /etc/namespace-filters
    readOnly: true
# Pod configuration
volumes:
  - name: namespace-filters
    configMap:
      name: kubescape-namespace-filters
```

Mount the directory, **not a file using `subPath`**: Kubernetes does not propagate
ConfigMap changes to `subPath` mounts. ConfigMap volume updates are eventually
propagated by kubelet, so a saved edit is not necessarily visible immediately.
See [Kubernetes ConfigMap updates](https://kubernetes.io/docs/concepts/configuration/configmap/#mounted-configmaps-are-updated-automatically).

The server validates the file at startup and reopens it whenever it prepares a
`POST /v1/scan` or `GET /v1/metrics` scan. Both keys are required and accept arrays
of exact namespace names or comma-separated strings. Whitespace and empty entries
are ignored. Regex fields are not supported by this file format; unknown fields,
invalid namespace names, and malformed documents are rejected.

- A valid document replaces **both** environment namespace defaults. Use empty
  arrays (or empty strings) for both keys to clear filtering. To switch to
  exclusions, clear `includeNamespaces` and populate `excludeNamespaces`.
- Existing include-over-exclude precedence remains unchanged. Nonempty namespace
  lists in an individual scan request still override the corresponding defaults;
  omitted or empty request lists use the current defaults. These settings are
  scan defaults, not an authorization boundary.
- A missing or invalid initial file prevents server startup. If a later update
  is invalid or the file disappears, the server logs a warning and retains the
  last valid pair of lists. A subsequent valid file is picked up on the next scan.
- Queued and running scans keep the snapshot captured when their request was
  prepared. Updates apply to newly prepared scans and do not delete old reports.
- With `KS_NAMESPACE_FILTERS_FILE` unset or empty, the existing environment-based
  behavior is unchanged. CLI scans are unaffected.

After the initial deployment wiring, edit the ConfigMap's `namespaceFilters.json`
to change the defaults for subsequent scans. This is the Kubescape HTTP-server
portion of [helm-charts issue #664](https://github.com/kubescape/helm-charts/issues/664);
the chart and other components need their own integration to share live filters.

### Microservice Deployment

Deploy Kubescape as a microservice in your cluster for API-driven scanning.

📖 **[Microservice Deployment Guide →](examples/microservice/README.md)**

### Prometheus Integration

Expose Kubescape metrics for Prometheus scraping.

`GET /v1/metrics` stays unauthenticated and runs one scan at a time: a scrape that arrives while another metrics scan is running receives `429 Too Many Requests` with `Retry-After: 1`. A scrape caught by a server shutdown receives `503 Service Unavailable` with the same header. Metrics scans are admitted through their own one-slot lane and never occupy the `POST /v1/scan` queue (`KS_SCAN_QUEUE_CAPACITY`), so scrapes cannot cause `429` for authorized scans. Scans from both lanes still run one at a time.

When passing the `frameworks` query parameter (for example `/v1/metrics?frameworks=nsa,mitre`), `all` (in any case) is reserved as the scan-all keyword—matching the CLI and `POST /v1/scan`—and cannot select a literal custom framework named `all`. If a deployment previously relied on a cached custom framework file named `all.json`, rename the framework and its cached file (for example `custom-all.json` with `"name": "custom-all"`) and scrape `/v1/metrics?frameworks=custom-all` instead.

📖 **[Prometheus Integration Guide →](examples/prometheus/README.md)**

---

## Debugging

### Enable Debug Logging

Set the log level to debug for more verbose output:

```bash
export KS_LOGGER_LEVEL=debug
```

### Performance Profiling

The pprof debug server is **off by default** and binds to `127.0.0.1` only, so it's
reachable from inside the pod's network namespace but not from the network. Enable it
and reach it via `kubectl port-forward`:

```bash
export KS_PPROF_ENABLED=true
# then, e.g.: kubectl port-forward <pod> 6060:6060

# Heap profile
go tool pprof http://127.0.0.1:6060/debug/pprof/heap

# CPU profile
go tool pprof http://127.0.0.1:6060/debug/pprof/profile?seconds=30

# Goroutine profile
go tool pprof http://127.0.0.1:6060/debug/pprof/goroutine
```

Set `KS_PPROF_ADDR` to change the bind address (e.g. if `6060` collides with a sidecar
in the pod). Binding to anything other than loopback is a deliberate, explicit choice —
do so only on a trusted network.

For more information on pprof, see the [pprof documentation](https://pkg.go.dev/net/http/pprof).

---

## Related Documentation

- [CLI Reference](../docs/cli-reference.md)
- [Architecture](../docs/architecture.md)
- [Getting Started Guide](../docs/getting-started.md)
- [Troubleshooting](../docs/troubleshooting.md)
