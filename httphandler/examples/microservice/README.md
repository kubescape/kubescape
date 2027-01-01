# Kubescape as a Microservice

This guide explains how to deploy Kubescape as a microservice in your Kubernetes cluster, enabling API-driven security scanning.

## Table of Contents

- [Overview](#overview)
- [Prerequisites](#prerequisites)
- [Deployment](#deployment)
- [API Usage](#api-usage)
- [Configuration](#configuration)
- [Troubleshooting](#troubleshooting)

---

## Overview

Running Kubescape as a microservice allows you to:

- Trigger security scans via REST API
- Integrate with CI/CD pipelines
- Build custom dashboards and automation
- Schedule and manage scans programmatically

---

## Prerequisites

- Kubernetes cluster with `kubectl` access
- Cluster admin permissions (for RBAC setup)
- Network access to the Kubescape service endpoint

---

## Deployment

### 1. Deploy Kubescape Microservice

The API is called with a bearer token, so the server is deployed with TLS. Create the certificate secret first. The command below makes a self-signed certificate for testing (OpenSSL 1.1.1 or newer); use one from your own CA in production.

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout tls.key -out tls.crt \
  -subj "/CN=kubescape" \
  -addext "subjectAltName=DNS:kubescape,DNS:kubescape.kubescape.svc,DNS:localhost,IP:127.0.0.1"
kubectl create namespace kubescape
kubectl create secret tls kubescape-tls -n kubescape --cert=tls.crt --key=tls.key
kubectl apply -f ks-deployment.yaml
```

> **Note**: Review and modify `ks-deployment.yaml` to match your cluster configuration:
> - `serviceType` (ClusterIP, NodePort, LoadBalancer)
> - Namespace
> - Resource limits
> - Service account permissions

### 2. Verify Deployment

```bash
# Check pod status
kubectl get pods -n kubescape -l app=kubescape

# Check service
kubectl get svc -n kubescape kubescape
```

### 3. Access the Service

```bash
# Port-forward for local access
kubectl port-forward -n kubescape svc/kubescape 8080:8080

# Or get the external IP (if using LoadBalancer)
kubectl get svc -n kubescape kubescape -o jsonpath='{.status.loadBalancer.ingress[0].ip}'
```

---

## API Usage

The API requires a Kubernetes service-account token with the audience `kubescape.io`. `ks-deployment.yaml` creates a `kubescape-client` service account that may trigger scans and read or delete results. Create a token for it, and send it with every request:

```bash
TOKEN=$(kubectl create token kubescape-client -n kubescape --audience kubescape.io)
```

See [API authentication](../../README.md#api-authentication) for the permission each route needs.

### Trigger a Scan

```bash
curl --cacert tls.crt --header "Authorization: Bearer $TOKEN" \
  --header "Content-Type: application/json" \
  --request POST \
  --data '{
    "targetType": "framework",
    "targetNames": ["nsa", "mitre"]
  }' \
  https://127.0.0.1:8080/v1/scan
```

**Response:**
```json
{
  "id": "scan-12345",
  "type": "busy",
  "response": "scanning in progress"
}
```

### Trigger Scan and Wait for Results

```bash
curl --cacert tls.crt --header "Authorization: Bearer $TOKEN" \
  --header "Content-Type: application/json" \
  --request POST \
  --data '{"targetType": "framework", "targetNames": ["nsa"]}' \
  "https://127.0.0.1:8080/v1/scan?wait=true" \
  -o results.json
```

### Check Scan Status

```bash
curl --cacert tls.crt -H "Authorization: Bearer $TOKEN" "https://127.0.0.1:8080/v1/status?id=scan-12345"
```

### Get Scan Results

```bash
curl --cacert tls.crt -H "Authorization: Bearer $TOKEN" "https://127.0.0.1:8080/v1/results?id=scan-12345" -o results.json
```

### Delete Cached Results

```bash
# Delete specific results
curl --cacert tls.crt --request DELETE -H "Authorization: Bearer $TOKEN" "https://127.0.0.1:8080/v1/results?id=scan-12345"

# Delete all cached results
curl --cacert tls.crt --request DELETE -H "Authorization: Bearer $TOKEN" "https://127.0.0.1:8080/v1/results?all=true"
```

---

## Configuration

### Scan Request Options

| Field | Type | Description |
|-------|------|-------------|
| `targetType` | string | `"framework"` (default) or `"control"` |
| `targetNames` | array | List of frameworks/controls to scan |
| `excludedNamespaces` | array | Namespaces to exclude |
| `includeNamespaces` | array | Namespaces to include |
| `format` | string | Output format (default: `"json"`) |
| `keepLocal` | boolean | Don't submit results to backend |
| `useCachedArtifacts` | boolean | Use cached artifacts (offline mode) |

The SaaS account is configured on the server (`KS_ACCOUNT_ID` / `KS_ACCESS_KEY`); `account` and `accessKey` in the request body are ignored.

### Query Parameters

| Parameter | Description |
|-----------|-------------|
| `wait=true` | Wait for scan to complete (synchronous) |
| `keep=true` | Keep results in cache after returning |
| `id=<scan-id>` | Specify a particular scan ID |

### Environment Variables

Configure the microservice using environment variables in your deployment:

| Variable | Description |
|----------|-------------|
| `KS_ACCOUNT_ID` | Default account ID |
| `KS_EXCLUDE_NAMESPACES` | Default namespaces to exclude |
| `KS_INCLUDE_NAMESPACES` | Default namespaces to include |
| `KS_FORMAT` | Default output format |
| `KS_LOGGER_LEVEL` | Log level (`debug`, `info`, `warning`, `error`) |

---

## Example Workflows

### CI/CD Integration

```bash
#!/bin/bash
# Trigger scan and wait for results ($TOKEN as above)
set -euo pipefail  # a failed request or a missing score must fail the pipeline
RESULT=$(curl -sS --fail --cacert tls.crt --header "Authorization: Bearer $TOKEN" \
  --header "Content-Type: application/json" \
  --request POST \
  --data '{"targetType": "framework", "targetNames": ["nsa"]}' \
  "https://kubescape:8080/v1/scan?wait=true")

# Extract compliance score; anything that is not a number is an error
SCORE=$(echo "$RESULT" | jq '.response.summaryDetails.complianceScore | numbers // error("no compliance score in the response")')

# Fail pipeline unless the score reaches the threshold
if ! jq -en --argjson score "$SCORE" '$score >= 80' >/dev/null; then
  echo "Compliance score $SCORE is below threshold (80)"
  exit 1
fi
```

### Scheduled Scanning

Use a Kubernetes CronJob to trigger regular scans:

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: kubescape-scheduled-scan
  namespace: kubescape
spec:
  schedule: "0 */6 * * *"  # Every 6 hours
  jobTemplate:
    spec:
      template:
        spec:
          serviceAccountName: kubescape-client
          volumes:
          - name: ca # the certificate only, never the key
            secret:
              secretName: kubescape-tls
              items:
              - key: tls.crt
                path: tls.crt
          - name: token
            projected:
              sources:
              - serviceAccountToken:
                  audience: kubescape.io
                  path: token
          containers:
          - name: scanner
            image: curlimages/curl
            volumeMounts:
            - name: ca
              mountPath: /etc/kubescape-ca
              readOnly: true
            - name: token
              mountPath: /var/run/secrets/kubescape
              readOnly: true
            command:
            - /bin/sh
            - -c
            - |
              curl --fail --cacert /etc/kubescape-ca/tls.crt -X POST https://kubescape:8080/v1/scan \
                -H "Authorization: Bearer $(cat /var/run/secrets/kubescape/token)" \
                -H "Content-Type: application/json" \
                -d '{"targetType": "framework", "targetNames": ["nsa", "mitre"]}'
          restartPolicy: OnFailure
```

---

## Troubleshooting

### Service Not Accessible

```bash
# Check pod logs
kubectl logs -n kubescape -l app=kubescape

# Check service endpoints
kubectl get endpoints -n kubescape kubescape

# Verify network policies
kubectl get networkpolicies -n kubescape
```

### Scan Times Out

For large clusters, use asynchronous scanning:

```bash
# Trigger scan (returns immediately) and keep its ID
SCAN_ID=$(curl -s --cacert tls.crt -X POST https://127.0.0.1:8080/v1/scan \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"targetType": "framework", "targetNames": ["nsa"]}' | jq -r '.id')

# Poll for status
while true; do
  STATUS=$(curl -s --cacert tls.crt -H "Authorization: Bearer $TOKEN" "https://127.0.0.1:8080/v1/status?id=$SCAN_ID" | jq -r '.type')
  if [ "$STATUS" != "busy" ]; then
    break
  fi
  sleep 10
done

# Get results (keep=true leaves them on the server if the download fails)
curl --cacert tls.crt -H "Authorization: Bearer $TOKEN" "https://127.0.0.1:8080/v1/results?id=$SCAN_ID&keep=true" -o results.json
```

### Permission Errors

Ensure the service account has sufficient RBAC permissions to read cluster resources.

---

## Related Documentation

- [HTTP Handler API Reference](../../README.md)
- [Kubescape CLI Reference](../../../docs/cli-reference.md)
- [Prometheus Integration](../prometheus/README.md)
- [Getting Started Guide](../../../docs/getting-started.md)