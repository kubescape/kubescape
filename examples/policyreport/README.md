# Preview stale PolicyReport cleanup

This offline example shows how a publisher can reconcile existing reports
after a ServiceAccount namespace returns or a binding disappears. It reads
one JSON snapshot, prints proposed changes, and makes no Kubernetes requests.

Filtering out a RoleBinding and deleting it can produce identical scan output.
Only the publisher knows which resources and controls the scan covered.
A partial set of controls is safe to replace when each was evaluated across
the entire cluster. A namespace or label filter does not give that guarantee.

## Run from the repository root

Here the binding was removed. The complete scan of C-0035 returned no results.
The existing C-0209 result should survive.

```sh
go run ./examples/policyreport <<'JSON'
{
  "cluster": "test",
  "ownedUIDs": ["original"],
  "completeClusterWide": true,
  "controls": ["C-0035"],
  "live": [{
    "apiVersion": "wgpolicyk8s.io/v1beta1",
    "kind": "PolicyReport",
    "metadata": {
      "name": "kubescape-test-app", "namespace": "app",
      "uid": "original", "resourceVersion": "7",
      "labels": {
        "app.kubernetes.io/managed-by": "kubescape",
        "kubescape.io/cluster": "test"
      }
    },
    "results": [
      {"source": "kubescape", "policy": "C-0035", "result": "fail"},
      {"source": "kubescape", "policy": "C-0209", "result": "pass"}
    ]
  }],
  "scan": []
}
JSON
```

The proposed results contain only C-0209. The new summary has one pass and
zero failures. With `completeClusterWide` set to false, the command exits
with an error and emits no plan.

## Publisher responsibilities

- Supply the complete `live` inventory of posture PolicyReports and
  ClusterPolicyReports managed by this publisher, including old destinations.
  Exclude image reports labeled `kubescape.io/report-type=image-vulnerabilities`.
  Keep `ownedUIDs` in a trusted record of prior publications. Inferring
  ownership from names, labels or the current live list defeats the check.
- Use a single writer for the covered Kubescape controls on these objects.
  If multiple publishers overlap on the same control, separate their reports
  or track ownership outside the YAML. The example cannot distinguish them.
- An omitted `results` field on a live report means it is empty. Each scan
  report must include `results`. In v1beta1, a row without `source` inherits
  the report's source. An explicit row source takes precedence.
- Supply `scan` as the current report objects converted to JSON before applying
  them. Only set `completeClusterWide` for a successful, unfiltered scan with
  verified coverage of every declared control. Treat missing permissions,
  skipped evaluations and incomplete output as unknown coverage. An explicit
  empty array asserts there were no findings for the declared controls.
- Create any new destinations first and refresh the inventory. Review updates
  to receiving reports before clearing old ones. A real publisher must check
  UID and resourceVersion on write and recompute after conflicts.

Each change identifies an existing report by UID and revision and proposes
replacement results and summary. An empty result list leaves the report in
place. The output is a preview, unsuitable for direct use with kubectl apply.
