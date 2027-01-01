# Kubescape Exceptions

Kubescape Exceptions let you suppress or acknowledge findings for specific resources. For evaluated findings, use `disable` when an accepted finding should pass with exceptions and stop affecting the compliance score. Use `alertOnly` when the finding should be annotated as acknowledged but remain failed and continue affecting the score. Manual-review controls have separate status handling.

## Table of Contents

- [Use Cases](#use-cases)
- [Exception Structure](#exception-structure)
- [Usage](#usage)
- [Examples](#examples)
- [Related Documentation](#related-documentation)

---

## Use Cases

- Exclude `kube-system` resources that are expected to have elevated privileges
- Ignore development/test namespaces from production compliance reports
- Accept known risks for specific workloads after security review
- Temporarily exclude resources while fixes are being implemented

---

## Exception Structure

An exception file is a JSON array containing one or more exception objects:

```json
[
    {
        "name": "exception-name",
        "policyType": "postureExceptionPolicy",
        "actions": ["disable"],
        "resources": [...],
        "posturePolicies": [...]
    }
]
```

### Fields

| Field | Description |
|-------|-------------|
| `name` | Unique name for this exception |
| `policyType` | Must be `"postureExceptionPolicy"` |
| `actions` | List of actions. `"disable"` suppresses a finding; `"alertOnly"` acknowledges it but keeps it failed |
| `resources` | List of resources to apply this exception to |
| `posturePolicies` | List of policies/controls targeted by the exception |

### Resource Attributes

Resources are defined using attribute-based selectors. Supported attributes:

| Attribute | Description | Regex Support |
|-----------|-------------|---------------|
| `name` | Kubernetes resource name | ✅ Yes |
| `kind` | Kubernetes resource kind (e.g., `Deployment`, `Pod`) | ✅ Yes |
| `namespace` | Kubernetes namespace | ✅ Yes |
| `cluster` | Cluster name (usually the `current-context`) | ✅ Yes |
| `<label-key>` | Any resource label (e.g., `app`, `environment`). The regex applies to the value | ✅ Yes |

### Policy Attributes

Policies can be specified by:

| Attribute | Description | Regex Support |
|-----------|-------------|---------------|
| `frameworkName` | Framework name (e.g., `NSA`, `MITRE`) | ✅ Yes |
| `controlID` | Control ID (e.g., `C-0048`) | ✅ Yes |

`controlName` is no longer supported in exceptions. Use `controlID` instead.

Find framework names in the [frameworks directory](https://github.com/kubescape/regolibrary/tree/master/frameworks) and control information in the [controls directory](https://github.com/kubescape/regolibrary/tree/master/controls).

---

## Usage

### Running a Scan with Exceptions

```bash
kubescape scan --exceptions /path/to/exceptions.json
```

For evaluated findings, resources matching `disable` exceptions are reported as passed with exceptions rather than failed. Resources matching `alertOnly` exceptions remain failed with exceptions and continue contributing to the compliance score. Manual-review controls have separate status handling.

### Logic Rules

> ⚠️ **Important**: You must declare at least one resource AND one policy in each exception.

#### Within a list: OR logic

Multiple items in the `resources` list are evaluated with **OR** logic:

```json
"resources": [
    { "attributes": { "namespace": "dev" } },
    { "attributes": { "namespace": "test" } }
]
```
This matches resources in the `dev` namespace **OR** the `test` namespace.

#### Within an object: AND logic

Multiple attributes in a single object are evaluated with **AND** logic:

```json
"resources": [
    { "attributes": { "namespace": "production", "kind": "Deployment" } }
]
```
This matches only `Deployment` resources **AND** in the `production` namespace.

---

## Examples

### Exclude a Specific Control Everywhere

Exclude control [C-0048 (HostPath mount)](https://kubescape.io/docs/controls/c-0048/) for all resources:

```json
[
    {
        "name": "exclude-hostpath-control",
        "policyType": "postureExceptionPolicy",
        "actions": ["disable"],
        "resources": [
            {
                "designatorType": "Attributes",
                "attributes": {
                    "kind": ".*"
                }
            }
        ],
        "posturePolicies": [
            {
                "controlID": "C-0048"
            }
        ]
    }
]
```

### Exclude All kube-system Resources

Exclude all resources in the `kube-system` namespace from all frameworks:

```json
[
    {
        "name": "exclude-kube-system",
        "policyType": "postureExceptionPolicy",
        "actions": ["disable"],
        "resources": [
            {
                "designatorType": "Attributes",
                "attributes": {
                    "namespace": "kube-system"
                }
            }
        ],
        "posturePolicies": [
            {
                "frameworkName": ".*"
            }
        ]
    }
]
```

### Exclude Deployments in Default Namespace for a Specific Control

```json
[
    {
        "name": "exclude-deployments-in-default",
        "policyType": "postureExceptionPolicy",
        "actions": ["disable"],
        "resources": [
            {
                "designatorType": "Attributes",
                "attributes": {
                    "namespace": "default",
                    "kind": "Deployment"
                }
            }
        ],
        "posturePolicies": [
            {
                "controlID": "C-0048"
            }
        ]
    }
]
```

### Exclude Resources by Label

Exclude resources with label `environment=dev` from NSA and MITRE frameworks:

```json
[
    {
        "name": "exclude-dev-environment",
        "policyType": "postureExceptionPolicy",
        "actions": ["disable"],
        "resources": [
            {
                "designatorType": "Attributes",
                "attributes": {
                    "environment": "dev"
                }
            }
        ],
        "posturePolicies": [
            {
                "frameworkName": "NSA"
            },
            {
                "frameworkName": "MITRE"
            }
        ]
    }
]
```

### Exclude Specific Workload in Specific Cluster

Exclude nginx resources in a minikube cluster:

```json
[
    {
        "name": "exclude-nginx-minikube",
        "policyType": "postureExceptionPolicy",
        "actions": ["disable"],
        "resources": [
            {
                "designatorType": "Attributes",
                "attributes": {
                    "cluster": "minikube",
                    "app": "nginx"
                }
            }
        ],
        "posturePolicies": [
            {
                "frameworkName": ".*"
            }
        ]
    }
]
```

### Multiple Exceptions in One File

You can combine multiple exceptions in a single file:

```json
[
    {
        "name": "exclude-kube-namespaces",
        "policyType": "postureExceptionPolicy",
        "actions": ["disable"],
        "resources": [
            {
                "designatorType": "Attributes",
                "attributes": {
                    "namespace": "kube-system"
                }
            },
            {
                "designatorType": "Attributes",
                "attributes": {
                    "namespace": "kube-public"
                }
            }
        ],
        "posturePolicies": [
            {
                "frameworkName": ".*"
            }
        ]
    },
    {
        "name": "exclude-privileged-control-for-monitoring",
        "policyType": "postureExceptionPolicy",
        "actions": ["disable"],
        "resources": [
            {
                "designatorType": "Attributes",
                "attributes": {
                    "namespace": "monitoring"
                }
            }
        ],
        "posturePolicies": [
            {
                "controlID": "C-0057"
            }
        ]
    }
]
```

### Exclude ICS/OT Namespaces from a Specific Control

Industrial Control System / Operational Technology (ICS/OT) workloads frequently require deviations from standard Kubernetes hardening, for example `hostNetwork: true` for Modbus/DNP3 protocol bridges that need direct reachability to PLC subnets. See [`docs/ics-ot-workloads.md`](../../docs/ics-ot-workloads.md) for the full guidance on scanning OT workloads with Kubescape.

The example below scopes the exception narrowly: it suppresses only C-0041 (`hostNetwork`) for resources carrying the label `sector: ics-ot`, leaving every other control in the failed state so genuinely new misconfigurations still surface. Pair every exception with a compensating control (typically a NetworkPolicy that default-denies ingress to the OT namespace) and document the risk acceptance in your change-management system.

```json
[
    {
        "name": "exclude-ot-sector-host-network",
        "policyType": "postureExceptionPolicy",
        "actions": ["disable"],
        "resources": [
            {
                "designatorType": "Attributes",
                "attributes": {
                    "sector": "ics-ot"
                }
            }
        ],
        "posturePolicies": [
            {
                "controlID": "C-0041"
            }
        ]
    }
]
```

---

## Related Documentation

- [Getting Started Guide](../../docs/getting-started.md)
- [CLI Reference](../../docs/cli-reference.md)
- [Controls Reference](https://kubescape.io/docs/controls/)
- [Regolibrary - Frameworks](https://github.com/kubescape/regolibrary/tree/master/frameworks)
- [Regolibrary - Controls](https://github.com/kubescape/regolibrary/tree/master/controls)
- [Accepting Risk Documentation](https://kubescape.io/docs/accepting-risk/)
