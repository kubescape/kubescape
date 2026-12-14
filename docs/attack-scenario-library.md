# Attack-scenario library

The `core/pkg/attackscenario` package evaluates bounded, declarative attack
scenarios over results Kubescape already produced. It does not collect
Kubernetes objects, call the Kubernetes API, execute workloads, or claim that
an attack was observed. A `TRUE` result means only that the supplied snapshot
supports the configured chain; `executionVerified` is always `false`.

This package is library-only. It deliberately adds no command, flag, service,
storage write, or output-format integration while the user-facing entry point
remains undecided.

## Fact sources

| Fact | Existing Kubescape source | Incomplete when |
|---|---|---|
| `rbac.directlyAllows` | `rbacgraph.Index.DirectRules` | required RBAC GVRs are unavailable or a query omits a required `resourceName` |
| `identity.token` | `attackpath.ResolveServiceAccountBindings` | workload identity or token mount state cannot be resolved |
| `exposure.service` | `exposure.Index.ServiceExposure` | the exposure index is unavailable or returns an unclear result |
| `network.reaches` | `networkpolicy.Index.Reaches` | required inputs are incomplete or the analyzer returns `Unknown` |
| `posture.controlFailed` | `OPASessionObj.ResourcesResult` | the posture report or relevant evaluation coverage is incomplete |
| `crd.schemaField` | collected CRD OpenAPI schemas | CRDs are not collected or the schema permits unknown fields |
| `vulnerability.workload` | injected normalized vulnerability results | an expected image/result is missing, severity is unknown, or collection is partial |

Provider readiness and binding completeness are separate. Known candidates
from a partial domain are still evaluated, while one additional `UNKNOWN`
result records the unobserved range. Candidate limits behave the same way:
evaluated candidates remain visible and a structured truncated `UNKNOWN`
prevents a false clean conclusion.

`rbac.directlyAllows` intentionally reports only a matching collected RBAC
rule. It does not claim effective authorization, impersonation, escalation,
or transitive permission closure.

## Vulnerability inputs

`RuntimeInputs.Vulnerabilities` is intentionally source-neutral and read-only.
Adapters normalize both deployment modes into `VulnerabilityObservation`:

- CLI: use successful `cautils.ImageScanData` results together with the full
  expected image/platform target set and scan failures. The success slice
  alone cannot prove completeness because failed targets are not appended.
- In-cluster: use already-listed
  `softwarecomposition/v1beta1.VulnerabilityManifest` objects, correlate only
  manifests carrying a valid workload WLID and image identity, and carry LIST,
  pagination, and expected-image completeness into the observation.

A matching finding at or above the requested severity is `TRUE` even if other
images are incomplete. A negative result is `FALSE` only when every expected
ordinary, init, and ephemeral-container image has a complete result and every
severity is known. Otherwise it is `UNKNOWN`.

The library never creates a storage or Kubernetes client. A future CLI caller
would evaluate after image and posture analysis and render the report through
the selected output surface. An in-cluster caller would evaluate after the
operator has received posture and vulnerability reports, then persist through
the existing storage path. MCP or another reader can consume that stored
report later; it is not an evaluation trigger by itself.

## Relationship to other Kubescape models

- Attack tracks remain the user-visible labels attached to failed controls.
- The attack-path graph remains the fixed graph/search implementation. This
  package consumes its existing inputs and does not modify its behavior.
- A future `path.exists` fact may read the graph once that API is available.
- Analyzer verdicts remain owned by their analyzers. Scenario Strong-Kleene
  logic only joins their results and preserves their uncertainty.

## Data and provenance boundary

The embedded v1alpha1 schema and three seed scenarios were authored for the
merged declarative attack-scenario proposal in this Apache-2.0 repository.
The seed definitions are original examples for this package. Results emit
resource identities, reason codes, CVE IDs, severity, and image identity only;
Secret values, token contents, and package payloads are not evidence fields.

Every embedded scenario is schema-validated at load time. User-provided
filesystem loading and a user-facing CLI surface are intentionally deferred
until the corresponding design decisions are made.
