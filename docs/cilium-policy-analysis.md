# Cilium policies in NetworkPolicy reachability analysis

The static NetworkPolicy model (`core/pkg/networkpolicy`) evaluates a small,
explicitly scoped subset of Cilium policy. This is not Cilium compatibility:
anything outside the subset below keeps the verdict `Unknown`, through the same
unsupported-policy uncertainty used for every CNI policy the model does not
evaluate (`unsupported-policy-may-apply`, `unsupported-policy-source-not-verified`).

## Current state

This is engine-level support only. `networkpolicy.Index.WithCiliumPolicies`
evaluates the subset below, and `attackpath.Inputs` has a `CiliumPolicies`
field filled from the resources of a scan. **No production caller attaches
it:** the scanner (`core/pkg/resourcehandler`) and the MCP server
(`cmd/mcpserver`) still collect Cilium policies by identity only
(`CollectUnsupportedPolicies`), so in them every Cilium policy that may apply
still gives `Unknown`. Live collection of Cilium policy objects is not
implemented here, and there is no live scanner or MCP Cilium semantic support.

## Recognised kinds

`CiliumNetworkPolicy` and `CiliumClusterwideNetworkPolicy` in the `cilium.io`
group. A namespaced policy applies to pods in its own namespace; a clusterwide
policy applies in every namespace.

## Evaluated

Only `spec` is evaluated. A policy is evaluated when everything in it is one of:

- `endpointSelector`, with `matchLabels` and `matchExpressions` (`In`, `NotIn`,
  `Exists`, `DoesNotExist`) on pod labels, on the pod's namespace
  (`io.kubernetes.pod.namespace`) and on namespace labels
  (`io.cilium.k8s.namespace.labels.*`), in the `k8s` or `any` source or with no
  source.
- `ingress` and `egress` rules made only of `fromEndpoints`/`toEndpoints` and
  `toPorts` (numeric ports, `endPort` ranges, port `0`, named ports; protocol
  `TCP`, `UDP`, `SCTP` or `ANY`; no L7 rules). `endPort: 0` means no range end.
- `ingressDeny` and `egressDeny` rules of the same shape.
- `enableDefaultDeny: false` for a direction that has rules.

Semantics follow Cilium v1.19:

- An endpoint selected by a policy with rules in a direction is in default-deny
  mode for that direction. Deny-only policies count; `enableDefaultDeny: false`
  prevents it.
- Allow rules of all selecting policies, Cilium and Kubernetes
  `NetworkPolicy` alike, are a union. A deny rule overrides every allow.
- An ingress/egress entry with neither peers nor ports (`{}`) grants and
  denies nothing, but still counts as a rule in that direction, so it enables
  default-deny. To allow everything in a namespace use `fromEndpoints: [{}]`.
- A rule with ports but no peers matches every peer; a peer selector in a namespaced
  policy is confined to the policy's namespace unless it names a namespace or
  namespace labels; in a clusterwide policy it matches any namespace.
- Egress and ingress must both allow, as for Kubernetes policies.

A `Decision.MatchedPolicy` for an allow by a Cilium policy reads
`cilium.io/CiliumNetworkPolicy namespace/name`.

## Left unknown

A policy containing anything else is not evaluated: entities, CIDRs, FQDNs,
services, nodes, groups, `fromRequires`/`toRequires`, ICMP, L7 rules, TLS,
authentication, `nodeSelector` (host policy), `specs`, `log`, an explicitly
empty `fromEndpoints`/`toEndpoints`, selectors giving one label different values under `any:` and `k8s:`,
selectors on `reserved:`/service-account/
cluster labels or on pod labels Cilium's default label filter drops, any other
protocol or field, and duplicate objects with one identity. It is reported as
an unsupported policy wherever it may apply, with the Kubernetes NetworkPolicy
outcome kept in the reason.

`specs` (and any other unknown top-level field) is never evaluated. Cilium
reads rules from `spec` and from every `specs` entry, each with its own
selector, so each `specs` entry is scoped by its own `endpointSelector` and
directions, and the policy may apply wherever `spec` or any entry does. A
`specs` value or entry that cannot be read, or an unknown top-level field,
may apply to any endpoint in the policy's namespace scope.

## hostNetwork

A hostNetwork pod's traffic carries its node's identity. A Cilium policy is
never taken to select a hostNetwork pod (`Unknown` instead). A Cilium **deny**
rule that matches traffic to or from a hostNetwork pod is also `Unknown`:
Cilium inserts an allow for local-host ingress at the highest precedence when
`allow-localhost` resolves to `always` (`pkg/policy/mapstate.go`,
`pkg/option/config.go`), and a scan cannot see that setting.

It is left out only when it provably does not apply: it has no rule in the
queried direction, it is namespaced elsewhere, or its `endpointSelector`
decidably does not select the endpoint. Missing information (an endpoint with
no namespace, namespace labels that were not collected, a hostNetwork pod)
makes a policy possibly applicable, never non-applicable. The one exception
is an endpoint's labels: `Endpoint` cannot express "labels unknown", so an
endpoint with no labels is taken to have none, as for Kubernetes policies.

`IngressExposure` and `EgressExposure` do not model Cilium; for an endpoint a
Cilium policy may select they keep their NetworkPolicy classification and set
`Uncertainty`.

## Using it

```go
c, errs := networkpolicy.CiliumPoliciesFromResources(resources)
idx = idx.WithUnsupportedPolicies(u).WithCiliumPolicies(c) // either order
```

A Cilium policy given to both calls is evaluated or scoped by
`WithCiliumPolicies` and not widened by namespace alone. `attackpath.CollectInputs`
returns both in `Inputs`; nothing in the product consumes them yet.

## Sources

Behaviour was read from the Cilium source at tag
[`v1.19.5`](https://github.com/cilium/cilium/tree/v1.19.5) (static reading; Cilium
was not run). Paths are under `pkg/policy/`.

Empty rule entries (`ingress: [{}]`, `egress: [{}]`, and the deny forms):

- [`utils/parserules.go` L12-L77, L140-L158](https://github.com/cilium/cilium/blob/v1.19.5/pkg/policy/utils/parserules.go#L140-L158):
  `RulesToPolicyEntries` turns every ingress/egress/deny entry into a policy
  entry with `DefaultDeny` true unless `enableDefaultDeny` says otherwise
  (L20, L50, L79, L109). `mergeEndpointSelectors` returns an empty but non-nil
  selector list for an entry with no peer selector (L150).
- [`rule.go` L371-L392](https://github.com/cilium/cilium/blob/v1.19.5/pkg/policy/rule.go#L371-L392):
  `mergeL4Filter` adds a filter for an L3-only entry only when
  `len(rule.L3) > 0` (L385), and for an L4 entry once per port in
  `rule.L4.Iterate` (L394). An entry with neither adds no filter, so it
  allows (or denies) nothing.
- [`l4.go` L976-L977](https://github.com/cilium/cilium/blob/v1.19.5/pkg/policy/l4.go#L976-L977):
  an empty peer list is widened to a wildcard only inside `addFilter`, which
  `mergeL4Filter` reaches only for an entry that has ports (or peers). This is
  why `toPorts` alone allows every peer while `{}` allows none.
- [`repository.go` L371-L420, L461](https://github.com/cilium/cilium/blob/v1.19.5/pkg/policy/repository.go#L371-L420):
  `computePolicyEnforcementAndRules` sets default-deny for a direction from
  the entry's `DefaultDeny` flag whether or not the entry grants anything, so
  `{}` isolates the endpoint without allowing traffic.

Peer namespace scoping and `enableDefaultDeny`:
[`pkg/k8s/apis/cilium.io/utils/utils.go`](https://github.com/cilium/cilium/blob/v1.19.5/pkg/k8s/apis/cilium.io/utils/utils.go)
`getEndpointSelector` and `pkg/policy/api/rule.go` `EnableDefaultDeny`.
Localhost handling: `pkg/policy/mapstate.go` `determineAllowLocalhostIngress`
and `pkg/option/config.go` `AlwaysAllowLocalhost`.

## Assumptions a scan cannot check

Cilium's default policy-enforcement mode (not `always` or `never`), its default
identity-label filter, no ClusterMesh, and that Cilium is the cluster's CNI
and enforces these policies. A node-local Cilium agent may also allow host
traffic that policy does not mention.

## Not included

Live collection of CNI resources, CLI or MCP surface changes, Calico semantics
(Calico policies stay unsupported), and any new finding or score.
