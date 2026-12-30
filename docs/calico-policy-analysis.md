# Calico policies in NetworkPolicy reachability analysis

The static NetworkPolicy model (`core/pkg/networkpolicy`) evaluates a small,
explicitly scoped subset of Calico policy. This is not Calico compatibility:
anything outside the subset below keeps the verdict `Unknown`, through the same
unsupported-policy uncertainty used for every CNI policy the model does not
evaluate (`unsupported-policy-may-apply`, `unsupported-policy-source-not-verified`).

This is static analysis of the policy objects in a scan. It is not a live Calico
enforcement decision, it does not show that Calico is installed or enforcing
policy, and unsupported or incomplete input stays uncertain.

## Current state

This is engine-level support only. `networkpolicy.Index.WithCalicoPolicies`
evaluates the subset below, and `attackpath.Inputs` has a `CalicoPolicies` field
filled from the resources of a scan. **No production caller attaches it:** the
scanner (`core/pkg/resourcehandler`) and the MCP server (`cmd/mcpserver`) still
collect Calico policies by identity only, so in them every Calico policy that may
apply still gives `Unknown`. Live collection of Calico objects and MCP
integration are separate future work.

## Recognised kinds

`NetworkPolicy` and `GlobalNetworkPolicy` in `projectcalico.org` (v3, served by
the Calico API server) and `crd.projectcalico.org` (v1, the CRDs behind it). A
`NetworkPolicy` applies to workload endpoints in its own namespace; a
`GlobalNetworkPolicy` applies in every namespace. A Calico `Tier` named
`default` is read (see [Tiers](#tiers-order-and-the-end-of-a-tier)); no other
Calico kind is.

## Evaluated

A policy is evaluated when everything in its object is one of:

- `spec.tier` empty or `default`, and `spec.order` (a number, or omitted). The
  tier is also read from the policy name, as Calico does: `security.p` is in the
  `security` tier whatever `spec.tier` says, so a policy read from the CRDs
  (`crd.projectcalico.org/v1`, whose names carry the prefix, `default.p`) is only
  evaluated when its name places it in the default tier.
- `spec.selector`: `all()`, empty, or terms joined only by `&&`: `has(l)`,
  `!has(l)`, `l == "v"`, `l != "v"`, `l in {"a", "b"}`, `l not in {...}`.
  Selectors read pod labels plus `projectcalico.org/namespace` and
  `projectcalico.org/orchestrator`. Whitespace (spaces, tabs) is allowed around
  the operators, including between `not` and `in`.
- Both API groups support explicit directions in `spec.types`. For
  `projectcalico.org/v3`, an omitted or empty list selects each direction that
  has rules. If neither direction has rules, it defaults to ingress.
- `ingress` and `egress` rules whose `action` is `Allow`, `Deny` or `Log`, and
  whose `protocol` is `TCP`, `UDP`, `SCTP` (or their numbers 6, 17, 132) or
  omitted, with:
  - `source` (ingress) or `destination` (egress) made only of `selector` and
    `namespaceSelector`, in the same restricted syntax;
  - `destination.ports` made only of numbers, numeric strings and numeric ranges
    (`"8000:8100"`), which needs a `protocol`;
  - `metadata` (annotations do not affect enforcement) and `spec.performanceHints`
    (documented as never changing enforcement).

## How a verdict is reached

For one endpoint and direction, Calico policies that select it are applied as
Calico applies the policies of a tier:

1. Policies sort by `order`, lowest first. A policy without an order comes last.
   Equal orders sort by the policy's backend name: its name with the tier prefix
   (`p` is `default.p`), and for a namespaced policy `namespace/` in front of
   that. So at equal order `default.a` (global) comes before `prod/default.b`,
   and `alpha/default.p` before `default.a`. The index sorts once, when the
   policies are attached.
2. Rules run in order, within each policy and then across policies. `Allow` and
   `Deny` end evaluation with that verdict. `Log` never decides: evaluation
   continues with the next rule.
3. If the endpoint is selected and no rule of any selecting policy matches, the
   result is `Denied`: the implicit deny at the end of a tier. This includes a
   policy whose `types` list the direction but which has no rules.
4. An endpoint that no Calico policy selects for the direction is not changed by
   Calico: the Kubernetes NetworkPolicy logic decides, as before.

A rule whose match cannot be decided (an unknown namespace or namespace labels, a
protocol or port restriction against a query with no port) makes the whole
verdict `Unknown` unless it is a `Log` rule: a later rule or policy may be
shadowed by it, so continuing past it would be a guess. A selector that is
decidably false is final even when another selector of the same rule is unknown,
since selectors are ANDed.

Selector semantics follow Calico: `!=` and `not in` also match an endpoint that
lacks the label; a `NetworkPolicy` rule selector without a `namespaceSelector`
only selects endpoints in the policy's own namespace, while `namespaceSelector:
all()` selects every namespace; in a `GlobalNetworkPolicy` a selector alone spans
all namespaces; a selector and a `namespaceSelector` in one rule must both match.
A `namespaceSelector` reads the collected namespace labels, plus the label Calico
adds itself, `projectcalico.org/name`, which is the namespace name and replaces a
collected label of that key. Without collected labels only that and the name label
Kubernetes sets (`kubernetes.io/metadata.name`) are known, and any other label
keeps the rule `Unknown`.

A `Decision.MatchedPolicy` for an allow by a Calico policy reads
`projectcalico.org/NetworkPolicy namespace/name` (or `GlobalNetworkPolicy name`,
or the `crd.projectcalico.org` group when that is what the scan held).

## Tiers, order, and the end of a tier

Only the default tier is modelled. Calico documents the default tier as fixed
at order 1,000,000 and evaluated last, and a tier as skipped entirely when none
of its policies selects the endpoint. Policies in any other tier, by `spec.tier` or
by the prefix of their name, are
**unmodelled**, wherever they would be ordered. `Pass` is unmodelled as well: it
skips to the next tier that applies, and then to profiles, which a scan does not
see.

The end-of-tier deny assumes the default tier keeps its default action `Deny`. A
`Tier` object named `default` whose `defaultAction` is anything but `Deny` (or is
unreadable) makes every Calico policy in the scan unmodelled. Without a `Tier`
object in the scan, `Deny` is assumed.

Calico places Kubernetes `NetworkPolicy` objects in the default tier too, and
orders them together with Calico policies there. This model does not reproduce
that order, so an endpoint that both a `NetworkPolicy` and a modelled Calico
policy select for a direction is `Unknown` for it (likewise with a modelled
Cilium policy).

The same Calico policy can be in a scan twice, through the v3 API and through the
CRDs behind it. Both copies are recognised by the backend name and namespace. If
they say the same thing they are one policy; if they differ in anything modelled
(rules, order, selector, directions, tier), or one of them is not modelled, neither
is evaluated and both are reported as unsupported policies, each under its own
identity.

## Left unknown

A policy containing anything else is not evaluated. It is reported as an
unsupported policy wherever it may apply, with the evaluation of the rest kept
in the reason: other tiers, `Pass`, ICMP and ICMPv6 (`protocol`, `icmp`,
`notICMP`), `http` rules, `nets`/`notNets`, `notSelector`, `notProtocol`,
`notPorts`, `services`, `serviceAccounts`, `spec.serviceAccountSelector`, the
policy-level `namespaceSelector`, `ipVersion`, source ports, a selector on the
selected endpoint itself, named ports, `||`, parentheses and `!` of anything but
`has()` in a selector, `global()`, `projectcalico.org/serviceaccount`, `pcns.` and `pcsa.` (service
account) labels, `notin` without a space, protocols other than TCP, UDP and SCTP, `preDNAT`, `applyOnForward`,
`doNotTrack`, rules for a direction missing from `types`, unknown fields, an
invalid or inverted port range, an object without a `spec`, a namespaced policy
without a namespace, and duplicate objects with one identity.

For a backing CRD policy (`crd.projectcalico.org/v1`), an omitted or empty
`spec.types` has no default. The evaluator returns `Unknown` for both directions
wherever that policy may apply, even if it contains rules for only one direction.

An unmodelled policy applies to every direction. It is left out only when it
provably does not apply: it is namespaced elsewhere. Missing information (an
endpoint with no namespace, namespace labels that were not collected, a hostNetwork
pod) makes a policy possibly applicable, never non-applicable. As for Kubernetes
policies, an endpoint with no labels is taken to have none.

## Source status

Source status stays separate from evaluation. A Calico source reported as
forbidden, failed, incomplete or not verified (see `WithUnsupportedPolicies`)
makes every verdict `Unknown` with `unsupported-policy-source-not-verified`, and
the reason keeps what the evaluation alone gave. A Calico policy given to both
`WithUnsupportedPolicies` and `WithCalicoPolicies` is evaluated or scoped by the
latter and not widened by namespace alone; the order of the two calls does not
matter.

## hostNetwork

A hostNetwork pod is not an ordinary Calico workload endpoint. A Calico policy
is never taken to select one (`Unknown` instead), and a decision that depends on
a hostNetwork counterpart is `Unknown`.

`IngressExposure` and `EgressExposure` do not model Calico; for an endpoint a
Calico policy may select they keep their NetworkPolicy classification and set
`Uncertainty`.

## Differences from Kubernetes NetworkPolicy and Cilium

| | Kubernetes NetworkPolicy | Cilium (modelled) | Calico (modelled) |
|---|---|---|---|
| Combination | Allows are a union | Allows are a union; a deny beats every allow | Ordered: first matching `Allow`/`Deny` wins |
| Deny rules | None | `ingressDeny`, `egressDeny` | `action: Deny` |
| Nothing matches | Denied if isolated | Denied if isolated | Denied if selected (end of tier) |
| Scope of a selector | Policy namespace unless `namespaceSelector` | Same for namespaced policies | Same for `NetworkPolicy`; a global policy spans namespaces |

## Using it

```go
c := networkpolicy.CalicoPoliciesFromResources(resources)
idx = idx.WithUnsupportedPolicies(u).WithCalicoPolicies(c) // either order
```

`attackpath.CollectInputs` returns both in `Inputs`; nothing in the product
consumes them yet.

## Sources

Read statically; Calico was not run.

- Calico API at tag
  [`v3.30.0`](https://github.com/projectcalico/api/tree/v3.30.0/pkg/apis/projectcalico/v3):
  `networkpolicy.go` (`NetworkPolicySpec`: tier, order, selector, types and their
  defaults; "policies with identical order will be applied in alphanumerical
  order based on the Policy name"), `globalnetworkpolicy.go`
  (`GlobalNetworkPolicySpec`: namespaceSelector, preDNAT, applyOnForward,
  doNotTrack), `policy_common.go` (`Rule`, `EntityRule`: selector and
  namespaceSelector scoping, negated fields, `Action` values `Allow`, `Deny`,
  `Log`, `Pass`), `tier.go` (`DefaultTierOrder`, `TierSpec.DefaultAction`,
  default `Deny`).
- Project Calico at tag
  [`v3.30.0`](https://github.com/projectcalico/calico/tree/v3.30.0), the code that
  applies the policies: `felix/calc/policy_sorter.go` (`PolKVLess`: order, then
  the backend policy name), `libcalico-go/lib/names/policy.go`
  (`TieredPolicyName`, `TierFromPolicyName`: the tier prefix of a name),
  `libcalico-go/lib/backend/syncersv1/updateprocessors/networkpolicyprocessor.go`
  (a namespaced backend name is `namespace/name`),
  `libcalico-go/lib/clientv3/globalnetworkpolicy.go` (`defaultPolicyTypesField`),
  `libcalico-go/lib/backend/k8s/conversion` (`pcns.`/`pcsa.` label prefixes and
  the namespace name label), `libcalico-go/lib/selector/tokenizer` (whitespace and
  word boundaries of `not in`).
- Project Calico documentation (the `latest` pages were read on 2026-12-04, so
  they may move on from the tag above):
  [Network policy](https://docs.tigera.io/calico/latest/reference/resources/networkpolicy)
  (rule order; `Log` continues; `Allow` and `Deny` are final; `Pass` skips to the
  next tier with policies that apply to the endpoint and then profiles; the
  `types` defaulting table),
  [Global network policy](https://docs.tigera.io/calico/latest/reference/resources/globalnetworkpolicy),
  and
  [Get started with policy tiers](https://docs.tigera.io/calico/latest/network-policy/policy-tiers/tiered-policy)
  (the default tier is fixed at order 1,000,000 and holds Kubernetes network
  policies; implicit deny at the end of a tier; a tier none of whose policies
  select the endpoint is skipped; `kube-admin` and `kube-baseline` tiers for
  Kubernetes `ClusterNetworkPolicy`).

## Assumptions a scan cannot check

The default tier keeps its default action (`Deny`) unless a collected `Tier` says
otherwise; no `ClusterNetworkPolicy` or `AdminNetworkPolicy` in the `kube-admin` or
`kube-baseline` tiers applies (those kinds are detected as unsupported policy,
which makes every verdict `Unknown`, but are not modelled); an
endpoint that no policy selects is allowed, as for Kubernetes policies, which
leaves the profile Calico applies to it unmodelled; and that Calico is the
cluster's CNI and enforces these policies.

## Not included

Live collection of Calico resources, CLI or MCP surface changes, and any new
finding or score. The subset above is not full Calico support.
