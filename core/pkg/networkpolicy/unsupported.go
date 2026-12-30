package networkpolicy

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// This file makes the NetworkPolicy model aware that policy sources it does
// not evaluate (CNI-specific policy APIs and the Kubernetes SIG-Network
// cluster-scoped admin policy APIs) may influence reachability. It only
// detects those policies and widens verdicts to Unknown when one could apply;
// it never interprets their selectors, rules, ordering or actions.

// Provider identifies the CNI whose policy API an unsupported policy comes from.
type Provider string

const (
	// ProviderCilium covers cilium.io policies.
	ProviderCilium Provider = "cilium"
	// ProviderCalico covers projectcalico.org and crd.projectcalico.org policies.
	ProviderCalico Provider = "calico"
	// ProviderNetworkPolicyAPI covers the policy.networking.k8s.io kinds defined
	// by Kubernetes SIG-Network (sigs.k8s.io/network-policy-api). They are not
	// tied to one CNI: any implementation that supports them may enforce them.
	ProviderNetworkPolicyAPI Provider = "network-policy-api"
)

// PolicySource identifies one policy API kind by provider, API group and kind.
// The group is part of the identity: Calico's NetworkPolicy is a different
// resource from networking.k8s.io NetworkPolicy.
type PolicySource struct {
	Provider Provider
	// Group is the API group, e.g. "cilium.io".
	Group string
	Kind  string
	// ClusterScoped is true for kinds whose objects have no namespace.
	ClusterScoped bool
}

// String renders the source as "group/Kind".
func (s PolicySource) String() string { return s.Group + "/" + s.Kind }

// knownSources lists the unsupported policy kinds that are detected. Calico is
// listed under both its public API group (projectcalico.org/v3, served by the
// Calico API server) and the group of the CRDs backing it (crd.projectcalico.org/v1).
//
// The policy.networking.k8s.io kinds are all cluster-scoped and take
// precedence over, or act as a default beneath, Kubernetes NetworkPolicy:
// AdminNetworkPolicy and BaselineAdminNetworkPolicy (v1alpha1) and their
// successor ClusterNetworkPolicy (v1alpha2), which carries both tiers.
var knownSources = []PolicySource{
	{Provider: ProviderCilium, Group: "cilium.io", Kind: "CiliumNetworkPolicy"},
	{Provider: ProviderCilium, Group: "cilium.io", Kind: "CiliumClusterwideNetworkPolicy", ClusterScoped: true},
	{Provider: ProviderCalico, Group: "projectcalico.org", Kind: "NetworkPolicy"},
	{Provider: ProviderCalico, Group: "projectcalico.org", Kind: "GlobalNetworkPolicy", ClusterScoped: true},
	{Provider: ProviderCalico, Group: "crd.projectcalico.org", Kind: "NetworkPolicy"},
	{Provider: ProviderCalico, Group: "crd.projectcalico.org", Kind: "GlobalNetworkPolicy", ClusterScoped: true},
	{Provider: ProviderNetworkPolicyAPI, Group: "policy.networking.k8s.io", Kind: "AdminNetworkPolicy", ClusterScoped: true},
	{Provider: ProviderNetworkPolicyAPI, Group: "policy.networking.k8s.io", Kind: "BaselineAdminNetworkPolicy", ClusterScoped: true},
	{Provider: ProviderNetworkPolicyAPI, Group: "policy.networking.k8s.io", Kind: "ClusterNetworkPolicy", ClusterScoped: true},
}

// SourceState is what a collector observed when it tried to list a policy source.
type SourceState int

const (
	// SourceNotVerified is the zero value: nothing is known about the source.
	// It is deliberately the conservative state.
	SourceNotVerified SourceState = iota
	// SourceChecked means the source was listed completely; the policies in
	// UnsupportedPolicies are all there are.
	SourceChecked
	// SourceAbsent means API discovery confirmed the cluster does not serve the kind.
	SourceAbsent
	// SourceForbidden means listing was denied by RBAC. This is not absence.
	SourceForbidden
	// SourceFailed means discovery or listing failed. This is not absence.
	SourceFailed
	// SourceIncomplete means only part of the source was listed.
	SourceIncomplete
)

func (s SourceState) String() string {
	switch s {
	case SourceChecked:
		return "checked"
	case SourceAbsent:
		return "absent"
	case SourceForbidden:
		return "forbidden"
	case SourceFailed:
		return "failed"
	case SourceIncomplete:
		return "incomplete"
	default:
		return "not-verified"
	}
}

// verified reports whether the state lets a caller rely on the policy list
// for the source: it was either listed completely or confirmed not to exist.
func (s SourceState) verified() bool { return s == SourceChecked || s == SourceAbsent }

// SourceStatus records what a collector observed for one source.
type SourceStatus struct {
	Source PolicySource
	State  SourceState
}

// UnsupportedPolicy is a detected policy whose semantics are not modelled.
// Only identity and scope are kept: enough to decide which endpoints it could
// affect, not what it allows or denies.
type UnsupportedPolicy struct {
	Source PolicySource
	// Namespace is empty for cluster-scoped sources. A namespaced object that
	// arrives without one is treated as possibly affecting any namespace.
	Namespace string
	Name      string
}

// String renders the policy as "group/Kind namespace/name" or "group/Kind name".
func (p UnsupportedPolicy) String() string {
	if p.Namespace == "" {
		return p.Source.String() + " " + p.Name
	}
	return p.Source.String() + " " + p.Namespace + "/" + p.Name
}

// UnsupportedPolicies is the unsupported policy information gathered for one
// scan. The zero value claims nothing and changes no verdict.
type UnsupportedPolicies struct {
	// Policies are the detected unsupported policies.
	Policies []UnsupportedPolicy
	// Sources is what the collector observed for each source it tried. A source
	// listed here in any state other than SourceChecked or SourceAbsent makes
	// every verdict Unknown, since policies in it could not be ruled out. A
	// source that is not listed at all was not attempted and is not claimed
	// either way.
	Sources []SourceStatus
}

// UncertaintyCode is a machine-readable reason a verdict is Unknown because of
// unsupported policy.
type UncertaintyCode string

const (
	// UncertaintyUnsupportedPolicy means a detected unsupported policy could
	// affect the evaluated endpoint.
	UncertaintyUnsupportedPolicy UncertaintyCode = "unsupported-policy-may-apply"
	// UncertaintySourceNotVerified means a policy source could not be fully
	// checked, so unsupported policies affecting the endpoint cannot be ruled out.
	UncertaintySourceNotVerified UncertaintyCode = "unsupported-policy-source-not-verified"
)

// Uncertainty explains why a Decision or Exposure is not definitive because of
// unsupported policy. The zero value means no such uncertainty. It is
// comparable so that Decision stays comparable.
type Uncertainty struct {
	Code UncertaintyCode
	// Providers lists the providers involved, sorted and comma-separated.
	Providers string
}

// maxNamedPolicies bounds how many policies a reason spells out.
const maxNamedPolicies = 3

// endpointUncertainty is the precomputed uncertainty for one namespace.
type endpointUncertainty struct {
	uncertainty Uncertainty
	note        string
}

// unsupportedIndex answers, in O(1), what unsupported policy implies for an
// endpoint in a given namespace. It is immutable once built, so it is safe for
// concurrent use.
type unsupportedIndex struct {
	byNamespace map[string]endpointUncertainty
	// base applies to a namespace with no namespaced policy of its own.
	base endpointUncertainty
	// unknownNamespace applies to an endpoint whose namespace is unknown.
	unknownNamespace endpointUncertainty

	// The raw inputs, kept so that policies discovered per query (see
	// forEndpointWith) can be added to them.
	unverified []PolicySource
	anyNS      []UnsupportedPolicy
	perNS      map[string][]UnsupportedPolicy
}

// applicableToAnyNamespace reports whether a policy can affect endpoints in
// namespaces other than its own recorded one: cluster-scoped kinds do, and so
// does a namespaced object that carries no namespace.
func (p UnsupportedPolicy) applicableToAnyNamespace() bool {
	return p.Source.ClusterScoped || p.Namespace == ""
}

func buildUnsupportedIndex(u UnsupportedPolicies) *unsupportedIndex {
	if len(u.Policies) == 0 && len(u.Sources) == 0 {
		return nil
	}
	var unverified []PolicySource
	for _, s := range u.Sources {
		if !s.State.verified() {
			unverified = append(unverified, s.Source)
		}
	}
	var anyNS []UnsupportedPolicy
	perNS := make(map[string][]UnsupportedPolicy)
	for _, p := range u.Policies {
		if p.applicableToAnyNamespace() {
			anyNS = append(anyNS, p)
		} else {
			perNS[p.Namespace] = append(perNS[p.Namespace], p)
		}
	}
	idx := &unsupportedIndex{
		byNamespace: make(map[string]endpointUncertainty, len(perNS)),
		base:        describeUncertainty(unverified, anyNS),
		unverified:  unverified,
		anyNS:       anyNS,
		perNS:       perNS,
	}
	all := slices.Clone(anyNS)
	for _, ns := range slices.Sorted(maps.Keys(perNS)) {
		idx.byNamespace[ns] = describeUncertainty(unverified, append(slices.Clone(anyNS), perNS[ns]...))
		all = append(all, perNS[ns]...)
	}
	idx.unknownNamespace = describeUncertainty(unverified, all)
	return idx
}

// describeUncertainty builds the uncertainty for a set of unverified sources
// and applicable policies. Output is deterministic and free of duplicates.
func describeUncertainty(unverified []PolicySource, policies []UnsupportedPolicy) endpointUncertainty {
	if len(unverified) == 0 && len(policies) == 0 {
		return endpointUncertainty{}
	}
	providers := make(map[string]bool)
	var parts []string

	if len(policies) > 0 {
		names := make([]string, 0, len(policies))
		for _, p := range policies {
			providers[string(p.Source.Provider)] = true
			names = append(names, p.String())
		}
		slices.Sort(names)
		names = slices.Compact(names)
		shown := names
		if len(shown) > maxNamedPolicies {
			shown = shown[:maxNamedPolicies]
		}
		more := ""
		if len(names) > len(shown) {
			more = fmt.Sprintf(" and %d more", len(names)-len(shown))
		}
		parts = append(parts, fmt.Sprintf("unsupported policy that may affect this endpoint was detected and its semantics are not modelled (%s%s)", strings.Join(shown, ", "), more))
	}
	code := UncertaintyUnsupportedPolicy
	if len(unverified) > 0 {
		names := make([]string, 0, len(unverified))
		for _, s := range unverified {
			providers[string(s.Provider)] = true
			names = append(names, s.String())
		}
		slices.Sort(names)
		names = slices.Compact(names)
		parts = append(parts, fmt.Sprintf("policy source could not be fully checked, so policies that affect this endpoint cannot be ruled out (%s)", strings.Join(names, ", ")))
		if len(policies) == 0 {
			code = UncertaintySourceNotVerified
		}
	}
	return endpointUncertainty{
		uncertainty: Uncertainty{Code: code, Providers: strings.Join(slices.Sorted(maps.Keys(providers)), ",")},
		note:        strings.Join(parts, "; "),
	}
}

// forEndpoint returns the uncertainty unsupported policy implies for ep. An
// endpoint whose namespace is unknown is never treated as being in an empty
// namespace: every namespaced policy is then possibly applicable.
func (u *unsupportedIndex) forEndpoint(ep Endpoint) endpointUncertainty {
	if u == nil {
		return endpointUncertainty{}
	}
	if ep.Namespace == "" {
		return u.unknownNamespace
	}
	if e, ok := u.byNamespace[ep.Namespace]; ok {
		return e
	}
	return u.base
}

// forEndpointWith is forEndpoint with extra policies, found while evaluating
// this one query, added to the ones recorded for ep. With none it is
// forEndpoint. The receiver may be nil.
func (u *unsupportedIndex) forEndpointWith(ep Endpoint, extra []UnsupportedPolicy) endpointUncertainty {
	if len(extra) == 0 {
		return u.forEndpoint(ep)
	}
	if u == nil {
		return describeUncertainty(nil, extra)
	}
	policies := slices.Clone(u.anyNS)
	if ep.Namespace == "" {
		for _, ns := range slices.Sorted(maps.Keys(u.perNS)) {
			policies = append(policies, u.perNS[ns]...)
		}
	} else {
		policies = append(policies, u.perNS[ep.Namespace]...)
	}
	return describeUncertainty(u.unverified, append(policies, extra...))
}

// WithUnsupportedPolicies returns an Index that also reports Unknown wherever
// an unsupported policy could change the answer. The receiver is not modified,
// so an Index already shared between goroutines stays safe to use; a nil
// receiver (no NetworkPolicy at all) is accepted. With no unsupported policy
// and no unverified source the verdicts are exactly those of the receiver.
func (idx *Index) WithUnsupportedPolicies(u UnsupportedPolicies) *Index {
	out := &Index{}
	if idx != nil {
		*out = *idx
	}
	// The caller keeps its slices, and rebuildUnsupported reads this copy again
	// when WithCiliumPolicies runs, so it must be a snapshot. Their elements
	// are plain values, so a shallow copy is complete.
	out.unsupportedIn = UnsupportedPolicies{Policies: slices.Clone(u.Policies), Sources: slices.Clone(u.Sources)}
	out.rebuildUnsupported()
	return out
}

// rebuildUnsupported derives the unsupported-policy index from the policies
// handed to WithUnsupportedPolicies, minus those WithCiliumPolicies took over:
// a Cilium policy it knows is evaluated or scoped by it, not widened by
// namespace alone, and likewise for Calico. The order of the With calls does
// not matter.
func (idx *Index) rebuildUnsupported() {
	u := idx.unsupportedIn
	if idx.cilium != nil || idx.calico != nil {
		kept := make([]UnsupportedPolicy, 0, len(u.Policies))
		for _, p := range u.Policies {
			if !idx.cilium.knows(p) && !idx.calico.knows(p) {
				kept = append(kept, p)
			}
		}
		u.Policies = kept
	}
	idx.unsupported = buildUnsupportedIndex(u)
}

// applyUncertainty widens d to Unknown when unsupported policy could affect
// ep. An already-Unknown decision keeps its own reason and gains the note; an
// Allowed or Denied one is replaced, with the NetworkPolicy outcome kept in the
// reason so it is not lost.
func (idx *Index) applyUncertainty(d Decision, ep Endpoint, dir Direction) Decision {
	if idx == nil {
		return d
	}
	rel := idx.cilium.unresolved(idx, ep, dir)
	cal := idx.calico.relevance(ep, dir)
	e := idx.unsupported.forEndpointWith(ep, append(slices.Clone(rel.maybe), cal.maybe...))
	if e.uncertainty.Code == "" {
		return d
	}
	d.Uncertainty = e.uncertainty
	if d.Verdict == Unknown {
		d.Reason += "; " + e.note
		return d
	}
	// Name what actually produced the outcome: a Cilium or Calico policy that
	// was evaluated for this endpoint took part, so it was not NetworkPolicy alone.
	evaluated := "NetworkPolicy"
	switch {
	case len(rel.active) > 0 && len(cal.active) > 0:
		evaluated = "NetworkPolicy, Cilium policy and Calico policy"
	case len(rel.active) > 0:
		evaluated = "NetworkPolicy and Cilium policy"
	case len(cal.active) > 0:
		evaluated = "NetworkPolicy and Calico policy"
	}
	d.Reason = fmt.Sprintf("%s; %s evaluation alone gave %s: %s", e.note, evaluated, d.Verdict, d.Reason)
	d.Verdict = Unknown
	d.MatchedPolicy = ""
	return d
}

// applyExposureUncertainty records unsupported-policy uncertainty on x without
// changing its Level, which is defined by NetworkPolicy rules alone. Consumers
// must treat an Exposure with a non-zero Uncertainty as possibly misstated.
//
// Exposure does not model Cilium or Calico policy at all, so every such policy
// that may select ep for dir counts here, whether or not Reaches would evaluate it.
func (idx *Index) applyExposureUncertainty(x Exposure, ep Endpoint, dir Direction) Exposure {
	if idx == nil {
		return x
	}
	rel := idx.cilium.unresolved(idx, ep, dir)
	cal := idx.calico.relevance(ep, dir)
	extra := append(rel.identities(), rel.maybe...)
	extra = append(extra, cal.identities()...)
	extra = append(extra, cal.maybe...)
	if e := idx.unsupported.forEndpointWith(ep, extra); e.uncertainty.Code != "" {
		x.Uncertainty = e.uncertainty
		x.Reason += "; " + e.note
	}
	return x
}

// UnsupportedPoliciesFromResources detects unsupported CNI policies in a scan's
// generically-collected resources, identifying each by API group and kind (never
// by kind alone). It reports what was found, not what was checked: Sources is
// left empty because a resource map does not say whether a source was listed
// completely, and the collector must record that itself. A recognisable
// resource whose group cannot be established is reported in errs rather than
// dropped.
func UnsupportedPoliciesFromResources(resources map[string]workloadinterface.IMetadata) (u UnsupportedPolicies, errs []error) {
	for _, id := range slices.Sorted(maps.Keys(resources)) {
		resource := resources[id]
		if resource == nil {
			continue
		}
		apiVersion, _ := resource.GetObject()["apiVersion"].(string)
		gv, err := schema.ParseGroupVersion(apiVersion)
		if err != nil {
			gv = schema.GroupVersion{}
		}
		source, ok := lookupSource(gv.Group, resource.GetKind())
		if !ok {
			if gv.Group == "" && (isUniqueUnsupportedKind(resource.GetKind()) || isUniqueAdminPolicyKind(resource.GetKind())) {
				errs = append(errs, fmt.Errorf("resource %s: %s has no usable apiVersion %q; it was not recorded as an unsupported policy", resource.GetID(), resource.GetKind(), apiVersion))
			}
			continue
		}
		p := UnsupportedPolicy{Source: source, Name: resource.GetName()}
		if !source.ClusterScoped {
			p.Namespace = resource.GetNamespace()
		}
		u.Policies = append(u.Policies, p)
	}
	return u, errs
}

func lookupSource(group, kind string) (PolicySource, bool) {
	for _, s := range knownSources {
		if s.Group == group && s.Kind == kind {
			return s, true
		}
	}
	return PolicySource{}, false
}

// isUniqueUnsupportedKind reports whether kind names an unsupported policy
// without needing its group (Calico's NetworkPolicy and GlobalNetworkPolicy
// are excluded: those names are shared with, or too generic to claim from,
// other APIs).
func isUniqueUnsupportedKind(kind string) bool {
	return strings.HasPrefix(kind, "Cilium") && slices.ContainsFunc(knownSources, func(s PolicySource) bool { return s.Kind == kind })
}

// isUniqueAdminPolicyKind reports whether kind names a policy.networking.k8s.io
// policy without needing its group. ClusterNetworkPolicy is excluded: Antrea
// defines a kind of the same name in crd.antrea.io.
func isUniqueAdminPolicyKind(kind string) bool {
	return kind == "AdminNetworkPolicy" || kind == "BaselineAdminNetworkPolicy"
}
