package networkpolicy

import (
	"cmp"
	"fmt"
	"math"
	"slices"

	corev1 "k8s.io/api/core/v1"
)

// calicoIndex is the set of Calico policies attached to an Index. It is
// immutable once built.
type calicoIndex struct {
	policies []*calicoPolicy
	ids      map[UnsupportedPolicy]bool
}

// WithCalicoPolicies returns an Index that also evaluates the Calico policies c
// models, with Calico's own semantics: policies of the default tier apply in
// order of spec.order and then name, the first rule that matches decides
// (Allow or Deny; Log never does), and an endpoint selected for a direction by
// any such policy is denied when no rule of any of them matches (the implicit
// deny at the end of a tier).
//
// A Calico policy that is not modelled, or whose selection of an endpoint cannot
// be decided, is not guessed at: where it may apply the verdict is Unknown, with
// the uncertainty of an unsupported policy (see WithUnsupportedPolicies).
// Calico policies passed to WithUnsupportedPolicies as well are taken over by
// this call, so both may be given in either order.
//
// Kubernetes NetworkPolicy and Calico policy share the default tier and are
// ordered together there, which this model does not reproduce: an endpoint that
// both a NetworkPolicy and a modelled Calico policy select for a direction is
// Unknown for it, as is one a modelled Cilium policy selects too.
//
// IngressExposure and EgressExposure do not model Calico: for an endpoint a
// Calico policy may select they report their NetworkPolicy classification with
// an Uncertainty. The receiver is not modified and may be nil.
func (idx *Index) WithCalicoPolicies(c CalicoPolicies) *Index {
	out := &Index{}
	if idx != nil {
		*out = *idx
	}
	if len(c.policies) == 0 {
		out.calico = nil
	} else {
		ci := &calicoIndex{policies: slices.Clone(c.policies), ids: make(map[UnsupportedPolicy]bool, len(c.policies))}
		for _, cp := range c.policies {
			ci.ids[cp.id] = true
		}
		out.calico = ci
	}
	out.rebuildUnsupported()
	return out
}

// knows reports whether p is one of the policies this index evaluates or scopes.
func (c *calicoIndex) knows(p UnsupportedPolicy) bool {
	return c != nil && c.ids[p]
}

// calicoRelevance is what the Calico policies mean for one endpoint in one
// direction.
type calicoRelevance struct {
	// active are modelled policies that definitely select the endpoint.
	active []*calicoPolicy
	// maybe are policies that may select it and cannot be evaluated: not
	// modelled, or selection not decidable.
	maybe []UnsupportedPolicy
}

func (r calicoRelevance) identities() []UnsupportedPolicy {
	out := make([]UnsupportedPolicy, 0, len(r.active))
	for _, cp := range r.active {
		out = append(out, cp.id)
	}
	return out
}

// relevance sorts the policies that may concern ep for dir into those that are
// evaluated and those that leave the answer open. A policy is left out only
// when it provably does not apply: it is namespaced elsewhere, or it is
// modelled and has no rule type for dir, or its selector decidably does not
// select ep. A hostNetwork endpoint is never decided: Calico's workload
// policies do not select a pod on the host network.
func (c *calicoIndex) relevance(ep Endpoint, dir Direction) calicoRelevance {
	var r calicoRelevance
	if c == nil {
		return r
	}
	for _, cp := range c.policies {
		namespaced := !cp.global()
		if namespaced && cp.id.Namespace != "" && ep.Namespace != "" && ep.Namespace != cp.id.Namespace {
			continue
		}
		if !cp.modelled || ep.HostNetwork || (namespaced && ep.Namespace == "") {
			r.maybe = append(r.maybe, cp.id)
			continue
		}
		if !cp.has[dir] {
			continue
		}
		selected, determinable := cp.selects(ep)
		switch {
		case !determinable:
			r.maybe = append(r.maybe, cp.id)
		case selected:
			r.active = append(r.active, cp)
		}
	}
	return r
}

// selects evaluates the policy's selector against ep. A NetworkPolicy only
// selects endpoints in its own namespace, which the caller has checked.
func (cp *calicoPolicy) selects(ep Endpoint) (selected, determinable bool) {
	return cp.selector.match(endpointLabels(ep))
}

// endpointLabels is how Calico labels a workload endpoint: the pod's labels
// plus the namespace and orchestrator it adds itself. A nil label set is an
// empty one, as for NetworkPolicy; the namespace is only known when set.
func endpointLabels(ep Endpoint) labelLookup {
	return func(key string) (string, bool, bool) {
		switch key {
		case calicoNamespaceLabel:
			return ep.Namespace, ep.Namespace != "", ep.Namespace != ""
		case calicoOrchestratorLabel:
			return "k8s", true, true
		}
		v, ok := ep.Labels[key]
		return v, ok, true
	}
}

// calicoPorts lists the ports of every rule of the policies, for
// reachabilityPorts. Boundaries are the same for either rule action.
func calicoPorts(policies []*calicoPolicy, dir Direction) []calicoPort {
	var out []calicoPort
	for _, cp := range policies {
		for _, rule := range cp.rules[dir] {
			out = append(out, rule.ports...)
		}
	}
	return out
}

// calicoDecision evaluates the Calico policies that select the endpoint for dir.
// hit is false when none does, in which case other policy applies unchanged.
func (idx *Index) calicoDecision(dir Direction, selected, counterpart Endpoint, port *PortSpec) (d Decision, hit bool) {
	active := idx.calico.relevance(selected, dir).active
	if len(active) == 0 {
		return Decision{}, false
	}
	switch {
	case idx.IsIsolated(selected, dir):
		return unknown("a Kubernetes NetworkPolicy and a Calico policy both select this endpoint for " + dir.String() + "; they share the default tier and are ordered together, which is not modelled"), true
	case len(idx.ciliumPolicies(selected, dir)) > 0:
		return unknown("a Cilium policy and a Calico policy both select this endpoint for " + dir.String() + "; their combination is not modelled"), true
	case counterpart.HostNetwork:
		return unknown("the other end uses the host network (hostNetwork: true), which Calico does not treat as an ordinary workload endpoint"), true
	}

	// Calico applies policies of a tier from the lowest order up, equal orders
	// alphanumerically by name; a policy without an order comes last.
	ordered := slices.Clone(active)
	slices.SortStableFunc(ordered, func(a, b *calicoPolicy) int {
		if c := cmp.Compare(a.sortOrder(), b.sortOrder()); c != 0 {
			return c
		}
		return cmp.Compare(a.id.Name, b.id.Name)
	})
	// The documented tie-break is the policy name. Whether a NetworkPolicy and a
	// GlobalNetworkPolicy of one name sort by name alone is not documented, so a
	// tie between the two kinds is not resolved.
	for i := 1; i < len(ordered); i++ {
		a, b := ordered[i-1], ordered[i]
		if a.sortOrder() == b.sortOrder() && a.id.Source.Kind != b.id.Source.Kind {
			return unknown(fmt.Sprintf("%s and %s select this endpoint with the same order, and how Calico breaks a tie between a NetworkPolicy and a GlobalNetworkPolicy is not modelled", a.id, b.id)), true
		}
	}

	for _, cp := range ordered {
		for i, rule := range cp.rules[dir] {
			v, why := idx.calicoRuleMatches(cp, rule, selected, counterpart, port)
			if rule.action == actionLog {
				// Log records the packet and evaluation goes on, whatever matched.
				continue
			}
			where := fmt.Sprintf("%s %s rule %d (%s): %s", cp.id, dir, i, rule.action, why)
			switch v {
			case Allowed:
				if rule.action == actionDeny {
					return deny("denied by " + where), true
				}
				return allow(where, cp.id.String()), true
			case Unknown:
				return unknown("no earlier rule decided this traffic, but " + where + "; a later rule or policy could be shadowed by it"), true
			}
		}
	}
	return deny(fmt.Sprintf("selected by Calico policy for %s and no rule matched; Calico denies at the end of the tier", dir)), true
}

func (cp *calicoPolicy) sortOrder() float64 {
	if !cp.hasOrder {
		return math.Inf(1)
	}
	return cp.order
}

// calicoRuleMatches reports whether rule matches the traffic: Allowed means it
// does, Denied that it does not, Unknown that it cannot be decided.
func (idx *Index) calicoRuleMatches(cp *calicoPolicy, rule calicoRule, selected, counterpart Endpoint, port *PortSpec) (Verdict, string) {
	v, why := calicoPortMatches(rule, port)
	if v == Denied {
		return Denied, why
	}
	peerV, peerWhy := idx.calicoPeerMatches(cp, rule.peer, counterpart)
	switch {
	case peerV == Denied:
		return Denied, peerWhy
	case v == Unknown || peerV == Unknown:
		return Unknown, why + "; " + peerWhy
	}
	return Allowed, why + "; " + peerWhy
}

func calicoPortMatches(rule calicoRule, query *PortSpec) (Verdict, string) {
	if rule.protocol == "" {
		return Allowed, "no protocol or port restriction"
	}
	if query == nil {
		return Unknown, "no specific port was queried and the rule restricts the protocol"
	}
	if rule.protocol != query.protocol() {
		return Denied, fmt.Sprintf("protocol is %s, not %s", rule.protocol, query.protocol())
	}
	if len(rule.ports) == 0 {
		return Allowed, fmt.Sprintf("matches protocol %s", rule.protocol)
	}
	for _, p := range rule.ports {
		if query.Port >= p.lo && query.Port <= p.hi {
			return Allowed, fmt.Sprintf("matches port %d/%s", query.Port, rule.protocol)
		}
	}
	return Denied, "no port of the rule matches"
}

// calicoPeerMatches evaluates the rule's selectors against the other end of the
// connection. Both selectors must match when both are present. An absent one
// is not a restriction, except that a NetworkPolicy selector without a
// namespaceSelector only selects endpoints in the policy's own namespace.
func (idx *Index) calicoPeerMatches(cp *calicoPolicy, e calicoEntity, counterpart Endpoint) (Verdict, string) {
	if e.empty() {
		return Allowed, "no source/destination restriction"
	}
	res := triYes
	if e.selector != nil {
		if !cp.global() && e.namespaceSelector == nil {
			switch {
			case counterpart.Namespace == "":
				res = triAnd(res, triMaybe)
			case counterpart.Namespace != cp.id.Namespace:
				res = triNo
			}
		}
		res = triAnd(res, triOf(e.selector.match(endpointLabels(counterpart))))
	}
	if e.namespaceSelector != nil {
		res = triAnd(res, triOf(idx.calicoNamespaceMatches(e.namespaceSelector, counterpart.Namespace)))
	}
	switch res {
	case triMaybe:
		return Unknown, "a selector of the rule could not be resolved (unknown namespace or namespace labels)"
	case triNo:
		return Denied, "the selectors of the rule do not match the other end"
	}
	return Allowed, "matches the selectors of the rule"
}

// tri is a three-valued match result.
type tri int8

const (
	triNo tri = iota
	triYes
	triMaybe
)

func triOf(matched, determinable bool) tri {
	switch {
	case !determinable:
		return triMaybe
	case matched:
		return triYes
	}
	return triNo
}

// triAnd is conjunction: a definite no is final, whatever else is unknown.
func triAnd(a, b tri) tri {
	switch {
	case a == triNo || b == triNo:
		return triNo
	case a == triMaybe || b == triMaybe:
		return triMaybe
	}
	return triYes
}

// calicoNamespaceMatches evaluates a namespaceSelector against a namespace's
// labels. Without collected labels only the namespace's name label, which
// Kubernetes sets itself, is known.
func (idx *Index) calicoNamespaceMatches(sel *calicoSelector, namespace string) (matched, determinable bool) {
	if len(sel.terms) == 0 {
		return true, true
	}
	if namespace == "" {
		return false, false
	}
	info, collected := idx.namespaces[namespace]
	return sel.match(func(key string) (string, bool, bool) {
		if v, ok := info.Labels[key]; ok {
			return v, true, collected
		}
		if key == corev1.LabelMetadataName {
			return namespace, true, true
		}
		return "", false, collected
	})
}
