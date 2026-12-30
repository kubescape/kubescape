package networkpolicy

import (
	"slices"

	networkingv1 "k8s.io/api/networking/v1"
)

// ciliumIndex is the set of Cilium policies attached to an Index. It is
// immutable once built.
type ciliumIndex struct {
	policies []*ciliumPolicy
	ids      map[UnsupportedPolicy]bool
}

// WithCiliumPolicies returns an Index that also evaluates the Cilium policies
// c models, together with its NetworkPolicies: Cilium allows what any selecting
// policy of either kind allows, denies what any deny rule matches whatever else
// allows it, and puts an endpoint in default-deny mode for a direction once
// any policy of either kind with rules in that direction selects it.
//
// A Cilium policy that is not modelled, or whose selection of an endpoint
// cannot be decided, is not guessed at: where it may apply the verdict is
// Unknown, with the uncertainty of an unsupported policy (see
// WithUnsupportedPolicies). Cilium policies passed to WithUnsupportedPolicies
// as well are taken over by this call, so both may be given in either order.
// The receiver is not modified and may be nil.
//
// IngressExposure and EgressExposure do not model Cilium: for an endpoint a
// Cilium policy may select they report their NetworkPolicy classification with
// an Uncertainty.
func (idx *Index) WithCiliumPolicies(c CiliumPolicies) *Index {
	out := &Index{}
	if idx != nil {
		*out = *idx
	}
	if len(c.policies) == 0 {
		out.cilium = nil
	} else {
		ci := &ciliumIndex{policies: c.policies, ids: make(map[UnsupportedPolicy]bool, len(c.policies))}
		for _, cp := range c.policies {
			ci.ids[cp.id] = true
		}
		out.cilium = ci
	}
	out.rebuildUnsupported()
	return out
}

// knows reports whether p is one of the policies this index evaluates or scopes.
func (c *ciliumIndex) knows(p UnsupportedPolicy) bool {
	return c != nil && c.ids[p]
}

// ciliumRelevance is what the Cilium policies mean for one endpoint in one
// direction.
type ciliumRelevance struct {
	// active are modelled policies that definitely select the endpoint.
	active []*ciliumPolicy
	// maybe are policies that may select it and cannot be evaluated: not
	// modelled, or selection not decidable.
	maybe []UnsupportedPolicy
}

// identities lists the active policies as unsupported-policy identities.
func (r ciliumRelevance) identities() []UnsupportedPolicy {
	out := make([]UnsupportedPolicy, 0, len(r.active))
	for _, cp := range r.active {
		out = append(out, cp.id)
	}
	return out
}

// unresolved sorts the policies that may concern ep for dir into those that
// are evaluated and those that leave the answer open. A policy is left out only
// when it provably does not apply: it has no rule in dir, or it is namespaced
// elsewhere, or its endpointSelector decidably does not select ep. Anything
// not known about the endpoint (namespace, namespace labels) or about the
// policy keeps it in. A hostNetwork endpoint is never decided: Cilium does not
// treat such a pod as an ordinary endpoint its policies select.
func (c *ciliumIndex) unresolved(idx *Index, ep Endpoint, dir Direction) ciliumRelevance {
	var r ciliumRelevance
	if c == nil {
		return r
	}
	for _, cp := range c.policies {
		namespaced := !cp.id.Source.ClusterScoped
		if namespaced && cp.id.Namespace != "" && ep.Namespace != "" && ep.Namespace != cp.id.Namespace {
			continue
		}
		// The policy applies where any of its scopes may: spec decides whether
		// it is evaluated, every other scope can only leave the answer open.
		active, maybe := false, false
		for i, sc := range cp.scopes() {
			if !sc.has[dir] {
				continue
			}
			if namespaced && cp.id.Namespace == "" || ep.Namespace == "" || ep.HostNetwork || sc.selector == nil {
				maybe = true
				continue
			}
			selected, determinable := cp.selects(idx, sc.selector, ep)
			switch {
			case !determinable:
				maybe = true
			case !selected:
			case i == 0 && cp.modelled:
				active = true
			default:
				maybe = true
			}
		}
		switch {
		case maybe:
			r.maybe = append(r.maybe, cp.id)
		case active:
			r.active = append(r.active, cp)
		}
	}
	return r
}

// ciliumPolicies returns the modelled Cilium policies that definitely select
// ep for dir. It is safe on a nil Index.
func (idx *Index) ciliumPolicies(ep Endpoint, dir Direction) []*ciliumPolicy {
	if idx == nil {
		return nil
	}
	return idx.cilium.unresolved(idx, ep, dir).active
}

// ciliumIsolates reports whether any policy puts the endpoint in default-deny
// mode for dir.
func ciliumIsolates(policies []*ciliumPolicy, dir Direction) bool {
	return slices.ContainsFunc(policies, func(cp *ciliumPolicy) bool { return cp.isolates[dir] })
}

// ciliumVerdict evaluates the rules of policies of one kind (allow or deny) and
// returns the first policy with a rule that matches the traffic, and whether
// some rule that did not match could not be fully resolved. A matched rule has
// its reason returned; policy is "" when none matched.
func (idx *Index) ciliumVerdict(policies []*ciliumPolicy, dir Direction, deny bool, selected, counterpart Endpoint, port *PortSpec) (policy, reason string, unresolved bool) {
	for _, cp := range policies {
		rules := cp.rules[dir].allow
		if deny {
			rules = cp.rules[dir].deny
		}
		for _, rule := range rules {
			v, why := idx.ruleVerdict(cp.id.Namespace, rule.peers, rule.ports, selected, counterpart, port)
			switch v {
			case Allowed: // the rule matches the traffic
				return cp.id.String(), why, unresolved
			case Unknown:
				unresolved = true
			}
		}
	}
	return "", "", unresolved
}

// ciliumPorts lists the port entries of every rule of the policies, for
// reachabilityPorts.
func ciliumPorts(policies []*ciliumPolicy, dir Direction) [][]networkingv1.NetworkPolicyPort {
	var out [][]networkingv1.NetworkPolicyPort
	for _, cp := range policies {
		for _, rule := range cp.rules[dir].allow {
			out = append(out, rule.ports)
		}
		for _, rule := range cp.rules[dir].deny {
			out = append(out, rule.ports)
		}
	}
	return out
}
