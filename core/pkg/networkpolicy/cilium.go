package networkpolicy

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// This file evaluates a deliberately small subset of cilium.io policy.
//
// Recognised kinds: CiliumNetworkPolicy and CiliumClusterwideNetworkPolicy.
//
// Modelled (spec only, not specs):
//   - endpointSelector, as pod-label and namespace requirements;
//   - ingress, ingressDeny, egress and egressDeny rules made only of
//     fromEndpoints/toEndpoints and toPorts (numeric ports, port ranges and
//     named ports; protocol TCP, UDP, SCTP or ANY, no L7);
//   - enableDefaultDeny: false for a direction that has rules.
//
// Anything else in a policy (entities, CIDRs, FQDNs, services, nodes, groups,
// requirements, ICMP, L7 rules, authentication, host policy, specs, unknown
// fields, ...) leaves the whole policy unmodelled. An unmodelled policy is not
// evaluated: it is kept as an UnsupportedPolicy so the existing
// unsupported-policy uncertainty applies to every endpoint it could select.
// What Cilium does with the supported constructs was taken from
// github.com/cilium/cilium v1.19 (pkg/k8s/apis/cilium.io/utils,
// pkg/policy/utils, pkg/policy/repository.go).
//
// Assumed about the cluster, because a scan cannot see it: Cilium's default
// policy-enforcement mode, its default identity-label filter, no ClusterMesh,
// and that the CNI enforces these policies at all.

// CiliumPolicies holds the Cilium policies found in a scan, each either
// modelled or recorded as unmodelled. The zero value holds none.
type CiliumPolicies struct {
	policies []*ciliumPolicy
}

// Len returns how many Cilium policies were recognised.
func (c CiliumPolicies) Len() int { return len(c.policies) }

// ciliumPolicy is one CiliumNetworkPolicy or CiliumClusterwideNetworkPolicy.
type ciliumPolicy struct {
	id UnsupportedPolicy
	// modelled is true when every construct in the policy is understood. When
	// false, reason says why and only selector and has are used.
	modelled bool
	reason   string
	// selector is the parsed endpointSelector, nil when it could not be parsed
	// (the policy is then taken to possibly select any endpoint in its scope).
	selector *ciliumSelector
	// has[dir] is false only when the policy provably has no rule in dir.
	has [2]bool
	// more are the scopes of the parts of the object other than spec that are
	// not modelled (specs entries, unknown top-level fields). selector and has
	// describe spec only; the policy may apply wherever any scope does.
	more []ciliumScope
	// isolates[dir] is true when selecting an endpoint puts it in default-deny
	// mode for dir.
	isolates [2]bool
	rules    [2]ciliumRules
}

type ciliumRules struct{ allow, deny []ciliumRule }

// ciliumScope is where a rule set may apply: the endpoints its selector selects
// (nil when unknown, meaning any in the policy's namespace scope) and the
// directions it has rules in.
type ciliumScope struct {
	selector *ciliumSelector
	has      [2]bool
}

// unknownScope is a part of a policy nothing is known about.
var unknownScope = ciliumScope{has: [2]bool{true, true}}

// scopes lists every scope of the policy, spec first.
func (cp *ciliumPolicy) scopes() []ciliumScope {
	return append([]ciliumScope{{cp.selector, cp.has}}, cp.more...)
}

// ciliumRule is one ingress/egress entry in the engine's own terms, so the
// Kubernetes rule evaluation is reused unchanged: peers are OR-ed, ports are
// OR-ed, and the two are AND-ed. No peers or no ports mean no restriction.
type ciliumRule struct {
	peers []networkingv1.NetworkPolicyPeer
	ports []networkingv1.NetworkPolicyPort
}

// ciliumSelector is an endpoint selector split into the requirements on pod
// labels and those on the namespace (its name or its labels).
type ciliumSelector struct {
	pod, ns       *metav1.LabelSelector
	podSel, nsSel labels.Selector
}

const (
	ciliumNamespaceKey       = "io.kubernetes.pod.namespace"
	ciliumNamespaceLabelsKey = "io.cilium.k8s.namespace.labels."
	namespaceNameLabel       = "kubernetes.io/metadata.name"
)

// CiliumPoliciesFromResources finds Cilium policies in a scan's resources and
// compiles those it can model. A recognisable resource whose group cannot be
// established is reported in errs and not recorded, as in
// UnsupportedPoliciesFromResources.
func CiliumPoliciesFromResources(resources map[string]workloadinterface.IMetadata) (c CiliumPolicies, errs []error) {
	seen := make(map[UnsupportedPolicy]int)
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
		if !ok || source.Provider != ProviderCilium {
			if !ok && gv.Group == "" && isUniqueUnsupportedKind(resource.GetKind()) {
				errs = append(errs, fmt.Errorf("resource %s: %s has no usable apiVersion %q; it was not recorded as a Cilium policy", resource.GetID(), resource.GetKind(), apiVersion))
			}
			continue
		}
		ns := ""
		if !source.ClusterScoped {
			ns = resource.GetNamespace()
		}
		cp := compileCilium(UnsupportedPolicy{Source: source, Namespace: ns, Name: resource.GetName()}, resource.GetObject())
		seen[cp.id]++
		c.policies = append(c.policies, cp)
	}
	// Two objects with one identity cannot both be right, and which one the
	// cluster holds is unknown: neither is modelled.
	for _, cp := range c.policies {
		if seen[cp.id] > 1 {
			cp.fail("more than one object has this identity")
			cp.selector, cp.has, cp.more = nil, [2]bool{true, true}, nil
		}
	}
	return c, errs
}

func (cp *ciliumPolicy) fail(reason string) {
	if cp.modelled {
		cp.modelled = false
		cp.reason = reason
	}
}

// compileCilium parses one policy object. It never rejects one: what it cannot
// model it records, keeping whatever it did learn about which endpoints and
// directions the policy concerns.
func compileCilium(id UnsupportedPolicy, obj map[string]any) *ciliumPolicy {
	cp := &ciliumPolicy{id: id, modelled: true, has: [2]bool{true, true}}
	// Without a known namespace a namespaced policy has an unknown scope.
	if !id.Source.ClusterScoped && id.Namespace == "" {
		cp.fail("namespaced policy without a namespace")
	}
	// Cilium reads rules from spec and from every entry of specs, each with its
	// own selector. Only spec is modelled; the rest is kept as scopes so that it
	// still decides whether the policy may apply.
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		switch k {
		case "apiVersion", "kind", "metadata", "status", "spec":
		case "specs":
			cp.fail("specs is not modelled")
			list, ok := obj[k].([]any)
			if !ok {
				cp.more = append(cp.more, unknownScope)
			}
			for _, entry := range list {
				cp.more = append(cp.more, specScope(id, entry))
			}
		default:
			cp.fail("unsupported top-level field " + k)
			cp.more = append(cp.more, unknownScope)
		}
	}
	rawSpec, hasSpec := obj["spec"]
	if !hasSpec && cp.more != nil {
		// Nothing but specs: spec contributes no rules.
		cp.has = [2]bool{}
		return cp
	}
	spec, ok := rawSpec.(map[string]any)
	if !ok {
		cp.fail("no spec object")
		return cp
	}

	var edd [2]*bool
	hasRules := [2]bool{}
	listed := [2]bool{}
	for _, k := range slices.Sorted(maps.Keys(spec)) {
		v := spec[k]
		switch k {
		case "description", "labels":
		case "endpointSelector":
			sel, err := parseCiliumSelector(v)
			if err != nil {
				cp.fail("endpointSelector: " + err.Error())
			} else if sel.ns != nil && !id.Source.ClusterScoped {
				// Cilium drops a foreign namespace from a namespaced policy's
				// endpointSelector; that is not reproduced here.
				cp.fail("endpointSelector of a namespaced policy names a namespace")
			} else {
				cp.selector = sel
			}
		case "ingress", "ingressDeny", "egress", "egressDeny":
			dir := Ingress
			if strings.HasPrefix(k, "egress") {
				dir = Egress
			}
			listed[dir] = true
			list, ok := v.([]any)
			if !ok {
				cp.fail(k + " is not a list")
				continue
			}
			if len(list) > 0 {
				hasRules[dir] = true
			}
			for i, raw := range list {
				if err := cp.compileRule(raw, dir, strings.HasSuffix(k, "Deny")); err != nil {
					cp.fail(fmt.Sprintf("%s[%d]: %v", k, i, err))
				}
			}
		case "enableDefaultDeny":
			m, ok := v.(map[string]any)
			if !ok {
				cp.fail("enableDefaultDeny is not an object")
				continue
			}
			for dk, dv := range m {
				b, isBool := dv.(bool)
				switch {
				case dk == "ingress" && isBool:
					edd[Ingress] = &b
				case dk == "egress" && isBool:
					edd[Egress] = &b
				default:
					cp.fail("unsupported enableDefaultDeny field " + dk)
				}
			}
		default:
			cp.fail("unsupported spec field " + k)
		}
	}
	if cp.selector == nil {
		cp.fail("no usable endpointSelector")
	}
	for _, dir := range []Direction{Ingress, Egress} {
		if edd[dir] != nil && *edd[dir] && !hasRules[dir] {
			cp.fail("enableDefaultDeny without rules in that direction")
		}
	}
	for _, dir := range []Direction{Ingress, Egress} {
		if cp.modelled {
			cp.has[dir] = hasRules[dir]
			cp.isolates[dir] = hasRules[dir] && (edd[dir] == nil || *edd[dir])
			continue
		}
		// The policy is not evaluated, so all that matters is whether it can
		// touch this direction. Only a direction with no rules, no listed
		// section and no enableDefaultDeny setting is provably untouched.
		cp.has[dir] = hasRules[dir] || listed[dir] || edd[dir] != nil || !cp.partialFieldsKnown(spec)
	}
	return cp
}

// specScope returns the scope of one entry of specs.
func specScope(id UnsupportedPolicy, entry any) ciliumScope {
	if _, ok := entry.(map[string]any); !ok {
		return unknownScope
	}
	sub := compileCilium(id, map[string]any{"spec": entry})
	return ciliumScope{sub.selector, sub.has}
}

// partialFieldsKnown reports whether spec holds only fields whose effect on
// direction is understood, so that a missing ingress/egress section can be
// trusted to mean the direction is untouched.
func (cp *ciliumPolicy) partialFieldsKnown(spec map[string]any) bool {
	for k := range spec {
		switch k {
		case "description", "labels", "endpointSelector", "ingress", "ingressDeny", "egress", "egressDeny", "enableDefaultDeny":
		default:
			return false
		}
	}
	return true
}

// compileRule parses one ingress/egress (allow or deny) entry and, when it is
// fully understood, appends it to the policy.
func (cp *ciliumPolicy) compileRule(raw any, dir Direction, deny bool) error {
	m, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("rule is not an object")
	}
	peerKey := "fromEndpoints"
	if dir == Egress {
		peerKey = "toEndpoints"
	}
	var rule ciliumRule
	var firstErr error
	note := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		switch k {
		case peerKey:
			list, ok := m[k].([]any)
			// An explicit empty list selects nothing in Cilium, which is not
			// the same as no list at all; it is not modelled.
			if !ok || len(list) == 0 {
				note(fmt.Errorf("%s is not a non-empty list", k))
				continue
			}
			for _, rawSel := range list {
				sel, err := parseCiliumSelector(rawSel)
				if err != nil {
					note(fmt.Errorf("%s: %w", k, err))
					continue
				}
				rule.peers = append(rule.peers, cp.peerFor(sel))
			}
		case "toPorts":
			ports, err := parseCiliumPorts(m[k])
			if err != nil {
				note(fmt.Errorf("toPorts: %w", err))
				continue
			}
			rule.ports = ports
		default:
			note(fmt.Errorf("unsupported rule field %s", k))
		}
	}
	if firstErr != nil {
		return firstErr
	}
	// An entry with neither peers nor ports adds no filter in Cilium v1.19.5
	// (pkg/policy/rule.go mergeL4Filter, L385 needs len(L3) > 0 and L394
	// iterates the empty L4; see docs/cilium-policy-analysis.md, Sources), so
	// it neither allows nor denies anything. Its effect is only that the
	// policy has rules in this direction, which the caller has already counted.
	if len(rule.peers) == 0 && len(rule.ports) == 0 {
		return nil
	}
	r := &cp.rules[dir]
	if deny {
		r.deny = append(r.deny, rule)
	} else {
		r.allow = append(r.allow, rule)
	}
	return nil
}

// peerFor translates a fromEndpoints/toEndpoints selector into the Kubernetes
// peer with the same meaning. Cilium confines such a selector to the policy's
// own namespace unless it names a namespace or namespace labels; a clusterwide
// policy has no namespace to confine it to, so it matches any.
func (cp *ciliumPolicy) peerFor(sel *ciliumSelector) networkingv1.NetworkPolicyPeer {
	peer := networkingv1.NetworkPolicyPeer{PodSelector: sel.pod, NamespaceSelector: sel.ns}
	if peer.NamespaceSelector == nil && cp.id.Source.ClusterScoped {
		peer.NamespaceSelector = &metav1.LabelSelector{}
	}
	return peer
}

// parseCiliumSelector parses a Cilium EndpointSelector. Only label keys the
// engine can evaluate are accepted: pod labels, the pod's namespace and
// namespace labels, in the k8s or any source (or no source, meaning any).
func parseCiliumSelector(raw any) (*ciliumSelector, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("selector is not an object")
	}
	pod, ns := &metav1.LabelSelector{}, &metav1.LabelSelector{}
	usesNS := false

	// route sends a Cilium label key to the pod or the namespace selector and
	// returns the key as that selector knows it.
	route := func(key string) (to *metav1.LabelSelector, k string, err error) {
		src, rest, hasSrc := strings.Cut(key, ":")
		if !hasSrc {
			rest = key
		} else if src != "k8s" && src != "any" {
			return nil, "", fmt.Errorf("label %q has an unsupported source", key)
		}
		switch {
		case rest == ciliumNamespaceKey:
			usesNS = true
			return ns, namespaceNameLabel, nil
		case strings.HasPrefix(rest, ciliumNamespaceLabelsKey) && len(rest) > len(ciliumNamespaceLabelsKey):
			usesNS = true
			return ns, strings.TrimPrefix(rest, ciliumNamespaceLabelsKey), nil
		case !ciliumPodLabelUsable(rest):
			return nil, "", fmt.Errorf("label %q is reserved, filtered or not resolvable from a pod", key)
		}
		return pod, rest, nil
	}

	for k, v := range m {
		switch k {
		case "matchLabels":
			ml, ok := v.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("matchLabels is not an object")
			}
			for _, key := range slices.Sorted(maps.Keys(ml)) {
				val, ok := ml[key].(string)
				if !ok {
					return nil, fmt.Errorf("matchLabels value for %q is not a string", key)
				}
				to, nk, err := route(key)
				if err != nil {
					return nil, err
				}
				if to.MatchLabels == nil {
					to.MatchLabels = map[string]string{}
				}
				// any:app and k8s:app are separate requirements in Cilium but
				// one key here: equal values are one requirement, different
				// ones cannot be represented and must not overwrite each other.
				if prev, dup := to.MatchLabels[nk]; dup && prev != val {
					return nil, fmt.Errorf("label %q has conflicting values under different sources", nk)
				}
				to.MatchLabels[nk] = val
			}
		case "matchExpressions":
			list, ok := v.([]any)
			if !ok {
				return nil, fmt.Errorf("matchExpressions is not a list")
			}
			for _, rawExpr := range list {
				e, ok := rawExpr.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("matchExpressions entry is not an object")
				}
				req := metav1.LabelSelectorRequirement{}
				for ek, ev := range e {
					switch ek {
					case "key":
						s, ok := ev.(string)
						if !ok {
							return nil, fmt.Errorf("matchExpressions key is not a string")
						}
						req.Key = s
					case "operator":
						s, ok := ev.(string)
						if !ok {
							return nil, fmt.Errorf("matchExpressions operator is not a string")
						}
						req.Operator = metav1.LabelSelectorOperator(s)
					case "values":
						vals, ok := ev.([]any)
						if !ok {
							return nil, fmt.Errorf("matchExpressions values is not a list")
						}
						for _, x := range vals {
							s, ok := x.(string)
							if !ok {
								return nil, fmt.Errorf("matchExpressions value is not a string")
							}
							req.Values = append(req.Values, s)
						}
					default:
						return nil, fmt.Errorf("unsupported matchExpressions field %s", ek)
					}
				}
				switch req.Operator {
				case metav1.LabelSelectorOpIn, metav1.LabelSelectorOpNotIn, metav1.LabelSelectorOpExists, metav1.LabelSelectorOpDoesNotExist:
				default:
					return nil, fmt.Errorf("unsupported operator %q", req.Operator)
				}
				to, nk, err := route(req.Key)
				if err != nil {
					return nil, err
				}
				req.Key = nk
				to.MatchExpressions = append(to.MatchExpressions, req)
			}
		default:
			return nil, fmt.Errorf("unsupported selector field %s", k)
		}
	}

	sel := &ciliumSelector{pod: pod}
	var err error
	if sel.podSel, err = metav1.LabelSelectorAsSelector(pod); err != nil {
		return nil, err
	}
	if usesNS {
		sel.ns = ns
		if sel.nsSel, err = metav1.LabelSelectorAsSelector(ns); err != nil {
			return nil, err
		}
	}
	return sel, nil
}

// ciliumPodLabelUsable reports whether a selector on this pod label key can be
// evaluated against the pod's own labels. Cilium builds an endpoint's identity
// from pod labels only after its label filter; with the default filter, the
// prefixes below are dropped, so a selector on them never matches although the
// pod carries the label. Cilium's own io.cilium.* labels (service account,
// cluster) and reserved labels do not come from the pod's labels at all.
func ciliumPodLabelUsable(key string) bool {
	if key == "" {
		return false
	}
	for _, p := range []string{
		"io.cilium", "io.kubernetes", "reserved",
		"kubernetes.io", "k8s.io", "topology.kubernetes.io",
		"statefulset.kubernetes.io/pod-name", "apps.kubernetes.io/pod-index",
		"batch.kubernetes.io/job-completion-index", "batch.kubernetes.io/controller-uid",
		"pod-template-generation", "pod-template-hash", "controller-revision-hash",
		"controller-uid", "annotation", "etcd_node",
	} {
		if strings.HasPrefix(key, p) {
			return false
		}
	}
	return !strings.Contains(key, "beta.kubernetes.io")
}

// selects reports whether the policy's endpointSelector selects ep, applying
// the policy's own scope. determinable is false when ep's namespace labels
// are needed and unknown. sel must be non-nil.
func (cp *ciliumPolicy) selects(idx *Index, sel *ciliumSelector, ep Endpoint) (selected, determinable bool) {
	if !cp.id.Source.ClusterScoped && ep.Namespace != cp.id.Namespace {
		return false, true
	}
	if !sel.podSel.Matches(labels.Set(ep.Labels)) {
		return false, true
	}
	if sel.nsSel == nil {
		return true, true
	}
	return idx.namespaceSelectorMatches(sel.nsSel, ep.Namespace)
}

// parseCiliumPorts parses a toPorts list into Kubernetes port entries. Only
// the ports of each entry are understood: any L7 rule, TLS setting or other
// field leaves the list unmodelled. Protocol ANY (or none) becomes TCP, UDP and
// SCTP, the protocols with ports. Port "0" is every port; a non-numeric port
// is a named port, which stays Unknown as for a NetworkPolicy.
func parseCiliumPorts(raw any) ([]networkingv1.NetworkPolicyPort, error) {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return nil, fmt.Errorf("not a non-empty list")
	}
	var out []networkingv1.NetworkPolicyPort
	for _, rawEntry := range list {
		entry, ok := rawEntry.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("entry is not an object")
		}
		for k := range entry {
			if k != "ports" {
				return nil, fmt.Errorf("unsupported field %s", k)
			}
		}
		ports, ok := entry["ports"].([]any)
		if !ok || len(ports) == 0 {
			return nil, fmt.Errorf("entry has no ports")
		}
		for _, rawPort := range ports {
			pp, ok := rawPort.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("port is not an object")
			}
			expanded, err := parseCiliumPort(pp)
			if err != nil {
				return nil, err
			}
			out = append(out, expanded...)
		}
	}
	return out, nil
}

func parseCiliumPort(pp map[string]any) ([]networkingv1.NetworkPolicyPort, error) {
	var portStr, protoStr string
	var end int
	hasEnd := false
	for k, v := range pp {
		switch k {
		case "port":
			s, ok := v.(string)
			if !ok || s == "" {
				return nil, fmt.Errorf("port is not a non-empty string")
			}
			portStr = s
		case "protocol":
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("protocol is not a string")
			}
			protoStr = s
		case "endPort":
			n, ok := asInt(v)
			if !ok {
				return nil, fmt.Errorf("endPort is not an integer")
			}
			if n < 0 {
				return nil, fmt.Errorf("endPort %d out of range", n)
			}
			// 0 is how Cilium spells "no range end" (the field is omitempty).
			end, hasEnd = n, n != 0
		default:
			return nil, fmt.Errorf("unsupported port field %s", k)
		}
	}
	if portStr == "" {
		return nil, fmt.Errorf("port is missing")
	}
	var protocols []string
	switch strings.ToUpper(protoStr) {
	case "", "ANY":
		protocols = []string{"TCP", "UDP", "SCTP"}
	case "TCP", "UDP", "SCTP":
		protocols = []string{strings.ToUpper(protoStr)}
	default:
		return nil, fmt.Errorf("unsupported protocol %q", protoStr)
	}

	var port *intstr.IntOrString
	var endPort *int32
	if n64, err := strconv.ParseInt(portStr, 10, 32); err == nil {
		n := int(n64)
		if n < 0 || n > 65535 || (hasEnd && (n == 0 || end < n || end > 65535)) {
			return nil, fmt.Errorf("port %s/endPort out of range", portStr)
		}
		if n > 0 { // "0" is every port
			p := intstr.FromInt32(int32(n64))
			port = &p
			if hasEnd {
				e := int32(end)
				endPort = &e
			}
		}
	} else {
		if hasEnd {
			return nil, fmt.Errorf("endPort with a named port")
		}
		p := intstr.FromString(portStr)
		port = &p
	}
	out := make([]networkingv1.NetworkPolicyPort, 0, len(protocols))
	for _, proto := range protocols {
		p := corev1.Protocol(proto)
		out = append(out, networkingv1.NetworkPolicyPort{Protocol: &p, Port: port, EndPort: endPort})
	}
	return out, nil
}

// asInt reads an integer decoded from JSON (float64) or YAML (int types).
func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		if n == float64(int(n)) {
			return int(n), true
		}
	case int:
		return n, true
	case int32:
		return int(n), true
	case int64:
		return int(n), true
	}
	return 0, false
}
