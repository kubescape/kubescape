package networkpolicy

import (
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// This file compiles a deliberately small subset of Calico policy.
//
// Recognised kinds: NetworkPolicy and GlobalNetworkPolicy, in projectcalico.org
// (v3) and crd.projectcalico.org (v1).
//
// Modelled (spec only):
//   - policies in the default tier (spec.tier empty or "default"), ordered by
//     spec.order and then by name, evaluated first match wins;
//   - spec.selector made only of ANDed has(), !has(), ==, !=, in and not in
//     terms, and spec.types;
//   - ingress and egress rules whose action is Allow, Deny or Log, and whose
//     protocol is TCP, UDP or SCTP (or omitted), with source (ingress) or
//     destination (egress) made only of selector and namespaceSelector, and
//     destination.ports made only of numbers and numeric ranges.
//
// Anything else leaves the whole policy unmodelled: Pass, any other tier, ICMP,
// HTTP, nets, notX negations, services, service accounts, ipVersion, named
// ports, preDNAT, applyOnForward, doNotTrack, selectors outside the grammar
// above, unknown fields. An unmodelled policy is not evaluated. It makes every
// verdict it could affect Unknown (see calicoIndex.relevance).
//
// What Calico does with the supported constructs was taken from the Project
// Calico documentation and from github.com/projectcalico/api v3.30.0
// (pkg/apis/projectcalico/v3: networkpolicy.go, globalnetworkpolicy.go,
// policy_common.go, tier.go) and docs.tigera.io/calico/latest (the network
// policy and global network policy references, and the policy tiers guide).
// docs/calico-policy-analysis.md lists the exact sources.
//
// Assumed about the cluster, because a scan cannot see it: the default tier
// keeps its default action (Deny) and no Tier resource says otherwise, no
// Kubernetes ClusterNetworkPolicy or AdminNetworkPolicy tier applies, and that
// the CNI enforces these policies at all.

// CalicoPolicies holds the Calico policies found in a scan, each either
// modelled or recorded as unmodelled. The zero value holds none.
type CalicoPolicies struct {
	policies []*calicoPolicy
}

// Len returns how many Calico policies were recognised.
func (c CalicoPolicies) Len() int { return len(c.policies) }

// calicoPolicy is one NetworkPolicy or GlobalNetworkPolicy.
type calicoPolicy struct {
	id UnsupportedPolicy
	// modelled is true when every construct in the policy is understood. When
	// false, reason says why and nothing else is used.
	modelled bool
	reason   string

	// sortKey is the policy's name in Calico's backend, which breaks ties between
	// equal orders: the policy name carrying its tier prefix ("default.p"), and for
	// a namespaced policy "<namespace>/" in front of it. The same policy read
	// through projectcalico.org (v3) and crd.projectcalico.org has the same key.
	sortKey string

	// order is spec.order; hasOrder is false when it is omitted, which Calico
	// treats as infinite (applied last).
	order    float64
	hasOrder bool
	selector *calicoSelector
	// has[dir] is true when the policy applies to dir (spec.types).
	has   [2]bool
	rules [2][]calicoRule
}

func (cp *calicoPolicy) global() bool { return cp.id.Source.ClusterScoped }

func (cp *calicoPolicy) fail(reason string) {
	if cp.modelled {
		cp.modelled = false
		cp.reason = reason
	}
}

// calicoRule is one ingress/egress entry. peer is matched against the other end
// of the connection; ports against the connection's destination port.
type calicoRule struct {
	action calicoAction
	// protocol is empty for a rule that matches any protocol.
	protocol corev1.Protocol
	ports    []calicoPort
	peer     calicoEntity
}

// calicoAction is the action of a Calico rule.
type calicoAction string

const (
	actionAllow calicoAction = "Allow"
	actionDeny  calicoAction = "Deny"
	actionLog   calicoAction = "Log"
)

// calicoPort is one entry of destination.ports.
type calicoPort struct{ lo, hi int32 }

// calicoEntity is the selector part of a source or destination: a rule matches
// the counterpart only when every present selector matches. A nil selector is
// absent.
type calicoEntity struct {
	selector, namespaceSelector *calicoSelector
}

func (e calicoEntity) empty() bool { return e.selector == nil && e.namespaceSelector == nil }

// CalicoPoliciesFromResources finds Calico policies in a scan's resources and
// compiles those it can model. A recognisable resource whose group cannot be
// established is not claimed as Calico (NetworkPolicy and GlobalNetworkPolicy
// are too generic), as in UnsupportedPoliciesFromResources.
func CalicoPoliciesFromResources(resources map[string]workloadinterface.IMetadata) (c CalicoPolicies) {
	seen := make(map[UnsupportedPolicy]int)
	byKey := make(map[string][]*calicoPolicy)
	defaultTierPass := false
	for _, id := range slices.Sorted(maps.Keys(resources)) {
		resource := resources[id]
		if resource == nil {
			continue
		}
		apiVersion, _ := resource.GetObject()["apiVersion"].(string)
		gv, err := schema.ParseGroupVersion(apiVersion)
		if err != nil {
			continue
		}
		if gv.Group == "projectcalico.org" || gv.Group == "crd.projectcalico.org" {
			if resource.GetKind() == "Tier" && resource.GetName() == "default" && tierDefaultActionNotDeny(resource.GetObject()) {
				defaultTierPass = true
			}
		}
		source, ok := lookupSource(gv.Group, resource.GetKind())
		if !ok || source.Provider != ProviderCalico {
			continue
		}
		ns := ""
		if !source.ClusterScoped {
			ns = resource.GetNamespace()
		}
		cp := compileCalico(UnsupportedPolicy{Source: source, Namespace: ns, Name: resource.GetName()}, resource.GetObject())
		seen[cp.id]++
		if cp.sortKey != "" {
			byKey[cp.sortKey] = append(byKey[cp.sortKey], cp)
		}
		c.policies = append(c.policies, cp)
	}
	// The v3 API and the CRDs behind it can both be in a scan, and then hold two
	// copies of one policy. Copies that say the same thing are harmless; copies
	// that do not leave it unknown which one the cluster enforces, so none is
	// evaluated. Both keep their own identity, which is what the unsupported-policy
	// uncertainty names.
	conflicting := make(map[*calicoPolicy]string)
	for key, group := range byKey {
		if len(group) < 2 {
			continue
		}
		for _, cp := range group {
			if seen[cp.id] > 1 || !cp.sameDefinition(group[0]) {
				for _, g := range group {
					conflicting[g] = key
				}
				break
			}
		}
	}
	for _, cp := range c.policies {
		switch {
		case conflicting[cp] != "":
			cp.fail("another object defines the Calico policy " + conflicting[cp] + " differently")
		case seen[cp.id] > 1:
			// Two objects with one identity cannot both be right, and which one
			// the cluster holds is unknown.
			cp.fail("more than one object has this identity")
		case defaultTierPass:
			cp.fail("the default tier does not have the default action Deny")
		}
	}
	return c
}

// sameDefinition reports whether two modelled policies mean the same thing.
func (cp *calicoPolicy) sameDefinition(o *calicoPolicy) bool {
	return cp.modelled && o.modelled && cp.order == o.order && cp.hasOrder == o.hasOrder &&
		cp.has == o.has && reflect.DeepEqual(cp.selector, o.selector) && reflect.DeepEqual(cp.rules, o.rules)
}

// Calico names a policy in its backend with its tier as a prefix. These follow
// libcalico-go v3.30.0 lib/names/policy.go (TieredPolicyName, TierFromPolicyName).
const (
	calicoDefaultTier       = "default"
	calicoK8sPolicyPrefix   = "knp.default."
	calicoK8sAdminPrefix    = "kanp.adminnetworkpolicy."
	calicoK8sBaselinePrefix = "kbanp.baselineadminnetworkpolicy."
	calicoOpenStackPrefix   = "ossg."
)

// calicoBackendName is the name Calico stores a policy under. A policy of the
// default tier may be named without its "default." prefix in the v3 API.
func calicoBackendName(name string) string {
	for _, prefix := range []string{calicoK8sPolicyPrefix, calicoK8sAdminPrefix, calicoK8sBaselinePrefix, calicoOpenStackPrefix} {
		if strings.HasPrefix(name, prefix) {
			return name
		}
	}
	if !strings.Contains(name, ".") {
		return calicoDefaultTier + "." + name
	}
	return name
}

// calicoTierOfBackendName is the tier a backend policy name places the policy in.
func calicoTierOfBackendName(backend string) string {
	switch {
	case strings.HasPrefix(backend, calicoK8sPolicyPrefix), strings.HasPrefix(backend, calicoOpenStackPrefix):
		return calicoDefaultTier
	case strings.HasPrefix(backend, calicoK8sAdminPrefix):
		return "adminnetworkpolicy"
	case strings.HasPrefix(backend, calicoK8sBaselinePrefix):
		return "baselineadminnetworkpolicy"
	}
	tier, _, _ := strings.Cut(backend, ".")
	return tier
}

// tierDefaultActionNotDeny reports whether a Tier object sets a default action
// other than Deny, or sets one that cannot be read. An omitted spec or
// defaultAction takes the default, Deny; a spec that is present but not an
// object (including null) cannot be read, so it is not taken for the default.
func tierDefaultActionNotDeny(obj map[string]any) bool {
	rawSpec, present := obj["spec"]
	if !present {
		return false
	}
	spec, ok := rawSpec.(map[string]any)
	if !ok {
		return true
	}
	raw, set := spec["defaultAction"]
	if !set {
		return false
	}
	s, ok := raw.(string)
	return !ok || s != "Deny"
}

// compileCalico parses one policy object. It never rejects one: what it cannot
// model it records.
func compileCalico(id UnsupportedPolicy, obj map[string]any) *calicoPolicy {
	cp := &calicoPolicy{id: id, modelled: true}
	if !id.Source.ClusterScoped && id.Namespace == "" {
		cp.fail("namespaced policy without a namespace")
	}
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		switch k {
		case "apiVersion", "kind", "metadata", "spec":
		default:
			cp.fail("unsupported top-level field " + k)
		}
	}
	spec, ok := obj["spec"].(map[string]any)
	if !ok {
		cp.fail("no spec object")
		return cp
	}
	var rawTypes []any
	var rawRules [2][]any
	for _, k := range slices.Sorted(maps.Keys(spec)) {
		v := spec[k]
		switch k {
		case "tier":
			if s, ok := v.(string); !ok || (s != "" && s != "default") {
				cp.fail(fmt.Sprintf("tier %v is not the default tier", v))
			}
		case "order":
			if v == nil {
				break
			}
			f, ok := asFloat(v)
			if !ok {
				cp.fail("order is not a number")
				break
			}
			cp.order, cp.hasOrder = f, true
		case "selector":
			s, ok := v.(string)
			if !ok {
				cp.fail("selector is not a string")
				break
			}
			sel, err := parseCalicoSelector(s, true)
			if err != nil {
				cp.fail("selector: " + err.Error())
				break
			}
			cp.selector = sel
		case "types":
			list, ok := v.([]any)
			if !ok {
				cp.fail("types is not a list")
				break
			}
			rawTypes = list
		case "ingress", "egress":
			list, ok := v.([]any)
			if v != nil && !ok {
				cp.fail(k + " is not a list")
				break
			}
			rawRules[directionOf(k)] = list
		case "performanceHints":
			// Hints never change enforcement.
		case "serviceAccountSelector", "namespaceSelector":
			if s, ok := v.(string); !ok || strings.TrimSpace(s) != "" {
				cp.fail(k + " is not modelled")
			}
		case "doNotTrack", "preDNAT", "applyOnForward":
			if b, ok := v.(bool); !ok || b {
				cp.fail(k + " is not modelled")
			}
		default:
			cp.fail("unsupported spec field " + k)
		}
	}
	if cp.selector == nil {
		cp.selector = &calicoSelector{}
	}

	// The tier is also in the name: a policy read from the CRDs may leave
	// spec.tier empty and be named "security.p", which Calico files in the
	// "security" tier (clientv3 fills spec.tier in from the name the same way).
	if id.Name == "" {
		cp.fail("policy without a name")
	} else {
		backend := calicoBackendName(id.Name)
		if tier := calicoTierOfBackendName(backend); tier != calicoDefaultTier {
			cp.fail(fmt.Sprintf("the name %q places the policy in tier %q, not the default tier", id.Name, tier))
		}
		cp.sortKey = backend
		if !id.Source.ClusterScoped {
			cp.sortKey = id.Namespace + "/" + backend
		}
	}

	// spec.types: omitted or empty. The v3 API derives it from the rules present
	// (clientv3 defaultPolicyTypesField) before writing. The backing CRDs have no
	// such default and Felix reads an empty list as both directions, so a policy
	// read from them is not interpreted.
	if len(rawTypes) == 0 && id.Source.Group == "crd.projectcalico.org" {
		cp.fail("empty spec.types in a backing CRD policy has no default direction")
	} else if len(rawTypes) == 0 {
		cp.has[Ingress] = len(rawRules[Ingress]) > 0 || len(rawRules[Egress]) == 0
		cp.has[Egress] = len(rawRules[Egress]) > 0
	} else {
		for _, t := range rawTypes {
			switch t {
			case "Ingress":
				cp.has[Ingress] = true
			case "Egress":
				cp.has[Egress] = true
			default:
				cp.fail(fmt.Sprintf("unsupported type %v", t))
			}
		}
	}
	for _, dir := range []Direction{Ingress, Egress} {
		if len(rawRules[dir]) > 0 && !cp.has[dir] {
			cp.fail(dir.String() + " rules without the " + dir.String() + " type")
		}
		for i, raw := range rawRules[dir] {
			rule, err := compileCalicoRule(raw, dir)
			if err != nil {
				cp.fail(fmt.Sprintf("%s rule %d: %v", dir, i, err))
				continue
			}
			cp.rules[dir] = append(cp.rules[dir], rule)
		}
	}
	return cp
}

func directionOf(k string) Direction {
	if k == "egress" {
		return Egress
	}
	return Ingress
}

func compileCalicoRule(raw any, dir Direction) (calicoRule, error) {
	var r calicoRule
	m, ok := raw.(map[string]any)
	if !ok {
		return r, fmt.Errorf("not an object")
	}
	var src, dst map[string]any
	for _, k := range slices.Sorted(maps.Keys(m)) {
		v := m[k]
		switch k {
		case "action":
			s, _ := v.(string)
			switch calicoAction(s) {
			case actionAllow, actionDeny, actionLog:
				r.action = calicoAction(s)
			case "Pass":
				return r, fmt.Errorf("action Pass is not modelled")
			default:
				return r, fmt.Errorf("unsupported action %v", v)
			}
		case "protocol":
			p, err := calicoProtocol(v)
			if err != nil {
				return r, err
			}
			r.protocol = p
		case "metadata":
			// Annotations do not affect how the rule is enforced.
		case "source", "destination":
			e, ok := v.(map[string]any)
			if v != nil && !ok {
				return r, fmt.Errorf("%s is not an object", k)
			}
			if k == "source" {
				src = e
			} else {
				dst = e
			}
		default:
			return r, fmt.Errorf("unsupported rule field %s", k)
		}
	}
	if r.action == "" {
		return r, fmt.Errorf("no action")
	}
	// The counterpart is the source of an ingress rule and the destination of an
	// egress rule; the other end is the selected endpoint itself, which only
	// destination.ports may further restrict.
	peerRaw, selfRaw := src, dst
	if dir == Egress {
		peerRaw, selfRaw = dst, src
	}
	peer, ports, err := compileEntity(peerRaw, dir == Egress)
	if err != nil {
		return r, err
	}
	r.peer = peer
	if dir == Egress {
		r.ports = ports
	}
	self, selfPorts, err := compileEntity(selfRaw, dir == Ingress)
	if err != nil {
		return r, err
	}
	if !self.empty() {
		return r, fmt.Errorf("a selector on the selected endpoint itself is not modelled")
	}
	if dir == Ingress {
		r.ports = selfPorts
	} else if len(selfPorts) > 0 {
		return r, fmt.Errorf("source ports are not modelled")
	}
	if len(r.ports) > 0 && r.protocol == "" {
		return r, fmt.Errorf("ports without a protocol")
	}
	return r, nil
}

// compileEntity parses a source or destination. Ports are only understood in
// the destination (portsOK).
func compileEntity(m map[string]any, portsOK bool) (calicoEntity, []calicoPort, error) {
	var e calicoEntity
	var ports []calicoPort
	for _, k := range slices.Sorted(maps.Keys(m)) {
		v := m[k]
		switch k {
		case "selector", "namespaceSelector":
			s, ok := v.(string)
			if !ok {
				return e, nil, fmt.Errorf("%s is not a string", k)
			}
			if strings.TrimSpace(s) == "" {
				break
			}
			sel, err := parseCalicoSelector(s, k == "selector")
			if err != nil {
				return e, nil, fmt.Errorf("%s: %v", k, err)
			}
			if k == "selector" {
				e.selector = sel
			} else {
				e.namespaceSelector = sel
			}
		case "ports":
			if !portsOK {
				return e, nil, fmt.Errorf("source ports are not modelled")
			}
			list, ok := v.([]any)
			if !ok {
				return e, nil, fmt.Errorf("ports is not a list")
			}
			for _, raw := range list {
				p, err := parseCalicoPort(raw)
				if err != nil {
					return e, nil, err
				}
				ports = append(ports, p)
			}
		default:
			return e, nil, fmt.Errorf("unsupported field %s", k)
		}
	}
	return e, ports, nil
}

// calicoProtocol reads a rule protocol. Only the protocols a connection query
// can have are understood; ICMP and the rest are not modelled.
func calicoProtocol(v any) (corev1.Protocol, error) {
	switch p := v.(type) {
	case string:
		switch strings.ToUpper(p) {
		case "TCP":
			return corev1.ProtocolTCP, nil
		case "UDP":
			return corev1.ProtocolUDP, nil
		case "SCTP":
			return corev1.ProtocolSCTP, nil
		}
		return "", fmt.Errorf("protocol %q is not modelled", p)
	default:
		if n, ok := asInt(v); ok {
			switch n {
			case 6:
				return corev1.ProtocolTCP, nil
			case 17:
				return corev1.ProtocolUDP, nil
			case 132:
				return corev1.ProtocolSCTP, nil
			}
		}
		return "", fmt.Errorf("protocol %v is not modelled", v)
	}
}

// parseCalicoPort reads one destination.ports entry: a number, "80", or a range
// "80:90". A named port is not modelled.
func parseCalicoPort(v any) (calicoPort, error) {
	if n, ok := asInt(v); ok {
		return portRange(n, n)
	}
	s, ok := v.(string)
	if !ok {
		return calicoPort{}, fmt.Errorf("port %v is not a number or range", v)
	}
	// numorstring.PortFromString accepts exactly digits or digits:digits, with
	// no whitespace; anything else is a named port or invalid.
	lo, hi, isRange := strings.Cut(s, ":")
	if !allDigits(lo) || (isRange && !allDigits(hi)) {
		return calicoPort{}, fmt.Errorf("port %q is not a number or a numeric range (named ports are not modelled)", s)
	}
	a, errA := strconv.Atoi(lo)
	if errA != nil {
		return calicoPort{}, fmt.Errorf("port %q is out of range", s)
	}
	if !isRange {
		return portRange(a, a)
	}
	b, errB := strconv.Atoi(hi)
	if errB != nil {
		return calicoPort{}, fmt.Errorf("port range %q is out of range", s)
	}
	return portRange(a, b)
}

// allDigits reports whether s is one or more ASCII digits.
func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func portRange(lo, hi int) (calicoPort, error) {
	l, okLo := safePort(lo)
	h, okHi := safePort(hi)
	if !okLo || !okHi || l < 1 || h > 65535 || l > h {
		return calicoPort{}, fmt.Errorf("port range %d:%d is invalid", lo, hi)
	}
	return calicoPort{l, h}, nil
}

func asFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	case float32:
		return float64(n), true
	}
	if n, ok := asInt(v); ok {
		return float64(n), true
	}
	return 0, false
}
