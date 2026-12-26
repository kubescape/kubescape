package reachability

import (
	"net/netip"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// Direction specifies traffic direction for NetworkPolicy evaluation.
type Direction string

const (
	DirectionIngress Direction = "Ingress"
	DirectionEgress  Direction = "Egress"
)

// EvaluationContext provides cluster-level visibility required to interpret policies.
type EvaluationContext struct {
	CNIEnforcesNetworkPolicy bool
	NetworkPolicyReadFailed  bool
	NamespaceLabels          map[string]map[string]string
}

// EvaluateNetworkPolicy evaluates Kubernetes NetworkPolicy rules for a directed
// (src -> dst, protocol, port) edge in the given direction.
func EvaluateNetworkPolicy(
	src, dst Node,
	dir Direction,
	protocol string,
	port int32,
	policies []*networkingv1.NetworkPolicy,
	evalCtx EvaluationContext,
) Edge {
	edge := Edge{
		SourceID: src.ID,
		TargetID: dst.ID,
		Protocol: strings.ToUpper(strings.TrimSpace(protocol)),
		Port:     port,
	}
	if edge.Protocol == "" {
		edge.Protocol = string(corev1.ProtocolTCP)
	}

	if evalCtx.NetworkPolicyReadFailed {
		edge.State = StateUnknown
		edge.Certain = false
		edge.Evidence = []Evidence{{PolicyKind: "NetworkPolicy", Reason: "failed to read NetworkPolicy objects"}}
		return edge
	}
	if !evalCtx.CNIEnforcesNetworkPolicy {
		edge.State = StateUnknown
		edge.Certain = false
		edge.Evidence = []Evidence{{PolicyKind: "NetworkPolicy", Reason: "cluster CNI NetworkPolicy enforcement is unknown or disabled"}}
		return edge
	}

	target := dst
	peer := src
	if dir == DirectionEgress {
		target = src
		peer = dst
	}

	if target.HostNetwork {
		edge.State = StateUnknown
		edge.Certain = false
		edge.Evidence = []Evidence{{PolicyKind: "NetworkPolicy", Reason: "hostNetwork workload bypasses standard pod-network policy enforcement"}}
		return edge
	}

	var selecting []*networkingv1.NetworkPolicy
	for _, pol := range policies {
		if pol == nil || pol.Namespace != target.Namespace {
			continue
		}
		if !policyAppliesToDirection(pol, dir) {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(&pol.Spec.PodSelector)
		if err != nil {
			continue
		}
		if sel.Matches(labels.Set(target.Labels)) {
			selecting = append(selecting, pol)
		}
	}

	if len(selecting) == 0 {
		edge.State = StateAllow
		edge.Certain = true
		edge.Evidence = []Evidence{{PolicyKind: "NetworkPolicy", Reason: "no NetworkPolicy selects target pod for " + string(dir)}}
		return edge
	}

	// Preserve Kubernetes' local-node exception: traffic to/from the node hosting
	// the selected pod is not marked Deny.
	if peer.Kind == NodeHostNetwork && target.NodeName != "" && peer.NodeName == target.NodeName {
		edge.State = StateAllow
		edge.Certain = true
		edge.Evidence = []Evidence{{PolicyKind: "NetworkPolicy", Reason: "local-node exception for same-node hostNetwork peer"}}
		return edge
	}

	var matched []Evidence
	for _, pol := range selecting {
		if dir == DirectionIngress {
			for _, rule := range pol.Spec.Ingress {
				if matchesPorts(rule.Ports, edge.Protocol, edge.Port) && matchesPeers(rule.From, pol.Namespace, peer, evalCtx.NamespaceLabels) {
					matched = append(matched, Evidence{
						PolicyKind: "NetworkPolicy",
						Namespace:  pol.Namespace,
						Name:       pol.Name,
						Reason:     "allowed by ingress rule",
					})
				}
			}
		} else {
			for _, rule := range pol.Spec.Egress {
				if matchesPorts(rule.Ports, edge.Protocol, edge.Port) && matchesPeers(rule.To, pol.Namespace, peer, evalCtx.NamespaceLabels) {
					matched = append(matched, Evidence{
						PolicyKind: "NetworkPolicy",
						Namespace:  pol.Namespace,
						Name:       pol.Name,
						Reason:     "allowed by egress rule",
					})
				}
			}
		}
	}

	if len(matched) > 0 {
		edge.State = StateAllow
		edge.Certain = true
		edge.Evidence = matched
		return edge
	}

	edge.State = StateDeny
	edge.Certain = true
	for _, pol := range selecting {
		edge.Evidence = append(edge.Evidence, Evidence{
			PolicyKind: "NetworkPolicy",
			Namespace:  pol.Namespace,
			Name:       pol.Name,
			Reason:     "default-deny: no matching " + string(dir) + " rule",
		})
	}
	return edge
}

func policyAppliesToDirection(pol *networkingv1.NetworkPolicy, dir Direction) bool {
	if len(pol.Spec.PolicyTypes) == 0 {
		return dir == DirectionIngress
	}
	for _, pt := range pol.Spec.PolicyTypes {
		if string(pt) == string(dir) {
			return true
		}
	}
	return false
}

func matchesPorts(ports []networkingv1.NetworkPolicyPort, protocol string, port int32) bool {
	if len(ports) == 0 {
		return true
	}
	for _, p := range ports {
		pProto := string(corev1.ProtocolTCP)
		if p.Protocol != nil {
			pProto = strings.ToUpper(string(*p.Protocol))
		}
		if pProto != protocol {
			continue
		}
		if p.Port == nil {
			return true
		}
		if p.Port.IntVal == port {
			return true
		}
		if p.EndPort != nil && port >= p.Port.IntVal && port <= *p.EndPort {
			return true
		}
	}
	return false
}

func matchesPeers(peers []networkingv1.NetworkPolicyPeer, policyNS string, peer Node, nsLabels map[string]map[string]string) bool {
	if len(peers) == 0 {
		return true
	}
	for _, p := range peers {
		if p.IPBlock != nil && peer.CIDR != "" {
			if ipBlockMatches(p.IPBlock, peer.CIDR) {
				return true
			}
			continue
		}
		if p.PodSelector == nil && p.NamespaceSelector == nil {
			continue
		}
		if peer.Kind == NodeExternal {
			continue
		}
		if p.NamespaceSelector != nil {
			nsSel, err := metav1.LabelSelectorAsSelector(p.NamespaceSelector)
			if err != nil || !nsSel.Matches(labels.Set(nsLabels[peer.Namespace])) {
				continue
			}
		} else if peer.Namespace != policyNS {
			continue
		}
		if p.PodSelector != nil {
			podSel, err := metav1.LabelSelectorAsSelector(p.PodSelector)
			if err != nil || !podSel.Matches(labels.Set(peer.Labels)) {
				continue
			}
		}
		return true
	}
	return false
}

func ipBlockMatches(block *networkingv1.IPBlock, peerCIDR string) bool {
	cidrStr := peerCIDR
	if !strings.Contains(cidrStr, "/") {
		addr, err := netip.ParseAddr(cidrStr)
		if err != nil {
			return false
		}
		cidrStr = netip.PrefixFrom(addr, addr.BitLen()).String()
	}
	peerPrefix, err := netip.ParsePrefix(cidrStr)
	if err != nil {
		return false
	}
	blockPrefix, err := netip.ParsePrefix(block.CIDR)
	if err != nil {
		return false
	}
	if !blockPrefix.Contains(peerPrefix.Addr()) || peerPrefix.Bits() < blockPrefix.Bits() {
		return false
	}
	for _, exc := range block.Except {
		excPrefix, err := netip.ParsePrefix(exc)
		if err == nil && excPrefix.Contains(peerPrefix.Addr()) && peerPrefix.Bits() >= excPrefix.Bits() {
			return false
		}
	}
	return true
}
