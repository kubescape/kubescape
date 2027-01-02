package reachability

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/kubescape/kubescape/v4/core/pkg/namespaceselector"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Direction specifies traffic direction for NetworkPolicy evaluation.
type Direction string

const (
	DirectionIngress Direction = "Ingress"
	DirectionEgress  Direction = "Egress"
)

type matchResult uint8

const (
	matchFalse matchResult = iota
	matchTrue
	matchUnknown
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
	switch edge.Protocol {
	case string(corev1.ProtocolTCP), string(corev1.ProtocolUDP), string(corev1.ProtocolSCTP):
	default:
		edge.State = StateUnknown
		edge.Certain = false
		edge.Evidence = []Evidence{{PolicyKind: "NetworkPolicy", Reason: "unsupported protocol " + edge.Protocol}}
		return edge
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

	if target.HostNetwork || target.Kind == NodeHostNetwork {
		edge.State = StateUnknown
		edge.Certain = false
		edge.Evidence = []Evidence{{PolicyKind: "NetworkPolicy", Reason: "hostNetwork workload bypasses standard pod-network policy enforcement"}}
		return edge
	}

	var selecting []*networkingv1.NetworkPolicy
	var unresolved []Evidence
	for _, pol := range policies {
		if pol == nil {
			continue
		}
		if !policyAppliesToDirection(pol, dir) {
			continue
		}
		if target.Namespace != "" && pol.Namespace != target.Namespace {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(&pol.Spec.PodSelector)
		if err != nil {
			unresolved = append(unresolved, Evidence{
				PolicyKind: "NetworkPolicy",
				Namespace:  pol.Namespace,
				Name:       pol.Name,
				Reason:     fmt.Sprintf("unparseable podSelector: %v", err),
			})
			continue
		}
		if sel.Matches(labels.Set(target.Labels)) {
			if target.Namespace == "" {
				unresolved = append(unresolved, Evidence{
					PolicyKind: "NetworkPolicy",
					Namespace:  pol.Namespace,
					Name:       pol.Name,
					Reason:     "target namespace unavailable for policy selection",
				})
				continue
			}
			selecting = append(selecting, pol)
		}
	}

	if len(selecting) == 0 {
		if len(unresolved) > 0 {
			edge.State = StateUnknown
			edge.Certain = false
			edge.Evidence = unresolved
			return edge
		}
		edge.State = StateAllow
		edge.Certain = true
		edge.Evidence = []Evidence{{PolicyKind: "NetworkPolicy", Reason: "no NetworkPolicy selects target pod for " + string(dir)}}
		return edge
	}

	// Preserve Kubernetes' same-Pod exception: a concrete Pod cannot block traffic to itself.
	if src.Kind == NodeWorkload && dst.Kind == NodeWorkload && src.PodUID != "" && src.PodUID == dst.PodUID {
		edge.State = StateAllow
		edge.Certain = true
		edge.Evidence = []Evidence{{PolicyKind: "NetworkPolicy", Reason: "same-Pod exception"}}
		return edge
	}

	isHostNetPeer := peer.Kind == NodeHostNetwork || peer.HostNetwork

	var matched []Evidence
	for _, pol := range selecting {
		if dir == DirectionIngress {
			for _, rule := range pol.Spec.Ingress {
				portRes := matchesPorts(rule.Ports, edge.Protocol, edge.Port)
				if portRes == matchFalse {
					continue
				}
				peerRes, peerReason := matchesPeers(rule.From, pol.Namespace, peer, evalCtx.NamespaceLabels)
				if peerRes == matchFalse {
					continue
				}
				if portRes == matchTrue && peerRes == matchTrue {
					matched = append(matched, Evidence{
						PolicyKind: "NetworkPolicy",
						Namespace:  pol.Namespace,
						Name:       pol.Name,
						Reason:     "allowed by ingress rule",
					})
				} else {
					reason := peerReason
					if reason == "" {
						reason = "unresolved port or peer in ingress rule"
					}
					unresolved = append(unresolved, Evidence{
						PolicyKind: "NetworkPolicy",
						Namespace:  pol.Namespace,
						Name:       pol.Name,
						Reason:     reason,
					})
				}
			}
		} else {
			for _, rule := range pol.Spec.Egress {
				portRes := matchesPorts(rule.Ports, edge.Protocol, edge.Port)
				if portRes == matchFalse {
					continue
				}
				peerRes, peerReason := matchesPeers(rule.To, pol.Namespace, peer, evalCtx.NamespaceLabels)
				if peerRes == matchFalse {
					continue
				}
				if portRes == matchTrue && peerRes == matchTrue {
					matched = append(matched, Evidence{
						PolicyKind: "NetworkPolicy",
						Namespace:  pol.Namespace,
						Name:       pol.Name,
						Reason:     "allowed by egress rule",
					})
				} else {
					reason := peerReason
					if reason == "" {
						reason = "unresolved port or peer in egress rule"
					}
					unresolved = append(unresolved, Evidence{
						PolicyKind: "NetworkPolicy",
						Namespace:  pol.Namespace,
						Name:       pol.Name,
						Reason:     reason,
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
	if len(unresolved) > 0 {
		edge.State = StateUnknown
		edge.Certain = false
		edge.Evidence = unresolved
		return edge
	}
	if isHostNetPeer {
		edge.State = StateUnknown
		edge.Certain = false
		edge.Evidence = []Evidence{{PolicyKind: "NetworkPolicy", Reason: "hostNetwork peer policy enforcement depends on CNI implementation"}}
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
		return dir == DirectionIngress || (dir == DirectionEgress && len(pol.Spec.Egress) > 0)
	}
	for _, pt := range pol.Spec.PolicyTypes {
		if string(pt) == string(dir) {
			return true
		}
	}
	return false
}

func matchesPorts(ports []networkingv1.NetworkPolicyPort, protocol string, port int32) matchResult {
	if len(ports) == 0 {
		return matchTrue
	}
	res := matchFalse
	for _, p := range ports {
		pProto := string(corev1.ProtocolTCP)
		if p.Protocol != nil {
			pProto = strings.ToUpper(string(*p.Protocol))
		}
		if pProto != protocol {
			continue
		}
		if p.Port == nil {
			return matchTrue
		}
		if p.Port.Type == intstr.String {
			res = matchUnknown
			continue
		}
		if p.Port.IntVal == port {
			return matchTrue
		}
		if p.EndPort != nil && port >= p.Port.IntVal && port <= *p.EndPort {
			return matchTrue
		}
	}
	return res
}

func matchesPeers(peers []networkingv1.NetworkPolicyPeer, policyNS string, peer Node, nsLabels map[string]map[string]string) (matchResult, string) {
	if len(peers) == 0 {
		return matchTrue, ""
	}
	res := matchFalse
	var unknownReason string
	for _, p := range peers {
		if p.IPBlock != nil {
			ipRes, reason := ipBlockMatches(p.IPBlock, peer.CIDR)
			if ipRes == matchTrue {
				return matchTrue, ""
			}
			if ipRes == matchUnknown && res == matchFalse {
				res = matchUnknown
				unknownReason = reason
			}
			continue
		}
		if p.PodSelector == nil && p.NamespaceSelector == nil {
			continue
		}
		if peer.Kind == NodeExternal {
			continue
		}
		if peer.HostNetwork || peer.Kind == NodeHostNetwork {
			if res == matchFalse {
				res = matchUnknown
				unknownReason = "hostNetwork peer identity is uncertain for selector-based NetworkPolicy rule"
			}
			continue
		}
		if p.PodSelector != nil {
			podSel, err := metav1.LabelSelectorAsSelector(p.PodSelector)
			if err == nil && !podSel.Matches(labels.Set(peer.Labels)) {
				continue
			}
		}
		if p.NamespaceSelector != nil {
			nsSel, err := metav1.LabelSelectorAsSelector(p.NamespaceSelector)
			if err != nil {
				if res == matchFalse {
					res = matchUnknown
					unknownReason = fmt.Sprintf("unparseable namespaceSelector: %v", err)
				}
				continue
			}
			labelsMap, ok := nsLabels[peer.Namespace]
			matched, known := namespaceselector.Matches(nsSel, peer.Namespace, labelsMap, ok)
			if !known {
				if res == matchFalse {
					res = matchUnknown
					unknownReason = fmt.Sprintf("namespace %q labels unavailable", peer.Namespace)
				}
				continue
			}
			if !matched {
				continue
			}
		} else if peer.Namespace == "" {
			if res == matchFalse {
				res = matchUnknown
				unknownReason = "peer namespace unavailable for podSelector-only rule"
			}
			continue
		} else if peer.Namespace != policyNS {
			continue
		}
		if p.PodSelector != nil {
			podSel, err := metav1.LabelSelectorAsSelector(p.PodSelector)
			if err != nil {
				if res == matchFalse {
					res = matchUnknown
					unknownReason = fmt.Sprintf("unparseable podSelector: %v", err)
				}
				continue
			}
			if !podSel.Matches(labels.Set(peer.Labels)) {
				continue
			}
		}
		return matchTrue, ""
	}
	return res, unknownReason
}

func ipBlockMatches(block *networkingv1.IPBlock, peerCIDR string) (matchResult, string) {
	if strings.TrimSpace(peerCIDR) == "" {
		return matchUnknown, "peer CIDR unavailable for ipBlock evaluation"
	}
	cidrStr := peerCIDR
	if !strings.Contains(cidrStr, "/") {
		addr, err := netip.ParseAddr(cidrStr)
		if err != nil {
			return matchUnknown, fmt.Sprintf("invalid peer IP %q", peerCIDR)
		}
		cidrStr = netip.PrefixFrom(addr, addr.BitLen()).String()
	}
	peerPrefix, err := netip.ParsePrefix(cidrStr)
	if err != nil {
		return matchUnknown, fmt.Sprintf("invalid peer CIDR %q", peerCIDR)
	}
	blockPrefix, err := netip.ParsePrefix(block.CIDR)
	if err != nil {
		return matchUnknown, fmt.Sprintf("invalid ipBlock CIDR %q", block.CIDR)
	}
	if !blockPrefix.Overlaps(peerPrefix) {
		return matchFalse, ""
	}
	var partialReason string
	for _, exc := range block.Except {
		excPrefix, err := netip.ParsePrefix(exc)
		if err != nil {
			if partialReason == "" {
				partialReason = fmt.Sprintf("invalid ipBlock except CIDR %q", exc)
			}
			continue
		}
		if excPrefix.Overlaps(peerPrefix) {
			if excPrefix.Contains(peerPrefix.Addr()) && peerPrefix.Bits() >= excPrefix.Bits() {
				return matchFalse, ""
			}
			if partialReason == "" {
				partialReason = fmt.Sprintf("peer CIDR %q partially overlaps ipBlock except %q", peerCIDR, exc)
			}
		}
	}
	if partialReason != "" {
		return matchUnknown, partialReason
	}
	if blockPrefix.Contains(peerPrefix.Addr()) && peerPrefix.Bits() >= blockPrefix.Bits() {
		return matchTrue, ""
	}
	return matchUnknown, fmt.Sprintf("peer CIDR %q partially overlaps ipBlock %q", peerCIDR, block.CIDR)
}
