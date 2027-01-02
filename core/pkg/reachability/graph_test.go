package reachability

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func TestEvaluateNetworkPolicy(t *testing.T) {
	tcp := corev1.ProtocolTCP
	port80 := intstr.FromInt32(80)
	port443 := intstr.FromInt32(443)

	webPod := Node{
		ID:        "workload/default/web",
		Kind:      NodeWorkload,
		Namespace: "default",
		Name:      "web",
		Labels:    map[string]string{"app": "web"},
		NodeName:  "node-1",
	}
	apiPod := Node{
		ID:        "workload/default/api",
		Kind:      NodeWorkload,
		Namespace: "default",
		Name:      "api",
		Labels:    map[string]string{"app": "api"},
		NodeName:  "node-1",
	}
	otherPod := Node{
		ID:        "workload/other/client",
		Kind:      NodeWorkload,
		Namespace: "other",
		Name:      "client",
		Labels:    map[string]string{"app": "client"},
		NodeName:  "node-2",
	}
	sameNodeHost := Node{
		ID:          "hostnetwork/kube-system/agent",
		Kind:        NodeHostNetwork,
		Namespace:   "kube-system",
		Name:        "agent",
		HostNetwork: true,
		NodeName:    "node-1",
	}
	extNode := Node{
		ID:   "external/0.0.0.0/0",
		Kind: NodeExternal,
		CIDR: "203.0.113.10/32",
	}

	allowAPIPolicy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-api", Namespace: "default"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					From: []networkingv1.NetworkPolicyPeer{
						{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}}},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &tcp, Port: &port80},
					},
				},
			},
		},
	}

	allowExternalCIDRPolicy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-ext", Namespace: "default"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					From: []networkingv1.NetworkPolicyPeer{
						{IPBlock: &networkingv1.IPBlock{CIDR: "203.0.113.0/24"}},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &tcp, Port: &port443},
					},
				},
			},
		},
	}

	baseCtx := EvaluationContext{CNIEnforcesNetworkPolicy: true}

	tests := []struct {
		name      string
		src       Node
		dst       Node
		dir       Direction
		port      int32
		policies  []*networkingv1.NetworkPolicy
		evalCtx   EvaluationContext
		wantState ReachabilityState
		wantCert  bool
		wantReach bool
	}{
		{
			name:      "no selecting policy defaults to Allow",
			src:       otherPod,
			dst:       webPod,
			dir:       DirectionIngress,
			port:      80,
			policies:  nil,
			evalCtx:   baseCtx,
			wantState: StateAllow,
			wantCert:  true,
			wantReach: true,
		},
		{
			name:      "selecting policy allows matching pod and port",
			src:       apiPod,
			dst:       webPod,
			dir:       DirectionIngress,
			port:      80,
			policies:  []*networkingv1.NetworkPolicy{allowAPIPolicy},
			evalCtx:   baseCtx,
			wantState: StateAllow,
			wantCert:  true,
			wantReach: true,
		},
		{
			name:      "selecting policy denies unmatched peer",
			src:       otherPod,
			dst:       webPod,
			dir:       DirectionIngress,
			port:      80,
			policies:  []*networkingv1.NetworkPolicy{allowAPIPolicy},
			evalCtx:   baseCtx,
			wantState: StateDeny,
			wantCert:  true,
			wantReach: false,
		},
		{
			name:      "additive policies allow external CIDR on 443",
			src:       extNode,
			dst:       webPod,
			dir:       DirectionIngress,
			port:      443,
			policies:  []*networkingv1.NetworkPolicy{allowAPIPolicy, allowExternalCIDRPolicy},
			evalCtx:   baseCtx,
			wantState: StateAllow,
			wantCert:  true,
			wantReach: true,
		},
		{
			name:      "same-node hostNetwork peer returns Unknown under default-deny",
			src:       sameNodeHost,
			dst:       webPod,
			dir:       DirectionIngress,
			port:      8080,
			policies:  []*networkingv1.NetworkPolicy{allowAPIPolicy},
			evalCtx:   baseCtx,
			wantState: StateUnknown,
			wantCert:  false,
			wantReach: true,
		},
		{
			name:      "same-node hostNetwork peer returns Unknown for egress under default-deny",
			src:       webPod,
			dst:       sameNodeHost,
			dir:       DirectionEgress,
			port:      8080,
			policies:  []*networkingv1.NetworkPolicy{{ObjectMeta: metav1.ObjectMeta{Name: "deny-egress", Namespace: "default"}, Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}, PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}}}},
			evalCtx:   baseCtx,
			wantState: StateUnknown,
			wantCert:  false,
			wantReach: true,
		},
		{
			name:      "unknown CNI produces Unknown",
			src:       otherPod,
			dst:       webPod,
			dir:       DirectionIngress,
			port:      80,
			policies:  []*networkingv1.NetworkPolicy{allowAPIPolicy},
			evalCtx:   EvaluationContext{CNIEnforcesNetworkPolicy: false},
			wantState: StateUnknown,
			wantCert:  false,
			wantReach: true,
		},
		{
			name:      "failed NetworkPolicy read produces Unknown",
			src:       otherPod,
			dst:       webPod,
			dir:       DirectionIngress,
			port:      80,
			policies:  nil,
			evalCtx:   EvaluationContext{CNIEnforcesNetworkPolicy: true, NetworkPolicyReadFailed: true},
			wantState: StateUnknown,
			wantCert:  false,
			wantReach: true,
		},
		{
			name:      "hostNetwork target produces Unknown",
			src:       otherPod,
			dst:       sameNodeHost,
			dir:       DirectionIngress,
			port:      80,
			policies:  []*networkingv1.NetworkPolicy{allowAPIPolicy},
			evalCtx:   baseCtx,
			wantState: StateUnknown,
			wantCert:  false,
			wantReach: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			edge := EvaluateNetworkPolicy(tc.src, tc.dst, tc.dir, "TCP", tc.port, tc.policies, tc.evalCtx)
			assert.Equal(t, tc.wantState, edge.State)
			assert.Equal(t, tc.wantCert, edge.Certain)
			assert.Equal(t, tc.wantReach, edge.IsPotentiallyReachable())
			require.NotEmpty(t, edge.Evidence)
		})
	}
}

func TestEvaluateNetworkPolicy_UncertaintyAndEdgeCases(t *testing.T) {
	tcp := corev1.ProtocolTCP
	port80 := intstr.FromInt32(80)
	port443 := intstr.FromInt32(443)
	namedHTTP := intstr.FromString("http")

	webPod := Node{
		ID:        "workload/default/web",
		Kind:      NodeWorkload,
		Namespace: "default",
		Name:      "web",
		Labels:    map[string]string{"app": "web"},
		NodeName:  "node-1",
	}
	apiPod := Node{
		ID:        "workload/default/api",
		Kind:      NodeWorkload,
		Namespace: "default",
		Name:      "api",
		Labels:    map[string]string{"app": "api"},
		NodeName:  "node-1",
	}
	otherPod := Node{
		ID:        "workload/other/client",
		Kind:      NodeWorkload,
		Namespace: "other",
		Name:      "client",
		Labels:    map[string]string{"app": "client"},
		NodeName:  "node-2",
	}
	otherNodeHost := Node{
		ID:          "hostnetwork/other/agent",
		Kind:        NodeHostNetwork,
		Namespace:   "default",
		Name:        "agent",
		Labels:      map[string]string{"app": "api"},
		HostNetwork: true,
		NodeName:    "node-2",
	}

	baseCtx := EvaluationContext{CNIEnforcesNetworkPolicy: true}

	t.Run("unparseable podSelector returns Unknown", func(t *testing.T) {
		badPol := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "bad-sel", Namespace: "default"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{
					MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: "Bad", Values: []string{"web"}}},
				},
			},
		}
		edge := EvaluateNetworkPolicy(otherPod, webPod, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{badPol}, baseCtx)
		assert.Equal(t, StateUnknown, edge.State)
		assert.False(t, edge.Certain)
	})

	t.Run("egress defaulting when PolicyTypes omitted and Egress non-empty", func(t *testing.T) {
		egressPol := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "egress-443", Namespace: "default"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				Egress: []networkingv1.NetworkPolicyEgressRule{
					{Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &port443}}},
				},
			},
		}
		edge := EvaluateNetworkPolicy(webPod, otherPod, DirectionEgress, "TCP", 80, []*networkingv1.NetworkPolicy{egressPol}, baseCtx)
		assert.Equal(t, StateDeny, edge.State)
		assert.True(t, edge.Certain)
	})

	t.Run("named port returns Unknown", func(t *testing.T) {
		namedPol := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "named-port", Namespace: "default"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				Ingress: []networkingv1.NetworkPolicyIngressRule{
					{Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &namedHTTP}}},
				},
			},
		}
		edge := EvaluateNetworkPolicy(otherPod, webPod, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{namedPol}, baseCtx)
		assert.Equal(t, StateUnknown, edge.State)
		assert.False(t, edge.Certain)
	})

	t.Run("missing peer CIDR with ipBlock returns Unknown", func(t *testing.T) {
		ipPol := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "ip-allow", Namespace: "default"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				Ingress: []networkingv1.NetworkPolicyIngressRule{
					{
						From:  []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/24"}}},
						Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &port80}},
					},
				},
			},
		}
		edge := EvaluateNetworkPolicy(Node{ID: "ext", Kind: NodeExternal}, webPod, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{ipPol}, baseCtx)
		assert.Equal(t, StateUnknown, edge.State)
		assert.False(t, edge.Certain)
	})

	t.Run("partial CIDR overlap with except or superset returns Unknown", func(t *testing.T) {
		exceptPol := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "ip-except", Namespace: "default"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				Ingress: []networkingv1.NetworkPolicyIngressRule{
					{
						From: []networkingv1.NetworkPolicyPeer{{
							IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/24", Except: []string{"10.0.0.128/25"}},
						}},
					},
				},
			},
		}
		edge1 := EvaluateNetworkPolicy(Node{ID: "ext1", Kind: NodeExternal, CIDR: "10.0.0.0/24"}, webPod, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{exceptPol}, baseCtx)
		assert.Equal(t, StateUnknown, edge1.State)
		assert.False(t, edge1.Certain)

		edge2 := EvaluateNetworkPolicy(Node{ID: "ext2", Kind: NodeExternal, CIDR: "10.0.0.0/23"}, webPod, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{exceptPol}, baseCtx)
		assert.Equal(t, StateUnknown, edge2.State)
		assert.False(t, edge2.Certain)
	})

	t.Run("missing namespace labels returns Unknown while empty map returns Deny", func(t *testing.T) {
		nsPol := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "ns-prod", Namespace: "default"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				Ingress: []networkingv1.NetworkPolicyIngressRule{
					{From: []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}}}}},
				},
			},
		}
		unknownEdge := EvaluateNetworkPolicy(otherPod, webPod, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{nsPol}, baseCtx)
		assert.Equal(t, StateUnknown, unknownEdge.State)
		assert.False(t, unknownEdge.Certain)

		denyCtx := EvaluationContext{CNIEnforcesNetworkPolicy: true, NamespaceLabels: map[string]map[string]string{"other": {}}}
		denyEdge := EvaluateNetworkPolicy(otherPod, webPod, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{nsPol}, denyCtx)
		assert.Equal(t, StateDeny, denyEdge.State)
		assert.True(t, denyEdge.Certain)
	})

	t.Run("hostNetwork peer on different node with selector returns Unknown", func(t *testing.T) {
		selPol := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "allow-api", Namespace: "default"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				Ingress: []networkingv1.NetworkPolicyIngressRule{
					{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}}}}},
				},
			},
		}
		edge := EvaluateNetworkPolicy(otherNodeHost, webPod, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{selPol}, baseCtx)
		assert.Equal(t, StateUnknown, edge.State)
		assert.False(t, edge.Certain)
		_ = apiPod
	})

	t.Run("missing peer namespace with pod-only selector", func(t *testing.T) {
		selPol := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "allow-api", Namespace: "default"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				Ingress: []networkingv1.NetworkPolicyIngressRule{
					{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}}}}},
				},
			},
		}
		allowAllPol := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "allow-all", Namespace: "default"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
			},
		}

		matchingPeerNoNS := Node{ID: "workload/unknown/api", Kind: NodeWorkload, Labels: map[string]string{"app": "api"}}
		edgeUnknown := EvaluateNetworkPolicy(matchingPeerNoNS, webPod, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{selPol}, baseCtx)
		assert.Equal(t, StateUnknown, edgeUnknown.State)
		assert.False(t, edgeUnknown.Certain)
		assert.True(t, edgeUnknown.IsPotentiallyReachable())

		mismatchPeerNoNS := Node{ID: "workload/unknown/other", Kind: NodeWorkload, Labels: map[string]string{"app": "other"}}
		edgeDeny := EvaluateNetworkPolicy(mismatchPeerNoNS, webPod, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{selPol}, baseCtx)
		assert.Equal(t, StateDeny, edgeDeny.State)
		assert.True(t, edgeDeny.Certain)

		edgeAllow := EvaluateNetworkPolicy(matchingPeerNoNS, webPod, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{selPol, allowAllPol}, baseCtx)
		assert.Equal(t, StateAllow, edgeAllow.State)
		assert.True(t, edgeAllow.Certain)
	})

	t.Run("missing target namespace with matching policy returns Unknown for ingress and egress", func(t *testing.T) {
		denyIngress := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "deny-ingress", Namespace: "default"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			},
		}
		denyEgress := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "deny-egress", Namespace: "default"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			},
		}
		targetNoNS := Node{ID: "workload/unknown/web", Kind: NodeWorkload, Labels: map[string]string{"app": "web"}}

		inUnknown := EvaluateNetworkPolicy(otherPod, targetNoNS, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{denyIngress}, baseCtx)
		assert.Equal(t, StateUnknown, inUnknown.State)
		assert.False(t, inUnknown.Certain)

		outUnknown := EvaluateNetworkPolicy(targetNoNS, otherPod, DirectionEgress, "TCP", 80, []*networkingv1.NetworkPolicy{denyEgress}, baseCtx)
		assert.Equal(t, StateUnknown, outUnknown.State)
		assert.False(t, outUnknown.Certain)

		inDeny := EvaluateNetworkPolicy(otherPod, webPod, DirectionIngress, "TCP", 80, []*networkingv1.NetworkPolicy{denyIngress}, baseCtx)
		assert.Equal(t, StateDeny, inDeny.State)
		assert.True(t, inDeny.Certain)

		outDeny := EvaluateNetworkPolicy(webPod, otherPod, DirectionEgress, "TCP", 80, []*networkingv1.NetworkPolicy{denyEgress}, baseCtx)
		assert.Equal(t, StateDeny, outDeny.State)
		assert.True(t, outDeny.Certain)
	})
}

func TestGraph_SortedEdgesTieBreakers(t *testing.T) {
	e1 := Edge{SourceID: "a", TargetID: "b", Protocol: "TCP", Port: 80, State: StateAllow, Certain: true}
	e2 := Edge{SourceID: "a", TargetID: "b", Protocol: "TCP", Port: 80, State: StateDeny, Certain: true}

	g1 := NewGraph()
	g1.AddEdge(e1)
	g1.AddEdge(e2)

	g2 := NewGraph()
	g2.AddEdge(e2)
	g2.AddEdge(e1)

	assert.Equal(t, g1.SortedEdges(), g2.SortedEdges())
}
