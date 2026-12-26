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
			name:      "local-node exception allows same-node hostNetwork peer",
			src:       sameNodeHost,
			dst:       webPod,
			dir:       DirectionIngress,
			port:      8080,
			policies:  []*networkingv1.NetworkPolicy{allowAPIPolicy},
			evalCtx:   baseCtx,
			wantState: StateAllow,
			wantCert:  true,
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
