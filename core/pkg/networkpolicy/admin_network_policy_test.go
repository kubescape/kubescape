package networkpolicy

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// An AdminNetworkPolicy is evaluated before NetworkPolicy, so here its Allow
// rule overrides the deny-all NetworkPolicy in prod. Without ANP support the
// Denied verdict would be reported as definitive.
func TestAdminNetworkPolicyMakesReachabilityUnknown(t *testing.T) {
	anp := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "policy.networking.k8s.io/v1alpha1",
		"kind":       "AdminNetworkPolicy",
		"metadata":   map[string]any{"name": "allow-monitoring"},
		"spec": map[string]any{
			"priority": int64(10),
			"subject":  map[string]any{"namespaces": map[string]any{}},
			"ingress": []any{map[string]any{
				"name":   "allow-from-monitoring",
				"action": "Allow",
				"from": []any{map[string]any{"namespaces": map[string]any{
					"matchLabels": map[string]any{"kubernetes.io/metadata.name": "monitoring"},
				}}},
			}},
		},
	})
	denyAll := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-all", Namespace: "prod"},
		Spec:       networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}},
	}

	unsupported, errs := UnsupportedPoliciesFromResources(map[string]workloadinterface.IMetadata{anp.GetID(): anp})
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	idx, errs := NewIndex([]*networkingv1.NetworkPolicy{denyAll}, nil)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	idx = idx.WithUnsupportedPolicies(unsupported)

	src := Endpoint{Namespace: "monitoring", Name: "prometheus"}
	dst := Endpoint{Namespace: "prod", Name: "api", Labels: map[string]string{"app": "api"}}
	verdict, _, ingress := idx.Reaches(src, dst, &PortSpec{Port: 8080})
	t.Logf("detected policies: %d", len(unsupported.Policies))
	t.Logf("verdict: %v", verdict)
	t.Logf("uncertainty: %+v", ingress.Uncertainty)
	t.Logf("reason: %s", ingress.Reason)

	if len(unsupported.Policies) != 1 {
		t.Fatalf("detected %d policies, want the AdminNetworkPolicy", len(unsupported.Policies))
	}
	if verdict != Unknown {
		t.Errorf("verdict = %v, want unknown", verdict)
	}
	if ingress.Uncertainty.Code != UncertaintyUnsupportedPolicy || ingress.Uncertainty.Providers != "network-policy-api" {
		t.Errorf("uncertainty = %+v, want unsupported-policy-may-apply from network-policy-api", ingress.Uncertainty)
	}
}
