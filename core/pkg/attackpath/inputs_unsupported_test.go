package attackpath

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"

	"github.com/kubescape/kubescape/v4/core/pkg/networkpolicy"
)

func TestCollectInputs_RecordsUnsupportedCNIPoliciesWithoutDecodingThemAsNetworkPolicy(t *testing.T) {
	cilium := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"metadata": map[string]any{"name": "c", "namespace": "prod"},
	})
	calico := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "projectcalico.org/v3", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "k", "namespace": "prod"},
	})
	k8s := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "n", "namespace": "prod"},
		"spec":     map[string]any{"podSelector": map[string]any{}},
	})
	inp := CollectInputs(map[string]workloadinterface.IMetadata{cilium.GetID(): cilium, calico.GetID(): calico, k8s.GetID(): k8s})

	if len(inp.UnsupportedPolicies.Policies) != 2 {
		t.Fatalf("want the Cilium and Calico policies recorded, got %+v", inp.UnsupportedPolicies.Policies)
	}
	if inp.CiliumPolicies.Len() != 1 {
		t.Errorf("want the Cilium policy handed to the evaluator too, got %d", inp.CiliumPolicies.Len())
	}
	if len(inp.Policies) != 1 || inp.Policies[0].Name != "n" {
		t.Errorf("only the Kubernetes NetworkPolicy may be decoded as one, got %v", inp.Policies)
	}
	if inp.NetworkPolicyUnavailable {
		t.Error("detecting unsupported policies must not mark NetworkPolicy evaluation unavailable")
	}
}

func ciliumTestPolicy(name string, spec map[string]any, extra map[string]any) workloadinterface.IMetadata {
	obj := map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"metadata": map[string]any{"name": name, "namespace": "prod"},
	}
	if spec != nil {
		obj["spec"] = spec
	}
	for k, v := range extra {
		obj[k] = v
	}
	return workloadinterface.NewWorkloadObj(obj)
}

func labelSel(app string) map[string]any {
	return map[string]any{"matchLabels": map[string]any{"app": app}}
}

// The Cilium policies CollectInputs returns are what an Index evaluates: a
// supported rule gives a definite answer, and policies that cannot be ruled out
// keep it Unknown.
func TestCollectInputs_CiliumPoliciesAreEvaluatedByTheIndex(t *testing.T) {
	supported := ciliumTestPolicy("db-from-web", map[string]any{
		"endpointSelector": labelSel("db"),
		"ingress":          []any{map[string]any{"fromEndpoints": []any{labelSel("web")}}},
	}, nil)
	unsupported := ciliumTestPolicy("cache-from-world", map[string]any{
		"endpointSelector": labelSel("cache"),
		"ingress":          []any{map[string]any{"fromEntities": []any{"world"}}},
	}, nil)
	// spec selects "batch" for egress only; the ingress rule for "queue" lives in specs.
	hidden := ciliumTestPolicy("queue-hidden", map[string]any{
		"endpointSelector": labelSel("batch"),
		"egress":           []any{map[string]any{}},
	}, map[string]any{"specs": []any{map[string]any{
		"endpointSelector": labelSel("queue"),
		"ingress":          []any{map[string]any{"fromEntities": []any{"world"}}},
	}}})
	inp := CollectInputs(map[string]workloadinterface.IMetadata{
		supported.GetID(): supported, unsupported.GetID(): unsupported, hidden.GetID(): hidden,
	})
	if inp.CiliumPolicies.Len() != 3 {
		t.Fatalf("want 3 Cilium policies, got %d", inp.CiliumPolicies.Len())
	}

	idx, errs := networkpolicy.NewIndex(inp.Policies, inp.NpNS)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	idx = idx.WithUnsupportedPolicies(inp.UnsupportedPolicies).WithCiliumPolicies(inp.CiliumPolicies)

	ep := func(app string) networkpolicy.Endpoint {
		return networkpolicy.Endpoint{Namespace: "prod", Name: app, Labels: map[string]string{"app": app}}
	}
	tests := []struct {
		name     string
		src, dst string
		want     networkpolicy.Verdict
	}{
		{"supported rule allows", "web", "db", networkpolicy.Allowed},
		{"supported rule denies a pod it does not name", "other", "db", networkpolicy.Denied},
		{"unsupported rule that selects the pod", "web", "cache", networkpolicy.Unknown},
		{"rule hidden in specs that selects the pod", "web", "queue", networkpolicy.Unknown},
		{"pod no policy can select", "web", "free", networkpolicy.Allowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _, ing := idx.Reaches(ep(tt.src), ep(tt.dst), &networkpolicy.PortSpec{Port: 80})
			if got != tt.want {
				t.Fatalf("got %s, want %s: %+v", got, tt.want, ing)
			}
			if tt.want == networkpolicy.Unknown && ing.Uncertainty.Code != networkpolicy.UncertaintyUnsupportedPolicy {
				t.Errorf("uncertainty = %+v", ing.Uncertainty)
			}
		})
	}
}

func calicoTestPolicy(kind, ns, name string, spec map[string]any) workloadinterface.IMetadata {
	meta := map[string]any{"name": name}
	if ns != "" {
		meta["namespace"] = ns
	}
	return workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "projectcalico.org/v3", "kind": kind, "metadata": meta, "spec": spec,
	})
}

// The Calico policies CollectInputs returns are what an Index evaluates: a
// supported rule gives a definite answer, and a policy that cannot be modelled
// keeps it Unknown.
func TestCollectInputs_CalicoPoliciesAreEvaluatedByTheIndex(t *testing.T) {
	supported := calicoTestPolicy("NetworkPolicy", "prod", "db-from-web", map[string]any{
		"selector": "app == 'db'",
		"ingress":  []any{map[string]any{"action": "Allow", "source": map[string]any{"selector": "app == 'web'"}}},
	})
	unsupported := calicoTestPolicy("GlobalNetworkPolicy", "", "cache-pass", map[string]any{
		"selector": "app == 'cache'",
		"ingress":  []any{map[string]any{"action": "Pass"}},
	})
	inp := CollectInputs(map[string]workloadinterface.IMetadata{
		supported.GetID(): supported, unsupported.GetID(): unsupported,
	})
	if inp.CalicoPolicies.Len() != 2 {
		t.Fatalf("want 2 Calico policies, got %d", inp.CalicoPolicies.Len())
	}
	if len(inp.Policies) != 0 {
		t.Fatalf("Calico policies must not be decoded as NetworkPolicy, got %v", inp.Policies)
	}

	idx, errs := networkpolicy.NewIndex(inp.Policies, inp.NpNS)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	idx = idx.WithUnsupportedPolicies(inp.UnsupportedPolicies).WithCalicoPolicies(inp.CalicoPolicies)

	ep := func(app string) networkpolicy.Endpoint {
		return networkpolicy.Endpoint{Namespace: "prod", Name: app, Labels: map[string]string{"app": app}}
	}
	// The unmodelled global Pass policy may apply anywhere, so even the
	// supported policy's answer is only the evaluated part of the story.
	got, _, ing := idx.Reaches(ep("web"), ep("db"), &networkpolicy.PortSpec{Port: 80})
	if got != networkpolicy.Unknown || ing.Uncertainty.Providers != "calico" {
		t.Fatalf("got %s, want Unknown with Calico uncertainty: %+v", got, ing)
	}

	// Without the unmodelled policy the supported one decides.
	only := CollectInputs(map[string]workloadinterface.IMetadata{supported.GetID(): supported})
	idx, _ = networkpolicy.NewIndex(only.Policies, only.NpNS)
	idx = idx.WithUnsupportedPolicies(only.UnsupportedPolicies).WithCalicoPolicies(only.CalicoPolicies)
	for _, tt := range []struct {
		src  string
		want networkpolicy.Verdict
	}{{"web", networkpolicy.Allowed}, {"other", networkpolicy.Denied}} {
		if got, _, ing := idx.Reaches(ep(tt.src), ep("db"), &networkpolicy.PortSpec{Port: 80}); got != tt.want {
			t.Errorf("%s -> db: got %s, want %s: %+v", tt.src, got, tt.want, ing)
		}
	}
}
