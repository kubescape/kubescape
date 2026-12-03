package attackpath

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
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
