package attackpath

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
)

func TestBuildGraph_CalicoPoliciesAreEvaluated(t *testing.T) {
	ctrlRef := []WorkloadRef{{Namespace: "shop", Kind: "Deployment", Name: "ingress"}}

	calicoDenyController := map[string]any{
		"selector": "app == 'web'",
		"types":    []any{"Ingress"},
		"ingress": []any{map[string]any{
			"action":   "Allow",
			"protocol": "TCP",
			"source":   map[string]any{"selector": "app == 'internal-only'"},
			"destination": map[string]any{
				"ports": []any{8080},
			},
		}},
	}
	calicoAllowController := map[string]any{
		"selector": "app == 'web'",
		"types":    []any{"Ingress"},
		"ingress": []any{map[string]any{
			"action":   "Allow",
			"protocol": "TCP",
			"source":   map[string]any{"selector": "app == 'ingress-controller'"},
			"destination": map[string]any{
				"ports": []any{8080},
			},
		}},
	}
	calicoUnrelatedPod := map[string]any{
		"selector": "app == 'other'",
		"types":    []any{"Ingress"},
		"ingress": []any{map[string]any{
			"action": "Deny",
		}},
	}
	calicoUnmodelledPass := map[string]any{
		"selector": "app == 'web'",
		"types":    []any{"Ingress"},
		"ingress": []any{map[string]any{
			"action": "Pass",
		}},
	}

	cases := []struct {
		name        string
		extra       []workloadinterface.IMetadata
		controllers []WorkloadRef
		wantPath    bool
		wantCertain bool
	}{
		{
			name:        "configured controller denied by modelled Calico NetworkPolicy -> no path",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("projectcalico.org/v3", "NetworkPolicy", "shop", "deny-controller", calicoDenyController)},
			controllers: ctrlRef,
			wantPath:    false,
		},
		{
			name:        "configured controller allowed by modelled Calico NetworkPolicy -> certain path",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("projectcalico.org/v3", "NetworkPolicy", "shop", "allow-controller", calicoAllowController)},
			controllers: ctrlRef,
			wantPath:    true,
			wantCertain: true,
		},
		{
			name:        "configured controller with modelled Calico NetworkPolicy selecting unrelated pod in same namespace -> certain path",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("projectcalico.org/v3", "NetworkPolicy", "shop", "unrelated-pod", calicoUnrelatedPod)},
			controllers: ctrlRef,
			wantPath:    true,
			wantCertain: true,
		},
		{
			name:        "configured controller denied by modelled Calico GlobalNetworkPolicy -> no path",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("projectcalico.org/v3", "GlobalNetworkPolicy", "", "global-deny-controller", calicoDenyController)},
			controllers: ctrlRef,
			wantPath:    false,
		},
		{
			name:        "configured controller allowed by modelled Calico GlobalNetworkPolicy -> certain path",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("projectcalico.org/v3", "GlobalNetworkPolicy", "", "global-allow-controller", calicoAllowController)},
			controllers: ctrlRef,
			wantPath:    true,
			wantCertain: true,
		},
		{
			name:        "configured controller denied by modelled crd.projectcalico.org/v1 NetworkPolicy -> no path",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("crd.projectcalico.org/v1", "NetworkPolicy", "shop", "crd-deny-controller", calicoDenyController)},
			controllers: ctrlRef,
			wantPath:    false,
		},
		{
			name:        "configured controller with unmodelled Calico Pass policy -> uncertain",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("projectcalico.org/v3", "NetworkPolicy", "shop", "pass-policy", calicoUnmodelledPass)},
			controllers: ctrlRef,
			wantPath:    true,
			wantCertain: false,
		},
		{
			name:     "unidentified controller with modelled Calico NetworkPolicy selecting backend -> uncertain",
			extra:    []workloadinterface.IMetadata{fxCNIPolicy("projectcalico.org/v3", "NetworkPolicy", "shop", "deny-controller", calicoDenyController)},
			wantPath: true,
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			_, r := fxBuild(fxShop(8080, nil, tt.extra...), BuildOptions{IngressControllers: tt.controllers})
			if tt.wantPath != (len(r.Paths) > 0) {
				t.Fatalf("wantPath=%v, got %d paths (%+v)", tt.wantPath, len(r.Paths), r)
			}
			if tt.wantPath && r.Paths[0].Certain != tt.wantCertain {
				t.Errorf("path Certain = %v, want %v; edges: %+v", r.Paths[0].Certain, tt.wantCertain, r.Paths[0].Edges)
			}
		})
	}
}
