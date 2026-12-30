package attackpath

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/networkpolicy"
)

func fxCNIPolicy(apiVersion, kind, ns, name string, spec map[string]any) workloadinterface.IMetadata {
	meta := map[string]any{"name": name}
	if ns != "" {
		meta["namespace"] = ns
	}
	obj := map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata":   meta,
	}
	if spec != nil {
		obj["spec"] = spec
	}
	return resource(obj)
}

func TestBuildGraph_CNIPoliciesAreEvaluatedAndFlagged(t *testing.T) {
	controller := map[string]any{"app": "ingress-controller"}
	web := map[string]any{"app": "web"}
	ctrlRef := []WorkloadRef{{Namespace: "shop", Kind: "Deployment", Name: "ingress"}}

	ciliumDenyController := map[string]any{
		"endpointSelector": map[string]any{"matchLabels": web},
		"ingress": []any{map[string]any{
			"fromEndpoints": []any{map[string]any{"matchLabels": map[string]any{"app": "internal-only"}}},
			"toPorts":       []any{map[string]any{"ports": []any{map[string]any{"port": "8080", "protocol": "TCP"}}}},
		}},
	}
	ciliumAllowController := map[string]any{
		"endpointSelector": map[string]any{"matchLabels": web},
		"ingress": []any{map[string]any{
			"fromEndpoints": []any{map[string]any{"matchLabels": controller}},
			"toPorts":       []any{map[string]any{"ports": []any{map[string]any{"port": "8080", "protocol": "TCP"}}}},
		}},
	}
	ciliumUnmodelledCIDR := map[string]any{
		"endpointSelector": map[string]any{"matchLabels": web},
		"ingress": []any{map[string]any{
			"fromCIDR": []any{"10.0.0.0/8"},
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
			name:        "unidentified controller, no K8s NP, unmodelled CiliumNetworkPolicy in backend namespace -> uncertain",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("cilium.io/v2", "CiliumNetworkPolicy", "shop", "cidr-only", ciliumUnmodelledCIDR)},
			wantPath:    true,
			wantCertain: false,
		},
		{
			name:        "unidentified controller, no K8s NP, Calico NetworkPolicy in backend namespace -> uncertain",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("projectcalico.org/v3", "NetworkPolicy", "shop", "deny-web", nil)},
			wantPath:    true,
			wantCertain: false,
		},
		{
			name:        "unidentified controller, no K8s NP, CiliumClusterwideNetworkPolicy -> uncertain",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "cluster-lockdown", nil)},
			wantPath:    true,
			wantCertain: false,
		},
		{
			name:        "unidentified controller, no K8s NP, CiliumNetworkPolicy in unrelated namespace stays certain",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("cilium.io/v2", "CiliumNetworkPolicy", "other", "unrelated", ciliumDenyController)},
			wantPath:    true,
			wantCertain: true,
		},
		{
			name:        "configured controller denied by modelled CiliumNetworkPolicy -> no path",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("cilium.io/v2", "CiliumNetworkPolicy", "shop", "deny-controller", ciliumDenyController)},
			controllers: ctrlRef,
			wantPath:    false,
		},
		{
			name:        "configured controller allowed by modelled CiliumNetworkPolicy -> certain path",
			extra:       []workloadinterface.IMetadata{fxCNIPolicy("cilium.io/v2", "CiliumNetworkPolicy", "shop", "allow-controller", ciliumAllowController)},
			controllers: ctrlRef,
			wantPath:    true,
			wantCertain: true,
		},
		{
			name: "configured controller allowed by K8s NP, unmodelled CiliumNetworkPolicy in shared namespace -> uncertain",
			extra: []workloadinterface.IMetadata{
				fxIngressPolicy("shop", "k8s-allow", web, controller, 8080),
				fxCNIPolicy("cilium.io/v2", "CiliumNetworkPolicy", "shop", "cilium-cidr", ciliumUnmodelledCIDR),
			},
			controllers: ctrlRef,
			wantPath:    true,
			wantCertain: false,
		},
		{
			name: "configured controller denied by K8s NP, Calico GlobalNetworkPolicy widens denial to uncertain",
			extra: []workloadinterface.IMetadata{
				fxIngressPolicy("shop", "k8s-wrong-port", web, controller, 9090),
				fxCNIPolicy("projectcalico.org/v3", "GlobalNetworkPolicy", "", "global-policy", nil),
			},
			controllers: ctrlRef,
			wantPath:    true,
			wantCertain: false,
		},
		{
			name: "configured controller allowed by K8s NP, CiliumNetworkPolicy in unrelated namespace stays certain",
			extra: []workloadinterface.IMetadata{
				fxIngressPolicy("shop", "k8s-allow", web, controller, 8080),
				fxCNIPolicy("cilium.io/v2", "CiliumNetworkPolicy", "other", "unrelated", ciliumUnmodelledCIDR),
			},
			controllers: ctrlRef,
			wantPath:    true,
			wantCertain: true,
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

func TestBuildGraph_UnverifiedCNISourcesMakeReachabilityUncertain(t *testing.T) {
	items := fxShop(8080, nil)
	res := makeResources(items...)
	inp := CollectInputs(res)
	inp.UnsupportedPolicies = networkpolicy.UnsupportedPolicies{
		Sources: []networkpolicy.SourceStatus{
			{
				Source: networkpolicy.PolicySource{
					Provider: networkpolicy.ProviderCilium,
					Group:    "cilium.io",
					Kind:     "CiliumNetworkPolicy",
				},
				State: networkpolicy.SourceForbidden,
			},
		},
	}

	for _, opts := range []BuildOptions{
		{},
		{IngressControllers: []WorkloadRef{{Namespace: "shop", Kind: "Deployment", Name: "ingress"}}},
	} {
		g := BuildGraph(res, inp, opts)
		r := FindPaths(g, SearchOptions{})
		if len(r.Paths) != 1 {
			t.Fatalf("opts=%+v: expected 1 path, got %d (%+v)", opts, len(r.Paths), r)
		}
		if r.Paths[0].Certain {
			t.Errorf("opts=%+v: expected Certain=false when CNI source collection is forbidden; edges=%+v", opts, r.Paths[0].Edges)
		}
	}
}
