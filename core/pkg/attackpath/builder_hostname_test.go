package attackpath

import (
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
)

func exposeEvidence(g *Graph) string {
	var all []string
	for _, edges := range g.Edges {
		for _, e := range edges {
			if e.Kind == EdgeExposes {
				all = append(all, e.Evidence)
			}
		}
	}
	return strings.Join(all, "; ")
}

// A same-namespace route needs no ReferenceGrant, so an unrendered hostname
// must not be explained by a missing one.
func TestBuildGraph_ExposureEvidenceNamesTheCause(t *testing.T) {
	crossNamespaceRoute := resource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
		"metadata": map[string]any{"name": "edge-route", "namespace": "edge"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "gw"}},
			"rules":      []any{map[string]any{"backendRefs": []any{map[string]any{"name": "web", "namespace": "shop", "port": int64(80)}}}},
		},
	})

	mirrorRoute := resource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
		"metadata": map[string]any{"name": "mirror-route", "namespace": "shop"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "gw"}},
			"hostnames":  []any{"app.${CLUSTER_DOMAIN}"},
			"rules": []any{map[string]any{"backendRefs": []any{map[string]any{
				"name": "primary", "namespace": "backend", "port": int64(80),
				"filters": []any{map[string]any{
					"type":          "RequestMirror",
					"requestMirror": map[string]any{"backendRef": map[string]any{"name": "web", "port": int64(80)}},
				}},
			}}}},
		},
	})

	for _, tt := range []struct {
		name  string
		route workloadinterface.IMetadata
		want  string
		not   string
	}{
		{
			name:  "request mirror on a backend in another namespace",
			route: mirrorRoute,
			want:  "request mirror on a cross-namespace backend without ReferenceGrant data",
			not:   "cross-namespace route reference",
		},
		{
			name:  "rejected hostname",
			route: fxHTTPRoute("shop", "web-route", "gw", "app.${CLUSTER_DOMAIN}", "web", 80),
			want:  "hostname is not valid",
			not:   "ReferenceGrant",
		},
		{
			name:  "missing ReferenceGrant data",
			route: crossNamespaceRoute,
			want:  "without ReferenceGrant data",
			not:   "hostname",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			items := fxShop(8080, nil)
			items[1] = tt.route // replaces the Ingress

			g, _ := fxBuild(items, BuildOptions{})
			got := exposeEvidence(g)
			t.Logf("exposure evidence: %s", got)
			if !strings.Contains(got, tt.want) || strings.Contains(got, tt.not) {
				t.Errorf("exposure evidence = %q, want it to contain %q and not %q", got, tt.want, tt.not)
			}
			for _, edges := range g.Edges {
				for _, e := range edges {
					if e.Kind == EdgeExposes && strings.Contains(e.Evidence, tt.want) && e.Certain {
						t.Errorf("edge %q must not be certain", e.Evidence)
					}
				}
			}
		})
	}
}

// A route left out for its hostname still goes through a Gateway controller, so
// it must not stand in for a direct source that keeps a denied hop alive. With
// no other path, the hop is kept so the denial is not read as an all-clear.
func TestBuildGraph_RejectedHostnameAndDeniedIngressHop(t *testing.T) {
	controller := map[string]any{"app": "ingress-controller"}
	web := map[string]any{"app": "web"}
	opts := BuildOptions{IngressControllers: []WorkloadRef{{Namespace: "shop", Kind: "Deployment", Name: "ingress"}}}
	route := fxHTTPRoute("shop", "web-route", "gw", "app.${CLUSTER_DOMAIN}", "web", 80)
	deny := fxIngressPolicy("shop", "np", web, controller, 9090)

	for _, tt := range []struct {
		name     string
		items    func() []workloadinterface.IMetadata
		wantPath bool
	}{
		{
			name:  "next to an Ingress: the denial stands",
			items: func() []workloadinterface.IMetadata { return fxShop(8080, nil, deny, route) },
		},
		{
			name: "only the rejected route: the hop stays, uncertain",
			items: func() []workloadinterface.IMetadata {
				items := fxShop(8080, nil, deny)
				items[1] = route // replaces the Ingress
				return items
			},
			wantPath: true,
		},
		{
			name: "only a LoadBalancer besides: an allowing policy does not make the hop certain",
			items: func() []workloadinterface.IMetadata {
				items := fxShop(8080, nil, fxIngressPolicy("shop", "np", web, controller, 8080))
				items[0] = fxService("shop", "web", "LoadBalancer", web, fxServicePort(80, 8080))
				items[1] = route
				return items
			},
			wantPath: true,
		},
		{
			name: "next to a LoadBalancer: the hop stays, uncertain",
			items: func() []workloadinterface.IMetadata {
				items := fxShop(8080, nil, deny)
				items[0] = fxService("shop", "web", "LoadBalancer", web, fxServicePort(80, 8080))
				items[1] = route
				return items
			},
			wantPath: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, r := fxBuild(tt.items(), opts)
			if tt.wantPath != (len(r.Paths) > 0) {
				t.Fatalf("wantPath=%v, got %d paths (%+v)", tt.wantPath, len(r.Paths), r)
			}
			for _, p := range r.Paths {
				for _, e := range p.Edges {
					if (e.Kind == EdgeNetworkReach || e.Kind == EdgeExposes) && e.Certain {
						t.Errorf("no exposure or hop may be certain here: %+v", e)
					}
				}
			}
		})
	}
}
