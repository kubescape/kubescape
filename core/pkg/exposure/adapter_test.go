package exposure

import (
	"slices"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
)

func unstructuredResource(obj map[string]any) workloadinterface.IMetadata {
	return workloadinterface.NewWorkloadObj(obj)
}

func TestFromResources_ExtractsServicesIngressesAndNamespacesOnly(t *testing.T) {
	s := unstructuredResource(map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   map[string]any{"name": "app", "namespace": "prod"},
		"spec":       map[string]any{"type": "LoadBalancer"},
	})
	ing := unstructuredResource(map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "Ingress",
		"metadata":   map[string]any{"name": "web", "namespace": "prod"},
		"spec": map[string]any{
			"defaultBackend": map[string]any{"service": map[string]any{"name": "app"}},
		},
	})
	ns := unstructuredResource(map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata":   map[string]any{"name": "prod", "labels": map[string]any{"env": "prod"}},
	})
	pod := unstructuredResource(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "app", "namespace": "prod"},
	})

	resources := map[string]workloadinterface.IMetadata{
		s.GetID():   s,
		ing.GetID(): ing,
		ns.GetID():  ns,
		pod.GetID(): pod,
	}

	services, ingresses, namespaces, errs := FromResources(resources)

	if len(errs) != 0 {
		t.Fatalf("unexpected errs: %v", errs)
	}
	if len(services) != 1 || services[0].Name != "app" {
		t.Errorf("services = %+v, want one named app", services)
	}
	if len(ingresses) != 1 || ingresses[0].Name != "web" {
		t.Errorf("ingresses = %+v, want one named web", ingresses)
	}
	if len(namespaces) != 1 || namespaces[0].Name != "prod" || namespaces[0].Labels["env"] != "prod" {
		t.Errorf("namespaces = %+v, want one prod with env=prod", namespaces)
	}
}

func TestFromResources_MalformedServiceIsSkippedNotFatal(t *testing.T) {
	good := unstructuredResource(map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   map[string]any{"name": "good", "namespace": "ns"},
		"spec":       map[string]any{"type": "ClusterIP"},
	})
	bad := unstructuredResource(map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   map[string]any{"name": "bad", "namespace": "ns"},
		// type must be a string; this cannot decode into corev1.ServiceType.
		"spec": map[string]any{"type": 12345},
	})

	resources := map[string]workloadinterface.IMetadata{
		good.GetID(): good,
		bad.GetID():  bad,
	}

	services, _, _, errs := FromResources(resources)

	if len(services) != 1 || services[0].Name != "good" {
		t.Fatalf("expected the well-formed Service to still decode, got %+v", services)
	}
	if len(errs) != 1 {
		t.Fatalf("expected exactly one decode error, got %d: %v", len(errs), errs)
	}
}

func TestAdaptersIgnoreForeignObjectsReusingNativeKinds(t *testing.T) {
	foreignService := unstructuredResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "Service",
		"metadata": map[string]any{"name": "app", "namespace": "ns"},
		"spec":     map[string]any{"type": "LoadBalancer"},
	})
	foreignRoute := unstructuredResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "HTTPRoute",
		"metadata": map[string]any{"name": "route", "namespace": "ns"},
		"spec":     map[string]any{"parentRefs": []any{map[string]any{"name": "gw"}}},
	})
	foreignGrant := unstructuredResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "ReferenceGrant",
		"metadata": map[string]any{"name": "grant", "namespace": "ns"},
		"spec": map[string]any{
			"from": []any{map[string]any{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "edge"}},
			"to":   []any{map[string]any{"group": "", "kind": "Service"}},
		},
	})
	resources := map[string]workloadinterface.IMetadata{"service": foreignService, "route": foreignRoute, "grant": foreignGrant}
	services, ingresses, namespaces, resourceErrs := FromResources(resources)
	routes, gateways, gatewayErrs := FromUnstructuredGatewayAPI(resources)
	grants, grantErrs := FromUnstructuredReferenceGrants(resources)
	if len(services)+len(ingresses)+len(namespaces)+len(routes)+len(gateways)+len(grants) != 0 {
		t.Fatalf("foreign native-kind objects were decoded: services=%v ingresses=%v namespaces=%v routes=%v gateways=%v grants=%v", services, ingresses, namespaces, routes, gateways, grants)
	}
	if len(resourceErrs)+len(gatewayErrs)+len(grantErrs) != 0 {
		t.Fatalf("ignored foreign objects produced errors: %v %v %v", resourceErrs, gatewayErrs, grantErrs)
	}
}

func TestFromUnstructuredGatewayAPI_DecodesHTTPRouteAndGateway(t *testing.T) {
	route := unstructuredResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata":   map[string]any{"name": "route", "namespace": "ns"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "gw"}},
			"hostnames":  []any{"app.example.com"},
			"rules": []any{
				map[string]any{"backendRefs": []any{map[string]any{"name": "app"}}},
			},
		},
	})
	gw := unstructuredResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "Gateway",
		"metadata":   map[string]any{"name": "gw", "namespace": "ns"},
		"spec": map[string]any{
			"listeners": []any{
				map[string]any{
					"name": "http",
					"allowedRoutes": map[string]any{
						"namespaces": map[string]any{
							"from": "Selector",
							"selector": map[string]any{
								"matchLabels": map[string]any{"team": "payments"},
							},
						},
					},
				},
			},
		},
	})

	resources := map[string]workloadinterface.IMetadata{
		route.GetID(): route,
		gw.GetID():    gw,
	}

	routes, gateways, errs := FromUnstructuredGatewayAPI(resources)

	if len(errs) != 0 {
		t.Fatalf("unexpected errs: %v", errs)
	}
	if len(routes) != 1 {
		t.Fatalf("routes = %+v, want one", routes)
	}
	r := routes[0]
	if r.Namespace != "ns" || r.Name != "route" || len(r.ParentRefs) != 1 || r.ParentRefs[0].Name != "gw" {
		t.Errorf("route decoded incorrectly: %+v", r)
	}
	if len(r.Hostnames) != 1 || r.Hostnames[0] != "app.example.com" {
		t.Errorf("route.Hostnames = %v, want [app.example.com]", r.Hostnames)
	}
	if len(r.Rules) != 1 || len(r.Rules[0].BackendRefs) != 1 || r.Rules[0].BackendRefs[0].Name != "app" {
		t.Errorf("route.Rules decoded incorrectly: %+v", r.Rules)
	}

	if len(gateways) != 1 {
		t.Fatalf("gateways = %+v, want one", gateways)
	}
	g := gateways[0]
	if g.Namespace != "ns" || g.Name != "gw" || len(g.Listeners) != 1 {
		t.Fatalf("gateway decoded incorrectly: %+v", g)
	}
	l := g.Listeners[0]
	if l.AllowedRoutes == nil || l.AllowedRoutes.Namespaces == nil || l.AllowedRoutes.Namespaces.From == nil || *l.AllowedRoutes.Namespaces.From != fromSelector {
		t.Fatalf("listener.AllowedRoutes decoded incorrectly: %+v", l.AllowedRoutes)
	}
	if l.AllowedRoutes.Namespaces.Selector == nil || l.AllowedRoutes.Namespaces.Selector.MatchLabels["team"] != "payments" {
		t.Errorf("listener.AllowedRoutes.Namespaces.Selector decoded incorrectly: %+v", l.AllowedRoutes.Namespaces.Selector)
	}
}

func TestFromUnstructuredGatewayAPI_IgnoresOtherKinds(t *testing.T) {
	pod := unstructuredResource(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "app", "namespace": "ns"},
	})
	resources := map[string]workloadinterface.IMetadata{pod.GetID(): pod}

	routes, gateways, errs := FromUnstructuredGatewayAPI(resources)
	if len(routes) != 0 || len(gateways) != 0 || len(errs) != 0 {
		t.Errorf("routes=%v gateways=%v errs=%v, want all empty", routes, gateways, errs)
	}
}

// TestFromUnstructuredGatewayAPI_DecodesGRPCRoute verifies GRPCRoute is
// decoded through the same route model as HTTPRoute, with the kind
// attributed so exposure paths can be labeled GRPCRoute.
func TestFromUnstructuredGatewayAPI_DecodesGRPCRoute(t *testing.T) {
	route := unstructuredResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "GRPCRoute",
		"metadata":   map[string]any{"name": "grpc-route", "namespace": "ns"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "gw"}},
			"hostnames":  []any{"grpc.example.com"},
			"rules": []any{
				map[string]any{"backendRefs": []any{map[string]any{"name": "app"}}},
			},
		},
	})

	routes, gateways, errs := FromUnstructuredGatewayAPI(map[string]workloadinterface.IMetadata{route.GetID(): route})

	if len(errs) != 0 {
		t.Fatalf("unexpected errs: %v", errs)
	}
	if len(gateways) != 0 {
		t.Errorf("gateways = %+v, want none", gateways)
	}
	if len(routes) != 1 {
		t.Fatalf("routes = %+v, want one", routes)
	}
	r := routes[0]
	if r.Kind != "GRPCRoute" {
		t.Errorf("Kind = %q, want GRPCRoute", r.Kind)
	}
	if r.Namespace != "ns" || r.Name != "grpc-route" || len(r.ParentRefs) != 1 || r.ParentRefs[0].Name != "gw" {
		t.Errorf("route decoded incorrectly: %+v", r)
	}
	if len(r.Hostnames) != 1 || r.Hostnames[0] != "grpc.example.com" {
		t.Errorf("hostnames decoded incorrectly: %v", r.Hostnames)
	}
	if len(r.Rules) != 1 || len(r.Rules[0].BackendRefs) != 1 || r.Rules[0].BackendRefs[0].Name != "app" {
		t.Errorf("backendRefs decoded incorrectly: %+v", r.Rules)
	}
}

func TestFromUnstructuredGatewayAPI_DecodesTCPRouteAndUDPRoute(t *testing.T) {
	for _, kind := range []string{"TCPRoute", "UDPRoute"} {
		t.Run(kind, func(t *testing.T) {
			route := unstructuredResource(map[string]any{
				"apiVersion": "gateway.networking.k8s.io/v1alpha2",
				"kind":       kind,
				"metadata":   map[string]any{"name": "l4-route", "namespace": "ns"},
				"spec": map[string]any{
					"parentRefs": []any{
						map[string]any{"name": "gw", "sectionName": "listener"},
					},
					"rules": []any{
						map[string]any{
							"backendRefs": []any{
								map[string]any{"name": "app", "port": int64(8080)},
							},
						},
					},
				},
			})

			routes, gateways, errs := FromUnstructuredGatewayAPI(
				map[string]workloadinterface.IMetadata{route.GetID(): route},
			)

			if len(errs) != 0 {
				t.Fatalf("unexpected errors: %v", errs)
			}
			if len(gateways) != 0 {
				t.Fatalf("gateways = %+v, want none", gateways)
			}
			if len(routes) != 1 {
				t.Fatalf("routes = %+v, want one", routes)
			}

			got := routes[0]
			if got.Kind != kind || got.Namespace != "ns" || got.Name != "l4-route" {
				t.Errorf("route identity decoded incorrectly: %+v", got)
			}
			if len(got.ParentRefs) != 1 ||
				got.ParentRefs[0].Name != "gw" ||
				got.ParentRefs[0].SectionName == nil ||
				*got.ParentRefs[0].SectionName != "listener" {
				t.Errorf("parentRefs decoded incorrectly: %+v", got.ParentRefs)
			}
			if len(got.Hostnames) != 0 {
				t.Errorf("L4 route hostnames = %v, want none", got.Hostnames)
			}
			if len(got.Rules) != 1 ||
				len(got.Rules[0].BackendRefs) != 1 ||
				got.Rules[0].BackendRefs[0].Name != "app" {
				t.Errorf("backendRefs decoded incorrectly: %+v", got.Rules)
			}
		})
	}
}

func TestFromUnstructuredGatewayAPI_MalformedHTTPRouteIsSkippedNotFatal(t *testing.T) {
	good := unstructuredResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata":   map[string]any{"name": "good", "namespace": "ns"},
		"spec":       map[string]any{"parentRefs": []any{map[string]any{"name": "gw"}}},
	})
	bad := unstructuredResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata":   map[string]any{"name": "bad", "namespace": "ns"},
		// hostnames must be a list of strings.
		"spec": map[string]any{"hostnames": 12345},
	})

	resources := map[string]workloadinterface.IMetadata{
		good.GetID(): good,
		bad.GetID():  bad,
	}

	routes, _, errs := FromUnstructuredGatewayAPI(resources)
	if len(routes) != 1 || routes[0].Name != "good" {
		t.Fatalf("expected the well-formed HTTPRoute to still decode, got %+v", routes)
	}
	if len(errs) != 1 {
		t.Fatalf("expected exactly one decode error, got %d: %v", len(errs), errs)
	}
}

// ServiceExposure reports paths in the order FromResources returns the
// objects, so that order must not follow map iteration.
func TestFromResources_PathOrderIsTheSameOnEveryRun(t *testing.T) {
	resources := map[string]workloadinterface.IMetadata{}
	svc := unstructuredResource(map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   map[string]any{"name": "app", "namespace": "ns"},
		"spec":       map[string]any{"type": "ClusterIP"},
	})
	resources[svc.GetID()] = svc
	for _, name := range []string{"ing-a", "ing-b", "ing-c", "ing-d"} {
		ing := unstructuredResource(map[string]any{
			"apiVersion": "networking.k8s.io/v1",
			"kind":       "Ingress",
			"metadata":   map[string]any{"name": name, "namespace": "ns"},
			"spec": map[string]any{
				"defaultBackend": map[string]any{"service": map[string]any{"name": "app"}},
			},
		})
		resources[ing.GetID()] = ing
	}
	want := []string{"ns/ing-a", "ns/ing-b", "ns/ing-c", "ns/ing-d"}

	for run := 0; run < 50; run++ {
		services, ingresses, namespaces, errs := FromResources(resources)
		if len(errs) != 0 {
			t.Fatalf("unexpected decode errors: %v", errs)
		}
		paths, _ := NewIndex(services, ingresses, nil, nil, namespaces).ServiceExposure(ServiceRef{Namespace: "ns", Name: "app"})
		got := make([]string, 0, len(paths))
		for _, p := range paths {
			got = append(got, p.Source)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("run %d: path sources = %v, want %v", run, got, want)
		}
	}
}
