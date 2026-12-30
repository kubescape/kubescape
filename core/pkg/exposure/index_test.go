package exposure

import (
	"fmt"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func svc(namespace, name string, svcType corev1.ServiceType) corev1.Service {
	return corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec:       corev1.ServiceSpec{Type: svcType},
	}
}

func ref(namespace, name string) ServiceRef {
	return ServiceRef{Namespace: namespace, Name: name}
}

func TestServiceExposure_UnknownServiceIsEmpty(t *testing.T) {
	idx := NewIndex(nil, nil, nil, nil, nil)
	if paths, _ := idx.ServiceExposure(ref("ns", "missing")); paths != nil {
		t.Errorf("paths = %v, want nil", paths)
	}
}

func TestServiceExposure_ClusterIPAloneIsNotExposed(t *testing.T) {
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, nil, nil, nil)
	if paths, _ := idx.ServiceExposure(ref("ns", "app")); len(paths) != 0 {
		t.Errorf("paths = %v, want empty", paths)
	}
}

func TestServiceExposure_LoadBalancerIsExposed(t *testing.T) {
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeLoadBalancer)}, nil, nil, nil, nil)
	paths, _ := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 1 || paths[0].Kind != ExposureLoadBalancer {
		t.Errorf("paths = %+v, want one ExposureLoadBalancer", paths)
	}
}

func TestServiceExposure_NodePortIsExposed(t *testing.T) {
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeNodePort)}, nil, nil, nil, nil)
	paths, _ := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 1 || paths[0].Kind != ExposureNodePort {
		t.Errorf("paths = %+v, want one ExposureNodePort", paths)
	}
}

func TestServiceExposure_ExternalIPsExposesClusterIPService(t *testing.T) {
	s := svc("ns", "app", corev1.ServiceTypeClusterIP)
	s.Spec.ExternalIPs = []string{"203.0.113.10"}
	idx := NewIndex([]corev1.Service{s}, nil, nil, nil, nil)
	paths, _ := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 1 || paths[0].Kind != ExposureExternalIP {
		t.Errorf("paths = %+v, want one ExposureExternalIP: kube-proxy programs spec.externalIPs on every node regardless of spec.type (CVE-2020-8554)", paths)
	}
}

func TestServiceExposure_ExternalIPsAlongsideLoadBalancerReportsBothPaths(t *testing.T) {
	s := svc("ns", "app", corev1.ServiceTypeLoadBalancer)
	s.Spec.ExternalIPs = []string{"203.0.113.10"}
	idx := NewIndex([]corev1.Service{s}, nil, nil, nil, nil)
	paths, _ := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 2 {
		t.Errorf("paths = %+v, want two paths: LoadBalancer and ExternalIP are independent exposure mechanisms", paths)
	}
}

// kube-proxy never builds proxy rules for a headless or ExternalName Service
// (pkg/proxy/util ShouldSkipService), so spec.externalIPs on either is never
// programmed on any node. The API server still accepts such a Service.
func TestServiceExposure_ExternalIPsOnUnproxiedServiceIsNotExposure(t *testing.T) {
	headless := svc("ns", "headless", corev1.ServiceTypeClusterIP)
	headless.Spec.ClusterIP = corev1.ClusterIPNone
	headless.Spec.ClusterIPs = []string{corev1.ClusterIPNone}
	headless.Spec.ExternalIPs = []string{"203.0.113.10"}

	externalName := svc("ns", "external-name", corev1.ServiceTypeExternalName)
	externalName.Spec.ExternalName = "db.example.com"
	externalName.Spec.ExternalIPs = []string{"203.0.113.11"}

	idx := NewIndex([]corev1.Service{headless, externalName}, nil, nil, nil, nil)
	for _, name := range []string{"headless", "external-name"} {
		t.Run(name, func(t *testing.T) {
			paths, unclear := idx.ServiceExposure(ref("ns", name))
			if len(paths) != 0 || unclear {
				t.Errorf("paths = %+v, unclear = %v; want none: kube-proxy skips headless and ExternalName Services, so their externalIPs are never programmed", paths, unclear)
			}
		})
	}
}

func TestServiceExposure_NoExternalIPsDoesNotAddAPath(t *testing.T) {
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, nil, nil, nil)
	paths, _ := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 0 {
		t.Errorf("paths = %+v, want empty", paths)
	}
}

func ingressBackend(name string) networkingv1.IngressBackend {
	return networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: name}}
}

func TestServiceExposure_IngressDefaultBackendExposesService(t *testing.T) {
	ing := networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "web"},
		Spec:       networkingv1.IngressSpec{DefaultBackend: ptrBackend(ingressBackend("app"))},
	}
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, []networkingv1.Ingress{ing}, nil, nil, nil)
	paths, _ := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 1 || paths[0].Kind != ExposureIngress || paths[0].Source != "ns/web" || paths[0].Host != "" {
		t.Errorf("paths = %+v, want one ExposureIngress from ns/web with empty host", paths)
	}
}

func TestServiceExposure_IngressRuleExposesServiceWithHost(t *testing.T) {
	ing := networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "web"},
		Spec: networkingv1.IngressSpec{Rules: []networkingv1.IngressRule{
			{
				Host: "app.example.com",
				IngressRuleValue: networkingv1.IngressRuleValue{
					HTTP: &networkingv1.HTTPIngressRuleValue{
						Paths: []networkingv1.HTTPIngressPath{{Backend: ingressBackend("app")}},
					},
				},
			},
		}},
	}
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, []networkingv1.Ingress{ing}, nil, nil, nil)
	paths, _ := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 1 || paths[0].Kind != ExposureIngress || paths[0].Host != "app.example.com" {
		t.Errorf("paths = %+v, want one ExposureIngress with host app.example.com", paths)
	}
}

func TestServiceExposure_IngressReportsEachHostOnce(t *testing.T) {
	rule := func(host string, services ...string) networkingv1.IngressRule {
		http := &networkingv1.HTTPIngressRuleValue{}
		for i, name := range services {
			http.Paths = append(http.Paths, networkingv1.HTTPIngressPath{Path: fmt.Sprintf("/p%d", i), Backend: ingressBackend(name)})
		}
		return networkingv1.IngressRule{Host: host, IngressRuleValue: networkingv1.IngressRuleValue{HTTP: http}}
	}
	path := func(host string) ExposurePath {
		return ExposurePath{Kind: ExposureIngress, Source: "ns/web", Host: host}
	}
	tests := []struct {
		name string
		spec networkingv1.IngressSpec
		want []ExposurePath
	}{
		{
			name: "several paths of one rule",
			spec: networkingv1.IngressSpec{Rules: []networkingv1.IngressRule{rule("a.example.com", "app", "other", "app")}},
			want: []ExposurePath{path("a.example.com")},
		},
		{
			name: "several rules for one host",
			spec: networkingv1.IngressSpec{Rules: []networkingv1.IngressRule{rule("a.example.com", "app"), rule("a.example.com", "app")}},
			want: []ExposurePath{path("a.example.com")},
		},
		{
			name: "default backend and a rule without a host",
			spec: networkingv1.IngressSpec{DefaultBackend: ptrBackend(ingressBackend("app")), Rules: []networkingv1.IngressRule{rule("", "app")}},
			want: []ExposurePath{path("")},
		},
		{
			name: "different hosts stay separate, in rule order",
			spec: networkingv1.IngressSpec{Rules: []networkingv1.IngressRule{rule("b.example.com", "app", "app"), rule("a.example.com", "app")}},
			want: []ExposurePath{path("b.example.com"), path("a.example.com")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ing := networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "web"}, Spec: tt.spec}
			idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, []networkingv1.Ingress{ing}, nil, nil, nil)
			if paths, _ := idx.ServiceExposure(ref("ns", "app")); !slices.Equal(paths, tt.want) {
				t.Errorf("paths = %+v, want %+v", paths, tt.want)
			}
		})
	}
}

func TestServiceExposure_IngressForDifferentServiceDoesNotMatch(t *testing.T) {
	ing := networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "web"},
		Spec:       networkingv1.IngressSpec{DefaultBackend: ptrBackend(ingressBackend("other"))},
	}
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, []networkingv1.Ingress{ing}, nil, nil, nil)
	if paths, _ := idx.ServiceExposure(ref("ns", "app")); len(paths) != 0 {
		t.Errorf("paths = %v, want empty", paths)
	}
}

func TestServiceExposure_IngressInAnotherNamespaceDoesNotApply(t *testing.T) {
	ing := networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: "other-ns", Name: "web"},
		Spec:       networkingv1.IngressSpec{DefaultBackend: ptrBackend(ingressBackend("app"))},
	}
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, []networkingv1.Ingress{ing}, nil, nil, nil)
	if paths, _ := idx.ServiceExposure(ref("ns", "app")); len(paths) != 0 {
		t.Errorf("paths = %v, want empty: an Ingress can only name a Service in its own namespace", paths)
	}
}

func TestServiceExposure_HTTPRouteWithUncollectedGatewayStillReportsPath(t *testing.T) {
	route := gatewayRoute{Kind: "HTTPRoute",
		Namespace:  "ns",
		Name:       "route",
		ParentRefs: []parentRef{{Name: "missing-gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app"}}}},
	}
	// No Gateway named missing-gw was collected. This is the most
	// indeterminate case there is -- the Gateway could simply live outside
	// what was collected rather than not exist -- so it must be treated as a
	// possible exposure, not silently dropped.
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, nil, nil)
	if paths, _ := idx.ServiceExposure(ref("ns", "app")); len(paths) != 1 || !paths[0].Possible {
		t.Errorf("paths = %v, want one path: an uncollected Gateway must be treated as a possible exposure", paths)
	}
}

func TestServiceExposure_HTTPRouteAttachedToGatewayExposesService(t *testing.T) {
	gw := gateway{Namespace: "ns", Name: "gw", Listeners: []listener{{Name: "http", Protocol: "HTTP"}}}
	route := gatewayRoute{Kind: "HTTPRoute",
		Namespace:  "ns",
		Name:       "route",
		ParentRefs: []parentRef{{Name: "gw"}},
		Hostnames:  []string{"app.example.com"},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app", Port: int32Ptr(80)}}}},
	}
	service := svc("ns", "app", corev1.ServiceTypeClusterIP)
	service.Spec.Ports = []corev1.ServicePort{{Port: 80}}
	idx := NewIndex([]corev1.Service{service}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	paths, _ := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 1 || paths[0].Possible || paths[0].Kind != ExposureHTTPRoute || paths[0].Source != "ns/route" || paths[0].Host != "app.example.com" {
		t.Errorf("paths = %+v, want one ExposureHTTPRoute from ns/route with host app.example.com", paths)
	}
}

func TestServiceExposure_HTTPRouteWithNoHostnamesProducesOnePathWithEmptyHost(t *testing.T) {
	gw := gateway{Namespace: "ns", Name: "gw", Listeners: []listener{{Name: "http", Protocol: "HTTP"}}}
	route := gatewayRoute{Kind: "HTTPRoute",
		Namespace:  "ns",
		Name:       "route",
		ParentRefs: []parentRef{{Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app"}}}},
	}
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	paths, _ := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 1 || paths[0].Host != "" {
		t.Errorf("paths = %+v, want one path with empty host", paths)
	}
}

func TestServiceExposure_CrossNamespaceParentRefBlockedByDefaultSameNamespaceAllowedRoutes(t *testing.T) {
	gw := gateway{Namespace: "gw-ns", Name: "gw", Listeners: []listener{{Name: "http"}}}
	gwNS := "gw-ns"
	route := gatewayRoute{Kind: "HTTPRoute",
		Namespace:  "route-ns",
		Name:       "route",
		ParentRefs: []parentRef{{Namespace: &gwNS, Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app"}}}},
	}
	idx := NewIndex([]corev1.Service{svc("route-ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	paths, _ := idx.ServiceExposure(ref("route-ns", "app"))
	if len(paths) != 0 {
		t.Errorf("paths = %+v, want empty: AllowedRoutes defaults to Same, and the route's namespace differs from the Gateway's", paths)
	}
}

func TestServiceExposure_CrossNamespaceParentRefAllowedByExplicitFromAll(t *testing.T) {
	all := fromAll
	gwNS := "gw-ns"
	gw := gateway{Namespace: "gw-ns", Name: "gw", Listeners: []listener{{
		Name:          "http",
		AllowedRoutes: &allowedRoutes{Namespaces: &routeNamespaces{From: &all}},
	}}}
	route := gatewayRoute{Kind: "HTTPRoute",
		Namespace:  "route-ns",
		Name:       "route",
		ParentRefs: []parentRef{{Namespace: &gwNS, Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app"}}}},
	}
	idx := NewIndex([]corev1.Service{svc("route-ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	paths, _ := idx.ServiceExposure(ref("route-ns", "app"))
	if len(paths) != 1 {
		t.Errorf("paths = %+v, want one ExposureHTTPRoute: the listener explicitly allows routes from all namespaces", paths)
	}
}

func TestServiceExposure_HTTPRouteBackendInAnotherNamespaceIsNotModeled(t *testing.T) {
	gw := gateway{Namespace: "ns", Name: "gw", Listeners: []listener{{Name: "http"}}}
	otherNS := "other-ns"
	route := gatewayRoute{Kind: "HTTPRoute",
		Namespace:  "ns",
		Name:       "route",
		ParentRefs: []parentRef{{Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Namespace: &otherNS, Name: "app"}}}},
	}
	// The Service actually lives in ns, but the route's backendRef claims
	// other-ns -- without a ReferenceGrant, this must not
	// match ns/app.
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	paths, unclear := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 0 {
		t.Errorf("paths = %v, want empty", paths)
	}
	if unclear {
		t.Error("unclear = true, want false: the backendRef names other-ns/app, not ns/app, so it says nothing about ns/app's exposure")
	}
}

func TestServiceExposure_UnclearWhenCrossNamespaceHTTPRouteBackendRefIsUnmodeled(t *testing.T) {
	gw := gateway{Namespace: "edge", Name: "gw", Listeners: []listener{{Name: "http"}}}
	targetNS := "ns"
	// A real, working topology: an HTTPRoute living in "edge" names ns/app as
	// its backend via an explicit backendRef.namespace, authorized by a
	// ReferenceGrant in ns. This Index is built without grants, so whether the
	// reference is authorized is unknown and must surface as unclear (see
	// reference_grant_test.go for the grant-aware outcomes).
	route := gatewayRoute{Kind: "HTTPRoute",
		Namespace:  "edge",
		Name:       "route",
		ParentRefs: []parentRef{{Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Namespace: &targetNS, Name: "app"}}}},
	}
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	paths, unclear := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 0 {
		t.Errorf("paths = %v, want empty: this package does not confirm cross-namespace backendRefs", paths)
	}
	if !unclear {
		t.Error("unclear = false, want true: a cross-namespace backendRef from an admitted HTTPRoute names this Service")
	}
}

// TestServiceExposure_GRPCRouteBackendReportsGRPCRoutePath verifies the
// kind attribution: a GRPCRoute naming a Service as a backend produces an
// ExposureGRPCRoute path through the same admission logic an HTTPRoute
// goes through.
func TestServiceExposure_GRPCRouteBackendReportsGRPCRoutePath(t *testing.T) {
	gw := gateway{Namespace: "ns", Name: "gw", Listeners: []listener{{Name: "grpc"}}}
	route := gatewayRoute{
		Kind:       "GRPCRoute",
		Namespace:  "ns",
		Name:       "grpc-route",
		ParentRefs: []parentRef{{Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app"}}}},
	}
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	paths, unclear := idx.ServiceExposure(ref("ns", "app"))
	if unclear {
		t.Error("unclear = true, want false: a same-namespace GRPCRoute backendRef is fully modeled")
	}
	if len(paths) != 1 {
		t.Fatalf("paths = %+v, want one", paths)
	}
	if paths[0].Kind != ExposureGRPCRoute {
		t.Errorf("paths[0].Kind = %v, want ExposureGRPCRoute", paths[0].Kind)
	}
	if paths[0].Source != "ns/grpc-route" {
		t.Errorf("paths[0].Source = %q, want ns/grpc-route", paths[0].Source)
	}
}

// TestServiceExposure_CrossNamespaceGRPCRouteBackendRefIsUnclear mirrors the
// HTTPRoute cross-namespace case: a GRPCRoute living outside the queried
// namespace can name a Service as a backend via backendRef.namespace, and
// that must surface as unclear rather than a confirmed all-clear.
func TestServiceExposure_CrossNamespaceGRPCRouteBackendRefIsUnclear(t *testing.T) {
	gw := gateway{Namespace: "edge", Name: "gw", Listeners: []listener{{Name: "grpc"}}}
	targetNS := "ns"
	route := gatewayRoute{
		Kind:       "GRPCRoute",
		Namespace:  "edge",
		Name:       "grpc-route",
		ParentRefs: []parentRef{{Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Namespace: &targetNS, Name: "app"}}}},
	}
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	paths, unclear := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 0 {
		t.Errorf("paths = %v, want empty: this package does not confirm cross-namespace backendRefs", paths)
	}
	if !unclear {
		t.Error("unclear = false, want true: a cross-namespace backendRef from an admitted GRPCRoute names this Service")
	}
}

// TestServiceExposure_GRPCRouteNotAdmittedByHTTPRouteOnlyListener verifies
// the allowedRoutes.kinds policy: a listener explicitly permitting only
// HTTPRoute must not admit a GRPCRoute, even in the same namespace.
func TestServiceExposure_GRPCRouteNotAdmittedByHTTPRouteOnlyListener(t *testing.T) {
	httpRouteKind := "HTTPRoute"
	gw := gateway{Namespace: "ns", Name: "gw", Listeners: []listener{{
		Name:          "http",
		AllowedRoutes: &allowedRoutes{Kinds: []routeGroupKind{{Kind: httpRouteKind}}},
	}}}
	route := gatewayRoute{
		Kind:       "GRPCRoute",
		Namespace:  "ns",
		Name:       "grpc-route",
		ParentRefs: []parentRef{{Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app"}}}},
	}
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	paths, unclear := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 0 {
		t.Errorf("paths = %+v, want empty: the listener explicitly admits only HTTPRoute", paths)
	}
	if unclear {
		t.Error("unclear = true, want false: a kind-refused route names no cross-namespace backend")
	}
}

// TestServiceExposure_GRPCRouteSectionNamePinsAdmissionToNamedListener
// verifies parentRefs[].sectionName semantics: a route attaching via
// sectionName must be evaluated against that listener only -- never
// admitted by another listener of the same Gateway that merely allows its
// kind. The Gateway below has a kind-refusing "http" listener and a
// permissive "grpc" listener; the route pins to "http", so it must not be
// admitted, and pinning to "grpc" instead must be admitted.
func TestServiceExposure_GRPCRouteSectionNamePinsAdmissionToNamedListener(t *testing.T) {
	httpRouteKind := "HTTPRoute"
	gw := gateway{Namespace: "ns", Name: "gw", Listeners: []listener{
		{Name: "http", AllowedRoutes: &allowedRoutes{Kinds: []routeGroupKind{{Kind: httpRouteKind}}}},
		{Name: "grpc"},
	}}

	pinnedToRefusing := gatewayRoute{
		Kind:       "GRPCRoute",
		Namespace:  "ns",
		Name:       "grpc-route",
		ParentRefs: []parentRef{{Name: "gw", SectionName: strPtr("http")}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app"}}}},
	}
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{pinnedToRefusing}, []gateway{gw}, nil)
	paths, unclear := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 0 {
		t.Errorf("paths = %+v, want empty: the route attaches to section %q only, and that listener admits only HTTPRoute", paths, "http")
	}
	if unclear {
		t.Error("unclear = true, want false: the same-namespace backendRef is fully evaluated, just not attached")
	}

	pinnedToPermissive := gatewayRoute{
		Kind:       "GRPCRoute",
		Namespace:  "ns",
		Name:       "grpc-route",
		ParentRefs: []parentRef{{Name: "gw", SectionName: strPtr("grpc")}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app"}}}},
	}
	idx2 := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{pinnedToPermissive}, []gateway{gw}, nil)
	paths2, _ := idx2.ServiceExposure(ref("ns", "app"))
	if len(paths2) != 1 || paths2[0].Kind != ExposureGRPCRoute {
		t.Errorf("paths = %+v, want one ExposureGRPCRoute: the pinned listener admits GRPCRoute", paths2)
	}
}

func strPtr(s string) *string { return &s }

// TestServiceExposure_NonGatewayParentDoesNotAttachToSameNameGateway
// verifies the parentRef group/kind defaults: a parentRef naming a
// non-Gateway parent (here a mesh Service) whose namespace/name happen to
// match a collected Gateway must not attach the route to it.
func TestServiceExposure_NonGatewayParentDoesNotAttachToSameNameGateway(t *testing.T) {
	coreGroup := ""
	serviceKind := "Service"
	gw := gateway{Namespace: "ns", Name: "gw", Listeners: []listener{{Name: "http"}}}
	route := gatewayRoute{
		Kind:      "HTTPRoute",
		Namespace: "ns",
		Name:      "route",
		ParentRefs: []parentRef{
			{Group: &coreGroup, Kind: &serviceKind, Name: "gw"}, // a mesh Service parent, same name as the Gateway
		},
		Rules: []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app"}}}},
	}
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	paths, _ := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 0 {
		t.Errorf("paths = %+v, want empty: a Service parent is not the collected Gateway even though the name matches", paths)
	}
}

// TestServiceExposure_NonServiceBackendDoesNotCreateExposurePath verifies
// the backendRef group/kind defaults: a backendRef naming a non-Service
// backend (e.g. a multicluster ServiceImport) whose namespace/name match a
// collected Service must not produce an exposure path -- and a
// cross-namespace one must not raise the unclear signal either.
func TestServiceExposure_NonServiceBackendDoesNotCreateExposurePath(t *testing.T) {
	multiclusterGroup := "multicluster.x-k8s.io"
	serviceImportKind := "ServiceImport"
	gw := gateway{Namespace: "ns", Name: "gw", Listeners: []listener{{Name: "http"}}}
	route := gatewayRoute{
		Kind:       "HTTPRoute",
		Namespace:  "ns",
		Name:       "route",
		ParentRefs: []parentRef{{Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Group: &multiclusterGroup, Kind: &serviceImportKind, Name: "app"}}}},
	}
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	paths, unclear := idx.ServiceExposure(ref("ns", "app"))
	if len(paths) != 0 {
		t.Errorf("paths = %+v, want empty: a ServiceImport backend is not the Service even though the name matches", paths)
	}
	if unclear {
		t.Error("unclear = true, want false: a same-namespace non-Service backendRef says nothing about the Service")
	}

	// Cross-namespace variant: the backendRef names other-ns/app, which is
	// not the Service under query at all, so no unclear either.
	otherNS := "other-ns"
	crossRoute := gatewayRoute{
		Kind:       "HTTPRoute",
		Namespace:  "edge",
		Name:       "route",
		ParentRefs: []parentRef{{Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Group: &multiclusterGroup, Kind: &serviceImportKind, Namespace: &otherNS, Name: "app"}}}},
	}
	idx2 := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{crossRoute}, []gateway{gw}, nil)
	_, unclear2 := idx2.ServiceExposure(ref("ns", "app"))
	if unclear2 {
		t.Error("unclear = true, want false: a cross-namespace non-Service backendRef does not name this Service")
	}
}

func TestServiceExposure_CrossNamespaceRouteWithUncollectedGatewayIsStillUnclear(t *testing.T) {
	targetNS := "ns"
	route := gatewayRoute{Kind: "HTTPRoute",
		Namespace:  "edge",
		Name:       "route",
		ParentRefs: []parentRef{{Name: "missing-gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Namespace: &targetNS, Name: "app"}}}},
	}
	// No Gateway at all was collected, so routeAttachesToAGateway takes the
	// conservative "uncollected Gateway" path and reports it as attached --
	// crossNamespaceBackendRefIsUnmodeled piggybacks on that same
	// conservative check rather than re-deriving its own, so this must still
	// be unclear rather than silently dropped for lack of Gateway data.
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, nil, nil)
	_, unclear := idx.ServiceExposure(ref("ns", "app"))
	if !unclear {
		t.Error("unclear = false, want true: an uncollected Gateway is conservatively treated as attached, same as routeAttachesToAGateway")
	}
}

func TestGatewayAdmitsRouteNamespace_DefaultIsSameNamespace(t *testing.T) {
	idx := NewIndex(nil, nil, nil, nil, nil)
	admits, determinable := idx.gatewayAdmitsRouteNamespace(listener{}, "ns", "ns")
	if !admits || !determinable {
		t.Errorf("admits=%v determinable=%v, want true,true for same namespace under the default", admits, determinable)
	}
	admits, determinable = idx.gatewayAdmitsRouteNamespace(listener{}, "other-ns", "ns")
	if admits || !determinable {
		t.Errorf("admits=%v determinable=%v, want false,true for a different namespace under the default", admits, determinable)
	}
}

func TestGatewayAdmitsRouteNamespace_FromAllAdmitsEveryNamespace(t *testing.T) {
	all := fromAll
	l := listener{AllowedRoutes: &allowedRoutes{Namespaces: &routeNamespaces{From: &all}}}
	idx := NewIndex(nil, nil, nil, nil, nil)
	admits, determinable := idx.gatewayAdmitsRouteNamespace(l, "anything", "gw-ns")
	if !admits || !determinable {
		t.Errorf("admits=%v determinable=%v, want true,true", admits, determinable)
	}
}

func TestGatewayAdmitsRouteNamespace_FromSelectorNeedsNamespaceLabels(t *testing.T) {
	sel := fromSelector
	l := listener{AllowedRoutes: &allowedRoutes{Namespaces: &routeNamespaces{
		From:     &sel,
		Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "payments"}},
	}}}

	idxNoLabels := NewIndex(nil, nil, nil, nil, nil)
	_, determinable := idxNoLabels.gatewayAdmitsRouteNamespace(l, "route-ns", "gw-ns")
	if determinable {
		t.Error("determinable = true, want false: no namespace labels were collected for route-ns")
	}

	idxWithLabels := NewIndex(nil, nil, nil, nil, []NamespaceInfo{{Name: "route-ns", Labels: map[string]string{"team": "payments"}}})
	admits, determinable := idxWithLabels.gatewayAdmitsRouteNamespace(l, "route-ns", "gw-ns")
	if !admits || !determinable {
		t.Errorf("admits=%v determinable=%v, want true,true: route-ns's labels satisfy the selector", admits, determinable)
	}

	idxWrongLabels := NewIndex(nil, nil, nil, nil, []NamespaceInfo{{Name: "route-ns", Labels: map[string]string{"team": "platform"}}})
	admits, determinable = idxWrongLabels.gatewayAdmitsRouteNamespace(l, "route-ns", "gw-ns")
	if admits || !determinable {
		t.Errorf("admits=%v determinable=%v, want false,true: route-ns's labels do not satisfy the selector", admits, determinable)
	}
}

func TestServiceExposure_HTTPRouteIndeterminateAdmissionStillReportsPath(t *testing.T) {
	sel := fromSelector
	gw := gateway{Namespace: "ns", Name: "gw", Listeners: []listener{{
		AllowedRoutes: &allowedRoutes{Namespaces: &routeNamespaces{
			From:     &sel,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "payments"}},
		}},
	}}}
	route := gatewayRoute{Kind: "HTTPRoute",
		Namespace:  "ns",
		Name:       "route",
		ParentRefs: []parentRef{{Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app"}}}},
	}
	// No NamespaceInfo for "ns" was collected, so the selector can't be
	// evaluated -- this must still report the path rather than silently
	// dropping a possible exposure.
	idx := NewIndex([]corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	if paths, _ := idx.ServiceExposure(ref("ns", "app")); len(paths) != 1 {
		t.Errorf("paths = %v, want one path: an indeterminate admission must still be reported", paths)
	}
}

func ptrBackend(b networkingv1.IngressBackend) *networkingv1.IngressBackend {
	return &b
}

func TestNilIndex_SafeReceiverMethods(t *testing.T) {
	var idx *Index
	target := ref("ns", "app")

	paths, unclear := idx.ServiceExposure(target)
	if paths != nil || !unclear {
		t.Errorf("ServiceExposure on nil index = (%v, %v), want (nil, true)", paths, unclear)
	}

	route := &gatewayRoute{Kind: "HTTPRoute", Namespace: "ns", Name: "route"}
	s := &corev1.Service{}
	confirmed, possible, unresolved, _ := idx.routeReferencesService(route, target, s)
	if confirmed || possible || unresolved {
		t.Errorf("routeReferencesService on nil index = (%v, %v, %v), want all false", confirmed, possible, unresolved)
	}

	if verdict := idx.authorizeServiceReference(route, target); verdict != referenceUndetermined {
		t.Errorf("authorizeServiceReference on nil index = %v, want referenceUndetermined", verdict)
	}

	if attaches := idx.routeAttachesToAGateway(route); attaches {
		t.Errorf("routeAttachesToAGateway on nil index = true, want false")
	}

	if hostnames, _ := idx.attachedRouteHostnames(route); hostnames != nil {
		t.Errorf("attachedRouteHostnames on nil index = %v, want nil", hostnames)
	}

	admits, determinable := idx.gatewayAdmitsRouteNamespace(listener{}, "ns", "gw-ns")
	if admits || determinable {
		t.Errorf("gatewayAdmitsRouteNamespace on nil index = (%v, %v), want (false, false)", admits, determinable)
	}

	if state := idx.mirrorParentForwardState(backendRef{}, route); state != referenceUndetermined {
		t.Errorf("mirrorParentForwardState on nil index = %v, want undetermined", state)
	}
}

func TestUnresolvedListenerProtocolProducesOnlyPossiblePath(t *testing.T) {
	service := svc("ns", "app", corev1.ServiceTypeClusterIP)
	service.Spec.Ports = []corev1.ServicePort{{Port: 80}}
	route := gatewayRoute{
		Kind: "HTTPRoute", Namespace: "ns", Name: "route",
		ParentRefs: []parentRef{{Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app", Port: int32Ptr(80)}}}},
	}
	build := func(protocol string) *Index {
		gw := gateway{Namespace: "ns", Name: "gw", Listeners: []listener{{Name: "web", Protocol: protocol, Port: 80}}}
		return NewIndex([]corev1.Service{service}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	}
	paths, unclear := build("example.com/custom").ServiceExposure(ref("ns", "app"))
	if unclear || len(paths) != 1 || !paths[0].Possible {
		t.Fatalf("extension protocol paths = %+v unclear=%v, want one possible path", paths, unclear)
	}
	paths, unclear = build("HTTP").ServiceExposure(ref("ns", "app"))
	if unclear || len(paths) != 1 || paths[0].Possible {
		t.Fatalf("HTTP protocol paths = %+v unclear=%v, want one confirmed path", paths, unclear)
	}
}

func TestMissingServicePortsProduceOnlyPossibleGatewayPath(t *testing.T) {
	service := svc("ns", "app", corev1.ServiceTypeClusterIP)
	route := gatewayRoute{
		Kind: "HTTPRoute", Namespace: "ns", Name: "route",
		ParentRefs: []parentRef{{Name: "gw"}},
		Rules:      []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app", Port: int32Ptr(80)}}}},
	}
	gw := gateway{Namespace: "ns", Name: "gw", Listeners: []listener{{Name: "http", Protocol: "HTTP", Port: 80}}}
	idx := NewIndex([]corev1.Service{service}, nil, []gatewayRoute{route}, []gateway{gw}, nil)
	paths, unclear := idx.ServiceExposure(ref("ns", "app"))
	if unclear || len(paths) != 1 || !paths[0].Possible {
		t.Fatalf("missing Service ports = paths:%+v unclear:%v, want one possible path", paths, unclear)
	}
}

func int32Ptr(value int32) *int32 { return &value }

func TestRoutesByBackendDeduplicatesAndOrdersCandidates(t *testing.T) {
	target := "target"
	cross := backendRef{Name: "svc", Namespace: &target}
	local := backendRef{Name: "svc"}
	makeRoute := func(ns, name string, refs ...backendRef) gatewayRoute {
		return gatewayRoute{Namespace: ns, Name: name, Rules: []gatewayRouteRule{{BackendRefs: refs}}}
	}
	routes := []gatewayRoute{
		makeRoute("z", "last", cross),
		makeRoute(target, "local-first", local, local),
		makeRoute("a", "remote-first", cross),
		makeRoute(target, "local-second", local),
		makeRoute("a", "remote-second", cross),
		makeRoute("a", "unrelated", backendRef{Name: "other"}),
		makeRoute(target, "empty"),
	}
	idx := NewIndex(nil, nil, routes, nil, nil)
	got := idx.routesByBackend[ServiceRef{Namespace: target, Name: "svc"}]
	want := []*gatewayRoute{&routes[1], &routes[3], &routes[2], &routes[4], &routes[0]}
	if !slices.Equal(got, want) {
		t.Fatalf("indexed candidates = %v, want %v", got, want)
	}
}

func TestServiceExposureWithCause(t *testing.T) {
	target := "ns"
	services := []corev1.Service{svc("ns", "app", corev1.ServiceTypeClusterIP)}
	backend := []gatewayRouteRule{{BackendRefs: []backendRef{{Name: "app", Namespace: &target}}}}
	route := func(namespace, hostname string) gatewayRoute {
		return gatewayRoute{
			Kind: "HTTPRoute", Namespace: namespace, Name: "route",
			ParentRefs: []parentRef{{Name: "gw"}},
			Hostnames:  []string{hostname}, Rules: backend,
		}
	}

	for _, tc := range []struct {
		name  string
		route gatewayRoute
		want  Uncertainty
	}{
		{name: "same namespace, rejected hostname", route: route("ns", "app.${DOMAIN}"), want: Uncertainty{Hostname: true}},
		{name: "other namespace, no grant data", route: route("edge", "app.example.com"), want: Uncertainty{ReferenceGrant: true}},
		{name: "other namespace, rejected hostname", route: route("edge", "app.${DOMAIN}"), want: Uncertainty{Hostname: true, ReferenceGrant: true}},
		{name: "same namespace, valid hostname", route: route("ns", "app.example.com"), want: Uncertainty{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := NewIndex(services, nil, []gatewayRoute{tc.route}, nil, nil)
			paths, why := idx.ServiceExposureWithCause(ref("ns", "app"))
			if why != tc.want {
				t.Fatalf("why = %+v, want %+v (paths %+v)", why, tc.want, paths)
			}
			if _, unclear := idx.ServiceExposure(ref("ns", "app")); unclear != tc.want.Any() {
				t.Fatalf("unclear = %v, want %v", unclear, tc.want.Any())
			}
		})
	}

	var none *Index
	if _, why := none.ServiceExposureWithCause(ref("ns", "app")); why != (Uncertainty{Unavailable: true}) {
		t.Fatalf("nil index: why = %+v", why)
	}
}
