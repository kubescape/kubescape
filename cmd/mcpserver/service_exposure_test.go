package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

// newServiceExposureTestServer always registers the Gateway API GVRs' list
// kinds: NewSimpleDynamicClientWithCustomListKinds panics on List against
// any GVR it was not given a list kind for, which is a testing-harness
// requirement, not a stand-in for how a real cluster without the Gateway
// API CRDs installed actually behaves (a real List there returns a NotFound
// error). TestAnalyzeServiceExposure_MissingGatewayAPIIsNotFatal simulates
// that real behavior with a reactor instead of omitting the registration.
func newServiceExposureTestServer(t *testing.T, objects ...runtime.Object) *KubescapeMcpserver {
	t.Helper()
	listKinds := map[schema.GroupVersionResource]string{
		serviceGVR:           "ServiceList",
		ingressGVR:           "IngressList",
		namespaceGVR:         "NamespaceList",
		httpRouteGVR:         "HTTPRouteList",
		grpcRouteGVR:         "GRPCRouteList",
		tcpRouteGVR:          "TCPRouteList",
		udpRouteGVR:          "UDPRouteList",
		gatewayGVR:           "GatewayList",
		httpRouteGVRv1beta1:  "HTTPRouteList",
		grpcRouteGVRv1alpha2: "GRPCRouteList",
		gatewayGVRv1beta1:    "GatewayList",
		referenceGrantGVR:        "ReferenceGrantList",
		referenceGrantGVRv1beta1: "ReferenceGrantList",
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, objects...)

	ksServer := &KubescapeMcpserver{
		s: server.NewMCPServer(
			"kubescape-test",
			"test",
			server.WithToolCapabilities(false),
			server.WithRecovery(),
		),
		k8sClient: &k8sinterface.KubernetesApi{DynamicClient: dyn},
	}
	createServiceExposureTools(ksServer)
	return ksServer
}

// findingPaths extracts the "paths" list from one service's finding in the
// analyze_service_exposure result -- each finding is {"paths": [...],
// "unclear": "..."} with "unclear" present only when set.
func findingPaths(t *testing.T, services map[string]any, name string) []any {
	t.Helper()
	finding, ok := services[name].(map[string]any)
	require.True(t, ok, "finding for %q must be an object", name)
	paths, _ := finding["paths"].([]any)
	return paths
}

func findingIsUnclear(t *testing.T, services map[string]any, name string) bool {
	t.Helper()
	finding, ok := services[name].(map[string]any)
	require.True(t, ok, "finding for %q must be an object", name)
	_, unclear := finding["unclear"]
	return unclear
}

func unstructuredService(namespace, name, serviceType string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   map[string]any{"name": name, "namespace": namespace},
		"spec":       map[string]any{"type": serviceType},
	}}
}

func unstructuredIngress(namespace, name, backendServiceName string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "Ingress",
		"metadata":   map[string]any{"name": name, "namespace": namespace},
		"spec": map[string]any{
			"defaultBackend": map[string]any{"service": map[string]any{"name": backendServiceName}},
		},
	}}
}

func TestAnalyzeServiceExposure_LoadBalancerServiceIsExposed(t *testing.T) {
	svc := unstructuredService("prod", "app", "LoadBalancer")
	ksServer := newServiceExposureTestServer(t, svc)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace":    "prod",
		"service_name": "app",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	services := parsed["services"].(map[string]any)
	paths := findingPaths(t, services, "app")
	require.Len(t, paths, 1)
	require.Equal(t, "LoadBalancer", paths[0].(map[string]any)["kind"])
}

func TestAnalyzeServiceExposure_ClusterIPWithNoIngressIsNotExposed(t *testing.T) {
	svc := unstructuredService("prod", "app", "ClusterIP")
	ksServer := newServiceExposureTestServer(t, svc)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace":    "prod",
		"service_name": "app",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	services := parsed["services"].(map[string]any)
	require.Empty(t, findingPaths(t, services, "app"))
	require.False(t, findingIsUnclear(t, services, "app"))
}

func TestAnalyzeServiceExposure_IngressExposesClusterIPService(t *testing.T) {
	svc := unstructuredService("prod", "app", "ClusterIP")
	ing := unstructuredIngress("prod", "web", "app")
	ksServer := newServiceExposureTestServer(t, svc, ing)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace":    "prod",
		"service_name": "app",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	services := parsed["services"].(map[string]any)
	paths := findingPaths(t, services, "app")
	require.Len(t, paths, 1)
	entry := paths[0].(map[string]any)
	require.Equal(t, "Ingress", entry["kind"])
	require.Equal(t, "prod/web", entry["source"])
}

func TestAnalyzeServiceExposure_OmittedServiceNameReportsEveryServiceInNamespace(t *testing.T) {
	svc1 := unstructuredService("prod", "app-one", "ClusterIP")
	svc2 := unstructuredService("prod", "app-two", "LoadBalancer")
	ksServer := newServiceExposureTestServer(t, svc1, svc2)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace": "prod",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	services := parsed["services"].(map[string]any)
	require.Len(t, services, 2)
	require.Empty(t, findingPaths(t, services, "app-one"))
	require.Len(t, findingPaths(t, services, "app-two"), 1)
}

func TestAnalyzeServiceExposure_MissingNamespaceReturnsError(t *testing.T) {
	ksServer := newServiceExposureTestServer(t)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{}))
	require.True(t, result.IsError)
}

func TestAnalyzeServiceExposure_MissingGatewayAPIIsNotFatal(t *testing.T) {
	svc := unstructuredService("prod", "app", "ClusterIP")
	ksServer := newServiceExposureTestServer(t, svc)

	// Simulate a real cluster without the Gateway API CRDs installed: List
	// against either GVR returns NotFound, not the panic
	// NewSimpleDynamicClientWithCustomListKinds produces for a genuinely
	// unregistered GVR (a testing-harness artifact, not real behavior).
	dyn := ksServer.k8sClient.DynamicClient.(*dynamicfake.FakeDynamicClient)
	notFound := func(gvr schema.GroupVersionResource) k8stesting.ReactionFunc {
		return func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewNotFound(gvr.GroupResource(), "")
		}
	}
	dyn.PrependReactor("list", httpRouteGVR.Resource, notFound(httpRouteGVR))
	dyn.PrependReactor("list", gatewayGVR.Resource, notFound(gatewayGVR))

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace":    "prod",
		"service_name": "app",
	}))
	require.False(t, result.IsError, "a cluster without the Gateway API installed must not fail the whole tool")
}

func TestAnalyzeServiceExposure_UnexpectedGatewayAPIListErrorIsFatal(t *testing.T) {
	svc := unstructuredService("prod", "app", "ClusterIP")
	ksServer := newServiceExposureTestServer(t, svc)

	dyn := ksServer.k8sClient.DynamicClient.(*dynamicfake.FakeDynamicClient)
	dyn.PrependReactor("list", httpRouteGVR.Resource, func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("connection refused")
	})

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace":    "prod",
		"service_name": "app",
	}))
	require.True(t, result.IsError, "a genuine list failure (not a missing-API shape) must surface as a tool error, not be silently swallowed")
}

func TestAnalyzeServiceExposure_HTTPRouteThroughGatewayExposesService(t *testing.T) {
	svc := unstructuredService("prod", "app", "ClusterIP")
	route := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata":   map[string]any{"name": "route", "namespace": "prod"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "gw"}},
			"rules":      []any{map[string]any{"backendRefs": []any{map[string]any{"name": "app"}}}},
		},
	}}
	gw := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "Gateway",
		"metadata":   map[string]any{"name": "gw", "namespace": "prod"},
		"spec":       map[string]any{"listeners": []any{map[string]any{"name": "http"}}},
	}}
	ksServer := newServiceExposureTestServer(t, svc, route)

	// NewSimpleDynamicClientWithCustomListKinds' constructor buckets initial
	// objects by guessing their resource from Kind via
	// meta.UnsafeGuessKindToResource, which applies an unconditional "y" ->
	// "ies" rule with no vowel check -- it guesses "Gateway" as "gatewaies",
	// not the real Gateway API plural "gateways" this test (and the real
	// production GVR) uses, so a Gateway object passed through the
	// constructor is silently bucketed under the wrong resource and never
	// found by a List against gatewayGVR. Adding it via an explicit Create
	// against the real GVR sidesteps the guess entirely.
	dyn := ksServer.k8sClient.DynamicClient
	_, err := dyn.Resource(gatewayGVR).Namespace("prod").Create(context.Background(), gw, metav1.CreateOptions{})
	require.NoError(t, err)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace":    "prod",
		"service_name": "app",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	services := parsed["services"].(map[string]any)
	paths := findingPaths(t, services, "app")
	require.Len(t, paths, 1)
	require.Equal(t, "HTTPRoute", paths[0].(map[string]any)["kind"])
}

// TestAnalyzeServiceExposure_GRPCRouteThroughGatewayExposesService covers
// the same topology as the HTTPRoute test above, but with a GRPCRoute --
// the core Gateway API kind Envoy Gateway (and similar gRPC-first
// deployments) use for their ingress paths. GRPCRoute carries the same
// parentRefs/hostnames/backendRefs shape as HTTPRoute, so a Service whose
// only ingress path is a GRPCRoute must report an ExposureGRPCRoute path,
// not a confident "not exposed".
func TestAnalyzeServiceExposure_GRPCRouteThroughGatewayExposesService(t *testing.T) {
	svc := unstructuredService("prod", "app", "ClusterIP")
	route := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "GRPCRoute",
		"metadata":   map[string]any{"name": "grpc-route", "namespace": "prod"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "gw"}},
			"rules":      []any{map[string]any{"backendRefs": []any{map[string]any{"name": "app"}}}},
		},
	}}
	gw := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "Gateway",
		"metadata":   map[string]any{"name": "gw", "namespace": "prod"},
		"spec":       map[string]any{"listeners": []any{map[string]any{"name": "grpc"}}},
	}}
	ksServer := newServiceExposureTestServer(t, svc, route)

	// See TestAnalyzeServiceExposure_HTTPRouteThroughGatewayExposesService for
	// why the Gateway is added via an explicit Create against the real GVR.
	dyn := ksServer.k8sClient.DynamicClient
	_, err := dyn.Resource(gatewayGVR).Namespace("prod").Create(context.Background(), gw, metav1.CreateOptions{})
	require.NoError(t, err)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace":    "prod",
		"service_name": "app",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	services := parsed["services"].(map[string]any)
	paths := findingPaths(t, services, "app")
	require.Len(t, paths, 1, "a Service exposed only via a GRPCRoute must not be reported as not exposed")
	require.Equal(t, "GRPCRoute", paths[0].(map[string]any)["kind"])
}

// TestAnalyzeServiceExposure_GRPCRouteV1alpha2OnlyClusterStillWorks covers
// the fallback against the actual legacy version: upstream served GRPCRoute
// as v1alpha2 through Gateway API v1.0 and promoted it directly to v1 in
// v1.1 -- no v1beta1 GRPCRoute ever existed. A cluster with a v1alpha2-only
// grpcroutes CRD 404s the v1 list attempt, and the v1alpha1 candidate must
// still surface the exposure path.
func TestAnalyzeServiceExposure_GRPCRouteV1alpha2OnlyClusterStillWorks(t *testing.T) {
	svc := unstructuredService("prod", "app", "ClusterIP")
	gw := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "Gateway",
		"metadata":   map[string]any{"name": "gw", "namespace": "prod"},
		"spec":       map[string]any{"listeners": []any{map[string]any{"name": "grpc"}}},
	}}
	ksServer := newServiceExposureTestServer(t, svc)

	// Serve grpcroutes only under v1alpha2: the reactor 404s the v1 list
	// attempt (a real cluster whose grpcroutes CRD predates the v1
	// graduation) and falls through for v1alpha2, which the fake client
	// serves from its registered list kind.
	dyn := ksServer.k8sClient.DynamicClient.(*dynamicfake.FakeDynamicClient)
	dyn.PrependReactor("list", "grpcroutes", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetResource().Version == "v1" {
			return true, nil, apierrors.NewNotFound(grpcRouteGVR.GroupResource(), "")
		}
		return false, nil, nil
	})
	route := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1alpha2",
		"kind":       "GRPCRoute",
		"metadata":   map[string]any{"name": "grpc-route", "namespace": "prod"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "gw"}},
			"rules":      []any{map[string]any{"backendRefs": []any{map[string]any{"name": "app"}}}},
		},
	}}
	_, err := dyn.Resource(grpcRouteGVRv1alpha2).Namespace("prod").Create(context.Background(), route, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = dyn.Resource(gatewayGVR).Namespace("prod").Create(context.Background(), gw, metav1.CreateOptions{})
	require.NoError(t, err)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace":    "prod",
		"service_name": "app",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	services := parsed["services"].(map[string]any)
	paths := findingPaths(t, services, "app")
	require.Len(t, paths, 1, "a v1alpha2-only GRPCRoute must still be found via the fallback")
	require.Equal(t, "GRPCRoute", paths[0].(map[string]any)["kind"])
}

func TestAnalyzeServiceExposure_TCPAndUDPRoutesExposeService(t *testing.T) {
	for _, tc := range []struct {
		kind     string
		protocol string
		port     int
		gvr      schema.GroupVersionResource
	}{
		{kind: "TCPRoute", protocol: "TCP", port: 8080, gvr: tcpRouteGVR},
		{kind: "UDPRoute", protocol: "UDP", port: 53, gvr: udpRouteGVR},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			svc := unstructuredService("prod", "app", "ClusterIP")
			svc.Object["spec"] = map[string]any{
				"type":  "ClusterIP",
				"ports": []any{map[string]any{"port": int64(tc.port), "protocol": tc.protocol}},
			}
			ksServer := newServiceExposureTestServer(t, svc)
			dyn := ksServer.k8sClient.DynamicClient
			route := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "gateway.networking.k8s.io/v1alpha2",
				"kind":       tc.kind,
				"metadata":   map[string]any{"name": "l4-route", "namespace": "prod"},
				"spec": map[string]any{
					"parentRefs": []any{map[string]any{"name": "gw"}},
					"rules":      []any{map[string]any{"backendRefs": []any{map[string]any{"name": "app", "port": int64(tc.port)}}}},
				},
			}}
			gw := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "gateway.networking.k8s.io/v1",
				"kind":       "Gateway",
				"metadata":   map[string]any{"name": "gw", "namespace": "prod"},
				"spec": map[string]any{"listeners": []any{map[string]any{
					"name": "l4", "protocol": tc.protocol, "port": int64(tc.port),
				}}},
			}}
			_, err := dyn.Resource(tc.gvr).Namespace("prod").Create(context.Background(), route, metav1.CreateOptions{})
			require.NoError(t, err)
			_, err = dyn.Resource(gatewayGVR).Namespace("prod").Create(context.Background(), gw, metav1.CreateOptions{})
			require.NoError(t, err)

			result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
				"namespace": "prod", "service_name": "app",
			}))
			require.False(t, result.IsError)
			var parsed map[string]any
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
			services := parsed["services"].(map[string]any)
			paths := findingPaths(t, services, "app")
			require.Len(t, paths, 1)
			path := paths[0].(map[string]any)
			require.Equal(t, tc.kind, path["kind"])
			require.Equal(t, "", path["host"], "L4 routes do not have HTTP host constraints")
			require.Equal(t, false, path["possible"], "an admitted route on a compatible listener is confirmed")
		})
	}
}

func TestAnalyzeServiceExposure_UnknownGatewayMarksRoutePossible(t *testing.T) {
	svc := unstructuredService("prod", "app", "ClusterIP")
	svc.Object["spec"] = map[string]any{
		"type":  "ClusterIP",
		"ports": []any{map[string]any{"port": int64(8080), "protocol": "TCP"}},
	}
	ksServer := newServiceExposureTestServer(t, svc)
	route := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1alpha2",
		"kind":       "TCPRoute",
		"metadata":   map[string]any{"name": "l4-route", "namespace": "prod"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "missing-gateway"}},
			"rules": []any{map[string]any{
				"backendRefs": []any{map[string]any{"name": "app", "port": int64(8080)}},
			}},
		},
	}}
	_, err := ksServer.k8sClient.DynamicClient.Resource(tcpRouteGVR).Namespace("prod").Create(context.Background(), route, metav1.CreateOptions{})
	require.NoError(t, err)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace": "prod", "service_name": "app",
	}))
	require.False(t, result.IsError)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	services := parsed["services"].(map[string]any)
	paths := findingPaths(t, services, "app")
	require.Len(t, paths, 1)
	path := paths[0].(map[string]any)
	require.Equal(t, "TCPRoute", path["kind"])
	require.Equal(t, true, path["possible"], "a route with an uncollected parent Gateway is only possible exposure")
}

// TestAnalyzeServiceExposure_CrossNamespaceGatewayWithAllowedRoutesFromAllExposesService
// exercises the dominant real-world Gateway API topology: the Gateway lives
// in an infra namespace (e.g. istio-system) with allowedRoutes.namespaces.from
// set to All, while the HTTPRoute and the Service it exposes live in an
// application namespace and reference the Gateway cross-namespace via
// parentRefs[].namespace. Querying analyze_service_exposure scoped to the
// app namespace must still find that Gateway -- it must not be listed only
// from the queried namespace.
func TestAnalyzeServiceExposure_CrossNamespaceGatewayWithAllowedRoutesFromAllExposesService(t *testing.T) {
	svc := unstructuredService("prod", "app", "ClusterIP")
	route := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata":   map[string]any{"name": "route", "namespace": "prod"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "gw", "namespace": "infra"}},
			"rules":      []any{map[string]any{"backendRefs": []any{map[string]any{"name": "app"}}}},
		},
	}}
	gw := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "Gateway",
		"metadata":   map[string]any{"name": "gw", "namespace": "infra"},
		"spec": map[string]any{"listeners": []any{map[string]any{
			"name":          "http",
			"allowedRoutes": map[string]any{"namespaces": map[string]any{"from": "All"}},
		}}},
	}}
	ksServer := newServiceExposureTestServer(t, svc, route)

	// See TestAnalyzeServiceExposure_HTTPRouteThroughGatewayExposesService for
	// why the Gateway is added via an explicit Create against the real GVR
	// rather than passed to the constructor.
	dyn := ksServer.k8sClient.DynamicClient
	_, err := dyn.Resource(gatewayGVR).Namespace("infra").Create(context.Background(), gw, metav1.CreateOptions{})
	require.NoError(t, err)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace":    "prod",
		"service_name": "app",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	services := parsed["services"].(map[string]any)
	paths := findingPaths(t, services, "app")
	require.Len(t, paths, 1, "the cross-namespace Gateway in infra must be found even though the query is scoped to prod")
	require.Equal(t, "HTTPRoute", paths[0].(map[string]any)["kind"])
}

func unstructuredServiceWithExternalIPs(namespace, name, serviceType string, externalIPs ...string) *unstructured.Unstructured {
	ips := make([]any, len(externalIPs))
	for i, ip := range externalIPs {
		ips[i] = ip
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   map[string]any{"name": name, "namespace": namespace},
		"spec":       map[string]any{"type": serviceType, "externalIPs": ips},
	}}
}

// TestAnalyzeServiceExposure_ExternalIPsExposesClusterIPService covers
// CVE-2020-8554: kube-proxy programs spec.externalIPs on every node
// regardless of spec.type, so a ClusterIP Service with externalIPs set is
// reachable from outside the cluster the same as a NodePort Service.
func TestAnalyzeServiceExposure_ExternalIPsExposesClusterIPService(t *testing.T) {
	svc := unstructuredServiceWithExternalIPs("prod", "app", "ClusterIP", "203.0.113.10")
	ksServer := newServiceExposureTestServer(t, svc)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace":    "prod",
		"service_name": "app",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	services := parsed["services"].(map[string]any)
	paths := findingPaths(t, services, "app")
	require.Len(t, paths, 1)
	require.Equal(t, "ExternalIP", paths[0].(map[string]any)["kind"])
}

// TestAnalyzeServiceExposure_CrossNamespaceBackendRefIsFlaggedUnclear
// exercises the real, working topology matthyx flagged as a non-blocking
// follow-up on #3648: an HTTPRoute living outside the queried namespace can
// name a Service as a backend via an explicit backendRef.namespace,
// authorized by a ReferenceGrant this package doesn't evaluate. That must
// not silently collapse into a confirmed "not exposed" -- the finding must
// carry an explicit unclear note.
func TestAnalyzeServiceExposure_CrossNamespaceBackendRefIsFlaggedUnclear(t *testing.T) {
	svc := unstructuredService("prod", "app", "ClusterIP")
	route := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata":   map[string]any{"name": "route", "namespace": "edge"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "gw"}},
			"rules":      []any{map[string]any{"backendRefs": []any{map[string]any{"name": "app", "namespace": "prod"}}}},
		},
	}}
	gw := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "Gateway",
		"metadata":   map[string]any{"name": "gw", "namespace": "edge"},
		"spec":       map[string]any{"listeners": []any{map[string]any{"name": "http"}}},
	}}
	ksServer := newServiceExposureTestServer(t, svc, route)

	// See TestAnalyzeServiceExposure_HTTPRouteThroughGatewayExposesService for
	// why the Gateway is added via an explicit Create against the real GVR.
	dyn := ksServer.k8sClient.DynamicClient
	_, err := dyn.Resource(gatewayGVR).Namespace("edge").Create(context.Background(), gw, metav1.CreateOptions{})
	require.NoError(t, err)
	// Without readable ReferenceGrants the reference can be neither confirmed
	// nor ruled out. (A successful, empty grant list is a definite "no": see
	// TestAnalyzeServiceExposure_ReferenceGrantOutcomes.)
	dyn.(*dynamicfake.FakeDynamicClient).PrependReactor("list", "referencegrants", forbidden(referenceGrantGVR))

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
		"namespace":    "prod",
		"service_name": "app",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	services := parsed["services"].(map[string]any)
	require.Empty(t, findingPaths(t, services, "app"), "this package does not confirm cross-namespace backendRefs into a path")
	require.True(t, findingIsUnclear(t, services, "app"), "an empty result here must not be read as a confirmed all-clear")
}

func TestAnalyzeServiceExposure_BackendRedirectDoesNotExposeService(t *testing.T) {
	for _, redirect := range []bool{false, true} {
		name := "forward"
		if redirect {
			name = "redirect"
		}
		t.Run(name, func(t *testing.T) {
			svc := unstructuredService("prod", "app", "ClusterIP")
			svc.Object["spec"].(map[string]any)["ports"] = []any{map[string]any{"port": int64(80)}}
			backend := map[string]any{"name": "app", "port": int64(80)}
			if redirect {
				backend["filters"] = []any{map[string]any{"type": "RequestRedirect", "requestRedirect": map[string]any{"hostname": "public.example.com", "statusCode": int64(302)}}}
			}
			route := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
				"metadata": map[string]any{"name": "route", "namespace": "prod"},
				"spec":     map[string]any{"parentRefs": []any{map[string]any{"name": "gw"}}, "rules": []any{map[string]any{"backendRefs": []any{backend}}}},
			}}
			gw := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
				"metadata": map[string]any{"name": "gw", "namespace": "prod"},
				"spec":     map[string]any{"listeners": []any{map[string]any{"name": "http", "protocol": "HTTP", "port": int64(80)}}},
			}}
			ksServer := newServiceExposureTestServer(t, svc, route)
			_, err := ksServer.k8sClient.DynamicClient.Resource(gatewayGVR).Namespace("prod").Create(context.Background(), gw, metav1.CreateOptions{})
			require.NoError(t, err)
			result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{"namespace": "prod", "service_name": "app"}))
			require.False(t, result.IsError)
			var parsed map[string]any
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
			services := parsed["services"].(map[string]any)
			require.False(t, findingIsUnclear(t, services, "app"))
			if redirect {
				require.Empty(t, findingPaths(t, services, "app"))
			} else {
				require.Len(t, findingPaths(t, services, "app"), 1)
			}
		})
	}
}

func TestAnalyzeServiceExposure_NilDynamicClientReturnsError(t *testing.T) {
	ksServer := &KubescapeMcpserver{
		s:         server.NewMCPServer("kubescape-test", "test", server.WithToolCapabilities(false)),
		k8sClient: &k8sinterface.KubernetesApi{},
	}
	createServiceExposureTools(ksServer)

	require.NotPanics(t, func() {
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
			"namespace":    "prod",
			"service_name": "app",
		}))
		require.True(t, result.IsError)
		var toolErr ToolError
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &toolErr))
		require.Equal(t, ErrCodeK8sClientError, toolErr.Code)
	})
}
