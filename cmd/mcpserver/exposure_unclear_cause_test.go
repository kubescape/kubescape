package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

// unrenderedHostRoute is in the Service's own namespace, so no ReferenceGrant
// is involved; only its hostname is still a placeholder.
func unrenderedHostRoute() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata":   map[string]any{"name": "route", "namespace": "prod"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "gw"}},
			"hostnames":  []any{"app.${CLUSTER_DOMAIN}"},
			"rules":      []any{map[string]any{"backendRefs": []any{map[string]any{"name": "web-svc"}}}},
		},
	}}
}

// mirrorFromOtherNamespaceRoute is in the Service's own namespace and mirrors
// to it, but forwards to a backend in another one. Only that backend needs a
// ReferenceGrant.
func mirrorFromOtherNamespaceRoute() *unstructured.Unstructured {
	route := unrenderedHostRoute()
	route.Object["spec"].(map[string]any)["rules"] = []any{map[string]any{"backendRefs": []any{map[string]any{
		"name": "primary", "namespace": "backend",
		"filters": []any{map[string]any{
			"type":          "RequestMirror",
			"requestMirror": map[string]any{"backendRef": map[string]any{"name": "web-svc"}},
		}},
	}}}}
	return route
}

// The three tools must point at the backend that needs the grant, not at the
// mirror target they report on.
func TestExposureToolsNameTheMirroringBackend(t *testing.T) {
	objects := func() []runtime.Object {
		return []runtime.Object{
			unstructuredDeployment("prod", "web", map[string]any{"app": "web"}),
			unstructuredServiceWithSelector("prod", "web-svc", "ClusterIP", map[string]any{"app": "web"}),
			mirrorFromOtherNamespaceRoute(),
		}
	}
	forbidGrants := func(d *dynamicfake.FakeDynamicClient) {
		d.PrependReactor("list", "referencegrants", forbidden(referenceGrantGVR))
	}
	assertNamesBackend := func(t *testing.T, text string) {
		t.Helper()
		t.Log(text)
		assert.Contains(t, text, "from a backend in another namespace")
		assert.Contains(t, text, "to use that backend")
		assert.NotContains(t, text, "cross-namespace Gateway API")
		assert.NotContains(t, text, "route in another namespace")
	}

	t.Run("analyze_service_exposure", func(t *testing.T) {
		ksServer := newServiceExposureTestServer(t, objects()...)
		forbidGrants(ksServer.k8sClient.DynamicClient.(*dynamicfake.FakeDynamicClient))
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
			"namespace": "prod", "service_name": "web-svc",
		}))
		require.False(t, result.IsError)
		var parsed struct {
			Services map[string]struct {
				Unclear string `json:"unclear"`
			} `json:"services"`
		}
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
		note := parsed.Services["web-svc"].Unclear
		assertNamesBackend(t, note)
		assert.Contains(t, note, "the mirror to this Service needs no grant of its own")
		assert.Contains(t, note, "hostname")
	})

	t.Run("analyze_vulnerability_exposure", func(t *testing.T) {
		manifest := vulnerabilityManifest("prod", "web-manifest", grantWlid, criticalMatch("CVE-2024-1"))
		ksServer := newVulnExposureTestServer(t, objects(), manifest)
		forbidGrants(ksServer.k8sClient.DynamicClient.(*dynamicfake.FakeDynamicClient))
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_vulnerability_exposure", map[string]any{}))
		require.False(t, result.IsError)
		var parsed struct {
			Warnings []string `json:"warnings"`
		}
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
		var grantWarnings []string
		for _, w := range parsed.Warnings {
			if strings.Contains(w, "workload prod/") && strings.Contains(w, "ReferenceGrant") {
				grantWarnings = append(grantWarnings, w)
			}
		}
		require.Len(t, grantWarnings, 1, "%v", parsed.Warnings)
		assertNamesBackend(t, grantWarnings[0])
	})

	t.Run("what_to_fix_first", func(t *testing.T) {
		report := workloadReport("prod", "web", "sha-web", false, "", wtffMatch("CVE-1", "Critical", "openssl", ""))
		out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{report}, objects(), map[string]any{}, forbidGrants)
		require.Len(t, out.Items, 1)
		require.Equal(t, "unknown", out.Items[0].Exposure.Value)
		assertNamesBackend(t, out.Items[0].Exposure.Reason)
		assert.Contains(t, out.Items[0].Exposure.Reason, "hostname")
	})
}

func assertNamesHostname(t *testing.T, text string) {
	t.Helper()
	assert.Contains(t, text, "hostname")
	assert.NotContains(t, text, "ReferenceGrant")
}

func TestExposureToolsNameTheRejectedHostname(t *testing.T) {
	base := func() []runtime.Object {
		return []runtime.Object{
			unstructuredDeployment("prod", "web", map[string]any{"app": "web"}),
			unstructuredServiceWithSelector("prod", "web-svc", "ClusterIP", map[string]any{"app": "web"}),
			unrenderedHostRoute(),
		}
	}

	t.Run("analyze_service_exposure", func(t *testing.T) {
		ksServer := newServiceExposureTestServer(t, base()...)
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_service_exposure", map[string]any{
			"namespace": "prod", "service_name": "web-svc",
		}))
		require.False(t, result.IsError)
		var parsed map[string]any
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
		finding := parsed["services"].(map[string]any)["web-svc"].(map[string]any)
		note, _ := finding["unclear"].(string)
		assertNamesHostname(t, note)
	})

	report := workloadReport("prod", "web", "sha-web", false, "", wtffMatch("CVE-1", "Critical", "openssl", ""))

	t.Run("what_to_fix_first", func(t *testing.T) {
		out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{report}, base(), map[string]any{})
		require.Len(t, out.Items, 1)
		require.Equal(t, "unknown", out.Items[0].Exposure.Value)
		assertNamesHostname(t, out.Items[0].Exposure.Reason)
		// The next run gives the same answer: no read failed.
		require.False(t, out.ExposureIncomplete)
	})

	// A rejected hostname next to an unchecked grant must report both causes.
	t.Run("both causes", func(t *testing.T) {
		out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{report}, append(base(), crossNamespaceRoute()), map[string]any{},
			func(d *dynamicfake.FakeDynamicClient) {
				_, err := d.Resource(gatewayGVR).Namespace("edge").Create(context.Background(), grantTestGateway(), metav1.CreateOptions{})
				require.NoError(t, err)
				d.PrependReactor("list", "referencegrants", forbidden(referenceGrantGVR))
			})
		require.Len(t, out.Items, 1)
		reason := out.Items[0].Exposure.Reason
		require.True(t, strings.Contains(reason, "hostname") && strings.Contains(reason, "ReferenceGrant"), reason)
		// The ReferenceGrant list failed.
		require.True(t, out.ExposureIncomplete)
	})

	t.Run("analyze_vulnerability_exposure", func(t *testing.T) {
		manifest := vulnerabilityManifest("prod", "web-manifest", grantWlid, criticalMatch("CVE-2024-1"))
		ksServer := newVulnExposureTestServer(t, base(), manifest)
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_vulnerability_exposure", map[string]any{}))
		require.False(t, result.IsError)
		var parsed map[string]any
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
		warnings, _ := parsed["warnings"].([]any)
		var routeWarnings []string
		for _, w := range warnings {
			if s, _ := w.(string); strings.Contains(s, "workload prod/") {
				routeWarnings = append(routeWarnings, s)
			}
		}
		require.Len(t, routeWarnings, 1, "%v", warnings)
		assertNamesHostname(t, routeWarnings[0])
	})
}
