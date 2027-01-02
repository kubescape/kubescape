package mcpserver

import (
	"encoding/json"
	"testing"

	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	discoveryfake "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

var cniTestGVR = schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}

func cniTestDiscovery() *discoveryfake.FakeDiscovery {
	resource := metav1.APIResource{
		Name:       cniTestGVR.Resource,
		Kind:       "CiliumNetworkPolicy",
		Namespaced: true,
		Verbs:      metav1.Verbs{"list"},
	}
	fake := &discoveryfake.FakeDiscovery{Fake: &k8stesting.Fake{}}
	fake.Resources = []*metav1.APIResourceList{{GroupVersion: cniTestGVR.GroupVersion().String(), APIResources: []metav1.APIResource{resource}}}
	return fake
}

func TestReachabilityWithLiveCNIPolicy(t *testing.T) {
	policy := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": map[string]any{"namespace": "dst", "name": "test"}}}
	s := newReachabilityTestServer(unstructuredPod("src", "a", nil), unstructuredPod("dst", "b", nil), policy)
	result := registeredToolResult(t, dispatchRegisteredTool(t, s, "analyze_network_reachability", map[string]any{"source_namespace": "src", "source_pod": "a", "destination_namespace": "dst", "destination_pod": "b"}))
	require.False(t, result.IsError)
	var response map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &response))
	require.Equal(t, "unknown", response["verdict"])
	require.Equal(t, "allowed", response["egress"].(map[string]any)["verdict"])
	require.Equal(t, "unsupported-policy-may-apply", response["ingress"].(map[string]any)["uncertainty"].(map[string]any)["code"])
}

func TestExposureWithForbiddenCNIPolicies(t *testing.T) {
	s := newVulnExposureTestServer(t, []runtime.Object{unstructuredDeployment("team", "app", nil)}, vulnerabilityManifest("team", "m", "wlid://cluster-test/namespace-team/deployment-app", criticalMatch("CVE-2024-1")))
	dyn := s.k8sClient.DynamicClient.(*dynamicfake.FakeDynamicClient)
	dyn.PrependReactor("list", cniTestGVR.Resource, forbidden(cniTestGVR))
	result := registeredToolResult(t, dispatchRegisteredTool(t, s, "analyze_vulnerability_exposure", map[string]any{"namespace": "team"}))
	require.False(t, result.IsError)
	var response struct{ Findings []map[string]any }
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &response))
	require.Len(t, response.Findings, 1)
	for _, key := range []string{"exposure", "egress_exposure"} {
		require.Equal(t, "unknown", response.Findings[0][key])
		require.Equal(t, "open", response.Findings[0]["network_policy_"+key])
		require.Equal(t, "unsupported-policy-source-not-verified", response.Findings[0][key+"_uncertainty"].(map[string]any)["code"])
	}
}

// A network policy source that could not be read leaves the exposure unknown
// for this run only, so what_to_fix_first says so: prioritize --format sarif
// refuses an exposure-filtered report then. A source that was read is not a
// gap.
func TestWhatToFixFirstForbiddenCNIPoliciesAreAnExposureGap(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{workloadReport("team", "app", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "openssl", ""))}
	objects := []runtime.Object{unstructuredDeployment("team", "app", nil)}
	out := callWhatToFixFirst(t, reports, objects, map[string]any{}, func(d *dynamicfake.FakeDynamicClient) {
		d.PrependReactor("list", cniTestGVR.Resource, forbidden(cniTestGVR))
	})
	require.Len(t, out.Items, 1)
	require.Equal(t, "unknown", out.Items[0].Exposure.Value)
	require.True(t, out.ExposureIncomplete)

	out = callWhatToFixFirst(t, reports, objects, map[string]any{})
	require.False(t, out.ExposureIncomplete)
}
