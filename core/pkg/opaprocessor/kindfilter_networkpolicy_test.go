package opaprocessor

import (
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resourcehandler"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	discoveryfake "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubernetesfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/kubernetes/scheme"
)

// Each policy selects a different Deployment, so one policy kind cannot mask
// the loss of another. The fourth Deployment has no matching policy.
func networkPolicyTestCluster(t *testing.T) *resourcehandler.K8sResourceHandler {
	t.Helper()
	selector := func(app string) map[string]any {
		return map[string]any{"matchLabels": map[string]any{"app": app}}
	}
	var objects []runtime.Object
	add := func(apiVersion, kind, namespace, name string, spec map[string]any) {
		obj := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
		obj.SetAPIVersion(apiVersion)
		obj.SetKind(kind)
		obj.SetName(name)
		obj.SetNamespace(namespace)
		objects = append(objects, obj)
	}
	for _, name := range []string{"web", "cilium", "clusterwide", "uncovered"} {
		add("apps/v1", "Deployment", "team-a", name, map[string]any{
			"selector": selector(name),
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"app": name}},
				"spec":     map[string]any{"containers": []any{map[string]any{"name": "web", "image": "web"}}},
			},
		})
	}
	add("networking.k8s.io/v1", "NetworkPolicy", "team-a", "web-restrict", map[string]any{
		"podSelector": selector("web"), "policyTypes": []any{"Ingress", "Egress"},
	})
	add("cilium.io/v2", "CiliumNetworkPolicy", "team-a", "cilium-restrict", map[string]any{
		"endpointSelector": selector("cilium"), "ingress": []any{},
	})
	add("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "cluster-restrict", map[string]any{
		"endpointSelector": selector("clusterwide"), "egress": []any{},
	})

	client := kubernetesfake.NewClientset()
	discovery := client.Discovery().(*discoveryfake.FakeDiscovery)
	builtins, err := k8sinterface.GetResourceListMock()
	require.NoError(t, err)
	discovery.Resources = append(builtins, &metav1.APIResourceList{
		GroupVersion: "cilium.io/v2",
		APIResources: []metav1.APIResource{
			{Name: "ciliumnetworkpolicies", Kind: "CiliumNetworkPolicy", Namespaced: true},
			{Name: "ciliumclusterwidenetworkpolicies", Kind: "CiliumClusterwideNetworkPolicy"},
		},
	})
	api := &k8sinterface.KubernetesApi{
		KubernetesClient: client,
		DiscoveryClient:  discovery,
		DynamicClient:    dynamicfake.NewSimpleDynamicClient(scheme.Scheme, objects...),
		Context:          t.Context(),
	}
	return resourcehandler.NewK8sResourceHandler(t.Context(), api, nil, nil, "test-cluster")
}

func TestKindFilterNetworkPolicyVerdicts(t *testing.T) {
	k8sinterface.InitializeMapResourcesMock()
	controls := []reporthandling.Control{
		loadLibraryControl(t, "C-0260-missingnetworkpolicy.json"),
		loadLibraryControl(t, "C-0030-ingressandegressblocked.json"),
	}
	frameworks := []reporthandling.Framework{{Controls: controls}}
	const deployPrefix = "apps/v1/team-a/Deployment/"
	const policyID = "networking.k8s.io/v1/team-a/NetworkPolicy/web-restrict"
	wantVerdicts := map[string]string{
		deployPrefix + "web":         "passed",
		deployPrefix + "cilium":      "passed",
		deployPrefix + "clusterwide": "passed",
		deployPrefix + "uncovered":   "failed",
	}
	workloads := keysOf(wantVerdicts)
	for _, mode := range []string{"eager", "streaming"} {
		t.Run(mode, func(t *testing.T) {
			scan := func(t *testing.T, info *cautils.ScanInfo) *OPAProcessor {
				t.Helper()
				ctx := t.Context()
				handler := networkPolicyTestCluster(t)
				session := cautils.NewOPASessionObj(ctx, frameworks, nil, info, nil)
				opap := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test-cluster", "", "", false, nil)
				progress := cautils.NewProgressHandler("")
				if mode == "eager" {
					require.NoError(t, resourcehandler.CollectResources(ctx, handler, session, info))
					require.NoError(t, opap.ProcessRulesListener(ctx, progress))
				} else {
					batches, errs, expected, err := handler.StreamResourcesBatches(ctx, session, info)
					require.NoError(t, err)
					require.NoError(t, opap.ProcessWithStreaming(ctx, batches, errs, progress, expected))
				}
				return opap
			}

			baseline := scan(t, &cautils.ScanInfo{})
			for _, control := range controls {
				for id, want := range wantVerdicts {
					require.Equal(t, want, controlStatus(t, baseline, id, control.ControlID), "%s %s", control.ControlID, id)
				}
			}
			for _, tc := range []struct {
				name    string
				info    cautils.ScanInfo
				targets []string
			}{
				{"include Deployments", cautils.ScanInfo{IncludeKinds: "Deployment"}, workloads},
				{"exclude policies", cautils.ScanInfo{ExcludeKinds: "NetworkPolicy,CiliumNetworkPolicy,CiliumClusterwideNetworkPolicy"}, workloads},
				{"include a policy", cautils.ScanInfo{IncludeKinds: "Deployment,NetworkPolicy"}, append([]string{policyID}, workloads...)},
			} {
				t.Run(tc.name, func(t *testing.T) {
					got := scan(t, &tc.info)
					assert.ElementsMatch(t, tc.targets, got.GetCatalog().ListIDs())
					assert.ElementsMatch(t, tc.targets, keysOf(got.ResourcesResult))
					assert.Equal(t, map[string]int{"team-a": len(tc.targets)}, got.Metadata.ContextMetadata.ClusterContextMetadata.MapNamespaceToNumberOfResources)
					for _, control := range controls {
						for _, id := range workloads {
							want := controlStatus(t, baseline, id, control.ControlID)
							assert.Equal(t, want, controlStatus(t, got, id, control.ControlID), "%s %s", control.ControlID, id)
						}
						summary := got.Report.SummaryDetails.Controls[control.ControlID]
						assert.Equal(t, len(tc.targets), summary.StatusCounters.All())
					}
				})
			}
		})
	}
}
