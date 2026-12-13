package resourcehandler

import (
	"context"
	"maps"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	discoveryfake "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	fakeclientset "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const kindFilterNetworkPolicyRule = `package armo_builtins

deny[msga] {
	workload := input[_]
	workload.kind == "Deployment"
	not selected(workload)
	msga := {
		"alertMessage": "no network policy selects the workload",
		"packagename": "armo_builtins",
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [workload]}
	}
}

selected(workload) {
	policy := input[_]
	policy.metadata.namespace == workload.metadata.namespace
	policy.spec.podSelector.matchLabels.app == workload.spec.template.metadata.labels.app
}

selected(workload) {
	policy := input[_]
	policy.apiVersion == "cilium.io/v2"
	policy.spec.endpointSelector.matchLabels.app == workload.spec.template.metadata.labels.app
}
`

func TestKindFilterKeepsNetworkPolicyVerdicts(t *testing.T) {
	k8sinterface.InitializeMapResourcesMock()
	for _, policy := range []struct {
		gvr       schema.GroupVersionResource
		kind      string
		namespace string
		selector  string
	}{
		{schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}, "NetworkPolicy", "team-a", "podSelector"},
		{schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}, "CiliumNetworkPolicy", "team-a", "endpointSelector"},
		{schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"}, "CiliumClusterwideNetworkPolicy", "", "endpointSelector"},
	} {
		for _, path := range []string{"eager", "streaming"} {
			t.Run(policy.kind+"/"+path, func(t *testing.T) {
				ctx := context.Background()
				appLabels := map[string]any{"app": "web"}
				deploy := labelledObject("apps/v1", "Deployment", "team-a", "web", nil)
				deploy.GetObject()["spec"] = map[string]any{"template": map[string]any{
					"metadata": map[string]any{"labels": appLabels},
					"spec":     map[string]any{"containers": []any{map[string]any{"name": "app", "image": "app"}}},
				}}
				netpol := labelledObject(policy.gvr.GroupVersion().String(), policy.kind, policy.namespace, "restrict", nil)
				netpol.GetObject()["spec"] = map[string]any{policy.selector: map[string]any{"matchLabels": appLabels}}

				rule := mockRule("network-policy", []reporthandling.RuleMatchObjects{
					{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}},
					{APIGroups: []string{policy.gvr.Group}, APIVersions: []string{policy.gvr.Version}, Resources: []string{policy.kind}},
				}, kindFilterNetworkPolicyRule)
				rule.RuleDependencies = nil
				control := mockControl("network-policy", []reporthandling.PolicyRule{rule})
				control.ControlID = "C-0260"
				discovery := &discoveryfake.FakeDiscovery{Fake: &k8stesting.Fake{Resources: []*metav1.APIResourceList{
					{GroupVersion: "apps/v1", APIResources: []metav1.APIResource{
						{Name: "deployments", Kind: "Deployment", Namespaced: true, Verbs: metav1.Verbs{"list"}},
					}},
					{GroupVersion: policy.gvr.GroupVersion().String(), APIResources: []metav1.APIResource{
						{Name: policy.gvr.Resource, Kind: policy.kind, Namespaced: policy.namespace != "", Verbs: metav1.Verbs{"list"}},
					}},
				}}}
				listKinds := maps.Clone(testGVRToListKind)
				listKinds[policy.gvr] = policy.kind + "List"
				run := func(scanInfo *cautils.ScanInfo) *opaprocessor.OPAProcessor {
					client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds,
						&unstructured.Unstructured{Object: deploy.GetObject()}, &unstructured.Unstructured{Object: netpol.GetObject()})
					k8s := &k8sinterface.KubernetesApi{
						KubernetesClient: fakeclientset.NewClientset(),
						DynamicClient:    client,
						DiscoveryClient:  discovery,
					}
					handler := NewK8sResourceHandler(ctx, k8s, nil, nil, "test-cluster")
					frameworks := []reporthandling.Framework{*mockFramework("network-policy", []reporthandling.Control{control})}
					session := cautils.NewOPASessionObj(ctx, frameworks, nil, scanInfo, nil)
					opap := opaprocessor.NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
					if path == "eager" {
						require.NoError(t, CollectResources(ctx, handler, session, scanInfo))
						require.NoError(t, opap.ProcessRulesListener(ctx, cautils.NewProgressHandler("")))
					} else {
						batches, errs, expected, err := handler.StreamResourcesBatches(ctx, session, scanInfo)
						require.NoError(t, err)
						require.NoError(t, opap.ProcessWithStreaming(ctx, batches, errs, cautils.NewProgressHandler(""), expected))
					}
					return opap
				}

				unfiltered := run(&cautils.ScanInfo{})
				want := controlStatusOf(unfiltered, deploy.GetID(), control.ControlID)
				require.Equal(t, "passed", want, "the unfiltered workload is selected by the policy")
				_, found := unfiltered.GetCatalog().Get(netpol.GetID())
				require.True(t, found, "the unfiltered catalog contains the policy")

				for _, filter := range []struct {
					name string
					scan cautils.ScanInfo
				}{
					{"include", cautils.ScanInfo{IncludeKinds: "Deployment"}},
					{"exclude", cautils.ScanInfo{ExcludeKinds: policy.kind}},
				} {
					t.Run(filter.name, func(t *testing.T) {
						filtered := run(&filter.scan)
						assert.Equal(t, want, controlStatusOf(filtered, deploy.GetID(), control.ControlID))
						assert.NotContains(t, filtered.ResourcesResult, netpol.GetID())
						_, found := filtered.GetCatalog().Get(netpol.GetID())
						assert.False(t, found, "the excluded policy is not in the report catalog")
						assert.Equal(t, map[string]int{"team-a": 1}, filtered.Metadata.ContextMetadata.ClusterContextMetadata.MapNamespaceToNumberOfResources)
					})
				}
			})
		}
	}
}
