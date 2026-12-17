package opaprocessor

import (
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resourcehandler"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	reportv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

func TestControllerChildReviewReport(t *testing.T) {
	k8sinterface.InitializeMapResourcesMock()
	ctx := context.Background()
	rule := reporthandling.PolicyRule{
		RuleLanguage: reporthandling.RegoLanguage,
		Match:        []reporthandling.RuleMatchObjects{{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod", "ReplicationController"}}},
		Rule: `package armo_builtins
          import rego.v1
          deny contains res if {
             pod := input[_]
             pod.kind == "Pod"
             pod.metadata.name == "unrelated"
             res := {"alertMessage":"fixture excludes unrelated Pod", "alertScore":5, "packagename":"armo_builtins",
                "reviewPaths":["metadata.name"], "alertObject":{"k8sApiObjects":[pod]}}
          }`,
	}
	rule.Name = "fixture-pod-name"
	control := reporthandling.Control{ControlID: "C-TEST", BaseScore: 5, Rules: []reporthandling.PolicyRule{rule}}
	control.Name = "Fixture Pod name"
	framework := reporthandling.Framework{Controls: []reporthandling.Control{control}}
	framework.Name = "custom"
	for _, mode := range []string{"eager", "streaming"} {
		for _, scope := range []string{"named", "webhook", "admission-inputs"} {
			t.Run(mode+"/"+scope, func(t *testing.T) {
				controller := mustWorkload(t, `{"apiVersion":"v1","kind":"ReplicationController","metadata":{"name":"parent","namespace":"default","uid":"rc-uid"},"spec":{"template":{"spec":{"containers":[{"name":"app","image":"example.invalid/app"}]}}}}`)
				sibling := mustWorkload(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"equivalent","namespace":"default","ownerReferences":[{"apiVersion":"v1","kind":"ReplicationController","name":"parent","uid":"rc-uid","controller":true}]},"spec":{"containers":[{"name":"app","image":"example.invalid/app"}]}}`)
				unrelated := mustWorkload(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"unrelated","namespace":"default","ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"other","uid":"other-uid","controller":true}]},"spec":{"containers":[{"name":"app","image":"example.invalid/app"}]}}`)
				unrelatedObj := &unstructured.Unstructured{Object: unrelated.GetObject()}
				objects := []runtime.Object{&unstructured.Unstructured{Object: controller.GetObject()}, unrelatedObj}
				if scope == "webhook" {
					unrelatedObj.SetOwnerReferences(nil)
					objects = append(objects, &unstructured.Unstructured{Object: sibling.GetObject()})
				}
				if scope == "admission-inputs" {
					objects = []runtime.Object{
						&unstructured.Unstructured{Object: controller.GetObject()},
						&unstructured.Unstructured{Object: sibling.GetObject()},
					}
				}
				admissionGV := schema.GroupVersion{Group: "admissionregistration.k8s.io", Version: "v1"}
				if scope == "admission-inputs" {
					objects = append(objects, &unstructured.Unstructured{Object: map[string]any{
						"apiVersion": admissionGV.String(),
						"kind":       "ValidatingAdmissionPolicy",
						"metadata":   map[string]any{"name": "fixture"},
					}})
				}
				client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
					{Version: "v1", Resource: "pods"}:                             "PodList",
					{Version: "v1", Resource: "replicationcontrollers"}:           "ReplicationControllerList",
					admissionGV.WithResource("validatingadmissionpolicies"):       "ValidatingAdmissionPolicyList",
					admissionGV.WithResource("validatingadmissionpolicybindings"): "ValidatingAdmissionPolicyBindingList",
					admissionGV.WithResource("validatingwebhookconfigurations"):   "ValidatingWebhookConfigurationList",
					admissionGV.WithResource("mutatingwebhookconfigurations"):     "MutatingWebhookConfigurationList",
				}, objects...)
				typed := kubefake.NewClientset()
				typed.Resources = []*metav1.APIResourceList{{GroupVersion: "v1", APIResources: []metav1.APIResource{
					{Name: "pods", Kind: "Pod", Namespaced: true, Verbs: metav1.Verbs{"list"}},
					{Name: "replicationcontrollers", Kind: "ReplicationController", Namespaced: true, Verbs: metav1.Verbs{"get", "list"}},
				}}, {GroupVersion: admissionGV.String(), APIResources: []metav1.APIResource{
					{Name: "validatingadmissionpolicies", Kind: "ValidatingAdmissionPolicy", Verbs: metav1.Verbs{"list"}},
					{Name: "validatingadmissionpolicybindings", Kind: "ValidatingAdmissionPolicyBinding", Verbs: metav1.Verbs{"list"}},
					{Name: "validatingwebhookconfigurations", Kind: "ValidatingWebhookConfiguration", Verbs: metav1.Verbs{"list"}},
					{Name: "mutatingwebhookconfigurations", Kind: "MutatingWebhookConfiguration", Verbs: metav1.Verbs{"list"}},
				}}}
				handler := resourcehandler.NewK8sResourceHandler(ctx, &k8sinterface.KubernetesApi{KubernetesClient: typed, DynamicClient: client, DiscoveryClient: typed.Discovery(), Context: ctx}, nil, nil, "test")
				info := &cautils.ScanInfo{IncludeNamespaces: "default"}
				if scope == "named" {
					info.ScanObject = &objectsenvelopes.ScanObject{ApiVersion: "v1", Kind: "ReplicationController", Metadata: objectsenvelopes.ScanObjectMetadata{Name: "parent", Namespace: "default"}}
				}
				scanFramework := framework
				if scope == "admission-inputs" {
					uniformRule := rule
					uniformRule.Rule = `package armo_builtins
						import rego.v1
						deny contains result if {
							workload := input[_]
							result := {"alertMessage": "fixture finding", "alertScore": 5, "packagename": "armo_builtins",
								"alertObject": {"k8sApiObjects": [workload]}}
						}`
					uniformControl := control
					uniformControl.Rules = []reporthandling.PolicyRule{uniformRule}
					scanFramework.Controls = []reporthandling.Control{uniformControl}
				}
				session := cautils.NewOPASessionObj(ctx, []reporthandling.Framework{scanFramework}, nil, info, nil)
				session.Metadata.ContextMetadata.ClusterContextMetadata = &reportv2.ClusterMetadata{}
				progress := cautils.NewProgressHandler("")
				if mode == "eager" {
					require.NoError(t, resourcehandler.CollectResources(ctx, handler, session, info))
					processor := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
					require.NoError(t, processor.ProcessRulesListener(ctx, progress))
				} else {
					batches, failures, count, err := handler.StreamResourcesBatches(ctx, session, info)
					require.NoError(t, err)
					processor := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
					require.NoError(t, processor.ProcessWithStreaming(ctx, batches, failures, progress, count))
				}
				reported := slices.Sorted(maps.Keys(session.ResourcesResult))
				if scope == "named" {
					t.Logf("named scan reported: %v", reported)
					assert.Equal(t, []string{controller.GetID()}, reported)
					return
				}
				if scope == "admission-inputs" {
					coverageInputs := session.CollectFailingVAPResources(&session.Report.SummaryDetails)["C-TEST"]
					ids := make([]string, 0, len(coverageInputs))
					for _, item := range coverageInputs {
						ids = append(ids, item.ResourceID)
					}
					t.Logf("compliance reported: %v; admission inputs: %v", reported, ids)
					require.Equal(t, []string{controller.GetID()}, reported)
					require.ElementsMatch(t, []string{controller.GetID(), sibling.GetID()}, ids)
					return
				}
				coverage := resultshandling.BuildWebhookCoverage(session, info)
				require.NotNil(t, coverage)
				names := make([]string, 0, len(coverage.Workloads))
				for _, workload := range coverage.Workloads {
					names = append(names, workload.Name)
				}
				slices.Sort(names)
				t.Logf("compliance reported: %v; webhook subjects: %v", reported, names)
				assert.Equal(t, []string{"equivalent", "parent", "unrelated"}, names)
			})
		}
	}
}
