package opaprocessor

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resourcehandler"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	reportv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestControllerChildRuleResults(t *testing.T) {
	k8sinterface.InitializeMapResourcesMock()
	ctx := context.Background()
	// A custom framework can match both kinds but fail only a particular Pod.
	rule := reporthandling.PolicyRule{
		RuleLanguage: reporthandling.RegoLanguage,
		Match: []reporthandling.RuleMatchObjects{{
			APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod", "ReplicationController"},
		}},
		Rule: `package armo_builtins
		import rego.v1
		deny contains res if {
			pod := input[_]
			pod.kind == "Pod"
			pod.metadata.name == "distinct"
			pod.spec.hostPID
			res := {"alertMessage":"hostPID on Pod", "alertScore":5, "packagename":"armo_builtins",
				"reviewPaths":["spec.hostPID"], "alertObject":{"k8sApiObjects":[pod]}}
		}`,
	}
	rule.Name = "pod-host-pid"
	control := reporthandling.Control{ControlID: "C-TEST", BaseScore: 5, Rules: []reporthandling.PolicyRule{rule}}
	control.Name = "Pod-specific hostPID"
	framework := reporthandling.Framework{Controls: []reporthandling.Control{control}}
	framework.Name = "custom"
	for _, mode := range []string{"eager", "streaming"} {
		t.Run(mode, func(t *testing.T) {
			controller := mustWorkload(t, `{"apiVersion":"v1","kind":"ReplicationController","metadata":{"name":"parent","namespace":"default","uid":"rc-uid"},"spec":{"template":{"spec":{"hostPID":true}}}}`)
			child := mustWorkload(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"distinct","namespace":"default","ownerReferences":[{"apiVersion":"v1","kind":"ReplicationController","name":"parent","uid":"rc-uid","controller":true}]},"spec":{"hostPID":true}}`)
			sibling := (&unstructured.Unstructured{Object: child.GetObject()}).DeepCopy()
			sibling.SetName("equivalent")
			client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), &unstructured.Unstructured{Object: controller.GetObject()}, &unstructured.Unstructured{Object: child.GetObject()}, sibling)
			client.PrependReactor("list", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
				if action.GetNamespace() == "denied" {
					return true, nil, fmt.Errorf("forbidden in denied")
				}
				return false, nil, nil
			})
			typed := kubefake.NewClientset()
			typed.Resources = []*metav1.APIResourceList{{GroupVersion: "v1", APIResources: []metav1.APIResource{
				{Name: "pods", Kind: "Pod", Namespaced: true, Verbs: metav1.Verbs{"list"}},
				{Name: "replicationcontrollers", Kind: "ReplicationController", Namespaced: true, Verbs: metav1.Verbs{"list"}},
			}}}
			handler := resourcehandler.NewK8sResourceHandler(ctx, &k8sinterface.KubernetesApi{
				KubernetesClient: typed, DynamicClient: client, DiscoveryClient: typed.Discovery(), Context: ctx,
			}, nil, nil, "test")
			info := &cautils.ScanInfo{IncludeNamespaces: "default,denied"}
			session := cautils.NewOPASessionObj(ctx, []reporthandling.Framework{framework}, nil, info, nil)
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
			t.Logf("evaluated %v, partial Pod LIST failures %d", slices.Sorted(maps.Keys(session.ResourcesResult)), len(session.PartialGVRFailures))
			assert.NotContains(t, session.InfoMap, "/v1/pods")
			require.Len(t, session.PartialGVRFailures, 1, "the denied Pod LIST is partial even when its successful results match the controller template")
			assert.Equal(t, "/v1/pods", session.PartialGVRFailures[0].GVR)
			require.Contains(t, session.ResourcesResult, child.GetID(), "the Pod-only finding must survive")
			require.Contains(t, session.ResourcesResult, controller.GetID())
			assert.Equal(t, apis.StatusFailed, session.ResourcesResult[child.GetID()].AssociatedControls[0].ResourceAssociatedRules[0].Status)
			assert.Equal(t, apis.StatusPassed, session.ResourcesResult[controller.GetID()].AssociatedControls[0].ResourceAssociatedRules[0].Status)
			assert.Equal(t, []string{child.GetID()}, session.K8SResources["/v1/pods"])
			require.Len(t, session.ResourcesResult, 2, "equivalent passing Pod must collapse into its passing controller")

		})
	}
}
