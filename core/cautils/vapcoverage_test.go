package cautils

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestCollectFailingVAPResourcesIncludesRepresentedChild(t *testing.T) {
	child := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "fixture", "namespace": "testing", "labels": map[string]any{"app": "demo"}},
	})
	id := child.GetID()
	session := &OPASessionObj{
		VAPPolicies: []unstructured.Unstructured{{}},
		ResourcesResult: map[string]resourcesresults.Result{
			id: {ResourceID: id, AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				{ControlID: "C-0001", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed}},
				{ControlID: "C-0002", Status: apis.StatusInfo{InnerStatus: apis.StatusPassed}},
			}},
		},
	}
	session.SetCatalog(NewMapResourceCatalog(map[string]workloadinterface.IMetadata{id: child}))
	session.RetainDeduplicatedVAPResource(id)
	session.SetCatalog(NewMapResourceCatalog(nil))
	delete(session.ResourcesResult, id)

	failing := session.CollectFailingVAPResources(nil)
	require.Len(t, failing, 1)
	require.Len(t, failing["C-0001"], 1)
	require.Equal(t, id, failing["C-0001"][0].ResourceID)
	require.Equal(t, map[string]string{"app": "demo"}, failing["C-0001"][0].Labels)
	session.ClearDeduplicatedVAPResources()
	require.Empty(t, session.CollectFailingVAPResources(nil))
}
