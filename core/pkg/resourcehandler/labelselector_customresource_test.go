package resourcehandler

import (
	"context"
	"maps"
	"sort"
	"sync"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// A custom resource whose plural is "roles" is not RBAC: discovery may not
// name its Kind, but --label-selector must still filter it. Only
// rbac.authorization.k8s.io roles are join context.
func TestLabelSelectorFiltersCustomResourceNamedLikeRBAC(t *testing.T) {
	k8sinterface.InitializeMapResourcesMock()
	web := map[string]any{"app": "web"}
	objects := map[string][]map[string]any{
		"example.io/roles": {
			labelledObject("example.io/v1", "Permission", "team-a", "web", web).GetObject(),
			labelledObject("example.io/v1", "Permission", "team-a", "other", map[string]any{"app": "other"}).GetObject(),
		},
		"rbac.authorization.k8s.io/roles": {labelledObject("rbac.authorization.k8s.io/v1", "Role", "team-a", "reader", nil).GetObject()},
	}
	rule := mockRule("custom-and-rbac-roles", []reporthandling.RuleMatchObjects{
		{APIGroups: []string{"example.io"}, APIVersions: []string{"v1"}, Resources: []string{"roles"}},
		{APIGroups: []string{"rbac.authorization.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"Role"}},
	}, "package armo_builtins\ndeny[msga] { false; msga := {} }")
	framework := *mockFramework("custom-roles", []reporthandling.Control{mockControl("custom-roles", []reporthandling.PolicyRule{rule})})

	for _, path := range []string{"eager", "streaming"} {
		t.Run(path, func(t *testing.T) {
			var mu sync.Mutex
			requested := map[string]string{}
			handler := newHandlerWithReactor(t, func(action k8stesting.Action) (bool, runtime.Object, error) {
				restriction := action.(k8stesting.ListAction).GetListRestrictions().Labels
				key := action.GetResource().Group + "/" + action.GetResource().Resource
				mu.Lock()
				requested[key] = restriction.String()
				mu.Unlock()
				list := &unstructured.UnstructuredList{}
				for _, obj := range objects[key] {
					u := unstructured.Unstructured{Object: obj}
					if restriction == nil || restriction.Matches(labels.Set(u.GetLabels())) {
						list.Items = append(list.Items, *u.DeepCopy())
					}
				}
				return true, list, nil
			})
			scanInfo := &cautils.ScanInfo{InputPatterns: []string{"/not-a-cluster-scan"}, LabelSelector: "app=web"}
			session := cautils.NewOPASessionObj(context.Background(), nil, nil, scanInfo, nil)
			session.Policies = []reporthandling.Framework{framework}

			resources := map[string]workloadinterface.IMetadata{}
			contextIDs := map[string]struct{}{}
			if path == "eager" {
				_, all, _, _, err := handler.GetResources(context.Background(), session, scanInfo)
				require.NoError(t, err)
				resources, contextIDs = all, session.KindFilterContext
			} else {
				queryable, _ := getQueryableResourceMapFromPolicies(session.Policies, nil, reporthandling.ScopeCluster, defaultResourceResolver)
				batches := make(chan *cautils.ResourceBatch, 4)
				require.NoError(t, handler.collectAndStreamBatches(context.Background(), queryable, &EmptySelector{}, session, scanInfo,
					cautils.ExternalResources{}, batches, defaultResourceResolver))
				close(batches)
				for batch := range batches {
					maps.Copy(resources, batch.AllResources)
					maps.Copy(contextIDs, batch.KindFilterContext)
				}
			}

			var reported []string
			for id, r := range resources {
				if _, isContext := contextIDs[id]; !isContext {
					reported = append(reported, r.GetKind()+"/"+r.GetName())
				}
			}
			sort.Strings(reported)
			assert.Equal(t, []string{"Permission/web"}, reported, "a custom resource the selector does not match is not reported")
			assert.Equal(t, "app=web", requested["example.io/roles"], "the custom resource is filtered by the API server")
			assert.Contains(t, requested, "rbac.authorization.k8s.io/roles")
			assert.Empty(t, requested["rbac.authorization.k8s.io/roles"], "RBAC roles are still listed without the selector")
		})
	}
}
