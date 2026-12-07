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

func labelledObject(apiVersion, kind, namespace, name string, objLabels map[string]any) workloadinterface.IMetadata {
	metadata := map[string]any{"name": name}
	if namespace != "" {
		metadata["namespace"] = namespace
	}
	if objLabels != nil {
		metadata["labels"] = objLabels
	}
	return workloadinterface.NewWorkloadObj(map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": metadata})
}

// labelSelectorAPIServer answers LIST requests like the API server: it applies
// the request's label selector to a fixed set of objects. Only the Deployment
// carries app=web; the RBAC and NetworkPolicy objects a control joins on to
// decide its verdict do not.
func labelSelectorAPIServer(t *testing.T, mu *sync.Mutex, requested map[string]string) k8stesting.ReactionFunc {
	t.Helper()
	web := map[string]any{"app": "web"}
	objects := map[string][]map[string]any{
		"deployments": {
			labelledObject("apps/v1", "Deployment", "team-a", "web", web).GetObject(),
			labelledObject("apps/v1", "Deployment", "team-a", "other", map[string]any{"app": "other"}).GetObject(),
		},
		"serviceaccounts":     {labelledObject("v1", "ServiceAccount", "team-a", "web-admin", nil).GetObject()},
		"clusterrolebindings": {labelledObject("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "web-admin", nil).GetObject()},
		"networkpolicies": {
			labelledObject("networking.k8s.io/v1", "NetworkPolicy", "team-a", "restrict", nil).GetObject(),
			labelledObject("networking.k8s.io/v1", "NetworkPolicy", "team-a", "labelled", web).GetObject(),
		},
	}
	return func(action k8stesting.Action) (bool, runtime.Object, error) {
		listAction, ok := action.(k8stesting.ListAction)
		require.True(t, ok)
		restriction := listAction.GetListRestrictions().Labels
		resource := action.GetResource().Resource
		mu.Lock()
		requested[resource] = restriction.String()
		mu.Unlock()
		list := &unstructured.UnstructuredList{}
		for _, obj := range objects[resource] {
			u := unstructured.Unstructured{Object: obj}
			if restriction == nil || restriction.Matches(labels.Set(u.GetLabels())) {
				list.Items = append(list.Items, *u.DeepCopy())
			}
		}
		return true, list, nil
	}
}

func labelSelectorContextFramework() reporthandling.Framework {
	rule := mockRule("rbac-and-netpol-join", []reporthandling.RuleMatchObjects{
		{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}},
		{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"ServiceAccount"}},
		{APIGroups: []string{"rbac.authorization.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"ClusterRoleBinding"}},
		{APIGroups: []string{"networking.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"NetworkPolicy"}},
	}, "package armo_builtins\ndeny[msga] { false; msga := {} }")
	return *mockFramework("label-selector-context", []reporthandling.Control{mockControl("join-control", []reporthandling.PolicyRule{rule})})
}

// --label-selector decides which workloads are scanned and reported, but the
// ServiceAccount, bindings and NetworkPolicies behind a selected workload's
// verdict (C-0272, C-0260) must still be collected. The ones the selector
// does not match are evaluation context: they are not counted or reported.
func TestLabelSelectorKeepsJoinContext(t *testing.T) {
	k8sinterface.InitializeMapResourcesMock()

	type collected struct {
		resources map[string]workloadinterface.IMetadata
		context   map[string]struct{}
	}
	paths := map[string]func(*testing.T, *K8sResourceHandler, *cautils.OPASessionObj, *cautils.ScanInfo) collected{
		"eager": func(t *testing.T, handler *K8sResourceHandler, session *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) collected {
			_, allResources, _, _, err := handler.GetResources(context.Background(), session, scanInfo)
			require.NoError(t, err)
			return collected{resources: allResources, context: session.KindFilterContext}
		},
		"streaming": func(t *testing.T, handler *K8sResourceHandler, session *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) collected {
			queryable, _ := getQueryableResourceMapFromPolicies(session.Policies, nil, reporthandling.ScopeCluster, defaultResourceResolver)
			batches := make(chan *cautils.ResourceBatch, 4)
			require.NoError(t, handler.collectAndStreamBatches(context.Background(), queryable, &EmptySelector{}, session, scanInfo,
				cautils.ExternalResources{}, batches, defaultResourceResolver))
			close(batches)
			got := collected{resources: map[string]workloadinterface.IMetadata{}, context: map[string]struct{}{}}
			for batch := range batches {
				maps.Copy(got.resources, batch.AllResources)
				maps.Copy(got.context, batch.KindFilterContext)
			}
			return got
		},
	}

	for _, tt := range []struct {
		name          string
		labelSelector string
		wantAll       []string
		wantReported  []string
		wantCount     int
	}{
		{
			name:         "no selector",
			wantAll:      []string{"ClusterRoleBinding/web-admin", "Deployment/other", "Deployment/web", "NetworkPolicy/labelled", "NetworkPolicy/restrict", "ServiceAccount/web-admin"},
			wantReported: []string{"ClusterRoleBinding/web-admin", "Deployment/other", "Deployment/web", "NetworkPolicy/labelled", "NetworkPolicy/restrict", "ServiceAccount/web-admin"},
			wantCount:    5,
		},
		{
			name:          "selector keeps the join context out of the report",
			labelSelector: "app=web",
			wantAll:       []string{"ClusterRoleBinding/web-admin", "Deployment/web", "NetworkPolicy/labelled", "NetworkPolicy/restrict", "ServiceAccount/web-admin"},
			wantReported:  []string{"Deployment/web", "NetworkPolicy/labelled"},
			wantCount:     2,
		},
	} {
		for path, collect := range paths {
			t.Run(tt.name+" "+path, func(t *testing.T) {
				var mu sync.Mutex
				requested := map[string]string{}
				handler := newHandlerWithReactor(t, labelSelectorAPIServer(t, &mu, requested))

				scanInfo := &cautils.ScanInfo{InputPatterns: []string{"/not-a-cluster-scan"}, LabelSelector: tt.labelSelector}
				session := cautils.NewOPASessionObj(context.Background(), nil, nil, scanInfo, nil)
				session.Policies = []reporthandling.Framework{labelSelectorContextFramework()}
				got := collect(t, handler, session, scanInfo)

				var all, reported []string
				for id, resource := range got.resources {
					name := resource.GetKind() + "/" + resource.GetName()
					all = append(all, name)
					if _, contextOnly := got.context[id]; !contextOnly {
						reported = append(reported, name)
					}
				}
				sort.Strings(all)
				sort.Strings(reported)
				assert.Equal(t, tt.wantAll, all, "the controls need the RBAC and NetworkPolicy objects")
				assert.Equal(t, tt.wantReported, reported)
				assert.Equal(t, map[string]int{"team-a": tt.wantCount},
					session.Metadata.ContextMetadata.ClusterContextMetadata.MapNamespaceToNumberOfResources)

				assert.Equal(t, tt.labelSelector, requested["deployments"], "workloads stay filtered by the API server")
				for _, resource := range []string{"serviceaccounts", "clusterrolebindings", "networkpolicies"} {
					assert.Contains(t, requested, resource)
					assert.Empty(t, requested[resource], "%s must be listed without the label selector", resource)
				}
			})
		}
	}
}
