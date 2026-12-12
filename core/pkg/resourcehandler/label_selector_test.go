package resourcehandler

import (
	"context"
	"sync"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

// TestPullSingleResource_LabelSelectorPassthrough verifies that a non-empty
// label selector is forwarded as-is to the Kubernetes LIST call, and that an
// empty selector leaves the label restriction unset.
func TestPullSingleResource_LabelSelectorPassthrough(t *testing.T) {
	tests := []struct {
		name                 string
		labelSelector        string
		wantLabelRestriction string
	}{
		{
			name:                 "empty label selector leaves restriction unset",
			labelSelector:        "",
			wantLabelRestriction: "",
		},
		{
			name:                 "equality-based selector is forwarded verbatim",
			labelSelector:        "app=nginx",
			wantLabelRestriction: "app=nginx",
		},
		{
			name:                 "inequality requirement is forwarded verbatim",
			labelSelector:        "env!=dev",
			wantLabelRestriction: "env!=dev",
		},
		{
			name:                 "multiple requirements comma-separated are forwarded verbatim",
			labelSelector:        "app=nginx,env=prod",
			wantLabelRestriction: "app=nginx,env=prod",
		},
		{
			name:                 "set-based in requirement is forwarded verbatim",
			labelSelector:        "env in (prod,staging)",
			wantLabelRestriction: "env in (prod,staging)",
		},
	}

	podList := &unstructured.UnstructuredList{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "PodList",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var capturedLabel string

			handler := newHandlerWithReactor(t, func(action k8stesting.Action) (bool, runtime.Object, error) {
				listAction, ok := action.(k8stesting.ListAction)
				require.True(t, ok)
				capturedLabel = listAction.GetListRestrictions().Labels.String()
				return true, podList, nil
			})

			gvr := &schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}
			handler.pullSingleResource(context.Background(), gvr, tt.labelSelector, "", &EmptySelector{}, nil)

			assert.Equal(t, tt.wantLabelRestriction, capturedLabel,
				"label selector %q must reach listOptions.LabelSelector exactly", tt.labelSelector)
		})
	}
}

// TestPullResources_LabelSelectorPropagated verifies that a label selector
// passed to pullResources reaches the LIST of a resource that is not join
// context. The kinds controls join on are listed without it; see
// TestLabelSelectorForQuery.
func TestPullResources_LabelSelectorPropagated(t *testing.T) {
	tests := []struct {
		name          string
		labelSelector string
	}{
		{
			name:          "no label selector leaves restriction unset",
			labelSelector: "",
		},
		{
			name:          "label selector reaches the API server call",
			labelSelector: "team=backend",
		},
	}

	podList := &unstructured.UnstructuredList{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "PodList",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var capturedLabels []string

			handler := newHandlerWithReactor(t, func(action k8stesting.Action) (bool, runtime.Object, error) {
				listAction, ok := action.(k8stesting.ListAction)
				if ok {
					capturedLabels = append(capturedLabels, listAction.GetListRestrictions().Labels.String())
				}
				return true, podList, nil
			})

			qrs := QueryableResources{
				"/v1/pods": QueryableResource{
					GroupVersionResourceTriplet: "/v1/pods",
					Namespaced:                  nil,
				},
			}

			handler.pullResources(context.Background(), qrs, &EmptySelector{}, tt.labelSelector)

			require.NotEmpty(t, capturedLabels,
				"pullResources must issue at least one LIST request")
			for _, got := range capturedLabels {
				assert.Equal(t, tt.labelSelector, got,
					"label selector must be forwarded to every LIST call")
			}
		})
	}
}

func TestLabelSelectorForQuery(t *testing.T) {
	for _, tt := range []struct {
		name string
		qr   QueryableResource
		sel  string
		want string
	}{
		{name: "no selector", qr: QueryableResource{GroupVersionResourceTriplet: "apps/v1/deployments", Kind: "Deployment"}, want: ""},
		{name: "workload keeps the selector", qr: QueryableResource{GroupVersionResourceTriplet: "apps/v1/deployments", Kind: "Deployment"}, sel: "app=web", want: "app=web"},
		{name: "pods keep the selector", qr: QueryableResource{GroupVersionResourceTriplet: "/v1/pods", Kind: "Pod"}, sel: "app=web", want: "app=web"},
		{name: "configmaps keep the selector", qr: QueryableResource{GroupVersionResourceTriplet: "/v1/configmaps", Kind: "ConfigMap"}, sel: "app=web", want: "app=web"},
		{name: "service account", qr: QueryableResource{GroupVersionResourceTriplet: "/v1/serviceaccounts", Kind: "ServiceAccount"}, sel: "app=web", want: ""},
		{name: "cluster role binding", qr: QueryableResource{GroupVersionResourceTriplet: "rbac.authorization.k8s.io/v1/clusterrolebindings", Kind: "ClusterRoleBinding"}, sel: "app=web", want: ""},
		{name: "role", qr: QueryableResource{GroupVersionResourceTriplet: "rbac.authorization.k8s.io/v1/roles", Kind: "Role"}, sel: "app=web", want: ""},
		{name: "network policy", qr: QueryableResource{GroupVersionResourceTriplet: "networking.k8s.io/v1/networkpolicies", Kind: "NetworkPolicy"}, sel: "app=web", want: ""},
		{name: "cilium clusterwide policy", qr: QueryableResource{GroupVersionResourceTriplet: "cilium.io/v2/ciliumclusterwidenetworkpolicies", Kind: "CiliumClusterwideNetworkPolicy"}, sel: "app=web", want: ""},
		{name: "unresolved kind falls back to the resource", qr: QueryableResource{GroupVersionResourceTriplet: "rbac.authorization.k8s.io/v1/rolebindings"}, sel: "app=web", want: ""},
		{name: "unresolved workload kind keeps the selector", qr: QueryableResource{GroupVersionResourceTriplet: "/v1/pods"}, sel: "app=web", want: "app=web"},
		{name: "unresolved service account", qr: QueryableResource{GroupVersionResourceTriplet: "/v1/serviceaccounts"}, sel: "app=web", want: ""},
		{name: "unresolved cilium policy", qr: QueryableResource{GroupVersionResourceTriplet: "cilium.io/v2/ciliumnetworkpolicies"}, sel: "app=web", want: ""},
		{name: "unresolved custom resource named like an RBAC resource keeps the selector", qr: QueryableResource{GroupVersionResourceTriplet: "example.io/v1/roles"}, sel: "app=web", want: "app=web"},
		{name: "custom resource whose kind is named like an RBAC kind keeps the selector", qr: QueryableResource{GroupVersionResourceTriplet: "example.io/v1/roles", Kind: "Role"}, sel: "app=web", want: "app=web"},
		{name: "custom network policy keeps the selector", qr: QueryableResource{GroupVersionResourceTriplet: "example.io/v1/networkpolicies", Kind: "NetworkPolicy"}, sel: "app=web", want: "app=web"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, labelSelectorForQuery(tt.qr, tt.sel))
		})
	}
}

func TestApplyLabelSelectorContext(t *testing.T) {
	web := map[string]any{"app": "web"}
	deploy := labelledObject("apps/v1", "Deployment", "team-a", "web", web)
	sa := labelledObject("v1", "ServiceAccount", "team-a", "web-admin", nil)
	crb := labelledObject("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "web-admin", nil)
	netpol := labelledObject("networking.k8s.io/v1", "NetworkPolicy", "team-a", "restrict", map[string]any{"team": "a"})
	labelledNetpol := labelledObject("networking.k8s.io/v1", "NetworkPolicy", "team-a", "labelled", web)
	all := map[string]workloadinterface.IMetadata{}
	for _, o := range []workloadinterface.IMetadata{deploy, sa, crb, netpol, labelledNetpol} {
		all[o.GetID()] = o
	}

	t.Run("no selector is a no-op", func(t *testing.T) {
		got, err := applyLabelSelectorContext(all, "", nil)
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("non-matching context kinds become context", func(t *testing.T) {
		existing := map[string]struct{}{"kind-filter-context": {}}
		got, err := applyLabelSelectorContext(all, "app=web", existing)
		require.NoError(t, err)
		assert.Equal(t, map[string]struct{}{
			"kind-filter-context": {},
			sa.GetID():            {},
			crb.GetID():           {},
			netpol.GetID():        {},
		}, got, "the selected workload and the selected NetworkPolicy stay scan targets")
		assert.Len(t, all, 5, "context objects are kept for evaluation")
	})

	t.Run("a custom kind named like an RBAC kind is not context", func(t *testing.T) {
		customRole := labelledObject("example.io/v1", "Role", "team-a", "custom", nil)
		got, err := applyLabelSelectorContext(map[string]workloadinterface.IMetadata{customRole.GetID(): customRole}, "app=web", nil)
		require.NoError(t, err)
		assert.Empty(t, got, "only rbac.authorization.k8s.io roles are join context")
	})

	t.Run("invalid selector", func(t *testing.T) {
		_, err := applyLabelSelectorContext(all, "app in (", nil)
		require.Error(t, err)
	})
}

func TestPullResources_LabelSelectorPreservesContextQueries(t *testing.T) {
	const selector = "team=backend"
	tests := []struct {
		gvr      schema.GroupVersionResource
		kind     string
		listKind string
		want     string
	}{
		{schema.GroupVersionResource{Version: "v1", Resource: "pods"}, "Pod", "PodList", selector},
		{schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"}, "RoleBinding", "RoleBindingList", ""},
		{schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}, "", "NetworkPolicyList", ""},
		{schema.GroupVersionResource{Group: "example.org", Version: "v1", Resource: "rolebindings"}, "RoleBinding", "RoleBindingList", selector},
	}

	listKinds := make(map[schema.GroupVersionResource]string, len(tests))
	queries := make(QueryableResources, len(tests))
	for _, tt := range tests {
		listKinds[tt.gvr] = tt.listKind
		queries.Add(QueryableResource{
			GroupVersionResourceTriplet: tt.gvr.Group + "/" + tt.gvr.Version + "/" + tt.gvr.Resource,
			Kind:                        tt.kind,
		})
	}

	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds)
	var mu sync.Mutex
	got := make(map[schema.GroupVersionResource][]string)
	client.PrependReactor("list", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		request := action.(k8stesting.ListAction)
		resource := request.GetResource()
		mu.Lock()
		got[resource] = append(got[resource], request.GetListRestrictions().Labels.String())
		mu.Unlock()
		result := &unstructured.UnstructuredList{}
		result.SetGroupVersionKind(resource.GroupVersion().WithKind(listKinds[resource]))
		return true, result, nil
	})
	handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{DynamicClient: client}, maxParallelResourcePulls: 2}
	_, _, failures := handler.pullResources(t.Context(), queries, &EmptySelector{}, selector)

	require.Empty(t, failures)
	require.Len(t, got, len(tests))
	for _, tt := range tests {
		assert.Equal(t, []string{tt.want}, got[tt.gvr], "%s", tt.gvr)
	}
}
