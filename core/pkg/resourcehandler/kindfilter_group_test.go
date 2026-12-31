package resourcehandler

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKindFilterContextUsesAPIGroup(t *testing.T) {
	workloadsOnly := cautils.ScanInfo{IncludeKinds: "Deployment"}
	for _, test := range []struct {
		name        string
		apiVersion  string
		kind        string
		gvr         string
		filter      cautils.ScanInfo
		wantKept    bool
		wantContext bool
	}{
		{"core service account", "v1", "ServiceAccount", "/v1/serviceaccounts", workloadsOnly, true, true},
		{"RBAC role", "rbac.authorization.k8s.io/v1", "Role", "rbac.authorization.k8s.io/v1/roles", workloadsOnly, true, true},
		{"legacy RBAC role", "rbac.authorization.k8s.io/v1beta1", "Role", "rbac.authorization.k8s.io/v1beta1/roles", workloadsOnly, true, true},
		{"custom service account outside include list", "example.com/v1", "ServiceAccount", "example.com/v1/serviceaccounts", workloadsOnly, false, false},
		{"custom role excluded", "example.com/v1", "Role", "example.com/v1/roles", cautils.ScanInfo{ExcludeKinds: "role"}, false, false},
		{"custom role explicitly included", "example.com/v1", "Role", "example.com/v1/roles", cautils.ScanInfo{IncludeKinds: " rOlE "}, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			query := queryableResource(test.gvr, test.kind)
			queries := kindFilteredQueries(t, &test.filter, query)
			assert.Equal(t, test.wantKept, len(queries) == 1, "query kept for %s", test.gvr)

			const id = "test-object"
			obj := labelledObject(test.apiVersion, test.kind, "default", id, nil)
			allResources := map[string]workloadinterface.IMetadata{id: obj}
			resources := cautils.K8SResources{test.gvr: {id}}
			context, err := applyKindFilter(resources, allResources, &test.filter, nil)
			require.NoError(t, err)
			_, kept := allResources[id]
			assert.Equal(t, test.wantKept, kept, "object kept for %s", test.gvr)
			_, indexed := resources[test.gvr]
			assert.Equal(t, test.wantKept, indexed, "GVR index kept for %s", test.gvr)
			_, contextOnly := context[id]
			assert.Equal(t, test.wantContext, contextOnly, "evaluation context for %s", test.gvr)
		})
	}
}
