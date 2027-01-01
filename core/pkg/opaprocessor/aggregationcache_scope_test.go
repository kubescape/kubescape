package opaprocessor

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countedRole counts how often its name is read. The join of roles with
// bindings reads it once per binding.
type countedRole struct {
	workloadinterface.IMetadata
	reads *atomic.Int64
}

func (r countedRole) GetName() string {
	r.reads.Add(1)
	return r.IMetadata.GetName()
}

// scanRBACControls scans one binding and its role in a namespace scope with
// the given number of controls that select and aggregate the same objects. It
// returns the number of joins and the results.
func scanRBACControls(t *testing.T, controls int) (int64, *OPAProcessor) {
	t.Helper()
	const rbac = "rbac.authorization.k8s.io"
	opap := newParityScanner(t, []map[string]any{
		{
			"apiVersion": rbac + "/v1", "kind": "Role",
			"metadata": map[string]any{"name": "reader", "namespace": "app"},
			"rules":    []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"list"}}},
		},
		{
			"apiVersion": rbac + "/v1", "kind": "RoleBinding",
			"metadata": map[string]any{"name": "reader", "namespace": "app"},
			"roleRef":  map[string]any{"apiGroup": rbac, "kind": "Role", "name": "reader"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "app", "namespace": "app"}},
		},
	}, nil)

	reads := &atomic.Int64{}
	for id, resource := range opap.AllResources {
		if resource.GetKind() == "Role" {
			opap.AllResources[id] = countedRole{IMetadata: resource, reads: reads}
		}
	}

	policies := cautils.NewPolicies()
	for i := range controls {
		control := rbacControl(subjectAggregatorRule, map[string]any{subjectAggregatorKey: "subject-role-rolebinding"})
		control.ControlID = fmt.Sprintf("C-%04d", i)
		// The kinds the bundled RBAC rules match.
		control.Rules[0].Match = []reporthandling.RuleMatchObjects{{
			APIGroups: []string{rbac}, APIVersions: []string{"v1"},
			Resources: []string{"Role", "ClusterRole", "ClusterRoleBinding", "RoleBinding"},
		}}
		policies.Controls[control.ControlID] = control
	}
	opap.AllPolicies = policies
	opap.largeClusterSizeThreshold = 1
	require.NoError(t, opap.Process(context.Background(), policies, nil))
	return reads.Load(), opap
}

func TestControlsOfAScopeShareTheAggregatedRoles(t *testing.T) {
	one, _ := scanRBACControls(t, 1)
	require.Positive(t, one, "the aggregator did not read the role")

	five, opap := scanRBACControls(t, 5)
	assert.Equal(t, one, five, "role reads with one control and with five that select the same objects")

	// Every control still reports its own result for the subject.
	subjects := 0
	for _, result := range opap.ResourcesResult {
		if len(result.AssociatedControls) > 0 {
			subjects++
			assert.Len(t, result.AssociatedControls, 5)
			for _, control := range result.AssociatedControls {
				assert.True(t, control.GetStatus(nil).IsFailed(), control.ControlID)
			}
		}
	}
	assert.Equal(t, 1, subjects)
}
