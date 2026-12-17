package cautils

import (
	"errors"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestForEachRelatedObject(t *testing.T) {
	collect := func(vector map[string]any) []string {
		var paths []string
		assert.NoError(t, ForEachRelatedObject(vector, func(path string, _ map[string]any) error {
			paths = append(paths, path)
			return nil
		}))
		return paths
	}
	a, b := map[string]any{"kind": "Pod"}, map[string]any{"kind": "Service"}

	assert.Equal(t, []string{"relatedObjects"}, collect(map[string]any{"relatedObjects": a}))
	assert.Equal(t, []string{"relatedObjects[0]", "relatedObjects[1]"}, collect(map[string]any{"relatedObjects": []map[string]any{a, b}}))
	// Entries that are not objects keep their index.
	assert.Equal(t, []string{"relatedObjects[0]", "relatedObjects[2]"}, collect(map[string]any{"relatedObjects": []any{a, "text", b}}))
	assert.Empty(t, collect(map[string]any{"kind": "User"}))

	stop := errors.New("stop")
	assert.ErrorIs(t, ForEachRelatedObject(map[string]any{"relatedObjects": []any{a, b}}, func(string, map[string]any) error { return stop }), stop)

	assert.Equal(t, "relatedObjects[1]", JoinRelatedObjectPath("", "relatedObjects[1]"))
	assert.Equal(t, "relatedObjects[0].relatedObjects", JoinRelatedObjectPath("relatedObjects[0]", "relatedObjects"))
	assert.Equal(t, "id#relatedObjects[0]", RelatedObjectEnvVarSecretRefsKey("id", "relatedObjects[0]"))
}

func TestRBACSubjectBindingAndResolveResourceSource(t *testing.T) {
	role := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "Role",
		"metadata":   map[string]any{"name": "es-role", "namespace": "default"},
	})
	roleBinding := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata":   map[string]any{"name": "es-binding", "namespace": "default"},
	})
	clusterRoleBinding := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRoleBinding",
		"metadata":   map[string]any{"name": "psp-binding"},
	})

	subjectWithRoleBinding := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"apiVersion": "v1",
		"kind":       "ServiceAccount",
		"name":       "elasticsearch",
		"namespace":  "default",
		"relatedObjects": []any{
			role.GetObject(),
			roleBinding.GetObject(),
		},
	})
	subjectWithClusterBinding := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"apiGroup": "rbac.authorization.k8s.io",
		"kind":     "Group",
		"name":     "privileged-psp-users",
		"relatedObjects": []any{
			clusterRoleBinding.GetObject(),
		},
	})
	subjectWithoutBinding := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"apiVersion":     "v1",
		"kind":           "ServiceAccount",
		"name":           "orphan",
		"relatedObjects": []any{role.GetObject()},
	})

	binding, idx, ok := RBACSubjectBinding(subjectWithRoleBinding)
	require.True(t, ok)
	assert.Equal(t, 1, idx)
	assert.Equal(t, roleBinding.GetID(), binding.GetID())

	binding, idx, ok = RBACSubjectBinding(subjectWithClusterBinding)
	require.True(t, ok)
	assert.Equal(t, 0, idx)
	assert.Equal(t, clusterRoleBinding.GetID(), binding.GetID())

	_, _, ok = RBACSubjectBinding(subjectWithoutBinding)
	assert.False(t, ok)
	_, _, ok = RBACSubjectBinding(role)
	assert.False(t, ok)

	bindingSrc := reporthandling.Source{RelativePath: "_archived/elasticsearch/rbac.yaml", FileType: reporthandling.SourceTypeYaml}
	directSrc := reporthandling.Source{RelativePath: "direct.yaml", FileType: reporthandling.SourceTypeYaml}
	emptyRelSrc := reporthandling.Source{FileType: reporthandling.SourceTypeYaml}

	sources := map[string]reporthandling.Source{
		role.GetID():                   directSrc,
		roleBinding.GetID():            bindingSrc,
		"empty-subject":                emptyRelSrc,
		"empty-non-rbac":               emptyRelSrc,
		subjectWithRoleBinding.GetID(): emptyRelSrc,
	}

	// 1. Direct resource source with non-empty RelativePath.
	got, found := ResolveResourceSource(role, role.GetID(), sources)
	assert.True(t, found)
	assert.Equal(t, directSrc, got)

	// 2. Synthesized RBAC subject with no own source falls back to its binding's source.
	clusterSources := map[string]reporthandling.Source{
		clusterRoleBinding.GetID(): {RelativePath: "_archived/podsecuritypolicy/rbac/bindings.yaml"},
	}
	got, found = ResolveResourceSource(subjectWithClusterBinding, subjectWithClusterBinding.GetID(), clusterSources)
	assert.True(t, found)
	assert.Equal(t, "_archived/podsecuritypolicy/rbac/bindings.yaml", got.RelativePath)

	// 3. RBAC subject whose own map entry has an empty RelativePath falls back to its binding's source.
	got, found = ResolveResourceSource(subjectWithRoleBinding, subjectWithRoleBinding.GetID(), sources)
	assert.True(t, found)
	assert.Equal(t, bindingSrc, got)

	// 4. Non-RBAC resource without a source returns (Source{}, false).
	got, found = ResolveResourceSource(role, "missing-id", sources)
	assert.False(t, found)
	assert.Equal(t, reporthandling.Source{}, got)

	// 5. Direct map entry with empty RelativePath and no binding returns (source, true).
	got, found = ResolveResourceSource(role, "empty-non-rbac", sources)
	assert.True(t, found)
	assert.Equal(t, emptyRelSrc, got)

	// 6. nil resourcesSource map returns (Source{}, false).
	got, found = ResolveResourceSource(subjectWithRoleBinding, subjectWithRoleBinding.GetID(), nil)
	assert.False(t, found)
	assert.Equal(t, reporthandling.Source{}, got)
}
