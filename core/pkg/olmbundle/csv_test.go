package olmbundle

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func read(t *testing.T, text string) map[string]any {
	t.Helper()
	var object map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(text), &object))
	return object
}

func TestIs(t *testing.T) {
	for text, want := range map[string]bool{
		"{kind: ClusterServiceVersion, apiVersion: operators.coreos.com/v1alpha1}": true,
		"{kind: ClusterServiceVersion, apiVersion: example.com/v1}":                false,
		"{kind: Subscription, apiVersion: operators.coreos.com/v1alpha1}":          false,
		"{kind: ClusterServiceVersion}":                                            false,
	} {
		assert.Equal(t, want, Is(read(t, text)), text)
	}
}

func TestObjects(t *testing.T) {
	text := `
metadata: {name: shop.v1, namespace: operators}
spec:
  install:
    strategy: deployment
    spec:
      clusterPermissions:
      - serviceAccountName: manager
        rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
      - serviceAccountName: manager
      permissions:
      - serviceAccountName: manager
        rules: [{apiGroups: [""], resources: [secrets], verbs: [get]}]
      deployments:
      - name: manager
        label: {app: shop}
        spec: {replicas: 1, template: {spec: {hostPID: true}}}
`
	csv := read(t, text)
	objects, err := Objects(csv)
	require.NoError(t, err)
	want := []Object{
		{Position: [2]int{0, 0}, Object: read(t, `{apiVersion: apps/v1, kind: Deployment, metadata: {name: manager, namespace: operators, labels: {app: shop}}, spec: {replicas: 1, template: {spec: {hostPID: true}}}}`)},
		{Position: [2]int{1, 0}, Object: read(t, `{apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: shop.v1-manager, namespace: operators}, rules: [{apiGroups: [""], resources: [secrets], verbs: [get]}]}`)},
		{Position: [2]int{1, 0}, Object: read(t, `{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: shop.v1-manager, namespace: operators}, subjects: [{kind: ServiceAccount, name: manager, namespace: operators}], roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: shop.v1-manager}}`)},
		{Position: [2]int{2, 0}, Object: read(t, `{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: shop.v1-manager}, rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]}`)},
		{Position: [2]int{2, 0}, Object: read(t, `{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: shop.v1-manager}, subjects: [{kind: ServiceAccount, name: manager, namespace: operators}], roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: shop.v1-manager}}`)},
		{Position: [2]int{2, 1}, Object: read(t, `{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: shop.v1-manager-2}, rules: []}`)},
		{Position: [2]int{2, 1}, Object: read(t, `{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: shop.v1-manager-2}, subjects: [{kind: ServiceAccount, name: manager, namespace: operators}], roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: shop.v1-manager-2}}`)},
	}
	assert.Equal(t, want, objects)

	objects[0].Object["spec"].(map[string]any)["template"].(map[string]any)["spec"] = nil
	objects[3].Object["rules"].([]any)[0].(map[string]any)["verbs"] = nil
	assert.Equal(t, read(t, text), csv, "the objects are copies")
}

func TestObjects_PlaceholderNamespace(t *testing.T) {
	objects, err := Objects(read(t, `{metadata: {namespace: "  "}, spec: {install: {spec: {permissions: [{serviceAccountName: a}], deployments: [{name: b, spec: {}}]}}}}`))
	require.NoError(t, err)
	require.Len(t, objects, 3)
	assert.Equal(t, map[string]any{"name": "b", "namespace": "placeholder"}, objects[0].Object["metadata"])
	assert.Equal(t, map[string]any{"name": "a", "namespace": "placeholder"}, objects[1].Object["metadata"])
	assert.Equal(t, []any{map[string]any{"kind": "ServiceAccount", "name": "a", "namespace": "placeholder"}}, objects[2].Object["subjects"])
}

func TestObjects_Invalid(t *testing.T) {
	for text, want := range map[string]string{
		`{spec: text}`:                  "ClusterServiceVersion: spec must be a mapping",
		`{spec: {install: {spec: []}}}`: "ClusterServiceVersion: spec.install.spec must be a mapping",
	} {
		_, err := Objects(read(t, text))
		assert.EqualError(t, err, want)
	}
	for _, text := range []string{`{}`, `{spec: {}}`, `{spec: {install: {strategy: deployment}}}`, `{spec: {install: {spec: {}}}}`} {
		objects, err := Objects(read(t, text))
		require.NoError(t, err)
		assert.Empty(t, objects)
	}

	objects, err := Objects(read(t, `
spec:
  install:
    spec:
      permissions: text
      clusterPermissions: [{rules: []}, {serviceAccountName: a, rules: text}]
      deployments: [text, {spec: {}}, {name: a}, {name: b, spec: {}, label: text}, {name: good, spec: {}}]
`))
	for _, want := range []string{
		"spec.install.spec.deployments[0]: not a mapping",
		"spec.install.spec.deployments[1]: name is required",
		"spec.install.spec.deployments[2]: spec must be a mapping",
		"spec.install.spec.deployments[3]: label must be a mapping",
		"spec.install.spec.permissions must be an array",
		"spec.install.spec.clusterPermissions[0]: serviceAccountName is required",
		"spec.install.spec.clusterPermissions[1]: rules must be an array",
	} {
		assert.ErrorContains(t, err, want)
	}
	require.Len(t, objects, 1, "the entries that can be read are returned")
	assert.Equal(t, [2]int{0, 4}, objects[0].Position)
}

func TestObjects_RoleNamesAreUnique(t *testing.T) {
	objects, err := Objects(read(t, `{spec: {install: {spec: {clusterPermissions: [{serviceAccountName: a}, {serviceAccountName: a-2}, {serviceAccountName: a}, {serviceAccountName: a}]}}}}`))
	require.NoError(t, err)
	names := map[any]bool{}
	for _, object := range objects {
		if object.Object["kind"] == "ClusterRole" {
			names[object.Object["metadata"].(map[string]any)["name"]] = true
		}
	}
	assert.Len(t, names, 4)
}

func TestFields(t *testing.T) {
	strategy := func(path ...any) []any { return append([]any{"spec", "install", "spec"}, path...) }
	assert.Equal(t, [][]any{
		{"spec", "template", "x"},
		{"metadata", "name"},
		{"metadata", "labels", "app"},
		{"rules", 0, "verbs"},
		{"subjects", 0, "name"},
	}, Fields([][]any{
		strategy("deployments", 1, "spec", "template", "x"),
		strategy("deployments", 1, "name"),
		strategy("deployments", 1, "label", "app"),
		strategy("permissions", 0, "rules", 0, "verbs"),
		strategy("clusterPermissions", 0, "serviceAccountName"),
		strategy("deployments", 1, "other"),
		{"spec", "description"},
		{},
	}))
}

func TestFields_WholeEntries(t *testing.T) {
	deployment := [][]any{{"metadata", "name"}, {"metadata", "labels"}, {"spec"}}
	role := [][]any{{"rules"}, {"subjects", 0, "name"}}
	assert.Equal(t, deployment, Fields([][]any{{"spec", "install", "spec", "deployments", 1}}))
	assert.Equal(t, role, Fields([][]any{{"spec", "install", "spec", "permissions"}}))
	assert.ElementsMatch(t, append(append(deployment, role...), role...), Fields([][]any{{"spec", "install"}}))
}

func TestSourcePath(t *testing.T) {
	for _, tt := range []struct {
		section    int
		path, want string
	}{
		{0, "metadata.name", "name"},
		{0, "metadata.labels", "label"},
		{0, "metadata.labels.app", "label.app"},
		{0, "metadata.labels[app]", "label[app]"},
		{0, "metadata.namespace", "metadata.namespace"},
		{0, "spec.replicas", "spec.replicas"},
		{1, "metadata.name", "serviceAccountName"},
		{2, "subjects[0].name", "serviceAccountName"},
		{2, "rules[0].verbs", "rules[0].verbs"},
	} {
		assert.Equal(t, tt.want, SourcePath(tt.section, tt.path), tt.path)
	}
}

func TestDeployments(t *testing.T) {
	objects, err := Deployments(read(t, `{spec: {install: {spec: {deployments: [{name: a, spec: {}}], permissions: [{rules: []}]}}}}`))
	require.NoError(t, err, "a permission that can't be read is no concern")
	require.Len(t, objects, 1)
	_, err = Deployments(read(t, `{spec: {install: {spec: {deployments: [{spec: {}}]}}}}`))
	assert.ErrorContains(t, err, "deployments[0]: name is required")
}

func TestSectionPath(t *testing.T) {
	assert.Equal(t, []string{"spec", "install", "spec", "permissions"}, SectionPath(1))
	assert.Nil(t, SectionPath(3))
	assert.Nil(t, SectionPath(-1))
}
