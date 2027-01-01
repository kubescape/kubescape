package fixhandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The scanner numbers the objects that a ClusterServiceVersion installs, so a
// document after it has to keep its own number.
func TestYAMLTreeEditor_ClusterServiceVersion(t *testing.T) {
	source := `apiVersion: operators.coreos.com/v1alpha1
kind: ClusterServiceVersion
metadata: {name: shop.v1, namespace: placeholder}
spec:
  install:
    strategy: deployment
    spec:
      clusterPermissions:
      - serviceAccountName: manager
        rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
      deployments:
      - name: manager
        spec:
          replicas: 1
          selector: {matchLabels: {app: shop}}
          template:
            metadata: {labels: {app: shop}}
            spec:
              containers:
              - name: manager
                image: nginx
                securityContext: {privileged: true}
---
apiVersion: v1
kind: Pod
metadata: {name: after}
spec:
  hostPID: true
`
	docs, err := decodeDocumentRoots(source)
	require.NoError(t, err)
	targets, err := yamlWorkloadDocuments(docs)
	require.NoError(t, err)
	require.Len(t, targets, 5)
	assert.Equal(t, "Deployment", targets[1].identity.kind)

	fixed, err := PrepareYAML(source).Apply(context.Background(), "select(di==4).spec.hostPID |= false")
	require.NoError(t, err)
	assert.Equal(t, source[:len(source)-len("true\n")]+"false\n", fixed)

	_, err = PrepareYAML(source).Apply(context.Background(), "select(di==1).spec.replicas |= 2")
	assert.ErrorContains(t, err, "installed by a ClusterServiceVersion")
	assert.Len(t, collectSequenceIdentities([]any{map[string]any{
		"apiVersion": "operators.coreos.com/v1alpha1", "kind": "ClusterServiceVersion", "metadata": map[string]any{"name": "a"},
		"spec": map[string]any{"install": map[string]any{"spec": map[string]any{"deployments": []any{map[string]any{"name": "b", "spec": map[string]any{}}}}}},
	}}), 2)
}

// The scan reports the other objects of a chart with a ClusterServiceVersion
// entry that can't be read, so their values can be fixed too.
func TestWriteHelmValuesFile_SkippedEntry(t *testing.T) {
	chart, resource := writeHelmValuesTestChart(t)
	template := filepath.Join(chart, "templates", "operator.yaml")
	require.NoError(t, os.WriteFile(template, []byte(`apiVersion: operators.coreos.com/v1alpha1
kind: ClusterServiceVersion
metadata: {name: shop.v1}
spec: {install: {spec: {deployments: [{spec: {}}]}}}
`), 0o600))
	suggestion := HelmFixSuggestion{
		ChartPath:   chart,
		Resource:    resource,
		ValuesPaths: []string{"securityContext.runAsNonRoot"},
		FixPaths:    []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"}},
	}
	path := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{suggestion}, path, false))
	values, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(values), "runAsNonRoot: true")

	require.NoError(t, os.WriteFile(template, []byte("{apiVersion: v1, kind: List, items: none}\n"), 0o600))
	require.Error(t, WriteHelmValuesFile([]HelmFixSuggestion{suggestion}, filepath.Join(t.TempDir(), "values.yaml"), false))
}
