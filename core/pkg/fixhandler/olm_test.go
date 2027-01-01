package fixhandler

import (
	"context"
	"testing"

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
