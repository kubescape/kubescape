package fixhandler

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The scanner numbers each object of an OpenShift Template as a workload, so a
// document after it has to keep its own number, and the Template is left alone.
func TestYAMLTreeEditor_OpenShiftTemplate(t *testing.T) {
	source := `apiVersion: template.openshift.io/v1
kind: Template
metadata: {name: shop}
parameters: [{name: NAME, value: web}]
objects:
- {apiVersion: v1, kind: Pod, metadata: {name: "${NAME}"}, spec: {hostPID: true}}
- {apiVersion: v1, kind: List, items: [{apiVersion: v1, kind: Pod, metadata: {name: b}, spec: {hostPID: true}}]}
---
apiVersion: v1
kind: Pod
metadata: {name: c}
spec:
  hostPID: true
`
	docs, err := decodeDocumentRoots(source)
	require.NoError(t, err)
	targets, err := yamlWorkloadDocuments(docs)
	require.NoError(t, err)
	require.Len(t, targets, 3)
	assert.Equal(t, "web", targets[0].identity.name)
	assert.Equal(t, "b", targets[1].identity.name)

	fixed, err := PrepareYAML(source).Apply(context.Background(), "select(di==2).spec.hostPID |= false")
	require.NoError(t, err)
	assert.Equal(t, source[:len(source)-len("true\n")]+"false\n", fixed)

	_, err = PrepareYAML(source).Apply(context.Background(), "select(di==0).spec.hostPID |= false")
	assert.ErrorContains(t, err, "resources inside a List wrapper")
}
