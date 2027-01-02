package fixhandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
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

// An object of a Template that the scanner can't read has no number, and neither
// has what is in it.
func TestYAMLTreeEditor_OpenShiftTemplateUnreadableObject(t *testing.T) {
	source := `apiVersion: template.openshift.io/v1
kind: Template
metadata: {name: shop}
objects:
- {apiVersion: v1, kind: List, items: [{apiVersion: v1, kind: Pod, metadata: {name: a}, spec: {hostPID: true}}, {apiVersion: v1}]}
- {apiVersion: v1, kind: Pod, metadata: {name: b}, spec: {hostPID: true}}
---
apiVersion: v1
kind: Pod
metadata: {name: c}
spec:
  hostPID: true
`
	scanned, err := cautils.ReadFile([]byte(source), cautils.YAML_FILE_FORMAT)
	require.Error(t, err)
	docs, err := decodeDocumentRoots(source)
	require.NoError(t, err)
	targets, err := yamlWorkloadDocuments(docs)
	require.NoError(t, err)
	require.Len(t, targets, len(scanned))
	for i, workload := range scanned {
		assert.Equal(t, workload.GetName(), targets[i].identity.name)
	}

	fixed, err := PrepareYAML(source).Apply(context.Background(), "select(di==1).spec.hostPID |= false")
	require.NoError(t, err)
	assert.Equal(t, source[:len(source)-len("true\n")]+"false\n", fixed)
}

// The scan reports the other objects of a chart with a Template object that
// can't be read, so their values can be fixed too.
func TestWriteHelmValuesFile_TemplateSkippedEntry(t *testing.T) {
	chart, resource := writeHelmValuesTestChart(t)
	template := filepath.Join(chart, "templates", "template.yaml")
	require.NoError(t, os.WriteFile(template, []byte("{apiVersion: v1, kind: Template, objects: [{metadata: {name: none}}]}\n"), 0o600))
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

	require.NoError(t, os.WriteFile(template, []byte("{apiVersion: v1, kind: Template, objects: none}\n"), 0o600))
	require.Error(t, WriteHelmValuesFile([]HelmFixSuggestion{suggestion}, filepath.Join(t.TempDir(), "values.yaml"), false))

	// A value that breaks an object is not written. One that was broken before is no reason.
	for replicas, broken := range map[string]bool{
		`{{ ternary "invalid" "1" .Values.securityContext.runAsNonRoot }}`: true,
		"invalid": false,
	} {
		require.NoError(t, os.WriteFile(template, []byte(`apiVersion: v1
kind: Template
objects:
- {apiVersion: apps/v1, kind: Deployment, metadata: {name: other}, spec: {replicas: `+replicas+`}}
`), 0o600))
		err := WriteHelmValuesFile([]HelmFixSuggestion{suggestion}, filepath.Join(t.TempDir(), "values.yaml"), false)
		assert.Equal(t, broken, err != nil, "%s: %v", replicas, err)
	}
}

// A ClusterServiceVersion in a Template is followed by the objects it installs.
func TestYAMLTreeEditor_ClusterServiceVersionInATemplate(t *testing.T) {
	source := `apiVersion: template.openshift.io/v1
kind: Template
metadata: {name: shop}
objects:
- apiVersion: operators.coreos.com/v1alpha1
  kind: ClusterServiceVersion
  metadata: {name: shop.v1, namespace: placeholder}
  spec: {install: {spec: {deployments: [{name: manager, spec: {}}, {spec: {}}]}}}
- {apiVersion: v1, kind: Pod, metadata: {name: b}}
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
	var names []string
	for _, target := range targets {
		names = append(names, target.identity.name)
	}
	assert.Equal(t, []string{"shop.v1", "manager", "b", "c"}, names)

	fixed, err := PrepareYAML(source).Apply(context.Background(), "select(di==3).spec.hostPID |= false")
	require.NoError(t, err)
	assert.Equal(t, source[:len(source)-len("true\n")]+"false\n", fixed)
}
