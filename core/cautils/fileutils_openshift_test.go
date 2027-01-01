package cautils

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const openShiftTemplate = `apiVersion: template.openshift.io/v1
kind: Template
metadata:
  name: shop
parameters:
- {name: NAME, value: shop}
- {name: REPLICAS, value: "2"}
- {name: PRIVILEGED, value: "true"}
labels: {app: "${NAME}"}
objects:
- apiVersion: apps/v1
  kind: Deployment
  metadata: {name: "${NAME}-web", namespace: written-out}
  spec:
    replicas: ${{REPLICAS}}
    selector: {matchLabels: {app: web}}
    template:
      metadata: {labels: {app: web}}
      spec:
        containers:
        - name: web
          image: nginx
          securityContext: {privileged: "${{PRIVILEGED}}"}
- apiVersion: v1
  kind: List
  items:
  - {apiVersion: v1, kind: ServiceAccount, metadata: {name: "${NAME}"}}
`

func TestReadOpenShiftTemplate(t *testing.T) {
	var decoded any
	require.NoError(t, yaml.Unmarshal([]byte(openShiftTemplate), &decoded))
	asJSON, err := json.Marshal(decoded)
	require.NoError(t, err)

	fromYAML, err := readYamlFile([]byte(openShiftTemplate))
	require.NoError(t, err)
	fromJSON, err := readJsonFile(asJSON)
	require.NoError(t, err)
	require.Len(t, fromYAML, 2)
	require.Len(t, fromJSON, 2)
	yamlText, err := json.Marshal([]any{fromYAML[0].GetObject(), fromYAML[1].GetObject()})
	require.NoError(t, err)
	jsonText, err := json.Marshal([]any{fromJSON[0].GetObject(), fromJSON[1].GetObject()})
	require.NoError(t, err)
	assert.JSONEq(t, string(yamlText), string(jsonText))

	assert.Equal(t, "Deployment", fromYAML[0].GetKind())
	assert.Equal(t, "shop-web", fromYAML[0].GetName())
	assert.Empty(t, fromYAML[0].GetNamespace())
	assert.Contains(t, string(yamlText), `"privileged":true`)
	assert.Contains(t, string(yamlText), `"replicas":2`)
	assert.Equal(t, "ServiceAccount", fromYAML[1].GetKind())
	assert.Equal(t, "shop", fromYAML[1].GetName())
}

// One object that can't be read is reported, and the others are still scanned.
func TestReadOpenShiftTemplate_InvalidObject(t *testing.T) {
	template := []byte(`apiVersion: v1
kind: Template
parameters:
- {name: COUNT, required: true}
objects:
- {metadata: {name: none}}
- {apiVersion: v1, kind: Pod, metadata: {name: a}, spec: {containers: [{name: a, image: nginx}]}}
- {apiVersion: apps/v1, kind: Deployment, metadata: {name: b}, spec: {replicas: "${{COUNT}}"}}
- {apiVersion: v1, kind: List, items: []}
- {apiVersion: v1, kind: Pod, metadata: {name: c}, spec: {containers: text}}
`)
	workloads, err := readYamlFile(template)
	var names []string
	for _, workload := range workloads {
		names = append(names, workload.GetName())
	}
	assert.Equal(t, []string{"a", "b", "c"}, names)
	assert.ErrorContains(t, err, "Template.objects[0]: not a Kubernetes object")
	assert.ErrorContains(t, err, "Template.objects[2]: no value is known for ${{COUNT}}")
	assert.ErrorContains(t, err, "object 4:")
	assert.NotContains(t, err.Error(), "objects[3]", "an empty List is no error")

	documents, err := WorkloadDocuments(template)
	require.NoError(t, err)
	assert.Equal(t, []WorkloadDocument{{Items: []int{1}}, {Items: []int{2}}, {Items: []int{4}}}, documents)

	_, err = readYamlFile([]byte("{apiVersion: v1, kind: Template, objects: text}"))
	assert.ErrorContains(t, err, "Template.objects must be an array")
}

func TestWorkloadDocuments_OpenShiftTemplate(t *testing.T) {
	documents, err := WorkloadDocuments([]byte("replicaCount: 1\n---\n" + openShiftTemplate + "---\n{apiVersion: v1, kind: Namespace, metadata: {name: x}}\n"))
	require.NoError(t, err)
	assert.Equal(t, []WorkloadDocument{{Document: 1, Items: []int{0}}, {Document: 1, Items: []int{1, 0}}, {Document: 2}}, documents)
}

func TestTerraformWorkloadFields_OpenShiftTemplate(t *testing.T) {
	var template map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(`{apiVersion: v1, kind: Template, parameters: [{name: A, value: x}, {name: B, value: y}],
  labels: {team: "${B}"}, objects: [{kind: Secret, stringData: {a: "${A}", b: "${B}", "${B}": c, d: e}, list: ["${{B}}"]}]}`), &template))
	fields := terraformWorkloadFields(template, [][]any{
		{"parameters", 1, "value"},
		{"objects", 0, "stringData", "d"},
	})
	assert.ElementsMatch(t, [][]any{
		{"stringData", "d"}, {"stringData", "b"}, {"stringData"}, {"list", 0}, {"metadata", "labels", "team"},
	}, fields)
}
