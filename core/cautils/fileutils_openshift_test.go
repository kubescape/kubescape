package cautils

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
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
  objects: [
    {apiVersion: v1, kind: ConfigMap, data: {"${A}": "${B}", d: e}},
    {apiVersion: v1, kind: List, items: [{apiVersion: v1, kind: ConfigMap, data: {nested: "${B}", plain: f}}]}]}`), &template))
	assert.ElementsMatch(t, [][]any{{"data", "x"}, {"data", "d"}, {"data", "nested"}, {"data", "plain"}},
		terraformWorkloadFields(template, [][]any{
			{"parameters", 1, "value"},
			{"objects", 0, "data", "d"},
			{"objects", 1, "items", 0, "data", "plain"},
		}))

	// The items of a typed list can leave out what the list says.
	for _, missing := range [][]string{nil, {"kind"}, {"apiVersion"}, {"kind", "apiVersion"}} {
		item := maps.Clone(template)
		for _, key := range missing {
			delete(item, key)
		}
		list := map[string]any{"apiVersion": "v1", "kind": "TemplateList", "items": []any{item}}
		assert.Equal(t, [][]any{{"data", "d"}}, terraformWorkloadFields(list, [][]any{{"items", 0, "objects", 0, "data", "d"}}), missing)
		assert.Len(t, item, len(template)-len(missing), "the item is not changed")
	}
}

// A List without a list of items is only reported when a Template holds it.
func TestTerraformWorkloadFields_ItemsThatAreNoList(t *testing.T) {
	var template map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(`{apiVersion: v1, kind: Template,
  objects: [{apiVersion: v1, kind: List, items: {a: {x: y}}}, {apiVersion: v1, kind: Pod, spec: {hostPID: true}}]}`), &template))
	assert.Equal(t, [][]any{{"spec", "hostPID"}},
		terraformWorkloadFields(template, [][]any{{"objects", 0, "items", "a", "x"}, {"objects", 1, "spec", "hostPID"}}))
}

// A sensitive value can be a whole List or object. Its fields are sensitive then.
func TestTerraformWorkloadFields_WholeItems(t *testing.T) {
	var template map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(`{apiVersion: v1, kind: Template,
  parameters: [{name: ITEMS, value: '[{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "a", "annotations": {"x": "y"}}, "data": {"b": "c"}}]'}],
  objects: [{apiVersion: v1, kind: List, items: "${{ITEMS}}"}, {apiVersion: v1, kind: Pod, spec: {}}]}`), &template))
	want := [][]any{{"apiVersion"}, {"kind"}, {"metadata", "name"}, {"metadata", "annotations"}, {"data"}}
	assert.ElementsMatch(t, want, terraformWorkloadFields(template, [][]any{{"parameters", 0, "value"}}))
	assert.ElementsMatch(t, [][]any{{"apiVersion"}, {"kind"}, {"spec"}}, terraformWorkloadFields(template, [][]any{{"objects", 1}}))

	var list map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(`{apiVersion: v1, kind: List, items: [{kind: Pod, spec: {}}, {kind: Secret, data: {}}]}`), &list))
	assert.ElementsMatch(t, [][]any{{"kind"}, {"data"}}, terraformWorkloadFields(list, [][]any{{"items", 1}}))
	assert.ElementsMatch(t, [][]any{{"kind"}, {"spec"}, {"kind"}, {"data"}}, terraformWorkloadFields(list, [][]any{{"items"}}))
}

// Every reader keeps the workloads next to a value that isn't known.
func TestOpenShiftTemplateUnknownValue_IsAWarningEverywhere(t *testing.T) {
	list := `apiVersion: v1
kind: List
items:
- {apiVersion: v1, kind: Pod, metadata: {name: a}}
- apiVersion: v1
  kind: Template
  metadata: {name: t}
  parameters: [{name: COUNT, required: true}]
  objects:
  - {apiVersion: apps/v1, kind: Deployment, metadata: {name: b}, spec: {replicas: "${{COUNT}}"}}
`
	workloads, err := readYamlFile([]byte(list))
	assert.True(t, onlySchemaErrors(err), "%v", err)
	assert.ErrorContains(t, err, "List.items[1]: ")
	assert.Len(t, workloads, 2)
	workloads, err = readYamlFile([]byte(list + "- {metadata: {name: none}}\n"))
	assert.False(t, OnlySkippedEntries(err), "%v", err)
	assert.Empty(t, workloads)

	workloads, err = readYamlFile([]byte(list + "  - {metadata: {name: none}}\n"))
	assert.False(t, onlySchemaErrors(err), "%v", err)
	assert.True(t, OnlySkippedEntries(err), "%v", err)
	assert.Len(t, workloads, 2, "the rest of the Template and the List")

	chart := t.TempDir()
	writeManifestFixture(t, chart, "Chart.yaml", "apiVersion: v2\nname: shop\nversion: 0.1.0\n")
	require.NoError(t, os.MkdirAll(filepath.Join(chart, "templates"), 0o755))
	writeManifestFixture(t, filepath.Join(chart, "templates"), "list.yaml", strings.ReplaceAll(list, "{{COUNT}}", `{{ "{{COUNT}}" }}`)) // for Helm to write it out
	rendered, _, _, err := LoadResourcesFromHelmCharts(context.Background(), chart, HelmValueOptions{})
	require.NoError(t, err)
	assert.Len(t, rendered[filepath.Join(chart, "templates", "list.yaml")], 2)

	kustomization := t.TempDir()
	writeManifestFixture(t, kustomization, "kustomization.yaml", "resources: [template.yaml]\n")
	writeManifestFixture(t, kustomization, "template.yaml", `apiVersion: template.openshift.io/v1
kind: Template
metadata: {name: t}
parameters: [{name: COUNT, required: true}]
objects:
- {apiVersion: apps/v1, kind: Deployment, metadata: {name: b}, spec: {replicas: "${{COUNT}}"}}
`)
	built, _, err := LoadResourcesFromKustomizeDirectory(context.Background(), kustomization)
	require.NoError(t, err)
	count := 0
	for _, ofFile := range built {
		count += len(ofFile)
	}
	assert.Equal(t, 1, count)
}

// A value that isn't known is a warning and leaves nothing out of the scan. An
// object that can't be read is left out, and so is in the list of skipped
// manifests. Neither fails a file that is scanned on its own.
func TestLoadResourcesFromFiles_OpenShiftTemplateUnknownValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "template.yaml")
	load := func(objects string) (int, []SkippedManifest) {
		require.NoError(t, os.WriteFile(path, []byte("apiVersion: v1\nkind: Template\nparameters: [{name: COUNT, required: true}]\nobjects:\n"+
			"- {apiVersion: v1, kind: Pod, metadata: {name: a}}\n"+objects), 0o600))
		workloads, skips, err := LoadResourcesFromFiles(context.Background(), path, filepath.Dir(path), nil)
		require.NoError(t, err)
		count := 0
		for _, ofFile := range workloads {
			count += len(ofFile)
		}
		return count, skips
	}
	count, skips := load(`- {apiVersion: apps/v1, kind: Deployment, metadata: {name: b}, spec: {replicas: "${{COUNT}}"}}` + "\n")
	assert.Equal(t, 2, count)
	assert.Empty(t, skips)

	count, skips = load("- {metadata: {name: none}}\n")
	assert.Equal(t, 1, count)
	require.Len(t, skips, 1)
	assert.Equal(t, path, skips[0].Path)
	assert.Contains(t, skips[0].Reason, "Template.objects[1]: not a Kubernetes object")
}

// A ClusterServiceVersion in a Template is read with the objects it installs.
func TestReadOpenShiftTemplate_ClusterServiceVersion(t *testing.T) {
	source := []byte(`apiVersion: template.openshift.io/v1
kind: Template
parameters: [{name: COUNT, value: "2"}]
objects:
- apiVersion: operators.coreos.com/v1alpha1
  kind: ClusterServiceVersion
  metadata: {name: shop.v1, namespace: placeholder}
  spec: {install: {spec: {deployments: [{name: manager, spec: {replicas: "${{COUNT}}"}}, {spec: {}}]}}}
- {apiVersion: v1, kind: Service, metadata: {name: shop}}
`)
	workloads, err := ReadFile(source, YAML_FILE_FORMAT)
	assert.ErrorContains(t, err, "Template.objects[0]: ClusterServiceVersion: spec.install.spec.deployments[1]: name is required")
	assert.True(t, OnlySkippedEntries(err))
	var names []string
	for _, workload := range workloads {
		names = append(names, workload.GetKind()+"/"+workload.GetName())
	}
	assert.Equal(t, []string{"ClusterServiceVersion/shop.v1", "Deployment/manager", "Service/shop"}, names)

	var template map[string]any
	require.NoError(t, yaml.Unmarshal(source, &template))
	assert.Contains(t, terraformWorkloadFields(template, [][]any{{"parameters", 0, "value"}}), []any{"spec", "replicas"})
}
