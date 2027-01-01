package cautils

import (
	"encoding/json"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const clusterServiceVersion = `apiVersion: operators.coreos.com/v1alpha1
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
`

func kindsAndNames(workloads []workloadinterface.IMetadata) []string {
	var names []string
	for _, workload := range workloads {
		names = append(names, workload.GetKind()+"/"+workload.GetName())
	}
	return names
}

func TestReadClusterServiceVersion(t *testing.T) {
	var decoded any
	require.NoError(t, yaml.Unmarshal([]byte(clusterServiceVersion), &decoded))
	asJSON, err := json.Marshal(decoded)
	require.NoError(t, err)
	want := []string{"ClusterServiceVersion/shop.v1", "Deployment/manager", "ClusterRole/shop.v1-manager", "ClusterRoleBinding/shop.v1-manager"}

	fromYAML, err := readYamlFile([]byte(clusterServiceVersion))
	require.NoError(t, err)
	require.Equal(t, want, kindsAndNames(fromYAML))
	fromJSON, err := readJsonFile(asJSON)
	require.NoError(t, err)
	require.Equal(t, want, kindsAndNames(fromJSON))
	inList, err := readJsonFile([]byte(`{"apiVersion": "v1", "kind": "List", "items": [` + string(asJSON) + `]}`))
	require.NoError(t, err)
	require.Equal(t, want, kindsAndNames(inList))

	deployment := workloadinterface.NewWorkloadObj(fromYAML[1].GetObject())
	assert.Equal(t, "placeholder", deployment.GetNamespace())
	containers, err := deployment.GetContainers()
	require.NoError(t, err)
	require.Len(t, containers, 1)
	assert.True(t, *containers[0].SecurityContext.Privileged)
}

func TestReadClusterServiceVersion_Invalid(t *testing.T) {
	workloads, err := readYamlFile([]byte(`
apiVersion: operators.coreos.com/v1alpha1
kind: ClusterServiceVersion
metadata: {name: a}
spec:
  install:
    spec:
      deployments:
      - {spec: {}}
      - {name: wrong, spec: {replicas: many}}
      - {name: good, spec: {replicas: 1}}
`))
	assert.Equal(t, []string{"ClusterServiceVersion/a", "Deployment/wrong", "Deployment/good"}, kindsAndNames(workloads))
	require.ErrorContains(t, err, "spec.install.spec.deployments[0]: name is required")
	assert.ErrorContains(t, err, "spec.install.spec.deployments[1]: ")
	assert.NotContains(t, err.Error(), "deployments[2]")
}

// An entry that can't be read leaves out nothing else, also in a List.
func TestReadClusterServiceVersion_InvalidInAList(t *testing.T) {
	list := []byte(`apiVersion: v1
kind: List
items:
- {apiVersion: v1, kind: Pod, metadata: {name: pod}}
- apiVersion: operators.coreos.com/v1alpha1
  kind: ClusterServiceVersion
  metadata: {name: shop}
  spec: {install: {spec: {deployments: [{spec: {}}, {name: web, spec: {}}]}}}
`)
	workloads, err := readYamlFile(list)
	assert.ErrorContains(t, err, "List.items[1]: ClusterServiceVersion: spec.install.spec.deployments[0]: name is required")
	assert.Equal(t, []string{"Pod/pod", "ClusterServiceVersion/shop", "Deployment/web"}, kindsAndNames(workloads))

	documents, err := WorkloadDocuments(list)
	require.NoError(t, err)
	assert.Equal(t, []WorkloadDocument{{Items: []int{0}}, {Items: []int{1}}, {Items: []int{1, 0, 1}}}, documents)
}

func TestWorkloadDocuments_ClusterServiceVersion(t *testing.T) {
	documents, err := WorkloadDocuments([]byte("replicaCount: 1\n---\n" + clusterServiceVersion + "---\n{apiVersion: v1, kind: Namespace, metadata: {name: x}}\n"))
	require.NoError(t, err)
	assert.Equal(t, []WorkloadDocument{
		{Document: 1}, {Document: 1, Items: []int{0, 0}}, {Document: 1, Items: []int{2, 0}}, {Document: 1, Items: []int{2, 0}}, {Document: 2},
	}, documents)

	var object map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(clusterServiceVersion), &object))
	list, err := yaml.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": []any{map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "x"}}, object}})
	require.NoError(t, err)
	documents, err = WorkloadDocuments(list)
	require.NoError(t, err)
	assert.Equal(t, []WorkloadDocument{{Items: []int{0}}, {Items: []int{1}}, {Items: []int{1, 0, 0}}, {Items: []int{1, 2, 0}}, {Items: []int{1, 2, 0}}}, documents)
}

func TestTerraformWorkloadFields_ClusterServiceVersion(t *testing.T) {
	var object map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(clusterServiceVersion), &object))
	field := []any{"spec", "install", "spec", "deployments", 0, "spec", "template", "spec", "containers", 0, "image"}
	assert.Equal(t, [][]any{field, {"spec", "template", "spec", "containers", 0, "image"}}, terraformWorkloadFields(object, [][]any{field}))
}
