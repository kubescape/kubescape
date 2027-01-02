package cautils

import (
	"context"
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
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
	want := []SensitiveField{{Path: field, Text: true}, {Path: []any{"spec", "template", "spec", "containers", 0, "image"}, Text: true}}
	assert.Equal(t, want, terraformWorkloadFields(object, []SensitiveField{{Path: field, Text: true, Null: true}, {Path: []any{"spec", "install", "spec", "deployments", 0, "spec", "paused"}, Null: true, NullOnly: true}}))

	// The items of a typed list can leave out what the list says.
	for _, missing := range [][]string{nil, {"kind"}, {"apiVersion"}, {"kind", "apiVersion"}} {
		item := maps.Clone(object)
		for _, key := range missing {
			delete(item, key)
		}
		list := map[string]any{"apiVersion": object["apiVersion"], "kind": "ClusterServiceVersionList", "items": []any{item}}
		assert.Equal(t, want, terraformWorkloadFields(list, []SensitiveField{{Path: append([]any{"items", 0}, field...), Text: true}}), missing)
		assert.Len(t, item, len(object)-len(missing), "the item is not changed")
	}
}

// partlyReadableCSV installs a privileged Deployment, and has a permission that
// can't be read because it doesn't name its service account.
const partlyReadableCSV = `apiVersion: operators.coreos.com/v1alpha1
kind: ClusterServiceVersion
metadata: {name: shop.v1}
spec:
  install:
    strategy: deployment
    spec:
      clusterPermissions:
      - rules: [{apiGroups: [""], resources: [secrets], verbs: [get]}]
      deployments:
      - name: manager
        spec:
          selector: {matchLabels: {app: shop}}
          template:
            metadata: {labels: {app: shop}}
            spec:
              containers:
              - name: manager
                image: nginx
                securityContext: {privileged: true}
`

const unreadablePermission = "parse error: document 1: ClusterServiceVersion: spec.install.spec.clusterPermissions[0]: serviceAccountName is required"

const shopNamespace = "{apiVersion: v1, kind: Namespace, metadata: {name: shop}}\n"

// An entry that can't be read is reported, and everything else is scanned, for
// a file that is given by name as well as for one that is found in a directory.
func TestLoadResourcesFromFiles_SkippedEntry(t *testing.T) {
	dir := t.TempDir()
	csv := writeManifestFixture(t, dir, "shop.clusterserviceversion.yaml", partlyReadableCSV)
	writeManifestFixture(t, dir, "namespace.yaml", shopNamespace)
	for _, input := range []string{csv, dir} {
		workloads, skips, err := LoadResourcesFromFiles(context.Background(), input, dir, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"ClusterServiceVersion/shop.v1", "Deployment/manager"}, kindsAndNames(workloads[csv]))
		assert.Equal(t, []SkippedManifest{{Path: csv, Reason: unreadablePermission}}, skips)
	}
}

// A chart keeps all its objects when an entry of one can't be read, whether the
// chart is the input or is found below it.
func TestLoadResourcesFromHelmCharts_SkippedEntry(t *testing.T) {
	root := writeTerraformTree(t, map[string]string{
		"shop/Chart.yaml":               "apiVersion: v2\nname: shop\nversion: 1.0.0\n",
		"shop/values.yaml":              "operator: manager\n",
		"shop/templates/operator.yaml":  partlyReadableCSV,
		"shop/templates/namespace.yaml": shopNamespace,
		"shop/templates/second.yaml": `{{- $name := .Values.operator }}
apiVersion: operators.coreos.com/v1alpha1
kind: ClusterServiceVersion
metadata: {name: second}
spec: {install: {spec: {deployments: [{name: {{ $name }}-2, spec: {}}, {spec: {}}]}}}
`,
		"other/Chart.yaml":               "apiVersion: v2\nname: other\nversion: 1.0.0\n",
		"other/templates/configmap.yaml": "{apiVersion: v1, kind: ConfigMap, metadata: {name: other}}\n",
	})
	chart := filepath.Join(root, "shop")
	template := func(name string) string { return filepath.Join(chart, "templates", name) }
	skips := []SkippedManifest{
		{Path: template("operator.yaml"), Reason: unreadablePermission},
		{Path: template("second.yaml"), Reason: "parse error: document 1: ClusterServiceVersion: spec.install.spec.deployments[1]: name is required"},
	}
	for _, input := range []string{chart, root} {
		workloads, charts, rendered, got, err := LoadResourcesFromHelmChartsFilteredWithSkips(context.Background(), input, HelmValueOptions{}, nil, nil)
		require.NoError(t, err)
		assert.Contains(t, rendered, chart)
		assert.Equal(t, "shop", charts[template("operator.yaml")].Name)
		assert.Equal(t, []string{"ClusterServiceVersion/shop.v1", "Deployment/manager"}, kindsAndNames(workloads[template("operator.yaml")]))
		assert.Equal(t, []string{"ClusterServiceVersion/second", "Deployment/manager-2"}, kindsAndNames(workloads[template("second.yaml")]))
		assert.Equal(t, []string{"Namespace/shop"}, kindsAndNames(workloads[template("namespace.yaml")]))
		assert.Equal(t, skips, got)
	}
}

// A chart with a template that is no Kubernetes object still fails as a whole,
// also when an entry of another template can't be read.
func TestLoadResourcesFromHelmCharts_SkippedEntryNextToAFailure(t *testing.T) {
	root := writeTerraformTree(t, map[string]string{
		"shop/Chart.yaml":              "apiVersion: v2\nname: shop\nversion: 1.0.0\n",
		"shop/templates/operator.yaml": partlyReadableCSV,
		"shop/templates/list.yaml":     "{apiVersion: v1, kind: List, items: none}\n",
	})
	chart := filepath.Join(root, "shop")
	_, _, _, _, err := LoadResourcesFromHelmChartsFilteredWithSkips(context.Background(), chart, HelmValueOptions{}, nil, nil)
	require.ErrorIs(t, err, ErrHelmRenderFailed)
	assert.NotContains(t, err.Error(), "serviceAccountName")

	workloads, _, rendered, skips, err := LoadResourcesFromHelmChartsFilteredWithSkips(context.Background(), root, HelmValueOptions{}, nil, nil)
	require.NoError(t, err)
	assert.Empty(t, workloads)
	assert.Empty(t, rendered)
	assert.Empty(t, skips)
}

func TestLoadResourcesFromKustomizeDirectories_SkippedEntry(t *testing.T) {
	root := writeTerraformTree(t, map[string]string{
		"app/kustomization.yaml": "resources: [operator.yaml, namespace.yaml]\n",
		"app/operator.yaml":      partlyReadableCSV,
		"app/namespace.yaml":     shopNamespace,
	})
	app := filepath.Join(root, "app")
	for _, input := range []string{app, root} {
		result, err := LoadResourcesFromKustomizeDirectories(context.Background(), input)
		require.NoError(t, err)
		require.Len(t, result.SourceToWorkloads, 1)
		for _, workloads := range result.SourceToWorkloads {
			assert.ElementsMatch(t, []string{"Namespace/shop", "ClusterServiceVersion/shop.v1", "Deployment/manager"}, kindsAndNames(workloads))
		}
		origins := slices.Sorted(maps.Values(result.OriginFiles))
		assert.Equal(t, []string{filepath.Join(app, "namespace.yaml"), filepath.Join(app, "operator.yaml")}, origins, "the files of the objects in them")
		assert.Equal(t, []SkippedManifest{{Path: app, Reason: unreadablePermission}}, result.Skipped)
	}
}

// A Terraform resource keeps all its instances when an entry of one of them
// can't be read. One whose manifest is no Kubernetes object does not.
func TestLoadResourcesFromTerraform_SkippedEntry(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{"main.tf": `
locals {
  deployment = {
    selector = { matchLabels = { app = "shop" } }
    template = {
      metadata = { labels = { app = "shop" } }
      spec     = { containers = [{ name = "manager", image = "nginx", securityContext = { privileged = true } }] }
    }
  }
}

resource "kubernetes_manifest" "operator" {
  for_each = {
    first  = [{ rules = [] }]
    second = [{ serviceAccountName = "manager", rules = [] }]
    third  = [{ serviceAccountName = "manager", rules = [] }, { rules = [] }]
  }
  manifest = {
    apiVersion = "operators.coreos.com/v1alpha1"
    kind       = "ClusterServiceVersion"
    metadata   = { name = each.key }
    spec = {
      install = {
        spec = {
          clusterPermissions = each.value
          deployments        = [{ name = "manager-${each.key}", spec = local.deployment }]
        }
      }
    }
  }
}

resource "kubernetes_manifest" "namespace" {
  manifest = { apiVersion = "v1", kind = "Namespace", metadata = { name = "shop" } }
}

resource "kubernetes_manifest" "no_object" {
  count = 2
  manifest = count.index == 0 ? {
    apiVersion = "operators.coreos.com/v1alpha1"
    kind       = "ClusterServiceVersion"
    metadata   = { name = "dropped" }
    spec       = { install = { spec = { deployments = [{ spec = {} }] } } }
  } : { apiVersion = "v1", kind = "List", items = "none" }
}
`})

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"manager-first": true, "manager-second": true, "manager-third": true}, privilegedByDeployment(t, workloads))
	names := kindsAndNames(workloads[filepath.Join(dir, "main.tf")])
	assert.Subset(t, names, []string{"ClusterServiceVersion/first", "ClusterRole/second-manager", "ClusterRole/third-manager", "Namespace/shop"})
	assert.NotContains(t, names, "ClusterServiceVersion/dropped")
	require.Len(t, skips, 2)
	assert.Equal(t, []string{"kubernetes_manifest.no_object"}, skips[0].Resources)
	assert.Equal(t, []string{"kubernetes_manifest.operator"}, skips[1].Resources)
	assert.Contains(t, skips[1].Reason, "1 Terraform resource(s) scanned in part")
	assert.Equal(t, dir, skips[1].Path)
}
