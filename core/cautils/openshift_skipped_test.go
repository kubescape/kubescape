package cautils

import (
	"context"
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// partlyReadableTemplate has a privileged Deployment, a List that can't be read
// because its items are no array, and a Service after it.
const partlyReadableTemplate = `apiVersion: template.openshift.io/v1
kind: Template
metadata: {name: shop}
parameters: [{name: NAME, value: shop}]
objects:
- apiVersion: apps/v1
  kind: Deployment
  metadata: {name: "${NAME}-web"}
  spec:
    selector: {matchLabels: {app: shop}}
    template:
      metadata: {labels: {app: shop}}
      spec:
        containers:
        - name: web
          image: nginx
          securityContext: {privileged: true}
- {apiVersion: v1, kind: List, items: none}
- {apiVersion: v1, kind: Service, metadata: {name: "${NAME}"}, spec: {ports: [{port: 80}]}}
`

const unreadableObject = "document 1: Template.objects[1]: List.items must be an array"

const templateNamespace = "{apiVersion: v1, kind: Namespace, metadata: {name: shop}}\n"

func templateObjectNames(workloads []workloadinterface.IMetadata) []string {
	var names []string
	for _, workload := range workloads {
		names = append(names, workload.GetKind()+"/"+workload.GetName())
	}
	return names
}

// An object of a Template that can't be read is reported, and everything else is
// scanned, for a file that is given by name as well as for one in a directory.
func TestLoadResourcesFromFiles_TemplateSkippedEntry(t *testing.T) {
	dir := t.TempDir()
	template := writeManifestFixture(t, dir, "template.yaml", partlyReadableTemplate)
	writeManifestFixture(t, dir, "namespace.yaml", templateNamespace)
	for _, input := range []string{template, dir} {
		workloads, skips, err := LoadResourcesFromFiles(context.Background(), input, dir, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"Deployment/shop-web", "Service/shop"}, templateObjectNames(workloads[template]))
		require.Len(t, skips, 1)
		assert.Equal(t, template, skips[0].Path)
		assert.Contains(t, skips[0].Reason, unreadableObject)
	}
}

// A List keeps its other items when no object of a Template in it can be read,
// or when the Template has none.
func TestReadYamlFile_TemplateWithoutObjectsInAList(t *testing.T) {
	list := "apiVersion: v1\nkind: List\nitems:\n- {apiVersion: v1, kind: Pod, metadata: {name: a}}\n"
	workloads, err := readYamlFile([]byte(list + "- {apiVersion: v1, kind: Template, objects: [{metadata: {name: none}}]}\n- {apiVersion: v1, kind: Pod, metadata: {name: b}}\n"))
	assert.Equal(t, []string{"Pod/a", "Pod/b"}, templateObjectNames(workloads))
	assert.True(t, OnlySkippedEntries(err), err)
	assert.ErrorContains(t, err, "List.items[1]: Template.objects[0]: not a Kubernetes object")

	workloads, err = readYamlFile([]byte(list + "- {apiVersion: template.openshift.io/v1, kind: Template, metadata: {name: empty}, objects: []}\n"))
	require.NoError(t, err)
	assert.Equal(t, []string{"Pod/a"}, templateObjectNames(workloads))
}

// A chart keeps all its objects when one in a Template can't be read, or doesn't
// match the schema, whether the chart is the input or is found below it.
func TestLoadResourcesFromHelmCharts_TemplateSkippedEntry(t *testing.T) {
	root := writeTerraformTree(t, map[string]string{
		"shop/Chart.yaml":               "apiVersion: v2\nname: shop\nversion: 1.0.0\n",
		"shop/templates/template.yaml":  partlyReadableTemplate,
		"shop/templates/namespace.yaml": templateNamespace,
		"shop/templates/schema.yaml":    "{apiVersion: template.openshift.io/v1, kind: Template, metadata: {name: schema}, objects: [{apiVersion: apps/v1, kind: Deployment, metadata: {name: many}, spec: {replicas: many}}]}\n",
	})
	chart := filepath.Join(root, "shop")
	path := func(name string) string { return filepath.Join(chart, "templates", name) }
	for _, input := range []string{chart, root} {
		workloads, _, rendered, skips, err := LoadResourcesFromHelmChartsFilteredWithSkips(context.Background(), input, HelmValueOptions{}, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{chart}, rendered)
		assert.Equal(t, []string{"Deployment/shop-web", "Service/shop"}, templateObjectNames(workloads[path("template.yaml")]))
		assert.Equal(t, []string{"Namespace/shop"}, templateObjectNames(workloads[path("namespace.yaml")]))
		assert.Equal(t, []string{"Deployment/many"}, templateObjectNames(workloads[path("schema.yaml")]))
		require.Len(t, skips, 1)
		assert.Equal(t, path("template.yaml"), skips[0].Path)
		assert.Contains(t, skips[0].Reason, unreadableObject)
	}

	writeManifestFixture(t, filepath.Join(chart, "templates"), "broken.yaml", "{apiVersion: v1, kind: Template, objects: none}\n")
	_, _, _, _, err := LoadResourcesFromHelmChartsFilteredWithSkips(context.Background(), chart, HelmValueOptions{}, nil, nil)
	require.ErrorIs(t, err, ErrHelmRenderFailed, "a Template without a list of objects fails the chart")
	assert.ErrorContains(t, err, "Template.objects must be an array")
}

func TestLoadResourcesFromKustomizeDirectories_TemplateSkippedEntry(t *testing.T) {
	root := writeTerraformTree(t, map[string]string{
		"app/kustomization.yaml": "resources: [template.yaml, namespace.yaml]\n",
		"app/template.yaml":      partlyReadableTemplate,
		"app/namespace.yaml":     templateNamespace,
	})
	app := filepath.Join(root, "app")
	for _, input := range []string{app, root} {
		result, err := LoadResourcesFromKustomizeDirectories(context.Background(), input)
		require.NoError(t, err)
		require.Len(t, result.SourceToWorkloads, 1)
		for _, workloads := range result.SourceToWorkloads {
			assert.ElementsMatch(t, []string{"Namespace/shop", "Deployment/shop-web", "Service/shop"}, templateObjectNames(workloads))
		}
		assert.Contains(t, slices.Collect(maps.Values(result.OriginFiles)), filepath.Join(app, "namespace.yaml"))
		require.Len(t, result.Skipped, 1)
		assert.Equal(t, app, result.Skipped[0].Path)
		assert.Contains(t, result.Skipped[0].Reason, unreadableObject)
	}
}

// A Terraform resource keeps all its instances when an object in one of them
// can't be read. One whose manifest is no Kubernetes object does not.
func TestLoadResourcesFromTerraform_TemplateSkippedEntry(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{"main.tf": `
locals {
  deployment = {
    selector = { matchLabels = { app = "shop" } }
    template = {
      metadata = { labels = { app = "shop" } }
      spec     = { containers = [{ name = "web", image = "nginx", securityContext = { privileged = true } }] }
    }
  }
}

resource "kubernetes_manifest" "shop" {
  for_each = {
    first  = { apiVersion = "v1", kind = "List", items = "none" }
    second = { apiVersion = "v1", kind = "Service", metadata = { name = "second" } }
  }
  manifest = {
    apiVersion = "template.openshift.io/v1"
    kind       = "Template"
    metadata   = { name = each.key }
    objects = [
      each.value,
      { apiVersion = "apps/v1", kind = "Deployment", metadata = { name = "web-${each.key}" }, spec = local.deployment },
    ]
  }
}

resource "kubernetes_manifest" "namespace" {
  manifest = { apiVersion = "v1", kind = "Namespace", metadata = { name = "shop" } }
}

resource "kubernetes_manifest" "no_object" {
  for_each = { first = [], second = "none" }
  manifest = {
    apiVersion = "template.openshift.io/v1"
    kind       = "Template"
    metadata   = { name = each.key }
    objects    = each.value
  }
}
`})

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"web-first": true, "web-second": true}, privilegedByDeployment(t, workloads))
	assert.ElementsMatch(t, []string{"Deployment/web-first", "Service/second", "Deployment/web-second", "Namespace/shop"}, templateObjectNames(workloads[filepath.Join(dir, "main.tf")]))
	require.Len(t, skips, 2)
	assert.Equal(t, []string{"kubernetes_manifest.no_object"}, skips[0].Resources)
	assert.Equal(t, []string{"kubernetes_manifest.shop"}, skips[1].Resources)
	assert.Contains(t, skips[1].Reason, "1 Terraform resource(s) scanned in part")
	assert.Equal(t, dir, skips[1].Path)
}
