package cautils

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const terraformPlainManifest = `
resource "kubernetes_manifest" "plain" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "plain", namespace = "default" }
    spec       = { containers = [{ name = "c", image = "nginx" }] }
  }
}
`

// One manifest that is no Kubernetes object used to fail the scan of its whole
// configuration.
func TestLoadResourcesFromTerraform_InvalidManifestSkipsOnlyThatResource(t *testing.T) {
	for name, tt := range map[string]struct {
		config string
		log    string
	}{
		"text": {
			config: "manifest = <<-EOT\n    apiVersion: v1\n    kind: ConfigMap\n    metadata: {name: text}\n  EOT\n",
			log:    "manifest must be an object, not string; use yamldecode() or jsondecode() for a manifest written as text",
		},
		"list": {
			config: `manifest = yamldecode("[]")`,
			log:    "manifest must be an object, not tuple",
		},
		"null": {
			config: `manifest = yamldecode("---\n")`,
			log:    "manifest must be an object, not null",
		},
		"kind that is no string": {
			config: `manifest = { apiVersion = "v1", kind = 5, metadata = { name = "a" } }`,
			log:    "kubernetes_manifest.settings is not a valid Kubernetes object: kind must be a string",
		},
		"List without an array": {
			config: `manifest = { apiVersion = "v1", kind = "List", items = "x" }`,
			log:    "kubernetes_manifest.settings is not a valid Kubernetes object: List.items must be an array",
		},
		"one of the instances": {
			config: `
  count    = 2
  manifest = [{ apiVersion = "v1", kind = "ConfigMap", metadata = { name = "first" } }, "second"][count.index]`,
			log: "manifest must be an object, not string",
		},
		"one of the Lists": {
			config: `
  for_each = { a = [], b = "x" }
  manifest = { apiVersion = "v1", kind = "List", items = each.value }`,
			log: "List.items must be an array",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := resolvedTempDir(t)
			require.NoError(t, os.Mkdir(filepath.Join(dir, "infra"), 0o750))
			writeTerraformFiles(t, filepath.Join(dir, "infra"), map[string]string{
				"plain.tf":    terraformPlainManifest,
				"settings.tf": "resource \"kubernetes_manifest\" \"settings\" {\n  " + tt.config + "\n}\n",
			})
			for _, input := range []string{"infra", ".", "infra/plain.tf"} {
				t.Run(input, func(t *testing.T) {
					logs := captureFilterWarnings(t)
					workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), filepath.Join(dir, input), nil)
					require.NoError(t, err)
					assert.Equal(t, []string{"plain"}, sortedNames(workloadsByName(t, workloads)))
					assert.Equal(t, []SkippedManifest{{
						Path:      filepath.Join(dir, "infra"),
						Reason:    "1 Terraform resource(s) not scanned because their manifest is not a valid Kubernetes object; see scan logs for details",
						Resources: []string{"kubernetes_manifest.settings"},
					}}, skips)
					assert.Contains(t, logs(), tt.log)
					assert.Contains(t, logs(), "settings.tf")
				})
			}
		})
	}
}

// An empty list used to be read as null, so an empty List was no valid object.
func TestLoadResourcesFromTerraform_EmptyListIsValid(t *testing.T) {
	for _, items := range []string{`[]`, `var.items`, `tolist([])`, `[for item in var.items : item]`} {
		t.Run(items, func(t *testing.T) {
			dir := resolvedTempDir(t)
			writeTerraformFiles(t, dir, map[string]string{
				"plain.tf": terraformPlainManifest,
				"list.tf": `
variable "items" { default = [] }

resource "kubernetes_manifest" "list" {
  manifest = { apiVersion = "v1", kind = "List", items = ` + items + ` }
}
`,
			})
			workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
			require.NoError(t, err)
			assert.Equal(t, []string{"plain"}, sortedNames(workloadsByName(t, workloads)))
			assert.Empty(t, skips)
		})
	}
}

// The module must keep the values its call passes: rendering it on its own
// instead would scan it with its defaults.
func TestLoadResourcesFromTerraform_InvalidManifestInACalledModule(t *testing.T) {
	dir := resolvedTempDir(t)
	require.NoError(t, os.Mkdir(filepath.Join(dir, "app"), 0o750))
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf": `
module "app" {
  source = "./app"
  name   = "from-the-call"
}
`,
		"app/main.tf": `
variable "name" {
  default = "from-the-default"
}

resource "kubernetes_manifest" "plain" {
  manifest = { apiVersion = "v1", kind = "ConfigMap", metadata = { name = var.name } }
}

resource "kubernetes_manifest" "settings" {
  manifest = "kind: ConfigMap"
}
`,
	})

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"from-the-call"}, sortedNames(workloadsByName(t, workloads)))
	require.Len(t, skips, 1)
	assert.Equal(t, filepath.Join(dir, "app"), skips[0].Path)
	assert.Equal(t, []string{"kubernetes_manifest.settings"}, skips[0].Resources)
}

// Every call that leaves out resources of a module has its own entry, since each
// entry lowers the coverage score. The logs name the call.
func TestLoadResourcesFromTerraform_EachModuleCallIsReported(t *testing.T) {
	dir := resolvedTempDir(t)
	for _, folder := range []string{"app", "one", "two", "three"} {
		require.NoError(t, os.Mkdir(filepath.Join(dir, folder), 0o750))
	}
	writeTerraformFiles(t, dir, map[string]string{
		"one/main.tf":   "module \"first\" {\n  source = \"../app\"\n  name = \"one\"\n  a = 1\n}\n",
		"two/main.tf":   "module \"second\" {\n  source = \"../app\"\n  name = \"two\"\n  a = 1\n  b = 1\n}\n",
		"three/main.tf": "module \"third\" {\n  source = \"../app\"\n  name = \"three\"\n}\n",
		"app/main.tf": `
variable "name" {}
variable "a" { default = 0 }
variable "b" { default = 0 }

resource "kubernetes_manifest" "plain" {
  manifest = { apiVersion = "v1", kind = "ConfigMap", metadata = { name = var.name } }
}

resource "kubernetes_manifest" "a" {
  manifest = [{ apiVersion = "v1", kind = "ConfigMap", metadata = { name = "${var.name}-a" } }, "text"][var.a]
}

resource "kubernetes_manifest" "b" {
  manifest = [{ apiVersion = "v1", kind = "ConfigMap", metadata = { name = "${var.name}-b" } }, "text"][var.b]
}
`,
	})

	logs := captureFilterWarnings(t)
	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"one", "one-b", "three", "three-a", "three-b", "two"}, sortedNames(workloadsByName(t, workloads)))
	require.Len(t, skips, 2)
	assert.Equal(t, filepath.Join(dir, "app"), skips[0].Path)
	assert.Equal(t, []string{"kubernetes_manifest.a"}, skips[0].Resources)
	assert.Contains(t, skips[0].Reason, "1 Terraform resource(s) not scanned because their manifest is not a valid Kubernetes object")
	assert.Equal(t, filepath.Join(dir, "app"), skips[1].Path)
	assert.Equal(t, []string{"kubernetes_manifest.a", "kubernetes_manifest.b"}, skips[1].Resources)
	assert.Contains(t, skips[1].Reason, "2 Terraform resource(s) not scanned because their manifest is not a valid Kubernetes object")
	assert.Contains(t, logs(), "first")
	assert.Contains(t, logs(), "second")
	assert.NotContains(t, logs(), "third")
}

func TestLoadResourcesFromTerraform_InvalidAndUnresolvedResourcesAreReportedApart(t *testing.T) {
	dir := resolvedTempDir(t)
	writeTerraformFiles(t, dir, map[string]string{"main.tf": terraformPlainManifest + `
variable "unset" {}

resource "kubernetes_manifest" "unresolved" {
  manifest = { apiVersion = "v1", kind = "ConfigMap", metadata = { name = var.unset } }
}

resource "kubernetes_manifest" "invalid" {
  manifest = []
}

resource "kubernetes_manifest" "both" {
  count    = 2
  manifest = [var.unset, []][count.index]
}
`})

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"plain"}, sortedNames(workloadsByName(t, workloads)))
	require.Len(t, skips, 2)
	assert.Equal(t, []string{"kubernetes_manifest.unresolved", "kubernetes_manifest.both"}, skips[0].Resources)
	assert.Contains(t, skips[0].Reason, "2 Terraform resource(s) not scanned because they use values that can't be resolved")
	assert.Equal(t, []string{"kubernetes_manifest.invalid"}, skips[1].Resources)
	assert.Contains(t, skips[1].Reason, "1 Terraform resource(s) not scanned because their manifest is not a valid Kubernetes object")
}

// A schema error does not leave the resource out: its workload is still scanned.
func TestDecodeTerraformManifests_KeepsWorkloadWithSchemaError(t *testing.T) {
	logs := captureFilterWarnings(t)
	manifests, errs := decodeTerraformManifests("main.tf", []terraformManifest{{
		resource: "kubernetes_manifest.app",
		object: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata":   map[string]any{"name": "app"},
			"spec":       map[string]any{"replicas": "3"},
		},
	}})
	assert.Empty(t, errs)
	require.Len(t, manifests, 1)
	require.Len(t, manifests[0].workloads, 1)
	assert.Equal(t, "app", manifests[0].workloads[0].GetName())
	logged := logs()
	assert.Contains(t, logged, "kubernetes_manifest.app")
	assert.Contains(t, logged, "structurally invalid")
}

// An empty list has no workloads, so a schema error in it must not be taken for
// a conversion error, which would leave out the other instances as well.
func TestDecodeTerraformManifests_KeepsSiblingOfEmptyListWithSchemaError(t *testing.T) {
	logs := captureFilterWarnings(t)
	manifests, errs := decodeTerraformManifests("main.tf", []terraformManifest{
		{
			resource: "kubernetes_manifest.app",
			object: map[string]any{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   map[string]any{"name": "valid"},
			},
		},
		{
			resource: "kubernetes_manifest.app",
			object: map[string]any{
				"apiVersion": "v1",
				"kind":       "ConfigMpList",
				"items":      []any{},
			},
		},
	})
	assert.Empty(t, errs)
	require.Len(t, manifests, 2)
	require.Len(t, manifests[0].workloads, 1)
	assert.Equal(t, "valid", manifests[0].workloads[0].GetName())
	assert.Empty(t, manifests[1].workloads)
	logged := logs()
	assert.Contains(t, logged, "kubernetes_manifest.app")
	assert.Contains(t, logged, "is not a valid Kubernetes kind")
}
