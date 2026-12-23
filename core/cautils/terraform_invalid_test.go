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
