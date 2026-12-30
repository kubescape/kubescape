package cautils

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func terraformConfigMap(resource, name string) string {
	return `
resource "kubernetes_config_map_v1" "` + resource + `" {
  metadata { name = "` + name + `" }
}
`
}

// OpenTofu reads .tofu files with the .tf files of the directory, and in the
// place of a .tf file with the same name.
func TestLoadResourcesFromTerraform_OpenTofuFiles(t *testing.T) {
	dir := resolvedTempDir(t)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "tofu-only"), 0o750))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "old"), 0o750))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "new"), 0o750))
	module := `
variable "name" { default = "not-called" }

resource "kubernetes_config_map_v1" "module" {
  metadata { name = var.name }
}
`
	writeTerraformFiles(t, dir, map[string]string{
		"both.tf":   terraformConfigMap("both", "from-tf"),
		"both.tofu": terraformConfigMap("both", "from-tofu"),
		"plain.tf":  terraformConfigMap("plain", "plain"),
		"extra.tofu": terraformConfigMap("extra", "extra") + `
variable "suffix" { default = "default" }
` + terraformConfigMap("suffixed", "suffixed-${var.suffix}") + terraformConfigMap("overridden", "primary"),
		"terraform.tfvars":    `suffix = "tfvars"`,
		"extra_override.tofu": terraformConfigMap("overridden", "overridden"),
		"calls.tf":            "module \"old\" {\n  source = \"./old\"\n  name = \"old-called\"\n}\n",
		"calls.tofu":          "module \"new\" {\n  source = \"./new\"\n  name = \"new-called\"\n}\n",
		"old/main.tf":         module,
		"new/main.tofu":       module,
		"tofu-only/main.tofu": terraformConfigMap("nested", "nested"),
	})
	root := []string{"extra", "from-tofu", "new-called", "overridden", "plain", "suffixed-tfvars"}

	for input, want := range map[string][]string{
		".":          append([]string{"nested", "not-called"}, root...),
		"extra.tofu": root,
		"plain.tf":   root,
		"tofu-only":  {"nested"},
	} {
		t.Run(input, func(t *testing.T) {
			logs := captureFilterWarnings(t)
			workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), filepath.Join(dir, input), nil)
			require.NoError(t, err)
			assert.Empty(t, skips)
			assert.ElementsMatch(t, want, sortedNames(workloadsByName(t, workloads)))
			if input != "tofu-only" {
				assert.Contains(t, logs(), "Skipping Terraform file because OpenTofu reads the .tofu file with the same name instead")
				assert.Contains(t, logs(), "both.tf")
			}
		})
	}
}

// A .tofu file that leads out of the workspace is not read. It is reported as
// skipped, and doesn't take the place of the .tf file with the same name, nor
// of the module calls in it.
func TestLoadResourcesFromTerraform_OpenTofuSymlinkOutsideWorkspace(t *testing.T) {
	outside := resolvedTempDir(t)
	writeTerraformFiles(t, outside, map[string]string{
		"main.tofu":  terraformConfigMap("outside", "outside"),
		"extra.tofu": terraformConfigMap("outside_extra", "outside-extra"),
	})
	dir := resolvedTempDir(t)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "app"), 0o750))
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf": terraformConfigMap("inside", "inside") + "module \"app\" {\n  source = \"./app\"\n  name = \"called\"\n}\n",
		"app/main.tf": `
variable "name" { default = "not-called" }

resource "kubernetes_config_map_v1" "module" {
  metadata { name = var.name }
}
`,
	})
	for _, name := range []string{"main.tofu", "extra.tofu"} {
		if err := os.Symlink(filepath.Join(outside, name), filepath.Join(dir, name)); err != nil {
			t.Skipf("symlinks are unavailable: %v", err)
		}
	}

	logs := captureFilterWarnings(t)
	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil, dir)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"called", "inside"}, sortedNames(workloadsByName(t, workloads)))
	assert.ElementsMatch(t, []SkippedManifest{
		{Path: filepath.Join(dir, "main.tofu"), Reason: workspaceEscapeReason},
		{Path: filepath.Join(dir, "extra.tofu"), Reason: workspaceEscapeReason},
	}, skips)
	assert.NotContains(t, logs(), "OpenTofu reads the .tofu file with the same name instead")
}

func TestOutputCollisionFileFormat_OpenTofu(t *testing.T) {
	assert.Equal(t, FileFormat(TerraformFileFormat), OutputCollisionFileFormat("deploy/main.tofu"))
}
