package cautils

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

// terraformSensitiveFields loads the files and returns the sensitive fields of
// each workload, as dotted paths, and the workloads by name.
func terraformSensitiveFields(t *testing.T, files map[string]string) (map[string][]string, map[string]*localworkload.LocalWorkload) {
	t.Helper()
	dir := resolvedTempDir(t)
	for name := range files {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
	}
	writeTerraformFiles(t, dir, files)
	workloads, skips, locations, err := LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil)
	require.NoError(t, err)
	require.Empty(t, skips)

	fields := map[string][]string{}
	byName := map[string]*localworkload.LocalWorkload{}
	for _, list := range workloads {
		for _, w := range list {
			lw := w.(*localworkload.LocalWorkload)
			byName[lw.GetName()] = lw
			for _, field := range locations[lw.GetPath()].SensitiveFields() {
				fields[lw.GetName()] = append(fields[lw.GetName()], strings.Trim(strings.ReplaceAll(fmt.Sprint(field), " ", "."), "[]"))
			}
		}
	}
	return fields, byName
}

func terraformAnnotation(w *localworkload.LocalWorkload, name string) any {
	value, _ := workloadinterface.InspectMap(w.GetObject(), "metadata", "annotations", name)
	return value
}

func TestTerraformSensitiveFields_Expressions(t *testing.T) {
	const variables = `
variable "hidden" {
  type      = string
  default   = "value"
  sensitive = true
}
variable "object" {
  type      = object({ user = string, port = number })
  default   = { user = "value", port = 8080 }
  sensitive = true
}
variable "list" {
  type      = list(string)
  default   = ["value"]
  sensitive = true
}
variable "open" { default = "open" }
locals {
  first  = "a-${var.hidden}"
  second = { hidden = local.first, open = var.open }
}
`
	const all = "metadata.annotations.a metadata.annotations.b"
	tests := []struct {
		name        string
		annotations string
		wantValue   string // of the annotation a
		want        string
	}{
		{"variable", `{ a = var.hidden, b = var.open }`, "value", "metadata.annotations.a"},
		{"open variable", `{ a = var.open, b = "b" }`, "open", ""},
		{"interpolation", `{ a = "x-${var.hidden}", b = "x-${var.open}" }`, "x-value", "metadata.annotations.a"},
		{"local of a local", `{ a = local.second.hidden, b = local.second.open }`, "a-value", "metadata.annotations.a"},
		{"function", `{ a = base64encode(var.hidden), b = upper(var.open) }`, "dmFsdWU=", "metadata.annotations.a"},
		{"object attribute", `{ a = var.object.user, b = "b" }`, "value", "metadata.annotations.a"},
		{"list element", `{ a = var.list[0], b = "b" }`, "value", "metadata.annotations.a"},
		{"condition", `{ a = var.hidden == "value" ? "yes" : "no", b = "b" }`, "yes", "metadata.annotations.a"},
		{"unused branch", `{ a = true ? var.open : var.hidden, b = "b" }`, "open", "metadata.annotations.a"},
		{"coalesce", `{ a = coalesce("", var.hidden), b = coalesce("", var.open) }`, "value", "metadata.annotations.a"},
		{"coalesce skips it", `{ a = coalesce(var.open, var.hidden), b = "b" }`, "open", ""},
		{"try", `{ a = try(var.object.missing, var.hidden), b = "b" }`, "value", "metadata.annotations.a"},
		{"merge", `merge({ a = var.hidden }, { b = var.open })`, "value", "metadata.annotations.a"},
		{"for", `{ for k, v in { a = var.hidden, b = var.open } : k => "${v}!" }`, "value!", "metadata.annotations.a"},
		{"nonsensitive", `{ a = nonsensitive(var.hidden), b = "b" }`, "value", ""},
		{"nonsensitive of a derived value", `{ a = nonsensitive("x-${var.hidden}"), b = "b" }`, "x-value", ""},
		{"nonsensitive of a part", `{ a = "${nonsensitive(var.hidden)}-${var.hidden}", b = "b" }`, "value-value", "metadata.annotations.a"},
		{"sensitive key", `{ (var.hidden == "value" ? "a" : "c") = "x", b = "b" }`, "x", all},
		{"decoded as a whole", `jsondecode("{\"a\": \"${var.hidden}\", \"b\": \"b\"}")`, "value", all},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fields, workloads := terraformSensitiveFields(t, map[string]string{"main.tf": variables + `
resource "kubernetes_pod_v1" "typed" {
  metadata {
    name        = "typed"
    annotations = ` + tt.annotations + `
  }
  spec {
    container { name = "c" }
  }
}
resource "kubernetes_manifest" "manifest" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "manifest", annotations = ` + tt.annotations + ` }
    spec       = { containers = [{ name = "c" }] }
  }
}
`})
			for _, name := range []string{"typed", "manifest"} {
				assert.Equal(t, strings.Fields(tt.want), append([]string{}, fields[name]...), name)
				assert.Equal(t, tt.wantValue, terraformAnnotation(workloads[name], "a"), "controls must still see the value of %s", name)
			}
		})
	}
}

func TestTerraformSensitiveFields_Declaration(t *testing.T) {
	pod := `
resource "kubernetes_pod_v1" "web" {
  metadata {
    name        = "web"
    annotations = { config = var.config }
  }
  spec {
    container { name = "c" }
  }
}
`
	sensitive := map[string][]string{"web": {"metadata.annotations.config"}}
	tests := []struct {
		name  string
		files map[string]string
		want  map[string][]string
	}{
		{"value of a variable file", map[string]string{
			"main.tf":          `variable "config" { sensitive = true }` + pod,
			"terraform.tfvars": `config = "value"`,
		}, sensitive},
		{"false", map[string]string{"main.tf": `
variable "config" {
  default   = "value"
  sensitive = false
}` + pod}, map[string][]string{}},
		{"string", map[string]string{"main.tf": `
variable "config" {
  default   = "value"
  sensitive = "true"
}` + pod}, sensitive},
		{"not a known bool", map[string]string{"main.tf": `
variable "config" {
  default   = "value"
  sensitive = var.other
}` + pod}, sensitive},
		{"set by an override file", map[string]string{
			"main.tf":     `variable "config" { default = "value" }` + pod,
			"override.tf": `variable "config" { sensitive = true }`,
		}, sensitive},
		{"kept by an override file", map[string]string{
			"main.tf":     `variable "config" { sensitive = true }` + pod,
			"override.tf": `variable "config" { default = "value" }`,
		}, sensitive},
		{"unset by an override file", map[string]string{
			"main.tf": `
variable "config" {
  default   = "value"
  sensitive = true
}` + pod,
			"override.tf": `variable "config" { sensitive = false }`,
		}, map[string][]string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fields, workloads := terraformSensitiveFields(t, tt.files)
			assert.Equal(t, tt.want, fields)
			assert.Equal(t, "value", terraformAnnotation(workloads["web"], "config"))
		})
	}
}

// The contexts for the second evaluation hold all locals, so keeping one for
// every link of a chain of locals, or for the elements of every block, would take
// far more memory than the module.
func TestTerraformSensitivity_KeepsNoOldContexts(t *testing.T) {
	var source strings.Builder
	source.WriteString("locals {\n  l0 = var.hidden\n")
	for i := 1; i < 50; i++ {
		fmt.Fprintf(&source, "  l%d = local.l%d\n", i, i-1)
	}
	source.WriteString("}\n")
	for i := range 3 {
		fmt.Fprintf(&source, `
resource "kubernetes_pod_v1" "web%d" {
  for_each = { a = local.l49, b = "open" }
  metadata {
    name        = each.key
    annotations = { config = each.value }
  }
  spec {
    dynamic "container" {
      for_each = range(20)
      content { name = "c${container.value}" }
    }
  }
}
`, i)
	}
	file, diags := hclparse.NewParser().ParseHCL([]byte(source.String()), "main.tf")
	require.False(t, diags.HasErrors())

	vars := map[string]cty.Value{"hidden": cty.StringVal("value")}
	sensitivity := newTerraformSensitivity(map[string]terraformVariable{"hidden": {ty: cty.String, sensitive: true}}, vars, nil)
	locals, _ := resolveLocals([]*hcl.File{file}, vars, sensitivity)
	require.Len(t, locals, 50)
	assert.Len(t, sensitivity.contexts, 1, "only the last round of locals")

	evalCtx := newTerraformEvalContext(vars, locals)
	sensitivity.bind(evalCtx)
	manifests, errs := extractTypedResourceManifests(file.Body, evalCtx, terraformReferenceChecker{sensitivity: sensitivity})
	require.Empty(t, errs)
	require.Len(t, manifests, 6)
	assert.Len(t, sensitivity.contexts, 1+2+2*20, "the module, and the elements of the last resource")
	for _, manifest := range manifests {
		want := [][]any{{"metadata", "annotations", "config"}}
		if manifest.object["metadata"].(map[string]any)["name"] == "b" {
			want = nil
		}
		assert.Equal(t, want, manifest.sensitiveFields)
	}
}

// Without marked values for a context, nothing in it may pass as not sensitive.
func TestTerraformSensitivity_UnknownContext(t *testing.T) {
	vars := map[string]cty.Value{"hidden": cty.StringVal("value"), "open": cty.StringVal("open")}
	sensitivity := newTerraformSensitivity(map[string]terraformVariable{"hidden": {ty: cty.String, sensitive: true}}, vars, nil)
	sensitivity.bind(newTerraformEvalContext(vars, nil))
	expr, diags := hclsyntax.ParseExpression([]byte("var.open"), "main.tf", hcl.InitialPos)
	require.False(t, diags.HasErrors())

	assert.True(t, sensitivity.value(expr, newTerraformEvalContext(vars, nil), cty.StringVal("open")).IsMarked())
}

// Values keep their classification when they get into a resource through a
// for_each, a dynamic block or a module call.
func TestTerraformSensitiveFields_BlocksAndModules(t *testing.T) {
	const hidden = `
variable "hidden" {
  default   = "value"
  sensitive = true
}
`
	tests := []struct {
		name  string
		files map[string]string
		want  map[string][]string
	}{
		{"for_each and dynamic", map[string]string{"main.tf": hidden + `
resource "kubernetes_pod_v1" "web" {
  for_each = { one = var.hidden, two = "open" }
  metadata {
    name        = each.key
    annotations = { config = each.value }
  }
  spec {
    container {
      name = "c"
      args = ["--config", each.value]
    }
    dynamic "volume" {
      for_each = [var.hidden, "open"]
      iterator = item
      content {
        name = "v${item.key}"
        host_path { path = "/${item.value}" }
      }
    }
  }
}
`}, map[string][]string{
			"one": {"metadata.annotations.config", "spec.containers.0.args.1", "spec.volumes.0.hostPath.path"},
			"two": {"spec.volumes.0.hostPath.path"},
		}},
		{"count", map[string]string{"main.tf": hidden + `
resource "kubernetes_pod_v1" "web" {
  count = 1
  metadata {
    name        = "web-${count.index}"
    annotations = { config = "${var.hidden}-${count.index}", index = count.index }
  }
  spec {
    container { name = "c" }
  }
}
`}, map[string][]string{"web-0": {"metadata.annotations.config"}}},
		{"module input", map[string]string{
			"main.tf": hidden + `
module "app" {
  source = "./app"
  config = { hidden = var.hidden, open = "open" }
}
`,
			"app/main.tf": `
variable "config" { type = object({ hidden = string, open = string }) }
module "pod" {
  source = "../pod"
  value  = "x-${var.config.hidden}"
  open   = var.config.open
}
`,
			"pod/main.tf": `
variable "value" { type = string }
variable "open" { type = string }
resource "kubernetes_pod_v1" "web" {
  metadata {
    name        = "web"
    annotations = { config = var.value, open = var.open }
  }
  spec {
    container { name = "c" }
  }
}
`}, map[string][]string{"web": {"metadata.annotations.config"}}},
		{"variable of a module", map[string]string{
			"main.tf": `
module "app" {
  source = "./app"
  config = "value"
}
`,
			"app/main.tf": `
variable "config" { sensitive = true }
resource "kubernetes_pod_v1" "web" {
  metadata {
    name        = "web"
    annotations = { config = var.config }
  }
  spec {
    container { name = "c" }
  }
}
`}, map[string][]string{"web": {"metadata.annotations.config"}}},
		{"item of a List", map[string]string{"main.tf": hidden + `
resource "kubernetes_manifest" "list" {
  manifest = {
    apiVersion = "v1"
    kind       = "List"
    items = [
      { apiVersion = "v1", kind = "ConfigMap", metadata = { name = "one" }, data = { config = var.hidden } },
      { apiVersion = "v1", kind = "ConfigMap", metadata = { name = "two" }, data = { other = "open" } },
    ]
  }
}
`}, map[string][]string{"one": {"data.config"}, "two": {"data.config"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fields, _ := terraformSensitiveFields(t, tt.files)
			assert.Equal(t, tt.want, fields)
		})
	}
}
