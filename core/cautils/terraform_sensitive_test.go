package cautils

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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
				fields[lw.GetName()] = append(fields[lw.GetName()], strings.Trim(strings.ReplaceAll(fmt.Sprint(field.Path), " ", "."), "[]"))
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
variable "index" {
  type      = number
  default   = 1
  sensitive = true
}
variable "nothing" {
  type      = map(string)
  default   = null
  sensitive = true
}
variable "none" {
  type      = list(map(string))
  default   = []
  sensitive = true
}
variable "open" { default = "open" }
locals {
  first  = "a-${var.hidden}"
  second = { hidden = local.first, open = var.open }
  names  = { "0" = "free", "1" = "gold" }
  plan   = local.names[tostring(var.index)]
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
		{"fallback of try", `{ a = try(regex("^x", var.hidden), "none"), b = try(regex("^x", var.open), "none") }`, "none", "metadata.annotations.a"},
		{"try of a nonsensitive value", `{ a = try(regex("^x", nonsensitive(var.hidden)), "none"), b = "b" }`, "none", ""},
		{"can that succeeds", `{ a = tostring(can(regex("^v", var.hidden))), b = tostring(can(regex("^o", var.open))) }`, "true", "metadata.annotations.a"},
		{"can that fails", `{ a = tostring(can(regex("^x", var.hidden))), b = tostring(can(regex("^x", var.open))) }`, "false", "metadata.annotations.a"},
		{"try of an object", `try({ a = var.hidden, b = nonsensitive(var.hidden) }, {})`, "value", "metadata.annotations.a"},
		{"try of an object with text", `try({ a = "x-${var.hidden}", b = "b" }, {})`, "x-value", all},
		{"try of an object with only the value as text", `try({ a = "${var.hidden}", b = "b" }, {})`, "value", "metadata.annotations.a"},
		{"try of an object in parentheses", `try(({ a = (var.hidden), b = "b" }), {})`, "value", "metadata.annotations.a"},
		{"try of an object of locals", `try({ a = local.second.hidden, b = local.second.open }, {})`, "a-value", "metadata.annotations.a"},
		{"try of an object with a sensitive index", `try({ a = ["x", "y"][var.index], b = var.hidden }, {})`, "y", all},
		{"try of an object with a sensitive key", `try({ a = { "1" = "y" }[tostring(var.index)], b = var.hidden }, {})`, "y", all},
		{"try of an object with a sensitive argument", `try({ a = regex("^v", var.hidden), b = "b" }, {})`, "v", all},
		{"try of an object with a sensitive argument in text", `try({ a = "${regex("^v", var.hidden)}-x", b = "b" }, {})`, "v-x", all},
		{"try of an object with a key that a sensitive one selects", `try({ ({ "1" = "a" }[tostring(var.index)]) = "x", b = "b" }, {})`, "x", all},
		{"try of an object with a part of a sensitive value", `try({ a = var.object.user, b = "b" }, {})`, "value", all},
		{"try of an object with a sensitive condition", `try({ a = var.hidden == "value" ? "yes" : regex("x", "y"), b = "b" }, {})`, "yes", all},
		{"try of an object with a sensitive result of a condition", `try({ a = var.open == "open" ? var.hidden : "x", b = "b" }, {})`, "value", all},
		{"try of an object with a nonsensitive result of a condition", `try({ a = var.open == "open" ? nonsensitive(var.hidden) : "x", b = "b" }, {})`, "value", ""},
		{"try of an object with a nonsensitive result and the value in text", `try({ a = "${var.open == "open" ? nonsensitive(var.hidden) : "x"}-${var.hidden}", b = "b" }, {})`, "value-value", all},
		{"fallback of an object with a sensitive index", `try({ a = ["x"][var.index], b = "b" }, { a = "none", b = "b" })`, "none", all},
		{"try of merged objects", `try(merge({ b = "b" }, { a = var.hidden }), {})`, "value", "metadata.annotations.a"},
		{"try of an object merged with a sensitive null", `try(merge({ a = "a", b = "b" }, var.nothing), {})`, "a", all},
		{"try in a loop of an object merged with a sensitive null", `[for v in [{ a = var.hidden }, var.nothing] : try(merge({ a = "a", b = "b" }, v), {})][1]`, "a", all},
		{"try of an object merged with no sensitive ones", `try(merge({ a = "a", b = "b" }, var.none...), {})`, "a", all},
		{"try of merged objects with a sensitive argument", `try(merge({ a = regex("^v", var.hidden) }, { b = "b" }), {})`, "v", all},
		{"try of a merged list with a sensitive null", `try(merge([{ a = "a", b = "b" }, var.nothing]...), {})`, "a", all},
		{"try of merged objects without the value", `try(merge({ a = var.hidden }, { a = "a", b = "b" }), {})`, "a", ""},
		{"try of a list", `{ for i, v in try([var.hidden, "b"], []) : ["a", "b"][i] => v }`, "value", "metadata.annotations.a"},
		{"try of a list with a sensitive argument", `{ for i, v in try([regex("^v", var.hidden), "b"], []) : ["a", "b"][i] => v }`, "v", all},
		{"try for each element", `{ for k, v in { a = var.open, b = var.hidden } : k => try([v, "x"][1], "no") }`, "x", "metadata.annotations.b"},
		{"try that drops the value", `{ a = try([regex("^v", var.hidden), "yes"][1], "no"), b = try([regex("^o", var.open), "yes"][1], "no") }`, "yes", "metadata.annotations.a"},
		{"merge", `merge({ a = var.hidden }, { b = var.open })`, "value", "metadata.annotations.a"},
		{"for", `{ for k, v in { a = var.hidden, b = var.open } : k => "${v}!" }`, "value!", "metadata.annotations.a"},
		{"nonsensitive", `{ a = nonsensitive(var.hidden), b = "b" }`, "value", ""},
		{"nonsensitive of a derived value", `{ a = nonsensitive("x-${var.hidden}"), b = "b" }`, "x-value", ""},
		{"nonsensitive of a part", `{ a = "${nonsensitive(var.hidden)}-${var.hidden}", b = "b" }`, "value-value", "metadata.annotations.a"},
		{"sensitive key", `{ (var.hidden == "value" ? "a" : "c") = "x", b = "b" }`, "x", all},
		{"decoded as a whole", `jsondecode("{\"a\": \"${var.hidden}\", \"b\": \"b\"}")`, "value", all},
		{"object by a sensitive key", `{ a = local.names[tostring(var.index)], b = local.names["0"] }`, "gold", "metadata.annotations.a"},
		{"object by a sensitive key in a local", `{ a = local.plan, b = "b" }`, "gold", "metadata.annotations.a"},
		{"object by a sensitive key in a local, in try", `try({ a = local.plan, b = "b" }, {})`, "gold", "metadata.annotations.a"},
		{"object by a sensitive key in merge", `merge({ a = local.names[tostring(var.index)] }, { b = "b" })`, "gold", "metadata.annotations.a"},
		{"object by a sensitive key in parentheses", `{ a = (local.names[tostring(var.index)]), b = "b" }`, "gold", "metadata.annotations.a"},
		{"object by a sensitive key as only text", `{ a = "${local.names[tostring(var.index)]}", b = "b" }`, "gold", "metadata.annotations.a"},
		{"object by a sensitive key in text", `{ a = "x-${local.names[tostring(var.index)]}", b = "b" }`, "x-gold", "metadata.annotations.a"},
		{"object by a sensitive key in a loop in text", `{ a = "%{ for x in ["x"] }${local.names[tostring(var.index)]}%{ endfor }", b = "b" }`, "gold", "metadata.annotations.a"},
		{"object by a sensitive key in a condition", `{ a = local.names[tostring(var.index)] == "gold" ? "yes" : "no", b = "b" }`, "yes", "metadata.annotations.a"},
		{"object by a sensitive key in a result", `{ a = var.open == "open" ? local.names[tostring(var.index)] : "no", b = "b" }`, "gold", "metadata.annotations.a"},
		{"object by a sensitive key in the other result", `{ a = var.open == "x" ? "no" : local.names[tostring(var.index)], b = "b" }`, "gold", "metadata.annotations.a"},
		{"object by a sensitive key on the right", `{ a = tostring("gold" == local.names[tostring(var.index)]), b = "b" }`, "true", "metadata.annotations.a"},
		{"object by a sensitive key, negated", `{ a = tostring(!{ "1" = false }[tostring(var.index)]), b = "b" }`, "true", "metadata.annotations.a"},
		{"object by a sensitive key in a list", `{ a = ["x", local.names[tostring(var.index)]][1], b = ["x", local.names[tostring(var.index)]][0] }`, "gold", "metadata.annotations.a"},
		{"object by a sensitive key, a part", `{ a = { "1" = { n = "y" } }[tostring(var.index)].n, b = "b" }`, "y", "metadata.annotations.a"},
		{"object by a sensitive key as a key", `{ a = { gold = "y" }[local.names[tostring(var.index)]], b = "b" }`, "y", "metadata.annotations.a"},
		{"object by a sensitive key, then an open one", `{ a = { "1" = { n = "y" } }[tostring(var.index)][lower("N")], b = "b" }`, "y", "metadata.annotations.a"},
		{"object by a sensitive key as a new key", `{ (local.names[tostring(var.index)] == "gold" ? "a" : "c") = "x", b = "b" }`, "x", all},
		{"object by a sensitive key in a splat", `{ a = ([local.names][*][tostring(var.index)])[0], b = "b" }`, "gold", "metadata.annotations.a"},
		{"object by a sensitive key before a splat", `{ a = ({ "1" = [{ n = "y" }] }[tostring(var.index)][*].n)[0], b = "b" }`, "y", "metadata.annotations.a"},
		{"object by a sensitive key in for", `{ for k, v in { a = tostring(var.index), b = "0" } : k => local.names[v] }`, "gold", "metadata.annotations.a"},
		{"object by a sensitive key that for goes through", `{ for k, v in { "1" = { a = "y", b = "b" } }[tostring(var.index)] : k => v }`, "y", all},
		{"object by a sensitive key as a key of for", `{ for k, v in { a = "x", b = "b" } : (k == "a" ? { "1" = "a" }[tostring(var.index)] : k) => v }`, "x", all},
		{"object by a sensitive key as a condition of for", `{ for k, v in { a = "x", b = "b" } : k => v if local.names[tostring(var.index)] == "gold" }`, "x", all},
		{"object by a nonsensitive key", `{ a = local.names[nonsensitive(tostring(var.index))], b = "b" }`, "gold", ""},
		{"nonsensitive part of an object", `{ a = nonsensitive(local.names[tostring(var.index)]), b = "b" }`, "gold", ""},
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
		want := []SensitiveField{{Path: []any{"metadata", "annotations", "config"}, Text: true}}
		if manifest.object["metadata"].(map[string]any)["name"] == "b" {
			want = nil
		}
		assert.Equal(t, want, manifest.sensitiveFields)
	}
}

// If terraformAlwaysMarked is wrong with a yes, a failed result is masked although it is
// not when it doesn't fail.
func TestTerraformAlwaysMarked(t *testing.T) {
	vars := map[string]cty.Value{
		"open":   cty.StringVal("open"),
		"hidden": cty.StringVal("value"),
		"labels": cty.MapVal(map[string]cty.Value{"c": cty.StringVal("value")}),
	}
	sensitivity := newTerraformSensitivity(map[string]terraformVariable{
		"hidden": {ty: cty.String, sensitive: true},
		"labels": {ty: cty.Map(cty.String), sensitive: true},
	}, vars, nil)
	vars["object"] = cty.ObjectVal(map[string]cty.Value{"hidden": cty.StringVal("value"), "open": cty.StringVal("open")})
	ctx := newTerraformEvalContext(vars, nil)
	sensitivity.vars["object"] = cty.ObjectVal(map[string]cty.Value{"hidden": sensitivity.vars["hidden"], "open": cty.StringVal("open")})
	sensitivity.bind(ctx)
	for source, want := range map[string]bool{
		`var.hidden`: true, `var.labels["c"]`: true, `var.labels.c`: true, `var.object.hidden`: true, `(var.hidden)`: true,
		`"${var.hidden}"`: true, `"x-${var.hidden}"`: true, `lookup(var.labels, "c", "d")`: true, `upper(lower(var.hidden))`: true,
		`merge(var.labels, { x = "x" })`: true, `merge(var.labels, { x = "x" }).x`: true, `values(var.labels)[0]`: true,
		`{ value = "x" }[var.hidden]`: true, `["x"][length(var.labels) - 1]`: true, `var.hidden == "x"`: true, `"x" == var.hidden`: true, `!(var.hidden == "x")`: true,
		`var.hidden == "x" ? "x" : "y"`: true, `true ? "x" : var.hidden`: true, `true ? var.hidden : "x"`: true,
		`var.open`: false, `var.object.open`: false, `upper(var.open)`: false, `{ x = var.hidden, y = "y" }.y`: false, `[var.hidden, "y"][1]`: false,
		`coalesce(var.open, var.hidden)`: false, `try(var.open, var.hidden)`: false, `nonsensitive(var.hidden)`: false, `{ x = var.hidden }`: false, `["x-${var.open}"]`: false,
	} {
		t.Run(source, func(t *testing.T) {
			native, diags := hclsyntax.ParseExpression([]byte(source), "main.tf", hcl.InitialPos)
			require.False(t, diags.HasErrors())
			expr := sensitivity.withKeyMarks(native)
			assert.Equal(t, want, terraformAlwaysMarked(expr, sensitivity.contexts[ctx]))
			val, diags := expr.Value(sensitivity.contexts[ctx])
			require.False(t, diags.HasErrors(), diags)
			if want {
				assert.True(t, val.IsMarked())
			}
		})
	}
}

// What is remembered about each.value and the like holds their contexts, with values
// that can be large.
func TestTerraformSensitivity_ForgetsElements(t *testing.T) {
	vars := map[string]cty.Value{"hidden": cty.StringVal("value")}
	sensitivity := newTerraformSensitivity(map[string]terraformVariable{"hidden": {ty: cty.String, sensitive: true}}, vars, nil)
	ctx := newTerraformEvalContext(vars, nil)
	sensitivity.bind(ctx)
	expr, diags := hclsyntax.ParseExpression([]byte(`false ? each.value : null`), "main.tf", hcl.InitialPos)
	require.False(t, diags.HasErrors())
	for range 3 {
		element := ctx.NewChild()
		element.Variables = map[string]cty.Value{"each": cty.ObjectVal(map[string]cty.Value{"value": cty.StringVal("open")})}
		sensitivity.contexts[element] = sensitivity.contexts[ctx].NewChild()
		sensitivity.contexts[element].Variables = element.Variables
		val, diags := expr.Value(element)
		require.False(t, diags.HasErrors())
		assert.False(t, sensitivity.value(expr, element, val).IsMarked())
		assert.Len(t, sensitivity.elementRefersToMarked, 1)
	}
}

// A function that loses the mark of its argument lets a value, or something about
// it, into the report. Every function needs a case here.
func TestTerraformSensitivity_EveryFunctionKeepsMarks(t *testing.T) {
	calls := map[string]string{
		"abs": `abs(var.number)`, "alltrue": `alltrue([var.flag])`, "anytrue": `anytrue([var.flag])`,
		"base64decode": `base64decode(var.encoded)`, "base64encode": `base64encode(var.text)`,
		"base64sha256": `base64sha256(var.text)`, "base64sha512": `base64sha512(var.text)`,
		"can": `can(tonumber(var.text))`, "ceil": `ceil(var.number)`, "chomp": `chomp(var.text)`,
		"chunklist": `chunklist(var.list, 1)`, "coalesce": `coalesce("", var.text)`,
		"coalescelist": `coalescelist([], var.list)`, "compact": `compact(var.list)`,
		"concat": `concat(["x"], var.list)`, "contains": `contains(var.list, "a")`,
		"csvdecode": `csvdecode(var.csv)`, "distinct": `distinct(var.list)`, "element": `element(var.list, 0)`,
		"endswith": `endswith(var.text, "c")`, "flatten": `flatten([var.list])`, "floor": `floor(var.number)`,
		"format": `format("%s", var.text)`, "formatlist": `formatlist("%s", var.list)`,
		"indent": `indent(2, var.text)`, "index": `index(var.list, "a")`, "join": `join(",", var.list)`,
		"jsondecode": `jsondecode(var.json)`, "jsonencode": `jsonencode(var.list)`, "keys": `keys(var.map)`,
		"length": `length(var.list)`, "log": `log(var.number, 10)`, "lookup": `lookup(var.map, "k", "x")`,
		"lower": `lower(var.text)`, "max": `max(var.number, 1)`, "md5": `md5(var.text)`,
		"merge": `merge({}, var.map)`, "min": `min(var.number, 9)`, "nonsensitive": `nonsensitive(var.text)`,
		"one": `one([var.text])`, "parseint": `parseint("1${var.number}", 10)`, "pow": `pow(var.number, 2)`,
		"range": `range(var.number)`, "regex": `regex("b", var.text)`, "regexall": `regexall("b", var.text)`,
		"replace": `replace(var.text, "b", "x")`, "reverse": `reverse(var.list)`,
		"setintersection": `setintersection(toset(var.list), toset(["a"]))`,
		"setsubtract":     `setsubtract(toset(var.list), toset(["a"]))`,
		"setunion":        `setunion(toset(var.list), toset(["a"]))`,
		"sha1":            `sha1(var.text)`, "sha256": `sha256(var.text)`, "sha512": `sha512(var.text)`,
		"signum": `signum(var.number)`, "slice": `slice(var.list, 0, 1)`, "sort": `sort(var.list)`,
		"split": `split(",", var.text)`, "startswith": `startswith(var.text, "a")`,
		"strcontains": `strcontains(var.text, "b")`, "strrev": `strrev(var.text)`,
		"substr": `substr(var.text, 0, 1)`, "sum": `sum([var.number, 1])`, "title": `title(var.text)`,
		"tobool": `tobool(var.flag)`, "tolist": `tolist(var.list)`, "tomap": `tomap(var.map)`,
		"tonumber": `tonumber(var.number)`, "toset": `toset(var.list)`, "tostring": `tostring(var.number)`,
		"trim": `trim(var.text, "a")`, "trimprefix": `trimprefix(var.text, "a")`,
		"trimspace": `trimspace(var.text)`, "trimsuffix": `trimsuffix(var.text, "c")`,
		"try": `try(tonumber(var.text), 0)`, "upper": `upper(var.text)`, "values": `values(var.map)`,
		"yamldecode": `yamldecode(var.yaml)`, "yamlencode": `yamlencode(var.list)`,
		"zipmap": `zipmap(["a", "b"], var.list)`,
	}
	vars := map[string]cty.Value{
		"text": cty.StringVal("abc"), "number": cty.NumberIntVal(5), "flag": cty.True,
		"list":    cty.ListVal([]cty.Value{cty.StringVal("b"), cty.StringVal("a")}),
		"map":     cty.MapVal(map[string]cty.Value{"k": cty.StringVal("v")}),
		"encoded": cty.StringVal("YWJj"), "json": cty.StringVal(`{"a": 1}`), "yaml": cty.StringVal("a: 1"),
		"csv": cty.StringVal("a,b\n1,2"),
	}
	declared := map[string]terraformVariable{}
	for name, val := range vars {
		declared[name] = terraformVariable{ty: val.Type(), sensitive: true}
	}
	evalCtx := newTerraformEvalContext(vars, nil)
	sensitivity := newTerraformSensitivity(declared, vars, nil)
	sensitivity.bind(evalCtx)

	for _, name := range slices.Sorted(maps.Keys(terraformFunctions)) {
		t.Run(name, func(t *testing.T) {
			require.Contains(t, calls, name, "add a call of the function with a sensitive argument")
			expr, diags := hclsyntax.ParseExpression([]byte(calls[name]), "main.tf", hcl.InitialPos)
			require.False(t, diags.HasErrors())
			val, diags := expr.Value(evalCtx)
			require.False(t, diags.HasErrors(), diags)

			marked, diags := expr.Value(sensitivity.contexts[evalCtx])
			require.False(t, diags.HasErrors(), diags)
			unmarked, _ := marked.UnmarkDeep()
			assert.True(t, unmarked.RawEquals(val), "%#v and %#v", unmarked, val)
			assert.Equal(t, name != "nonsensitive", marked.ContainsMarked())
		})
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

// What is known about a reference holds only until the next locals are added.
func TestTerraformSensitivity_ReferenceToNewLocal(t *testing.T) {
	vars := map[string]cty.Value{"hidden": cty.StringVal("value")}
	sensitivity := newTerraformSensitivity(map[string]terraformVariable{"hidden": {ty: cty.String, sensitive: true}}, vars, nil)
	parse := func(source string) hcl.Expression {
		expr, diags := hclsyntax.ParseExpression([]byte(source), "main.tf", hcl.InitialPos)
		require.False(t, diags.HasErrors())
		return expr
	}
	expr := parse(`can(local.new)`)
	ctx := newTerraformEvalContext(vars, nil)
	sensitivity.bind(ctx)
	assert.False(t, sensitivity.value(expr, ctx, cty.False).IsMarked())

	sensitivity.setLocal("new", parse(`var.hidden`), ctx, cty.StringVal("value"))
	ctx = newTerraformEvalContext(vars, map[string]cty.Value{"new": cty.StringVal("value")})
	sensitivity.bind(ctx)
	assert.True(t, sensitivity.value(expr, ctx, cty.True).IsMarked())
}

// Looking for marked values must not go through a whole variable for each of its
// elements that a for expression asks for, and not evaluate nested calls again.
func TestTerraformSensitivity_Performance(t *testing.T) {
	big := map[string]cty.Value{}
	for i := range 10_000 {
		big[fmt.Sprintf("k%d", i)] = cty.ObjectVal(map[string]cty.Value{"x": cty.StringVal("a"), "y": cty.StringVal("b")})
	}
	vars := map[string]cty.Value{"open": cty.ObjectVal(big), "hidden": cty.ObjectVal(big), "secret": cty.StringVal("value")}
	sensitivity := newTerraformSensitivity(map[string]terraformVariable{
		"hidden": {ty: cty.DynamicPseudoType, sensitive: true},
		"secret": {ty: cty.String, sensitive: true},
	}, vars, nil)
	ctx := newTerraformEvalContext(vars, nil)
	sensitivity.bind(ctx)
	each := sensitivity.contexts[ctx].NewChild()
	each.Variables = map[string]cty.Value{"each": cty.ObjectVal(map[string]cty.Value{"value": cty.ObjectVal(big)})}
	for name, source := range map[string]string{
		"open variable":                   `[for k in keys(var.open) : try(var.open[k].x, null)]`,
		"sensitive variable":              `[for k in keys(var.open) : try(var.hidden, {})[k].x]`,
		"nested calls":                    strings.Repeat(`try(merge({}, `, 40) + `{}` + strings.Repeat(`), {})`, 40),
		"nested sensitive":                strings.Repeat(`try(merge({ a = var.secret, b = nonsensitive(`, 40) + `{}` + strings.Repeat(`) }), {})`, 40),
		"null of a condition":             `[for k in keys(var.open) : var.open[k].x == "b" ? "x" : null]`,
		"nested conditions":               strings.Repeat(`(var.secret == "x" ? "x" : `, 40) + `null` + strings.Repeat(`)`, 40),
		"null of a condition, each.value": `[for k in keys(each.value) : each.value[k].x == "b" ? "x" : null]`,
		"null of a condition, outer loop": `[for v in [var.open] : [for k in keys(v) : v[k].x == "b" ? "x" : null]]`,
	} {
		t.Run(name, func(t *testing.T) {
			expr, diags := hclsyntax.ParseExpression([]byte(source), "main.tf", hcl.InitialPos)
			require.False(t, diags.HasErrors())
			done := make(chan hcl.Diagnostics, 1)
			go func() {
				_, diags := sensitivity.withKeyMarks(expr).Value(each)
				done <- diags
			}()
			select {
			case diags := <-done:
				require.False(t, diags.HasErrors(), diags)
			case <-time.After(20 * time.Second):
				t.Fatal("too slow")
			}
		})
	}
}

// Which fields are sensitive must not tell whether a sensitive value is null.
func TestTerraformSensitiveFields_NullOrNot(t *testing.T) {
	const all = "metadata.annotations.a metadata.annotations.b"
	tests := []struct{ name, annotations, want string }{
		{"field", `{ a = var.hidden, b = "b" }`, "metadata.annotations.a"},
		{"field of a variable without a type", `{ a = var.untyped, b = "b" }`, "metadata.annotations.a"},
		{"condition with a variable without a type", `{ a = var.labels == {} ? "x" : var.untyped, b = "b" }`, "metadata.annotations.a"},
		{"merged with a sensitive map outside of try", `merge({ a = "a", b = "b" }, var.labels)`, all},
		{"condition with an unused object that fails for null", `false ? { a = lookup(var.labels, "c", "d"), b = "b" } : { a = "x", b = "b" }`, ""},
		{"condition with an unused object that fails for null in merge", `false ? merge({ a = lookup(var.labels, "c", "d") }, { b = "b" }) : { a = "x", b = "b" }`, ""},
		{"unused index that fails for null", `{ a = false ? var.labels["c"] : "none", b = "b" }`, "metadata.annotations.a"},
		{"unused function that fails for null", `{ a = true ? "none" : upper(lookup(var.labels, "c", "d")), b = "b" }`, "metadata.annotations.a"},
		{"and with a side that fails for null", `{ a = tostring(false && var.labels["c"] == "x"), b = "b" }`, "metadata.annotations.a"},
		{"and with a function that fails for null", `{ a = tostring(false && tobool(lookup(var.labels, "x", "true"))), b = "b" }`, "metadata.annotations.a"},
		{"or with a side that fails for null", `{ a = tostring(var.labels["c"] == "x" || true), b = "b" }`, "metadata.annotations.a"},
		{"unused object that fails for null", `false ? { a = lookup(var.labels, "c", "d"), b = "b" } : { a = "x", b = "b" }`, ""},
		{"unused part of an object that fails for null", `{ a = false ? { x = lookup(var.labels, "c", "d"), y = "y" }.y : "none", b = "b" }`, ""},
		{"object of a condition with a variable without a type", `true ? { a = var.untyped, b = "b" } : { a = "x", b = "b" }`, "metadata.annotations.a"},
		{"object of a condition in a local", `true ? local.untyped : { a = "x", b = "b" }`, "metadata.annotations.a"},
		{"object of a condition with a null of another one", `true ? { a = false ? var.untyped : null, b = "b" } : { a = "x", b = "b" }`, "metadata.annotations.a"},
		{"merged with a null next to an unused object with a sensitive value", `merge({ a = "a", b = "b" }, true ? null : { b = var.hidden })`, ""},
		{"null next to an unused object with a sensitive value", `true ? { b = "b" } : { a = var.hidden, b = "b" }`, ""},
		{"null next to an unused part that fails for null", `{ a = true ? null : merge({ x = "x" }, { y = lookup(var.labels, "c", null) }).y, b = "b" }`, "metadata.annotations.a"},
		{"condition that is null without a sensitive value", `{ a = false ? "x" : null, b = var.hidden }`, "metadata.annotations.b"},
		{"condition that is null", `{ a = false ? lookup(var.labels, "c", "d") : null, b = "b" }`, "metadata.annotations.a"},
		{"condition that is null in an object", `true ? { a = false ? var.hidden : null, b = "b" } : { a = "x", b = "b" }`, "metadata.annotations.a"},
		{"value made from a condition that is null, of another type", `{ a = coalesce(true ? var.untyped : null, 3), b = "b" }`, "metadata.annotations.a"},
		{"merged with a condition that is null", `merge({ a = "a", b = "b" }, false ? var.labels : null)`, all},
		{"value made from a condition that is null", `{ a = coalesce(false ? var.hidden : null, "x"), b = "b" }`, "metadata.annotations.a"},
		{"condition on the value that is null in an object", `true ? { a = var.hidden == null ? null : "x", b = "b" } : { a = "z", b = "b" }`, "metadata.annotations.a"},
		{"condition on the value that is null in an object for a module", `module.nested`, "metadata.annotations.a"},
		{"condition on the value that is null", `{ a = var.hidden == "x" ? "x" : null, b = "b" }`, "metadata.annotations.a"},
		{"condition that is null in a module", `module.condition`, "metadata.annotations.b"},
		{"condition that is null for a module", `module.null`, "metadata.annotations.a"},
		{"merged in try with a variable that can be no map", `{ b = try({ m = merge({ a = "a" }, var.untyped), b = "b" }, { b = "b" }).b }`, "metadata.annotations.b"},
		{"merged list in try with a variable that can be no map", `{ b = try({ m = merge([{ a = "a" }, var.untyped]...), b = "b" }, { b = "b" }).b }`, "metadata.annotations.b"},
		{"merged list with a sensitive map", `merge([{ a = "a", b = "b" }, var.labels]...)`, all},
		{"merged with a sensitive part", `merge({ a = var.hidden }, { b = "b" })`, "metadata.annotations.a"},
		{"text", `try({ a = "x-${var.hidden}", b = "visible" }, { a = "fallback", b = "fallback" })`, all},
		{"part of an object", `{ b = try({ a = var.hidden, b = "b" }, {}).b }`, ""},
		{"part of a local", `{ b = local.object.b }`, ""},
		{"part of a list", `{ b = try([var.hidden, "b"], [])[1] }`, ""},
		{"part of merged objects", `{ b = try(merge({ a = var.hidden }, { b = "b" }), {}).b }`, ""},
		{"merged with a sensitive map", `try(merge({ a = "a", b = "b" }, var.labels), {})`, all},
		{"merged with a sensitive map in parentheses", `try(merge({ a = "a", b = "b" }, (var.labels)), {})`, all},
		{"merged with a sensitive map as only text", `try(merge({ a = "a", b = "b" }, "${var.labels}"), {})`, all},
		{"merged with a sensitive map in an object", `try(merge({ a = "a", b = "b" }, local.object.labels), {})`, all},
		{"module default in an object", `module.object`, "metadata.annotations.a"},
		{"module default in a map", `module.map`, "metadata.annotations.a"},
		{"module default in a list", `module.list`, "metadata.annotations.a"},
		{"module default in a tuple", `module.tuple`, "metadata.annotations.a"},
		{"module default in a set", `module.set`, all},
		{"module set without the sensitive part", `module.dropped`, ""},
	}
	inputs := map[string][3]string{
		"module.object":    {`object({ a = optional(string, "default"), b = string, c = optional(string, "c") })`, `try({ a = var.hidden, b = "b" }, {})`, `var.input`},
		"module.nested":    {`object({ a = optional(string, "default"), b = string })`, `true ? { a = var.hidden == null ? null : "x", b = "b" } : { a = "z", b = "b" }`, `var.input`},
		"module.null":      {`object({ a = optional(string), b = string })`, `{ a = false ? var.untyped : null, b = "b" }`, `var.input`},
		"module.condition": {`object({ a = optional(string, "default"), b = string })`, `{ a = "a", b = false ? var.hidden : "b" }`, `{ b = false ? var.input.b : null }`},
		"module.map":       {`map(object({ v = optional(string, "default") }))`, `try({ a = { v = var.hidden }, b = { v = "b" } }, {})`, `{ a = var.input.a.v, b = var.input.b.v }`},
		"module.list":      {`list(object({ v = optional(string, "default") }))`, `try([{ v = var.hidden }, { v = "b" }], [])`, `{ a = var.input[0].v, b = var.input[1].v }`},
		"module.tuple":     {`tuple([object({ v = optional(string, "default") }), object({ v = string })])`, `try([{ v = var.hidden }, { v = "b" }], [])`, `{ a = var.input[0].v, b = var.input[1].v }`},
		"module.dropped":   {`set(object({ v = optional(string, "default") }))`, `[{ v = "a", w = var.hidden }]`, `{ a = tolist(var.input)[0].v }`},
		"module.set":       {`set(object({ v = optional(string, "default") }))`, `try([{ v = var.hidden }, { v = "b" }], [])`, `{ a = tolist(var.input)[0].v, b = tolist(var.input)[1].v }`},
	}
	pod := func(annotations string) string {
		return `
resource "kubernetes_pod_v1" "web" {
  metadata {
    name        = "web"
    annotations = ` + annotations + `
  }
  spec {
    container { name = "c" }
  }
}
`
	}
	for _, tt := range tests {
		for _, value := range []struct{ name, hidden, labels string }{
			{"value", `"value"`, `{ c = "value" }`},
			{"null", "null", "null"},
		} {
			t.Run(tt.name+"/"+value.name, func(t *testing.T) {
				files := map[string]string{"main.tf": `
variable "hidden" {
  type      = string
  default   = ` + value.hidden + `
  sensitive = true
}
variable "labels" {
  type      = map(string)
  default   = ` + value.labels + `
  sensitive = true
}
variable "untyped" {
  default   = ` + value.hidden + `
  sensitive = true
}
locals {
  object  = try({ a = var.hidden, b = "b", labels = var.labels }, {})
  untyped = { a = var.untyped, b = "b" }
}
`}
				if input, ok := inputs[tt.annotations]; ok {
					files["main.tf"] += "module \"m\" {\n  source = \"./m\"\n  input = " + input[1] + "\n}\n"
					files["m/main.tf"] = "variable \"input\" { type = " + input[0] + " }\n" + pod(input[2])
				} else {
					files["main.tf"] += pod(tt.annotations)
				}
				fields, workloads := terraformSensitiveFields(t, files)
				require.Contains(t, workloads, "web")
				got := slices.DeleteFunc(fields["web"], func(field string) bool { return field == "metadata.annotations.c" })
				assert.Equal(t, tt.want, strings.Join(got, " "))
			})
		}
	}
}

// An argument that is null is left out of the object that controls see, and so is an
// ID that is "". Its field is sensitive all the same.
func TestTerraformSensitiveFields_UnsetArguments(t *testing.T) {
	for _, value := range []string{`"1000"`, `""`, `null`} {
		t.Run(value, func(t *testing.T) {
			objects := map[string]map[string]any{}
			for _, sensitive := range []bool{true, false} {
				fields, workloads := terraformSensitiveFields(t, map[string]string{"main.tf": fmt.Sprintf(`
variable "id" {
  type      = string
  default   = %s
  sensitive = %t
}
variable "off" {
  type      = bool
  default   = null
  sensitive = %[2]t
}
resource "kubernetes_pod_v1" "web" {
  count = 2
  metadata { name = "web-${count.index}" }
  spec {
    automount_service_account_token = var.off
    container {
      name              = "c"
      image             = null
      image_pull_policy = false ? var.id : null
      security_context { run_as_user = var.id }
    }
  }
}
`, value, sensitive)})
				want := map[string][]string{}
				if sensitive {
					want["web-0"] = []string{"spec.automountServiceAccountToken", "spec.containers.0.imagePullPolicy", "spec.containers.0.securityContext.runAsUser"}
					want["web-1"] = want["web-0"]
				}
				assert.Equal(t, want, fields)
				for name, workload := range workloads {
					object := workload.GetObject()
					delete(object, "sourcePath")
					podSpec := object["spec"].(map[string]any)
					assert.Equal(t, true, podSpec["automountServiceAccountToken"], "the default of the provider")
					if value != `"1000"` {
						assert.Empty(t, podSpec["containers"].([]any)[0].(map[string]any)["securityContext"])
					}
					if sensitive {
						objects[name] = object
						continue
					}
					assert.Equal(t, object, objects[name], "controls must see the same object")
				}
				assert.Len(t, objects, 2)
			}
		})
	}
}

// The type of a custom resource's field isn't known, so the type of a null says whether it
// stands for text. In a condition or try, the type can depend on a sensitive value.
func TestTerraformSensitiveFields_TextThatIsNull(t *testing.T) {
	for _, tt := range []struct {
		variable, value, field string
		want                   bool
	}{
		{`type = string`, `null`, `var.x`, true},
		{`type = string`, `null`, `false ? var.x : null`, false},
		{`type = string`, `"value"`, `false ? var.x : null`, false},
		{`type = number`, `null`, `var.x`, false},
		{`type = list(string)`, `null`, `var.x`, false},
		{`type = object({ a = optional(string) })`, `{}`, `var.x.a`, true},
		{`type = number`, `null`, `false ? var.x : null`, false},
		{``, `null`, `false ? var.x : null`, false},
		{``, `"value"`, `false ? var.x : null`, false},
		{``, `3`, `false ? var.x : null`, false},
		{`type = object({ a = optional(string) })`, `null`, `try(var.x.a, null)`, false},
		{`type = object({ a = optional(string) })`, `{}`, `try(var.x.a, null)`, false},
		{``, `"value"`, `lookup({ a = true ? null : "x" }, "a", var.x)`, false},
		{``, `null`, `lookup({ a = true ? null : "x" }, "a", var.x)`, false},
		{``, `null`, `var.x`, false},
		{``, `"value"`, `var.x`, true},
		{``, `"value"`, `(true ? { a = false ? var.x : null } : var.object).a`, false},
		{``, `3`, `(true ? { a = false ? var.x : null } : var.object).a`, false},
		{``, `null`, `(true ? { a = false ? var.x : null } : var.object).a`, false},
	} {
		t.Run(tt.variable+" "+tt.value+" "+tt.field, func(t *testing.T) {
			dir := resolvedTempDir(t)
			writeTerraformFiles(t, dir, map[string]string{"main.tf": `
variable "x" {
  ` + tt.variable + `
  default   = ` + tt.value + `
  sensitive = true
}
variable "object" {
  type      = object({ a = string })
  default   = { a = "a" }
  sensitive = true
}
resource "kubernetes_manifest" "web" {
  manifest = { apiVersion = "example.com/v1", kind = "Widget", metadata = { name = "web" }, spec = { a = ` + tt.field + ` } }
}
`})
			_, _, locations, err := LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil)
			require.NoError(t, err)
			require.Len(t, locations, 1)
			for _, location := range locations {
				assert.Equal(t, []SensitiveField{{Path: []any{"spec", "a"}, Text: tt.want}}, location.SensitiveFields())
			}
		})
	}
}

// A module that declares its variable as sensitive again must not forget where the null
// comes from.
func TestTerraformSensitiveFields_TextThatIsNullInAModule(t *testing.T) {
	for _, tt := range []struct{ input, variable, field string }{
		{`false ? var.x : null`, ``, `var.in`},
		{`{ a = false ? var.x : null }`, `type = object({ a = any })`, `var.in.a`},
	} {
		for _, value := range []string{`"value"`, `3`, `null`} {
			t.Run(tt.input+" "+value, func(t *testing.T) {
				dir := resolvedTempDir(t)
				require.NoError(t, os.Mkdir(filepath.Join(dir, "m"), 0o755))
				writeTerraformFiles(t, dir, map[string]string{"main.tf": `
variable "x" {
  default   = ` + value + `
  sensitive = true
}
module "m" {
  source = "./m"
  in     = ` + tt.input + `
}
`, "m/main.tf": `
variable "in" {
  ` + tt.variable + `
  sensitive = true
}
resource "kubernetes_manifest" "web" {
  manifest = { apiVersion = "example.com/v1", kind = "Widget", metadata = { name = "web" }, spec = { a = ` + tt.field + ` } }
}
`})
				_, _, locations, err := LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil)
				require.NoError(t, err)
				require.Len(t, locations, 1)
				for _, location := range locations {
					assert.Equal(t, []SensitiveField{{Path: []any{"spec", "a"}}}, location.SensitiveFields())
				}
			})
		}
	}
}

// A condition that depends on a data source has no known result, so it has no parts to mark.
func TestTerraformSensitiveFields_UnknownCondition(t *testing.T) {
	for _, results := range []string{
		`{ a = "x" } : { a = var.x }`, `{ a = var.x } : { a = "x" }`, `["x"] : [var.x]`, `{ a = ["x"] } : { a = [var.x] }`, `var.x : "x"`,
		`{ a = "x", b = "y" } : { a = var.x, b = 3 }`, `["x", "y"] : [var.x, 3]`,
	} {
		for _, value := range []string{`"value"`, `null`} {
			t.Run(results+" "+value, func(t *testing.T) {
				_, workloads := terraformSensitiveFields(t, map[string]string{"main.tf": `
variable "x" {
  type      = string
  default   = ` + value + `
  sensitive = true
}
locals {
  missing = try(data.example.web.on, null)
  number  = local.missing ? 1 : 2
  unused  = nonsensitive(local.number) == 1 ? ` + results + `
}
resource "kubernetes_config_map_v1" "web" {
  metadata { name = "web" }
}
`})
				assert.Len(t, workloads, 1)
			})
		}
	}
}

// If two arguments set the same field, the one that is null must not hide the other.
func TestTerraformSensitiveFields_UnsetArgumentOfAFieldThatIsSet(t *testing.T) {
	fields, workloads := terraformSensitiveFields(t, map[string]string{"main.tf": `
variable "hidden" {
  default   = null
  sensitive = true
}
variable "password" {
  default   = "value"
  sensitive = true
}
resource "kubernetes_secret_v1" "web" {
  metadata { name = "web" }
  data    = var.hidden
  data_wo = { password = var.password, open = "open" }
}
`})
	assert.Equal(t, map[string][]string{"web": {"stringData.password"}}, fields)
	assert.Equal(t, map[string]any{"password": "value", "open": "open"}, workloads["web"].GetObject()["stringData"])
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
