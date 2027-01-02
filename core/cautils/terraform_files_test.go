package cautils

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

func writeModuleFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
}

// evaluateWithFiles evaluates an expression in a module that can read the files
// of dir. unresolved is what the checks of a resource say about it.
func evaluateWithFiles(t *testing.T, dir, expression string, vars map[string]cty.Value) (val cty.Value, unresolved bool, diags hcl.Diagnostics) {
	t.Helper()
	expr, diags := hclsyntax.ParseExpression([]byte(expression), "main.tf", hcl.InitialPos)
	require.False(t, diags.HasErrors(), diags)
	filter, err := NewPathFilter(dir, []string{"secret/"})
	require.NoError(t, err)
	ctx := newTerraformEvalContext(vars, nil, newTerraformFiles(dir, dir, []string{dir}, filter))
	val, diags = expr.Value(ctx)
	checker := terraformReferenceChecker{moduleCtx: ctx}
	return val, !diags.HasErrors() && !val.IsWhollyKnown() || checker.hasUnresolvableVariables(expr, ctx), diags
}

func TestTerraformFiles_Functions(t *testing.T) {
	dir := resolvedTempDir(t)
	writeModuleFiles(t, dir, map[string]string{
		"app.conf":       "a=1\n",
		"binary":         "\xff\x00",
		"secret/token":   "classified",
		"big":            strings.Repeat("x", maxTerraformFunctionSize+1),
		"list.tftpl":     "%{ for p in ports ~}\n- ${p}\n%{ endfor ~}\n",
		"value.tftpl":    "${ports}",
		"json.tftpl":     `${jsonencode({name = upper(name)})}`,
		"file.tftpl":     `${file("app.conf")}`,
		"nested.tftpl":   `${try(templatefile("app.conf", {}), "fallback")}`,
		"unknown.tftpl":  `${try(uuid(), "fallback")}`,
		"scope.tftpl":    `${try(var.a, "fallback")}`,
		"broken.tftpl":   "${",
		"sub/module.txt": "sub",
		"most":           strings.Repeat("x", 800_000),
		"loops.tftpl":    "%{ for a in range(1000) }%{ for b in range(1000) }" + strings.Repeat("x", 1000) + "%{ endfor }%{ endfor }",
		"hidden.tftpl":   `${try(join("", [for a in range(1000) : join("", [for b in range(1000) : "${a}${b}"])]), "fallback")}`,
		"number.tftpl":   "x${1e500000000}y",
		"failing.tftpl":  `${try([for a in range(1000) : [for b in range(1000) : [for c in range(1000) : file("missing")]]], [])}`,
		"repeat.tftpl":   strings.Repeat("${ports}", 100_000),
	})
	require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(dir), filepath.Base(dir)+".outside"), []byte("outside"), 0o600))
	t.Cleanup(func() { _ = os.Remove(filepath.Join(filepath.Dir(dir), filepath.Base(dir)+".outside")) })
	outside := "../" + filepath.Base(dir) + ".outside"
	vars := map[string]cty.Value{"ports": cty.TupleVal([]cty.Value{cty.NumberIntVal(80), cty.NumberIntVal(443)})}

	for expression, want := range map[string]cty.Value{
		`path.module`:                                                    cty.StringVal("."),
		`path.root`:                                                      cty.StringVal("."),
		`file("app.conf")`:                                               cty.StringVal("a=1\n"),
		`file("${path.module}/app.conf")`:                                cty.StringVal("a=1\n"),
		`file("sub/../app.conf")`:                                        cty.StringVal("a=1\n"),
		`file("sub/module.txt")`:                                         cty.StringVal("sub"),
		`filebase64("binary")`:                                           cty.StringVal("/wA="),
		`filemd5("app.conf") == md5("a=1\n")`:                            cty.True,
		`filesha1("app.conf") == sha1("a=1\n")`:                          cty.True,
		`filesha256("app.conf") == sha256(file("app.conf"))`:             cty.True,
		`filesha512("app.conf") == sha512(file("app.conf"))`:             cty.True,
		`filebase64sha256("app.conf") == base64sha256(file("app.conf"))`: cty.True,
		`filebase64sha512("app.conf") == base64sha512(file("app.conf"))`: cty.True,
		`fileexists("app.conf")`:                                         cty.True,
		`fileexists("missing/app.conf")`:                                 cty.False,
		`try(file("missing"), "fallback")`:                               cty.StringVal("fallback"),
		`templatefile("list.tftpl", {ports = var.ports})`:                cty.StringVal("- 80\n- 443\n"),
		`templatefile("value.tftpl", {ports = var.ports})[1]`:            cty.NumberIntVal(443),
		`templatefile("json.tftpl", {name = "a"})`:                       cty.StringVal(`{"name":"A"}`),
		`templatefile("file.tftpl", {})`:                                 cty.StringVal("a=1\n"),
	} {
		t.Run(expression, func(t *testing.T) {
			val, unresolved, diags := evaluateWithFiles(t, dir, expression, vars)
			require.False(t, diags.HasErrors(), diags)
			assert.True(t, val.RawEquals(want), "%#v", val)
			assert.False(t, unresolved)
		})
	}

	// Terraform can have a value for these, so a fallback must not hide them.
	for _, expression := range []string{
		`file("` + outside + `")`,
		`file("` + filepath.ToSlash(filepath.Join(filepath.Dir(dir), filepath.Base(dir)+".outside")) + `")`,
		`fileexists("` + outside + `")`,
		`fileexists("../not-there-at-all")`,
		`file("secret/token")`,
		`file("big")`,
		`file("sub")`,
		`file("~/.ssh/id_rsa/../../../../etc/passwd")`,
		`path.cwd`,
		`templatefile("` + outside + `", {})`,
		`templatefile("nested.tftpl", {})`,
		`templatefile("unknown.tftpl", {})`,
		`filebase64("most")`,
		`templatefile("loops.tftpl", {})`,
		`templatefile("hidden.tftpl", {})`,
		`templatefile("number.tftpl", {})`,
		`templatefile("failing.tftpl", {})`,
		`templatefile("repeat.tftpl", {ports = file("most")})`,
		`fileexists("secret/missing")`,
	} {
		for _, wrapped := range []string{expression, `try(` + expression + `, "fallback")`} {
			t.Run(wrapped, func(t *testing.T) {
				val, unresolved, _ := evaluateWithFiles(t, dir, wrapped, vars)
				assert.True(t, unresolved, "%#v", val)
			})
		}
	}

	// Terraform fails for these.
	for _, expression := range []string{
		`file("missing")`, `file("binary")`, `templatefile("missing", {})`, `templatefile("broken.tftpl", {})`, `templatefile("binary", {})`,
		`templatefile("list.tftpl", {})`, `templatefile("scope.tftpl", {})`, `templatefile("list.tftpl", "text")`, `fileexists("sub")`,
	} {
		t.Run(expression, func(t *testing.T) {
			_, _, diags := evaluateWithFiles(t, dir, expression, vars)
			assert.True(t, diags.HasErrors())
		})
	}
}

func TestTerraformFiles_SymlinkOutOfTheScan(t *testing.T) {
	outside, dir := resolvedTempDir(t), resolvedTempDir(t)
	writeModuleFiles(t, outside, map[string]string{"token": "classified"})
	writeModuleFiles(t, dir, map[string]string{"app.conf": "a=1", "secret/token": "classified"})
	for link, target := range map[string]string{"file": filepath.Join(outside, "token"), "folder": outside, "excluded": filepath.Join(dir, "secret", "token"), "alias": filepath.Join(dir, "secret"), "inside": filepath.Join(dir, "app.conf")} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Skipf("symlinks are unavailable: %v", err)
		}
	}
	for _, expression := range []string{`file("file")`, `file("folder/token")`, `fileexists("folder/token")`, `fileexists("folder/missing")`, `file("excluded")`, `file("alias/token")`, `fileexists("alias/missing")`} {
		_, unresolved, _ := evaluateWithFiles(t, dir, expression, nil)
		assert.True(t, unresolved, expression)
	}
	val, _, diags := evaluateWithFiles(t, dir, `file("inside")`, nil)
	require.False(t, diags.HasErrors(), diags)
	assert.Equal(t, "a=1", val.AsString())
}

// The patterns also apply to the target of a link if the scan path is a link.
func TestTerraformFiles_ScanPathIsASymlink(t *testing.T) {
	dir := resolvedTempDir(t)
	writeModuleFiles(t, dir, map[string]string{"real/app.conf": "a=1", "real/secret/token": "classified"})
	for link, target := range map[string]string{"scan": filepath.Join(dir, "real"), "real/alias": filepath.Join(dir, "real", "secret", "token")} {
		if err := os.Symlink(target, filepath.Join(dir, filepath.FromSlash(link))); err != nil {
			t.Skipf("symlinks are unavailable: %v", err)
		}
	}
	scan := filepath.Join(dir, "scan")
	_, unresolved, _ := evaluateWithFiles(t, scan, `file("alias")`, nil)
	assert.True(t, unresolved)
	val, _, diags := evaluateWithFiles(t, scan, `file("app.conf")`, nil)
	require.False(t, diags.HasErrors(), diags)
	assert.Equal(t, "a=1", val.AsString())
}

const checksumDeployment = `
resource "kubernetes_deployment_v1" "web" {
  metadata {
    name      = "web"
    namespace = "shop"
  }
  spec {
    selector {
      match_labels = { app = "web" }
    }
    template {
      metadata {
        labels      = { app = "web" }
        annotations = { "checksum/config" = sha256(file("${path.module}/files/app.conf")) }
      }
      spec {
        container {
          name  = "web"
          image = "nginx"
          security_context {
            privileged = true
          }
        }
      }
    }
  }
}
`

func loadModuleNames(t *testing.T, input string) (map[string]map[string]any, []SkippedManifest) {
	t.Helper()
	loaded, skips, _, err := LoadResourcesFromTerraformWithLocations(context.Background(), input, nil)
	require.NoError(t, err)
	objects := map[string]map[string]any{}
	for _, workloads := range loaded {
		for _, workload := range workloads {
			objects[workload.GetKind()+"/"+workload.GetName()] = workload.GetObject()
		}
	}
	return objects, skips
}

// A Deployment that restarts when its configuration changes was not scanned.
func TestTerraformFiles_ChecksumAnnotation(t *testing.T) {
	dir := resolvedTempDir(t)
	writeModuleFiles(t, dir, map[string]string{
		"main.tf":            "module \"web\" {\n  source = \"./web\"\n}\n",
		"web/main.tf":        checksumDeployment,
		"web/files/app.conf": "a=1\n",
	})
	for _, input := range []string{dir, filepath.Join(dir, "main.tf"), filepath.Join(dir, "web")} {
		objects, skips := loadModuleNames(t, input)
		assert.Empty(t, skips)
		assert.Contains(t, objects, "Deployment/web")
	}

	require.NoError(t, os.Remove(filepath.Join(dir, "web", "files", "app.conf")))
	objects, skips := loadModuleNames(t, dir)
	assert.Empty(t, objects)
	require.Len(t, skips, 1)
	assert.Equal(t, []string{"kubernetes_deployment_v1.web"}, skips[0].Resources)
}

// path.module is the folder of the module from the root module, and a path
// without it starts at the root module.
func TestTerraformFiles_PathsOfAModule(t *testing.T) {
	dir := resolvedTempDir(t)
	writeModuleFiles(t, dir, map[string]string{
		"main.tf":  "module \"web\" {\n  source = \"./web\"\n}\n",
		"name.txt": "root",
		"web/main.tf": `
locals {
  names = [file("${path.module}/name.txt"), file("name.txt"), file("${path.root}/name.txt"), replace(path.module, "/", "-")]
}
resource "kubernetes_namespace_v1" "ns" {
  metadata {
    name = join(".", local.names)
  }
}
`,
		"web/name.txt": "module",
	})
	objects, skips := loadModuleNames(t, dir)
	assert.Empty(t, skips)
	assert.Contains(t, objects, "Namespace/module.root.root.web")
}

// Only the folder that is scanned can be read.
func TestTerraformFiles_OutsideTheScannedFolder(t *testing.T) {
	dir := resolvedTempDir(t)
	writeModuleFiles(t, dir, map[string]string{
		"deploy/main.tf": strings.Replace(checksumDeployment, "${path.module}/files", "${path.module}/../files", 1),
		"files/app.conf": "a=1\n",
	})
	objects, skips := loadModuleNames(t, dir)
	assert.Empty(t, skips)
	assert.Contains(t, objects, "Deployment/web")

	_, _, _, err := LoadResourcesFromTerraformWithLocations(context.Background(), filepath.Join(dir, "deploy"), nil, filepath.Join(dir, "deploy"))
	require.NoError(t, err)
	objects, skips = loadModuleNames(t, filepath.Join(dir, "deploy"))
	assert.Empty(t, objects)
	require.Len(t, skips, 1)
}

func TestTerraformFiles_SensitiveTemplateVariable(t *testing.T) {
	dir := resolvedTempDir(t)
	writeModuleFiles(t, dir, map[string]string{
		"main.tf": `
variable "greeting" {
  default   = "hello"
  sensitive = true
}
resource "kubernetes_config_map_v1" "web" {
  metadata {
    name = "web"
  }
  data = {
    message = templatefile("${path.module}/message.tftpl", { message = var.greeting })
    plain = file("${path.module}/plain.txt")
  }
}
`,
		"message.tftpl": "message=${message}",
		"plain.txt":     "plain",
	})
	loaded, _, locations, err := LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil)
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	require.Len(t, locations, 1)
	for _, workloads := range loaded {
		assert.Equal(t, map[string]any{"message": "message=hello", "plain": "plain"}, workloads[0].GetObject()["data"])
	}
	for _, location := range locations {
		assert.Equal(t, []SensitiveField{{Path: []any{"data", "message"}, Text: true}}, location.SensitiveFields())
		assert.True(t, location.UsesFiles)
	}
}
