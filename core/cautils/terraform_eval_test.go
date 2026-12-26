package cautils

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

func writeTerraformFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}
}

func terraformObject(t *testing.T, dir string) (map[string]interface{}, []error) {
	t.Helper()
	workloads, errs := NewTerraformDirectory(dir).GetWorkloads(dir)
	wls := workloads[filepath.Join(dir, "main.tf")]
	for _, err := range errs {
		var resourceErr *terraformResourceError
		if errors.As(err, &resourceErr) {
			// A resource that can't be converted completely is left out
			// rather than scanned with fields missing.
			require.Empty(t, wls, "a resource with conversion errors must not be scanned")
			return nil, errs
		}
	}
	require.Len(t, wls, 1)
	return wls[0].GetObject(), errs
}

func terraformFirstContainer(t *testing.T, obj map[string]interface{}) map[string]interface{} {
	t.Helper()
	containers, ok := obj["spec"].(map[string]interface{})["containers"].([]interface{})
	require.True(t, ok)
	require.NotEmpty(t, containers)
	return containers[0].(map[string]interface{})
}

const terraformPodUsingVars = `
resource "kubernetes_pod_v1" "app" {
  metadata {
    name = var.name
  }
  spec {
    container {
      name  = "app"
      image = var.image
      security_context {
        privileged = var.privileged
      }
    }
  }
}
`

func TestTerraformDirectory_GetWorkloads_VarFiles(t *testing.T) {
	tests := []struct {
		name           string
		files          map[string]string
		wantName       string
		wantImage      string
		wantPrivileged interface{}
	}{
		{
			name: "defaults only",
			files: map[string]string{
				"variables.tf": `
variable "name" { default = "app" }
variable "image" { default = "nginx:1.27" }
variable "privileged" { default = false }
`,
			},
			wantName:       "app",
			wantImage:      "nginx:1.27",
			wantPrivileged: false,
		},
		{
			name: "terraform.tfvars overrides defaults and sets variables without one",
			files: map[string]string{
				"variables.tf": `
variable "name" { default = "app" }
variable "image" {}
variable "privileged" { default = false }
`,
				"terraform.tfvars": `
image      = "nginx:1.27"
privileged = true
`,
			},
			wantName:       "app",
			wantImage:      "nginx:1.27",
			wantPrivileged: true,
		},
		{
			name: "auto tfvars apply after terraform.tfvars in lexical order",
			files: map[string]string{
				"variables.tf": `
variable "name" {}
variable "image" {}
variable "privileged" {}
`,
				"terraform.tfvars":      `name = "base"` + "\nimage = \"nginx:1.0\"\nprivileged = false\n",
				"terraform.tfvars.json": `{"name": "from-json"}`,
				"b.auto.tfvars":         `image = "nginx:2.0"`,
				"a.auto.tfvars.json":    `{"image": "nginx:1.5", "privileged": true}`,
			},
			wantName:       "from-json",
			wantImage:      "nginx:2.0",
			wantPrivileged: true,
		},
		{
			name: "undeclared and non-auto files are ignored",
			files: map[string]string{
				"variables.tf": `
variable "name" { default = "app" }
variable "image" { default = "nginx:1.27" }
variable "privileged" { default = false }
`,
				"terraform.tfvars": `
undeclared = "x"
`,
				"prod.tfvars": `privileged = true`,
			},
			wantName:       "app",
			wantImage:      "nginx:1.27",
			wantPrivileged: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.files["main.tf"] = terraformPodUsingVars
			writeTerraformFiles(t, dir, tt.files)

			obj, errs := terraformObject(t, dir)
			require.Empty(t, errs)
			assert.Equal(t, tt.wantName, obj["metadata"].(map[string]interface{})["name"])
			container := terraformFirstContainer(t, obj)
			assert.Equal(t, tt.wantImage, container["image"])
			assert.Equal(t, tt.wantPrivileged, container["securityContext"].(map[string]interface{})["privileged"])
		})
	}
}

func TestTerraformDirectory_GetWorkloads_InvalidVarFile(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf":          terraformPodUsingVars,
		"variables.tf":     "variable \"name\" { default = \"app\" }\nvariable \"image\" { default = \"nginx\" }\nvariable \"privileged\" { default = false }\n",
		"terraform.tfvars": `image = `,
	})

	obj, errs := terraformObject(t, dir)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "terraform.tfvars")
	assert.Equal(t, "nginx", terraformFirstContainer(t, obj)["image"])
}

func TestTerraformDirectory_GetWorkloads_VarFileOutsideWorkspace(t *testing.T) {
	outside := t.TempDir()
	dir := t.TempDir()
	writeTerraformFiles(t, outside, map[string]string{"terraform.tfvars": `privileged = true`})
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf":      terraformPodUsingVars,
		"variables.tf": "variable \"name\" { default = \"app\" }\nvariable \"image\" { default = \"nginx\" }\nvariable \"privileged\" { default = false }\n",
	})
	require.NoError(t, os.Symlink(filepath.Join(outside, "terraform.tfvars"), filepath.Join(dir, "terraform.tfvars")))

	workloads, errs := NewTerraformDirectory(dir, dir).GetWorkloads(dir)
	require.Empty(t, errs)
	wls := workloads[filepath.Join(dir, "main.tf")]
	require.Len(t, wls, 1)
	container := terraformFirstContainer(t, wls[0].GetObject())
	assert.Equal(t, false, container["securityContext"].(map[string]interface{})["privileged"])
}

func TestTerraformDirectory_GetWorkloads_Locals(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf": `
resource "kubernetes_pod_v1" "app" {
  metadata {
    name   = local.name
    labels = local.labels
  }
  spec {
    host_network = local.host_network
    container {
      name  = "app"
      image = local.image
    }
  }
}
`,
		"locals.tf": `
locals {
  image  = "${local.registry}/app:${var.tag}"
  labels = { app = local.name, env = var.env }
}

locals {
  name         = "app-${var.env}"
  registry     = try(local.registry_override, "docker.io/acme")
  registry_override = local.org_registry
  org_registry = "ghcr.io/acme"
  host_network = var.env == "prod" ? false : true
}
`,
		"variables.tf": `
variable "tag" { default = "1.2.3" }
variable "env" { default = "dev" }
`,
		"terraform.tfvars": `env = "prod"`,
	})

	obj, errs := terraformObject(t, dir)
	require.Empty(t, errs)
	meta := obj["metadata"].(map[string]interface{})
	assert.Equal(t, "app-prod", meta["name"])
	assert.Equal(t, map[string]interface{}{"app": "app-prod", "env": "prod"}, meta["labels"])
	assert.Equal(t, false, obj["spec"].(map[string]interface{})["hostNetwork"])
	assert.Equal(t, "ghcr.io/acme/app:1.2.3", terraformFirstContainer(t, obj)["image"])
}

func TestTerraformDirectory_GetWorkloads_UnresolvableLocal(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf": `
locals {
  a     = local.b
  b     = local.a
  image = data.registry.image
  name  = "app"
}

resource "kubernetes_pod_v1" "app" {
  metadata {
    name = local.name
  }
  spec {
    container {
      name  = "app"
      image = local.image
    }
  }
}
`,
	})

	obj, errs := terraformObject(t, dir)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), `"image"`)
	assert.Nil(t, obj, "the pod is left out rather than scanned without its image")
}

func TestTerraformDirectory_GetWorkloads_Functions(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf": `
variable "settings" {
  default = { replicas = "3", team = "Platform_Ops" }
}

resource "kubernetes_deployment_v1" "app" {
  metadata {
    name   = lower(replace(var.settings.team, "/[^A-Za-z0-9]+/", "-"))
    labels = merge({ app = "web" }, { team = lookup(var.settings, "team", "none") })
    annotations = {
      config  = jsonencode({ debug = false })
      encoded = base64encode("hello")
      decoded = base64decode("aGVsbG8=")
      size    = tostring(length("abcd"))
      missing = try(var.settings.owner, "unknown")
      first   = coalesce("", null, "nginx:1.27")
      team    = lookup(var.settings, "team")
    }
  }
  spec {
    replicas = tonumber(var.settings.replicas)
    template {
      metadata {}
      spec {
        container {
          name  = "web"
          image = format("%s:%s", "nginx", join(".", ["1", "27"]))
          args  = concat(["--port"], [tostring(max(80, 8080))])
        }
      }
    }
  }
}
`,
	})

	workloads, errs := NewTerraformDirectory(dir).GetWorkloads(dir)
	require.Empty(t, errs)
	wls := workloads[filepath.Join(dir, "main.tf")]
	require.Len(t, wls, 1)
	obj := wls[0].GetObject()

	meta := obj["metadata"].(map[string]interface{})
	assert.Equal(t, "platform-ops", meta["name"])
	assert.Equal(t, map[string]interface{}{"app": "web", "team": "Platform_Ops"}, meta["labels"])
	assert.Equal(t, map[string]interface{}{
		"config":  `{"debug":false}`,
		"encoded": "aGVsbG8=",
		"decoded": "hello",
		"size":    "4",
		"missing": "unknown",
		"first":   "nginx:1.27",
		"team":    "Platform_Ops",
	}, meta["annotations"])

	spec := obj["spec"].(map[string]interface{})
	assert.Equal(t, json.Number("3"), spec["replicas"])
	container := terraformFirstContainer(t, spec["template"].(map[string]interface{}))
	assert.Equal(t, "nginx:1.27", container["image"])
	assert.Equal(t, []interface{}{"--port", "8080"}, container["args"])
}

// Terraform's length counts an object's attributes, and an HCL object literal,
// a local built from one and an untyped variable default are objects.
func TestTerraformDirectory_GetWorkloads_LengthOfObjects(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf": `
variable "ports" {
  default = { http = 80, https = 443 }
}

locals {
  zones = { a = "eu-west-1a", b = "eu-west-1b", c = "eu-west-1c" }
}

resource "kubernetes_deployment_v1" "app" {
  metadata {
    name = "web"
    annotations = {
      ports = tostring(length(var.ports))
      set   = tostring(length(toset(["a", "b", "a"])))
      tuple = tostring(length(["a", 1]))
    }
  }
  spec {
    replicas = length(local.zones)
    template {
      metadata {}
      spec {
        container {
          name  = "web"
          image = "nginx:1.27"
        }
      }
    }
  }
}
`,
	})

	workloads, errs := NewTerraformDirectory(dir).GetWorkloads(dir)
	require.Empty(t, errs)
	wls := workloads[filepath.Join(dir, "main.tf")]
	require.Len(t, wls, 1)
	obj := wls[0].GetObject()

	assert.Equal(t, json.Number("3"), obj["spec"].(map[string]interface{})["replicas"])
	assert.Equal(t, map[string]interface{}{"ports": "2", "set": "2", "tuple": "2"},
		obj["metadata"].(map[string]interface{})["annotations"])
}

func TestTerraformDirectory_GetWorkloads_VariableTypes(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf": `
resource "kubernetes_pod_v1" "app" {
  metadata {
    name = "app"
  }
  spec {
    host_network = var.network.host
    container {
      name  = "app"
      image = "nginx:1.27"
      security_context {
        privileged = var.privileged == true
      }
    }
  }
}
`,
		"variables.tf": `
variable "privileged" {
  type = bool
}

variable "network" {
  type    = object({ host = optional(bool, true) })
  default = {}
}
`,
		"terraform.tfvars": `privileged = "true"`,
	})

	obj, errs := terraformObject(t, dir)
	require.Empty(t, errs)
	assert.Equal(t, true, obj["spec"].(map[string]interface{})["hostNetwork"])
	assert.Equal(t, true, terraformFirstContainer(t, obj)["securityContext"].(map[string]interface{})["privileged"])
}

func TestTerraformDirectory_GetWorkloads_VarFileTypeMismatch(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf":          terraformPodUsingVars,
		"variables.tf":     "variable \"name\" { default = \"app\" }\nvariable \"image\" { default = \"nginx\" }\nvariable \"privileged\" {\n  type    = bool\n  default = false\n}\n",
		"terraform.tfvars": `privileged = "maybe"`,
	})

	obj, errs := terraformObject(t, dir)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), `variable "privileged"`)
	assert.Equal(t, false, terraformFirstContainer(t, obj)["securityContext"].(map[string]interface{})["privileged"])
}

// With nullable = false, Terraform replaces a null value with the variable's
// default, and rejects null when there is no default. A nullable variable
// (the default) keeps the null.
func TestTerraformDirectory_GetWorkloads_NonNullableVariable(t *testing.T) {
	const vars = `
variable "name" { default = "app" }
variable "image" { default = "nginx:1.27" }
`
	t.Run("null gives the default", func(t *testing.T) {
		dir := t.TempDir()
		writeTerraformFiles(t, dir, map[string]string{
			"main.tf": terraformPodUsingVars,
			"variables.tf": vars + `
variable "privileged" {
  type     = bool
  default  = true
  nullable = false
}
`,
			"terraform.tfvars": "privileged = null\n",
		})
		obj, errs := terraformObject(t, dir)
		require.Empty(t, errs)
		assert.Equal(t, true, terraformFirstContainer(t, obj)["securityContext"].(map[string]interface{})["privileged"])
	})
	t.Run("null without a default is an error", func(t *testing.T) {
		dir := t.TempDir()
		writeTerraformFiles(t, dir, map[string]string{
			"main.tf": terraformPodUsingVars,
			"variables.tf": vars + `
variable "privileged" {
  type     = bool
  nullable = false
}
`,
			"terraform.tfvars": "privileged = null\n",
		})
		_, errs := terraformObject(t, dir)
		require.NotEmpty(t, errs)
		assert.Contains(t, errs[0].Error(), "not nullable and has no default")
	})
	t.Run("a later file's value overrides an earlier null", func(t *testing.T) {
		dir := t.TempDir()
		writeTerraformFiles(t, dir, map[string]string{
			"main.tf": terraformPodUsingVars,
			"variables.tf": vars + `
variable "privileged" {
  type     = bool
  nullable = false
}
`,
			"terraform.tfvars":       "privileged = null",
			"production.auto.tfvars": "privileged = true",
		})
		obj, errs := terraformObject(t, dir)
		require.Empty(t, errs, "the value in effect is not null")
		assert.Equal(t, true, terraformFirstContainer(t, obj)["securityContext"].(map[string]interface{})["privileged"])
	})
	t.Run("a later null without a default leaves no earlier value behind", func(t *testing.T) {
		dir := t.TempDir()
		writeTerraformFiles(t, dir, map[string]string{
			"main.tf": terraformPodUsingVars,
			"variables.tf": vars + `
variable "privileged" {
  type     = bool
  nullable = false
}
`,
			"terraform.tfvars":       "privileged = true",
			"production.auto.tfvars": "privileged = null",
		})
		obj, errs := terraformObject(t, dir)
		require.NotEmpty(t, errs)
		assert.Contains(t, errs[0].Error(), "production.auto.tfvars")
		assert.Contains(t, errs[0].Error(), "not nullable and has no default")
		assert.Nil(t, obj, "the overridden value must not be used: the pod is left out")
	})
	t.Run("a nullable variable keeps null", func(t *testing.T) {
		dir := t.TempDir()
		writeTerraformFiles(t, dir, map[string]string{
			"main.tf": terraformPodUsingVars,
			"variables.tf": vars + `
variable "privileged" {
  type    = bool
  default = true
}
`,
			"terraform.tfvars": "privileged = null\n",
		})
		obj, errs := terraformObject(t, dir)
		require.Empty(t, errs)
		assert.Nil(t, terraformFirstContainer(t, obj)["securityContext"].(map[string]interface{})["privileged"])
	})
}

func TestTerraformDirectory_GetWorkloads_LookupMissingKey(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf": `
resource "kubernetes_pod_v1" "app" {
  metadata {
    name = lookup({ team = "ops" }, "owner")
  }
  spec {
    container {
      name  = "app"
      image = "nginx:1.27"
    }
  }
}
`,
	})

	obj, errs := terraformObject(t, dir)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), `"owner"`)
	assert.Nil(t, obj, "the pod is left out rather than scanned without its owner")
}

func TestTerraformDirectory_GetWorkloads_LocalSizeLimit(t *testing.T) {
	var locals strings.Builder
	locals.WriteString("locals {\n  l0 = [\"x\"]\n")
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&locals, "  l%d = concat(local.l%d, local.l%d)\n", i, i-1, i-1)
	}
	locals.WriteString("}\n")

	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"locals.tf": locals.String(),
		"main.tf": `
resource "kubernetes_pod_v1" "app" {
  metadata {
    name = "app"
  }
  spec {
    container {
      name  = "app"
      image = "nginx:1.27"
      args  = local.l40
    }
  }
}
`,
	})

	obj, errs := terraformObject(t, dir)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), `"args"`)
	assert.Nil(t, obj, "the pod is left out rather than scanned without its args")
}

func TestTerraformDirectory_GetWorkloads_LocalsTotalSizeLimit(t *testing.T) {
	// Each local is well under the per-local limit, but together they exceed
	// the aggregate budget, so the later ones must not be evaluated or retained.
	const localSize = 1 << 19
	count := maxTerraformLocalsTotalSize/localSize + 2
	require.Less(t, localSize, maxTerraformLocalSize)

	var locals strings.Builder
	locals.WriteString("locals {\n")
	for i := 0; i < count; i++ {
		fmt.Fprintf(&locals, "  l%03d = format(\"%%0%dd\", %d)\n", i, localSize, i)
	}
	locals.WriteString("}\n")
	last := fmt.Sprintf("l%03d", count-1)

	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"locals.tf": locals.String(),
		"main.tf": `
resource "kubernetes_pod_v1" "app" {
  metadata {
    name = "app"
  }
  spec {
    container {
      name    = "app"
      image   = format("nginx:%d", length(local.l000))
      command = [format("%d", length(local.` + last + `))]
    }
  }
}
`,
	})

	obj, errs := terraformObject(t, dir)
	assert.Nil(t, obj, "the pod is left out rather than scanned without its command")
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), `"command"`)
}

func TestTerraformDirectory_GetWorkloads_ExtraBuiltinFunctions(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf": `
variable "env" {
  default = "prod-us-east"
}

variable "containers" {
  default = ["init", "web", "sidecar"]
}

variable "namespaces" {
  default = ["payments"]
}

variable "replicas_per_zone" {
  default = [1, 2, 1]
}

locals {
  is_prod         = startswith(var.env, "prod-")
  is_east         = endswith(var.env, "-east")
  has_us          = strcontains(var.env, "-us-")
  all_non_empty   = alltrue([for c in var.containers : length(c) > 0])
  any_web         = anytrue([for c in var.containers : c == "web"])
  web_idx         = index(var.containers, "web")
  single_ns       = one(var.namespaces)
  empty_one       = one([])
  total_replicas  = sum(var.replicas_per_zone)
}

resource "kubernetes_deployment_v1" "app" {
  metadata {
    name      = "api"
    namespace = local.single_ns
    labels = {
      prod    = tostring(local.is_prod)
      east    = tostring(local.is_east)
      has_us  = tostring(local.has_us)
      all_ok  = tostring(local.all_non_empty)
      any_web = tostring(local.any_web)
      web_idx = tostring(local.web_idx)
      empty   = local.empty_one == null ? "none" : local.empty_one
    }
  }
  spec {
    replicas = local.total_replicas
    selector {
      match_labels = {
        app = "api"
      }
    }
    template {
      metadata {
        labels = {
          app = "api"
        }
      }
      spec {
        container {
          name  = "web"
          image = "nginx:1.27"
        }
      }
    }
  }
}
`,
	})

	obj, errs := terraformObject(t, dir)
	require.Empty(t, errs)
	require.NotNil(t, obj)

	meta, ok := obj["metadata"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "payments", meta["namespace"])

	labels, ok := meta["labels"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "true", labels["prod"])
	assert.Equal(t, "true", labels["east"])
	assert.Equal(t, "true", labels["has_us"])
	assert.Equal(t, "true", labels["all_ok"])
	assert.Equal(t, "true", labels["any_web"])
	assert.Equal(t, "1", labels["web_idx"])
	assert.Equal(t, "none", labels["empty"])

	spec, ok := obj["spec"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, json.Number("4"), spec["replicas"])
}

func TestTerraformBuiltinFunctions_EdgeCases(t *testing.T) {
	t.Run("startswith, endswith, strcontains", func(t *testing.T) {
		v, err := terraformFunctions["startswith"].Call([]cty.Value{cty.StringVal("prod-api"), cty.StringVal("dev-")})
		require.NoError(t, err)
		assert.Equal(t, cty.False, v)

		v, err = terraformFunctions["endswith"].Call([]cty.Value{cty.StringVal("prod-api"), cty.StringVal("-svc")})
		require.NoError(t, err)
		assert.Equal(t, cty.False, v)

		v, err = terraformFunctions["strcontains"].Call([]cty.Value{cty.StringVal("nginx:1.27"), cty.StringVal(":latest")})
		require.NoError(t, err)
		assert.Equal(t, cty.False, v)
	})

	t.Run("alltrue and anytrue", func(t *testing.T) {
		empty := cty.ListValEmpty(cty.Bool)
		v, err := terraformFunctions["alltrue"].Call([]cty.Value{empty})
		require.NoError(t, err)
		assert.Equal(t, cty.True, v)

		v, err = terraformFunctions["anytrue"].Call([]cty.Value{empty})
		require.NoError(t, err)
		assert.Equal(t, cty.False, v)

		mixed := cty.ListVal([]cty.Value{cty.True, cty.False})
		v, err = terraformFunctions["alltrue"].Call([]cty.Value{mixed})
		require.NoError(t, err)
		assert.Equal(t, cty.False, v)

		v, err = terraformFunctions["anytrue"].Call([]cty.Value{mixed})
		require.NoError(t, err)
		assert.Equal(t, cty.True, v)

		nullOnly := cty.ListVal([]cty.Value{cty.NullVal(cty.Bool)})
		v, err = terraformFunctions["alltrue"].Call([]cty.Value{nullOnly})
		require.NoError(t, err)
		assert.Equal(t, cty.False, v)

		v, err = terraformFunctions["anytrue"].Call([]cty.Value{nullOnly})
		require.NoError(t, err)
		assert.Equal(t, cty.False, v)

		nullAndTrue := cty.ListVal([]cty.Value{cty.NullVal(cty.Bool), cty.True})
		v, err = terraformFunctions["anytrue"].Call([]cty.Value{nullAndTrue})
		require.NoError(t, err)
		assert.Equal(t, cty.True, v)
	})

	t.Run("one", func(t *testing.T) {
		v, err := terraformFunctions["one"].Call([]cty.Value{cty.ListVal([]cty.Value{cty.StringVal("only")})})
		require.NoError(t, err)
		assert.Equal(t, cty.StringVal("only"), v)

		v, err = terraformFunctions["one"].Call([]cty.Value{cty.ListValEmpty(cty.String)})
		require.NoError(t, err)
		assert.True(t, v.IsNull())

		_, err = terraformFunctions["one"].Call([]cty.Value{cty.NullVal(cty.List(cty.String))})
		require.Error(t, err)

		_, err = terraformFunctions["one"].Call([]cty.Value{cty.ListVal([]cty.Value{cty.StringVal("a"), cty.StringVal("b")})})
		require.Error(t, err)
	})

	t.Run("sum", func(t *testing.T) {
		v, err := terraformFunctions["sum"].Call([]cty.Value{cty.ListVal([]cty.Value{cty.NumberFloatVal(1.5), cty.NumberFloatVal(2.5)})})
		require.NoError(t, err)
		assert.True(t, v.Equals(cty.NumberIntVal(4)).True())

		_, err = terraformFunctions["sum"].Call([]cty.Value{cty.ListValEmpty(cty.Number)})
		require.Error(t, err)
	})

	t.Run("index", func(t *testing.T) {
		v, err := terraformFunctions["index"].Call([]cty.Value{
			cty.ListVal([]cty.Value{cty.StringVal("a"), cty.StringVal("b")}),
			cty.StringVal("b"),
		})
		require.NoError(t, err)
		assert.True(t, v.Equals(cty.NumberIntVal(1)).True())

		_, err = terraformFunctions["index"].Call([]cty.Value{
			cty.ListVal([]cty.Value{cty.StringVal("a")}),
			cty.StringVal("missing"),
		})
		require.Error(t, err)

		// Nested unknown attribute inside a known object must return UnknownVal(Number), not panic.
		v, err = terraformFunctions["index"].Call([]cty.Value{
			cty.TupleVal([]cty.Value{cty.ObjectVal(map[string]cty.Value{"name": cty.UnknownVal(cty.String)})}),
			cty.ObjectVal(map[string]cty.Value{"name": cty.StringVal("web")}),
		})
		require.NoError(t, err)
		assert.False(t, v.IsKnown())

		// Null search target must be rejected so try() can fall back.
		_, err = terraformFunctions["index"].Call([]cty.Value{
			cty.ListVal([]cty.Value{cty.NullVal(cty.String)}),
			cty.NullVal(cty.String),
		})
		require.Error(t, err)
	})
}

func TestTerraformDirectory_GetWorkloads_YAMLFunctions(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf": `
variable "image" {
  default = "nginx:1.27"
}

locals {
  documents = <<-YAML
    apiVersion: v1
    kind: ServiceAccount
    metadata:
      name: builder
    ---
    apiVersion: v1
    kind: ServiceAccount
    metadata:
      name: deployer
    YAML
}

resource "kubernetes_manifest" "web" {
  manifest = yamldecode(<<-YAML
    apiVersion: v1
    kind: Pod
    metadata:
      name: web
      labels: &labels
        app: web
      annotations:
        <<: *labels
        port: "8080"
    spec:
      hostNetwork: true
      containers:
      - name: web
        image: ${var.image}
        ports:
        - containerPort: 8080
    YAML
  )
}

resource "kubernetes_manifest" "account" {
  for_each = { for doc in split("---\n", local.documents) : yamldecode(doc).metadata.name => yamldecode(doc) }
  manifest = each.value
}

resource "kubernetes_config_map_v1" "config" {
  metadata {
    name = "config"
  }
  data = {
    "config.yaml" = yamlencode({ server = { port = 8080, hosts = ["a", "b"] } })
  }
}
`,
	})

	workloads, errs := NewTerraformDirectory(dir).GetWorkloads(dir)
	require.Empty(t, errs)
	objects := map[string]map[string]interface{}{}
	for _, wl := range workloads[filepath.Join(dir, "main.tf")] {
		objects[wl.GetKind()+"/"+wl.GetName()] = wl.GetObject()
	}
	require.Len(t, objects, 4)
	assert.Contains(t, objects, "ServiceAccount/builder")
	assert.Contains(t, objects, "ServiceAccount/deployer")

	pod := objects["Pod/web"]
	require.NotNil(t, pod)
	assert.Equal(t, map[string]interface{}{"app": "web", "port": "8080"}, pod["metadata"].(map[string]interface{})["annotations"])
	assert.Equal(t, true, pod["spec"].(map[string]interface{})["hostNetwork"])
	container := terraformFirstContainer(t, pod)
	assert.Equal(t, "nginx:1.27", container["image"])
	assert.Equal(t, []interface{}{map[string]interface{}{"containerPort": json.Number("8080")}}, container["ports"])

	config := objects["ConfigMap/config"]
	require.NotNil(t, config)
	assert.Equal(t, map[string]interface{}{"config.yaml": `"server":
  "hosts":
  - "a"
  - "b"
  "port": 8080
`}, config["data"])
}

// A checksum of the configuration in the Pod template restarts the Pods when
// the configuration changes, and sensitive keeps a value out of Terraform's
// output. Neither may keep the workload out of the scan.
func TestGetWorkloads_HashAndSensitiveFunctions(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"main.tf": `
variable "token" {
  default   = "s3cr3t"
  sensitive = true
}

locals {
  config = { color = "blue" }
}

resource "kubernetes_deployment_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    template {
      metadata {
        annotations = { "checksum/config" = sha256(jsonencode(local.config)) }
      }
      spec {
        container {
          name  = "web"
          image = "nginx"
          env {
            name  = "TOKEN"
            value = sensitive(var.token)
          }
          security_context {
            privileged = true
          }
        }
      }
    }
  }
}

resource "kubernetes_manifest" "job" {
  manifest = {
    apiVersion = "batch/v1"
    kind       = "Job"
    metadata   = { name = "job-${substr(md5(jsonencode(local.config)), 0, 8)}" }
    spec = {
      template = {
        spec = { containers = [{ name = "job", image = nonsensitive("busybox") }] }
      }
    }
  }
}
`,
	})

	workloads, errs := NewTerraformDirectory(dir).GetWorkloads(dir)
	require.Empty(t, errs)
	wls := workloads[filepath.Join(dir, "main.tf")]
	require.Len(t, wls, 2)
	names := map[string]map[string]interface{}{}
	for _, wl := range wls {
		names[wl.GetName()] = wl.GetObject()["spec"].(map[string]interface{})["template"].(map[string]interface{})
	}
	require.Contains(t, names, "web")
	require.Contains(t, names, "job-27a23927")

	web := names["web"]
	assert.Equal(t, map[string]interface{}{
		"checksum/config": "f234cb93c08ad64e15e04f6bfce153d704a2da911fb50a45fd45c81064b62617",
	}, web["metadata"].(map[string]interface{})["annotations"])
	container := terraformFirstContainer(t, web)
	assert.Equal(t, []interface{}{map[string]interface{}{"name": "TOKEN", "value": "s3cr3t"}}, container["env"])
	assert.Equal(t, map[string]interface{}{"privileged": true}, container["securityContext"])
	assert.Equal(t, "busybox", terraformFirstContainer(t, names["job-27a23927"])["image"])
}
