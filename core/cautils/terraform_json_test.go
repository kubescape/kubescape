package cautils

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scanTerraformFiles writes files to a new directory, scans it, and returns
// the objects by kind/namespace/name, with the skipped manifests and the
// location of each object.
func scanTerraformFiles(t *testing.T, files map[string]string) (map[string]map[string]any, []SkippedManifest, map[string]SourceLocation) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	loaded, skips, locations, err := LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil)
	require.NoError(t, err)
	objects := map[string]map[string]any{}
	found := map[string]SourceLocation{}
	for _, workloads := range loaded {
		for _, workload := range workloads {
			id := workload.GetKind() + "/" + workload.GetNamespace() + "/" + workload.GetName()
			require.NotContains(t, objects, id)
			object := workload.GetObject()
			if source, ok := object["sourcePath"].(string); ok {
				found[id] = locations[source]
				delete(object, "sourcePath")
			}
			objects[id] = object
		}
	}
	return objects, skips, found
}

const terraformNativeModule = `
variable "image" {
  type    = string
  default = "nginx"
}
variable "ports" {
  type    = list(number)
  default = [80, 443]
}
variable "limits" {
  type    = map(string)
  default = { cpu = "1" }
}
variable "replicas" { default = 2 }
locals {
  labels = { app = "web", image = "x-${var.image}" }
  names  = ["one", "two"]
}
resource "kubernetes_deployment_v1" "web" {
  depends_on = [kubernetes_namespace_v1.shop]
  metadata {
    name      = "web"
    namespace = "shop"
    labels    = local.labels
    annotations = { "example.com/${var.image}" = "a $${literal}" }
  }
  spec {
    replicas = var.replicas
    selector {
      match_labels = { app = "web" }
      match_expressions {
        key      = "tier"
        operator = "In"
        values   = ["a", "b"]
      }
    }
    template {
      metadata {
        labels = { app = "web" }
      }
      spec {
        host_pid      = true
        node_selector = { disk = "ssd" }
        toleration {
          key      = "a"
          operator = "Exists"
        }
        toleration {
          key      = "b"
          operator = "Exists"
        }
        container {
          name    = "app"
          image   = "${var.image}:1.27"
          command = ["sh", "-c", "echo ${var.image}"]
          resources {
            limits   = var.limits
            requests = { cpu = "100m" }
          }
          security_context {
            privileged = true
            capabilities {
              add = ["SYS_ADMIN"]
            }
          }
          dynamic "port" {
            for_each = var.ports
            iterator = item
            content {
              container_port = item.value
            }
          }
          dynamic "env" {
            for_each = { A = "1", B = "2" }
            content {
              name  = env.key
              value = env.value
            }
          }
        }
        volume {
          name = "host"
          host_path {
            path = "/var/run"
          }
        }
      }
    }
  }
  lifecycle {
    ignore_changes = [metadata]
  }
}
resource "kubernetes_service_v1" "web" {
  metadata {
    name      = "web"
    namespace = "shop"
  }
  spec {
    type     = "NodePort"
    selector = { app = "web" }
    port {
      port        = 80
      target_port = "8080"
    }
  }
}
resource "kubernetes_config_map_v1" "names" {
  count = 2
  metadata {
    name      = local.names[count.index]
    namespace = "shop"
  }
  data = { "a.txt" = "100%" }
}
resource "kubernetes_storage_class_v1" "fast" {
  metadata {
    name = "fast"
  }
  storage_provisioner = "example.com/disk"
  parameters          = { type = "ssd" }
}
resource "kubernetes_ingress_class_v1" "main" {
  metadata {
    name = "main"
  }
  spec {
    controller = "example.com/ingress"
    parameters {
      kind = "Settings"
      name = "main"
    }
  }
}
resource "kubernetes_namespace_v1" "shop" {
  metadata {
    name = "shop"
  }
}
resource "kubernetes_manifest" "policy" {
  for_each = toset(["a", "b"])
  manifest = {
    apiVersion = "networking.k8s.io/v1"
    kind       = "NetworkPolicy"
    metadata   = { name = "policy-${each.key}", namespace = "shop" }
    spec       = { podSelector = {}, policyTypes = ["Ingress"], ingress = [{ from = [{ podSelector = {} }] }] }
  }
}
resource "kubectl_manifest" "account" {
  yaml_body = "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: ${var.image}\n  namespace: shop\n"
}
`

const terraformJSONModule = `{
  "//": "generated",
  "terraform": {"required_providers": {"kubernetes": {"source": "hashicorp/kubernetes", "version": "~> 2.0"}}},
  "provider": {"kubernetes": [{"config_path": "~/.kube/config"}]},
  "variable": {
    "image": {"type": "string", "default": "nginx"},
    "ports": {"type": "list(number)", "default": [80, 443]},
    "limits": [{"type": "map(string)", "default": {"cpu": 1}}],
    "replicas": {"default": 2}
  },
  "locals": [
    {"labels": {"app": "web", "image": "x-${var.image}"}},
    {"names": ["one", "two"]}
  ],
  "resource": {
    "kubernetes_deployment_v1": {
      "web": {
        "//": {"metadata": {"path": "stack/web"}},
        "depends_on": ["kubernetes_namespace_v1.shop"],
        "metadata": {
          "name": "web", "namespace": "shop", "labels": "${local.labels}",
          "annotations": {"example.com/${var.image}": "a $${literal}"}
        },
        "spec": {
          "replicas": "${var.replicas}",
          "selector": {
            "match_labels": {"app": "web"},
            "match_expressions": [{"key": "tier", "operator": "In", "values": ["a", "b"]}]
          },
          "template": [{
            "metadata": {"labels": {"app": "web"}},
            "spec": {
              "host_pid": true,
              "node_selector": {"disk": "ssd"},
              "toleration": [{"key": "a", "operator": "Exists"}, {"key": "b", "operator": "Exists"}],
              "container": [{
                "name": "app",
                "image": "${var.image}:1.27",
                "command": ["sh", "-c", "echo ${var.image}"],
                "resources": {"limits": "${var.limits}", "requests": {"cpu": "100m"}},
                "security_context": {"privileged": true, "capabilities": {"add": ["SYS_ADMIN"]}},
                "liveness_probe": null,
                "working_dir": null,
                "dynamic": {
                  "port": {"for_each": "${var.ports}", "iterator": "item", "content": {"container_port": "${item.value}"}},
                  "env": [{"for_each": {"A": "1", "B": "2"}, "content": [{"name": "${env.key}", "value": "${env.value}"}]}]
                }
              }],
              "volume": {"name": "host", "host_path": {"path": "/var/run"}}
            }
          }]
        },
        "lifecycle": {"ignore_changes": ["metadata"]},
        "provisioner": [{"local-exec": {"command": "echo ${self.id}"}}]
      }
    },
    "kubernetes_service_v1": {
      "web": {
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {"type": "NodePort", "selector": {"app": "web"}, "port": {"port": 80, "target_port": "8080"}}
      }
    },
    "kubernetes_config_map_v1": {
      "names": {
        "count": 2,
        "metadata": {"name": "${local.names[count.index]}", "namespace": "shop"},
        "data": {"a.txt": "100%"}
      }
    },
    "kubernetes_storage_class_v1": {
      "fast": {"metadata": {"name": "fast"}, "storage_provisioner": "example.com/disk", "parameters": {"type": "ssd"}}
    },
    "kubernetes_ingress_class_v1": {
      "main": {
        "metadata": {"name": "main"},
        "spec": {"controller": "example.com/ingress", "parameters": {"kind": "Settings", "name": "main"}}
      }
    },
    "kubernetes_namespace_v1": {"shop": {"metadata": {"name": "shop"}}},
    "kubernetes_manifest": {
      "policy": {
        "for_each": "${toset([\"a\", \"b\"])}",
        "manifest": {
          "apiVersion": "networking.k8s.io/v1",
          "kind": "NetworkPolicy",
          "metadata": {"name": "policy-${each.key}", "namespace": "shop"},
          "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{"from": [{"podSelector": {}}]}]}
        }
      }
    },
    "kubectl_manifest": {
      "account": {"yaml_body": "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: ${var.image}\n  namespace: shop\n"}
    }
  }
}
`

func TestTerraformJSON_SameObjectsAsNativeSyntax(t *testing.T) {
	native, skips, _ := scanTerraformFiles(t, map[string]string{"main.tf": terraformNativeModule})
	require.Empty(t, skips)
	require.Len(t, native, 10)
	for _, name := range []string{"main.tf.json", "cdk.tf.json", "main.tofu.json"} {
		objects, skips, _ := scanTerraformFiles(t, map[string]string{name: terraformJSONModule})
		assert.Empty(t, skips, name)
		assert.Equal(t, native, objects, name)
	}
}

const (
	jsonPod = `{"resource": {"kubernetes_pod_v1": {"web": {
  "metadata": {"name": "web", "namespace": "shop"},
  "spec": {"host_network": "${var.host}", "container": {"name": "app", "image": "nginx"}}
}}}}`
	nativePod = `resource "kubernetes_pod_v1" "web" {
  metadata {
    name      = "web"
    namespace = "shop"
  }
  spec {
    host_network = var.host
    container {
      name  = "app"
      image = "nginx"
    }
  }
}`
)

func podHostNetwork(t *testing.T, files map[string]string) any {
	t.Helper()
	objects, skips, _ := scanTerraformFiles(t, files)
	require.Empty(t, skips)
	require.Len(t, objects, 1)
	require.Contains(t, objects, "Pod/shop/web")
	return objects["Pod/shop/web"]["spec"].(map[string]any)["hostNetwork"]
}

// Terraform reads the files of a module together, whatever their syntax is.
func TestTerraformJSON_MixedWithNativeSyntax(t *testing.T) {
	const (
		nativeVariable = `variable "host" { default = true }`
		jsonVariable   = `{"variable": {"host": {"type": "bool", "default": true}}}`
	)
	for name, files := range map[string]map[string]string{
		"JSON resource":          {"pod.tf.json": jsonPod, "vars.tf": nativeVariable},
		"JSON variable":          {"pod.tf": nativePod, "vars.tf.json": jsonVariable},
		"JSON resource override": {"pod.tf": nativePod, "vars.tf": `variable "host" { default = false }`, "override.tf.json": `{"resource": {"kubernetes_pod_v1": {"web": {"spec": {"host_network": true, "container": {"name": "app", "image": "nginx"}}}}}}`},
		"JSON variable override": {"pod.tf": nativePod, "vars.tf": `variable "host" { default = false }`, "vars_override.tf.json": jsonVariable},
		"override of JSON":       {"pod.tf.json": jsonPod, "vars.tf.json": `{"variable": {"host": {"default": false}}}`, "override.tf": nativeVariable},
		"byte order mark":        {"pod.tf.json": "\ufeff" + jsonPod, "vars.tf.json": `{"variable": {"host": {}}}`, "terraform.tfvars.json": "\ufeff" + `{"host": true}`},
		"variable file":          {"pod.tf.json": jsonPod, "vars.tf.json": `{"variable": {"host": {}}}`, "terraform.tfvars": "host = true"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, true, podHostNetwork(t, files))
		})
	}
}

func TestTerraformJSON_Modules(t *testing.T) {
	const (
		nativeCall = `module "web" {
  source = "./web"
  host   = true
}`
		jsonCall       = `{"module": {"web": {"source": "./web", "host": "${true}"}}}`
		nativeVariable = `variable "host" { default = false }`
		jsonVariable   = `{"variable": {"host": {"default": false}}}`
	)
	for name, files := range map[string]map[string]string{
		"JSON caller": {"main.tf.json": jsonCall, "web/pod.tf": nativePod, "web/vars.tf": nativeVariable},
		"JSON module": {"main.tf": nativeCall, "web/pod.tf.json": jsonPod, "web/vars.tf.json": jsonVariable},
		"both":        {"main.tf.json": jsonCall, "web/pod.tf.json": jsonPod, "web/vars.tf.json": jsonVariable},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, true, podHostNetwork(t, files))
		})
	}
}

func TestTerraformJSON_Locations(t *testing.T) {
	_, _, locations := scanTerraformFiles(t, map[string]string{"main.tf.json": `{
  "resource": {
    "kubernetes_namespace_v1": {
      "a": {
        "metadata": {"name": "a"}
      },
      "b": {
        "metadata": {
          "name": "b"
        }
      }
    }
  }
}`})
	assert.Equal(t, 4, locations["Namespace//a"].Line)
	assert.Equal(t, 7, locations["Namespace//b"].Line)
}

func TestTerraformJSON_SensitiveVariable(t *testing.T) {
	files := map[string]string{"main.tf.json": `{
  "variable": {"token": {"type": "string", "default": "hunter2", "sensitive": true}},
  "resource": {"kubernetes_config_map_v1": {"web": {
    "metadata": {"name": "web", "namespace": "shop"},
    "data": {"plain": "a", "token": "x-${var.token}"}
  }}}
}`}
	objects, _, locations := scanTerraformFiles(t, files)
	assert.Equal(t, "x-hunter2", objects["ConfigMap/shop/web"]["data"].(map[string]any)["token"])
	assert.Equal(t, []SensitiveField{{Path: []any{"data", "token"}, Text: true}}, locations["ConfigMap/shop/web"].SensitiveFields())
}

// As in the native syntax, a sensitive field doesn't tell whether its value is null.
func TestTerraformJSON_SensitiveNull(t *testing.T) {
	for _, value := range []string{`{"team": "hunter2"}`, `null`} {
		t.Run(value, func(t *testing.T) {
			fields, _ := terraformSensitiveFields(t, map[string]string{"main.tf.json": `{
  "variable": {"token": {"type": "map(string)", "default": ` + value + `, "sensitive": true}},
  "resource": {"kubernetes_config_map_v1": {"web": {"metadata": {
    "name": "web",
    "labels": "${merge({ team = \"payments\" }, var.token)}"
  }}}}
}`})
			assert.Equal(t, []string{"metadata.labels.team"}, fields["web"])
		})
	}
}

// A default and a module source are text, not templates.
func TestTerraformJSON_TextWithoutTemplates(t *testing.T) {
	objects, skips, _ := scanTerraformFiles(t, map[string]string{"main.tf.json": `{
  "variable": {"text": {"default": "${not.evaluated} %{ if }"}},
  "resource": {"kubernetes_config_map_v1": {"web": {
    "metadata": {"name": "web", "namespace": "shop"},
    "data": {"text": "${var.text}"}
  }}}
}`})
	require.Empty(t, skips)
	assert.Equal(t, map[string]any{"text": "${not.evaluated} %{ if }"}, objects["ConfigMap/shop/web"]["data"])
}

func TestTerraformJSON_UnresolvedResourceIsReported(t *testing.T) {
	objects, skips, _ := scanTerraformFiles(t, map[string]string{
		"main.tf.json": `{"resource": {
  "kubernetes_namespace_v1": {"good": {"metadata": {"name": "good"}}, "bad": {"metadata": {"name": "${data.x.y.z}"}}}
}}`})
	assert.Len(t, objects, 1)
	require.Len(t, skips, 1)
	assert.Equal(t, []string{"kubernetes_namespace_v1.bad"}, skips[0].Resources)
}

func TestTerraformJSON_InvalidFiles(t *testing.T) {
	for name, content := range map[string]string{
		"no JSON":            `{"resource": `,
		"trailing data":      `{} {}`,
		"root is a string":   `"resource"`,
		"resource is a list": `{"resource": ["kubernetes_pod"]}`,
		"block is a number":  `{"resource": {"kubernetes_pod": {"web": 1}}}`,
		"template":           `{"locals": {"a": "${"}}`,
		"template in a key":  `{"locals": {"a": {"${": 1}}}`,
		"type":               `{"variable": {"a": {"type": "list("}}}`,
		"argument set twice": `{"locals": {"a": 1, "a": 2}}`,
		"too deep":           `{"locals": {"a": ` + strings.Repeat("[", 100_000) + strings.Repeat("]", 100_000) + `}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, diags := parseTerraformFile(hclparse.NewParser(), []byte(content), "main.tf.json")
			assert.True(t, diags.HasErrors())
		})
	}
	for name, content := range map[string]string{
		"empty object":  `{}`,
		"array":         `[{"locals": {"a": 1}}, {"locals": {"b": 2}}]`,
		"null blocks":   `{"resource": null, "locals": [null], "module": {"a": null}}`,
		"other content": `{"output": {"a": {"value": "${b.c}"}}, "data": {"x": {"y": {}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, diags := parseTerraformFile(hclparse.NewParser(), []byte(content), "main.tf.json")
			assert.False(t, diags.HasErrors(), diags)
		})
	}
}

func TestTerraformJSON_FileNames(t *testing.T) {
	for name, want := range map[string]string{
		"main.tf": ".tf", "main.tofu": ".tofu", "main.tf.json": ".tf.json", "a/b.c.tofu.json": ".tofu.json",
		"main.json": "", "main.tfvars.json": "", "main.tf.yaml": "", "tf.json": "", "main.tf.json.bak": "",
	} {
		assert.Equal(t, want, terraformFileExtension(name), name)
		assert.Equal(t, want != "", IsTerraformFile(name), name)
	}
	for name, want := range map[string]bool{
		"override.tf.json": true, "web_override.tf.json": true, "override.tofu.json": true,
		"weboverride.tf.json": false, ".override.tf.json": false, "override.json": false,
	} {
		assert.Equal(t, want, isTerraformOverrideFile(name), name)
	}
	assert.Equal(t, TerraformFileFormat, OutputCollisionFileFormat("out/main.TF.json"))
	assert.Equal(t, JSON_FILE_FORMAT, OutputCollisionFileFormat("out/report.json"))
}

// OpenTofu reads main.tofu.json instead of main.tf.json, but main.tf as well.
func TestTerraformJSON_TofuFileTakesThePlaceOfTheSameSyntax(t *testing.T) {
	namespace := func(name string) string {
		return `{"resource": {"kubernetes_namespace_v1": {"` + name + `": {"metadata": {"name": "` + name + `"}}}}}`
	}
	objects, _, _ := scanTerraformFiles(t, map[string]string{
		"main.tf.json":   namespace("replaced"),
		"main.tofu.json": namespace("tofu"),
		"main.tf":        `resource "kubernetes_namespace_v1" "native" {}`,
	})
	assert.Len(t, objects, 2)
	assert.Contains(t, objects, "Namespace//tofu")
	assert.Contains(t, objects, "Namespace//native")
}

// An empty array is no block, but an empty list for an argument that is a list.
func TestTerraformJSON_EmptyArrays(t *testing.T) {
	dir := resolvedTempDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf.json"), []byte(`{"resource": {"kubernetes_pod_v1": {"web": {
		"metadata": {"name": "web"},
		"spec": {"security_context": [], "volume": [], "container": [{"name": "web", "image": "nginx", "command": [], "port": []}]}
	}}}}`), 0o600))
	loaded, skips, _, err := LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil)
	require.NoError(t, err)
	assert.Empty(t, skips)
	require.Len(t, loaded, 1)
	for _, workloads := range loaded {
		require.Len(t, workloads, 1)
		assert.Equal(t, map[string]any{"automountServiceAccountToken": true, "containers": []any{map[string]any{"name": "web", "image": "nginx", "command": []any{}}}}, workloads[0].GetObject()["spec"])
	}
}

// Terraform ignores a file whose name starts with a dot.
func TestTerraform_HiddenFilesAreIgnored(t *testing.T) {
	namespace := func(name string) string {
		return `{"resource": {"kubernetes_namespace_v1": {"` + name + `": {"metadata": {"name": "` + name + `"}}}}}`
	}
	dir := resolvedTempDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".draft.tf.json"), []byte(namespace("draft")), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".old.tf"), []byte("resource \"kubernetes_namespace_v1\" \"old\" {\n  metadata {\n    name = \"old\"\n  }\n}\n"), 0o600))
	assert.False(t, isTerraformDirectory(dir))

	require.NoError(t, os.WriteFile(filepath.Join(dir, "cdk.tf.json"), []byte(namespace("shop")), 0o600))
	assert.True(t, isTerraformDirectory(dir))
	for _, input := range []string{dir, filepath.Join(dir, "cdk.tf.json")} {
		loaded, _, _, err := LoadResourcesFromTerraformWithLocations(context.Background(), input, nil)
		require.NoError(t, err)
		require.Len(t, loaded, 1)
		for _, workloads := range loaded {
			require.Len(t, workloads, 1)
			assert.Equal(t, "shop", workloads[0].GetName())
		}
	}
}

// count and for_each can't be an empty array, so it is not the same as no count.
func TestTerraformJSON_EmptyArrayAsCountIsReported(t *testing.T) {
	for _, argument := range []string{"count", "for_each"} {
		t.Run(argument, func(t *testing.T) {
			dir := resolvedTempDir(t)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf.json"), []byte(`{"resource": {"kubernetes_namespace_v1": {"shop": {"`+argument+`": [], "metadata": {"name": "shop"}}}}}`), 0o600))
			loaded, skips, _, err := LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil)
			require.NoError(t, err)
			assert.Empty(t, loaded)
			require.Len(t, skips, 1)
			assert.Equal(t, []string{"kubernetes_namespace_v1.shop"}, skips[0].Resources)
		})
	}
}
