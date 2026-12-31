package cautils

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kubectl_manifest is the resource of the kubectl provider. It holds a whole
// Kubernetes object, like kubernetes_manifest, but as YAML text.
func TestLoadResourcesFromTerraform_KubectlManifest(t *testing.T) {
	dir := resolvedTempDir(t)
	writeTerraformFiles(t, dir, map[string]string{"main.tf": `
variable "image" { default = "nginx:1.27" }

variable "namespace" { default = "apps" }

locals {
  documents = <<-YAML
    apiVersion: v1
    kind: ConfigMap
    metadata: {name: first}
    ---
    apiVersion: v1
    kind: ConfigMap
    metadata: {name: second}
  YAML
}

resource "kubectl_manifest" "heredoc" {
  yaml_body = <<-YAML
    ---
    apiVersion: v1
    kind: Pod
    metadata:
      name: heredoc
      namespace: web
    spec:
      containers:
        - name: app
          image: ${var.image}
          securityContext:
            privileged: true
  YAML
}

resource "kubectl_manifest" "encoded" {
  count     = 2
  yaml_body = yamlencode({ apiVersion = "v1", kind = "ServiceAccount", metadata = { name = "encoded-${count.index}" } })
}

resource "kubectl_manifest" "split" {
  for_each  = toset(split("---\n", local.documents))
  yaml_body = each.value
}

resource "kubectl_manifest" "moved" {
  override_namespace = var.namespace
  yaml_body          = "{apiVersion: v1, kind: ConfigMap, metadata: {name: moved, namespace: old}}"
}

resource "kubectl_manifest" "not_moved" {
  override_namespace = ""
  yaml_body          = "{apiVersion: v1, kind: ConfigMap, metadata: {name: not-moved, namespace: old}}"
}

resource "kubectl_manifest" "cluster_scoped" {
  override_namespace = var.namespace
  yaml_body          = "{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: cluster-scoped}, rules: []}"
}
`})

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
	require.NoError(t, err)
	assert.Empty(t, skips)

	byName := workloadsByName(t, workloads)
	assert.Equal(t, []string{"cluster-scoped", "encoded-0", "encoded-1", "first", "heredoc", "moved", "not-moved", "second"}, sortedNames(byName))
	assert.Equal(t, "web", byName["heredoc"].GetNamespace())
	assert.Equal(t, map[string]interface{}{"containers": []interface{}{map[string]interface{}{
		"name": "app", "image": "nginx:1.27", "securityContext": map[string]interface{}{"privileged": true},
	}}}, byName["heredoc"].GetObject()["spec"])
	assert.Equal(t, "apps", byName["moved"].GetNamespace())
	assert.Equal(t, "old", byName["not-moved"].GetNamespace())
	assert.Empty(t, byName["cluster-scoped"].GetNamespace())
}

// A cluster-scoped object has no namespace to override, so an
// override_namespace that can't be resolved doesn't keep it from the scan. For
// a namespaced object it does, see "override_namespace without a value" below.
func TestLoadResourcesFromTerraform_KubectlManifestClusterScopedUnresolvedOverride(t *testing.T) {
	dir := resolvedTempDir(t)
	writeTerraformFiles(t, dir, map[string]string{"main.tf": `
resource "kubectl_manifest" "cluster_role" {
  override_namespace = var.unset
  yaml_body          = "{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: reader}, rules: []}"
}

resource "kubectl_manifest" "config_map" {
  override_namespace = var.unset
  yaml_body          = "{apiVersion: v1, kind: ConfigMap, metadata: {name: settings}}"
}
`})

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
	require.NoError(t, err)
	byName := workloadsByName(t, workloads)
	require.Equal(t, []string{"reader"}, sortedNames(byName))
	assert.Empty(t, byName["reader"].GetNamespace())
	assert.Equal(t, []SkippedManifest{{Path: dir, Reason: "1" + terraformUnresolvedResourcesReasonSuffix, Resources: []string{"kubectl_manifest.config_map"}}}, skips)
}

func TestLoadResourcesFromTerraform_KubectlManifestNotScanned(t *testing.T) {
	const unresolved = "1" + terraformUnresolvedResourcesReasonSuffix
	const invalid = "1" + terraformInvalidResourcesReasonSuffix
	for name, tt := range map[string]struct {
		config string
		reason string
		log    string
	}{
		"reference to a data source": {
			config: `
  for_each  = data.kubectl_file_documents.docs.manifests
  yaml_body = each.value`,
			reason: unresolved,
			log:    "kubectl_manifest.settings",
		},
		"variable without a value": {
			config: `yaml_body = "{apiVersion: v1, kind: ConfigMap, metadata: {name: ${var.unset}}}"`,
			reason: unresolved,
			log:    `does not have an attribute named "unset"`,
		},
		"override_namespace without a value": {
			config: `
  override_namespace = var.unset
  yaml_body          = "{apiVersion: v1, kind: ConfigMap, metadata: {name: a}}"`,
			reason: unresolved,
			log:    `does not have an attribute named "unset"`,
		},
		"several documents": {
			config: `yaml_body = "{apiVersion: v1, kind: ConfigMap, metadata: {name: a}}\n---\n{apiVersion: v1, kind: ConfigMap, metadata: {name: b}}\n"`,
			reason: invalid,
			log:    "yaml_body: it must have one YAML document",
		},
		"list": {
			config: `yaml_body = "[]"`,
			reason: invalid,
			log:    "yaml_body: it must be the YAML of an object",
		},
		"empty": {
			config: `yaml_body = "---\n"`,
			reason: invalid,
			log:    "yaml_body: it has no Kubernetes object",
		},
		"null": {
			config: `yaml_body = null`,
			reason: invalid,
			log:    "yaml_body: it is null",
		},
		"invalid YAML": {
			config: `yaml_body = "{apiVersion: v1"`,
			reason: invalid,
			log:    "yaml_body: yaml: ",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := resolvedTempDir(t)
			writeTerraformFiles(t, dir, map[string]string{
				"plain.tf":    terraformPlainManifest,
				"settings.tf": "variable \"unset\" {}\n\nresource \"kubectl_manifest\" \"settings\" {\n  " + tt.config + "\n}\n",
			})
			logs := captureFilterWarnings(t)
			workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
			require.NoError(t, err)
			assert.Equal(t, []string{"plain"}, sortedNames(workloadsByName(t, workloads)))
			assert.Equal(t, []SkippedManifest{{Path: dir, Reason: tt.reason, Resources: []string{"kubectl_manifest.settings"}}}, skips)
			assert.Contains(t, logs(), tt.log)
		})
	}
}

// As with yamldecode(), text with a sensitive value in it is sensitive as a
// whole, and the values must not reach the scan results.
func TestTerraformSensitiveFields_KubectlManifest(t *testing.T) {
	fields, byName := terraformSensitiveFields(t, map[string]string{"main.tf": `
variable "hidden" {
  default   = "value"
  sensitive = true
}

resource "kubectl_manifest" "hidden" {
  yaml_body = "{apiVersion: v1, kind: ConfigMap, metadata: {name: hidden, annotations: {a: ${var.hidden}, b: b, c: null}}}"
}

resource "kubectl_manifest" "no_metadata" {
  override_namespace = "apps"
  yaml_body          = "{apiVersion: v1, kind: ConfigMap, metadata: null, data: {a: ${var.hidden}}}"
}

resource "kubectl_manifest" "open" {
  yaml_body = "{apiVersion: v1, kind: ConfigMap, metadata: {name: open, annotations: {a: a}}}"
}
`})
	assert.Equal(t, "value", terraformAnnotation(byName["hidden"], "a"))
	assert.Equal(t, []string{"apiVersion", "kind", "metadata.annotations.a", "metadata.annotations.b", "metadata.annotations.c", "metadata.name"}, fields["hidden"])
	assert.Empty(t, fields["open"])
}

// The YAML parser names an unknown alias in its error, here a sensitive value.
func TestLoadResourcesFromTerraform_KubectlManifestSensitiveParseError(t *testing.T) {
	for _, sensitive := range []bool{true, false} {
		t.Run(fmt.Sprintf("sensitive %t", sensitive), func(t *testing.T) {
			dir := resolvedTempDir(t)
			writeTerraformFiles(t, dir, map[string]string{"main.tf": fmt.Sprintf(`
variable "password" {
  default   = "*pa55word"
  sensitive = %t
}

resource "kubectl_manifest" "settings" {
  yaml_body = "{apiVersion: v1, kind: Secret, metadata: {name: a}, stringData: {password: ${var.password}}}"
}
`, sensitive)})
			logs := captureFilterWarnings(t)
			_, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
			require.NoError(t, err)
			assert.Equal(t, []SkippedManifest{{Path: dir, Reason: "1" + terraformInvalidResourcesReasonSuffix, Resources: []string{"kubectl_manifest.settings"}}}, skips)
			output := logs()
			assert.Contains(t, output, "main.tf:8,3")
			assert.Equal(t, sensitive, !strings.Contains(output, "pa55word"), output)
		})
	}
}

// The provider and kubectl read 0400 as an octal number and, for a boolean
// field, yes as true. yamldecode() in a kubernetes_manifest reads 400.
func TestLoadResourcesFromTerraform_KubectlManifestReadsYAMLLikeKubectl(t *testing.T) {
	dir := resolvedTempDir(t)
	writeTerraformFiles(t, dir, map[string]string{"main.tf": `
resource "kubectl_manifest" "web" {
  yaml_body = <<-YAML
    apiVersion: v1
    kind: Pod
    metadata: {name: web}
    spec:
      hostNetwork: yes
      containers: [{name: web, image: nginx, volumeMounts: [{name: keys, mountPath: /keys}]}]
      volumes: [{name: keys, secret: {secretName: keys, defaultMode: 0400}}]
  YAML
}
`})
	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
	require.NoError(t, err)
	assert.Empty(t, skips)
	object := workloadsByName(t, workloads)["web"].GetObject()
	hostNetwork, _ := workloadinterface.InspectMap(object, "spec", "hostNetwork")
	assert.Equal(t, true, hostNetwork)
	volumes, _ := workloadinterface.InspectMap(object, "spec", "volumes")
	mode, _ := workloadinterface.InspectMap(volumes.([]interface{})[0].(map[string]interface{}), "secret", "defaultMode")
	assert.Equal(t, json.Number("256"), mode)
}

func TestOverrideTerraformNamespace_ClusterScopedKinds(t *testing.T) {
	expr, diags := hclsyntax.ParseTemplate([]byte("apps"), "main.tf", hcl.InitialPos)
	require.False(t, diags.HasErrors())
	attr := &hcl.Attribute{Name: "override_namespace", Expr: expr}
	for _, tt := range []struct {
		apiVersion, kind string
		namespaced       bool
	}{
		{"v1", "Node", false},
		{"v1", "Namespace", false},
		{"apiextensions.k8s.io/v1", "CustomResourceDefinition", false},
		{"rbac.authorization.k8s.io/v1", "ClusterRoleBinding", false},
		{"storage.k8s.io/v1", "StorageClass", false},
		{"apiregistration.k8s.io/v1", "APIService", false},
		{"admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration", false},
		{"admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicy", false},
		{"admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicyBinding", false},
		{"rbac.authorization.k8s.io/v1", "RoleBinding", true},
		{"apps/v1", "Deployment", true},
		{"example.com/v1", "Node", true},
	} {
		t.Run(tt.apiVersion+"/"+tt.kind, func(t *testing.T) {
			object := map[string]interface{}{"apiVersion": tt.apiVersion, "kind": tt.kind, "metadata": map[string]interface{}{"name": "a"}}
			require.NoError(t, overrideTerraformNamespace(object, attr, &hcl.EvalContext{}, terraformReferenceChecker{}))
			_, namespaced := object["metadata"].(map[string]interface{})["namespace"]
			assert.Equal(t, tt.namespaced, namespaced)
		})
	}
}
