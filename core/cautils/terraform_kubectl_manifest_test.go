package cautils

import (
	"context"
	"testing"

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
			reason: unresolved,
			log:    "unexpected extra content after value",
		},
		"list": {
			config: `yaml_body = "[]"`,
			reason: invalid,
			log:    "yaml_body must be the YAML of an object, not of a tuple",
		},
		"empty": {
			config: `yaml_body = "---\n"`,
			reason: invalid,
			log:    "yaml_body has no Kubernetes object",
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
  yaml_body = "{apiVersion: v1, kind: ConfigMap, metadata: {name: hidden, annotations: {a: ${var.hidden}, b: b}}}"
}

resource "kubectl_manifest" "open" {
  yaml_body = "{apiVersion: v1, kind: ConfigMap, metadata: {name: open, annotations: {a: a}}}"
}
`})
	assert.Equal(t, "value", terraformAnnotation(byName["hidden"], "a"))
	assert.Equal(t, []string{"apiVersion", "kind", "metadata.annotations.a", "metadata.annotations.b", "metadata.name"}, fields["hidden"])
	assert.Empty(t, fields["open"])
}
