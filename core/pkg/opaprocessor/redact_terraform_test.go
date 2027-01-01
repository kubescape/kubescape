package opaprocessor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

const terraformSensitiveDeployment = `
variable "config" {
  default   = "value-of-the-config"
  sensitive = true
}
variable "port" {
  default   = 8443
  sensitive = true
}
variable "memory" {
  default   = "512Mi"
  sensitive = true
}
variable "enabled" {
  default   = true
  sensitive = true
}

resource "kubernetes_deployment_v1" "web" {
  metadata {
    name        = var.config
    labels      = { config = var.config }
    annotations = { config = var.config, open = "open" }
  }
  spec {
    template {
      metadata { annotations = { config = var.config } }
      spec {
        container {
          name  = var.config
          image = "registry/${var.config}:1"
          args  = ["--config", var.config, "--open"]
          port { container_port = var.port }
          resources { limits = { memory = var.memory } }
          security_context { privileged = var.enabled }
          env {
            name  = var.config
            value = "value-of-the-env"
          }
        }
      }
    }
  }
}
`

// loadTerraformSession returns a session with the resource in main.tf, cleaned
// like any scanned resource, and the resource.
func loadTerraformSession(t *testing.T, mainTF string) (*cautils.OPASessionObj, workloadinterface.IMetadata) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(mainTF), 0o600))
	workloads, _, locations, err := cautils.LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil)
	require.NoError(t, err)
	require.Len(t, workloads, 1)

	session := cautils.NewOPASessionObjMock()
	session.TerraformSourceLocations = map[string]cautils.SourceLocation{}
	var res workloadinterface.IMetadata
	for _, list := range workloads {
		require.Len(t, list, 1)
		res = list[0]
		session.TerraformSourceLocations[res.GetID()] = locations[res.(*localworkload.LocalWorkload).GetPath()]
	}
	(&OPAProcessor{OPASessionObj: session}).cleanProcessedResource(res.GetID(), res)
	session.SetResource(res)
	return session, res
}

// objectAsJSON returns object as it is written to a report.
func objectAsJSON(t *testing.T, object map[string]any) map[string]any {
	t.Helper()
	data, err := json.Marshal(object)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(data, &out))
	return out
}

func terraformDeploymentContainer(t *testing.T, res workloadinterface.IMetadata) map[string]any {
	t.Helper()
	containers, ok := workloadinterface.InspectMap(objectAsJSON(t, res.GetObject()), "spec", "template", "spec", "containers")
	require.True(t, ok)
	require.Len(t, containers, 1)
	return containers.([]any)[0].(map[string]any)
}

func TestRedactTerraformValues(t *testing.T) {
	session, res := loadTerraformSession(t, terraformSensitiveDeployment)
	id := res.GetID()
	RedactTerraformValues(session)

	assert.Equal(t, id, res.GetID(), "the ID is made of the name, which must stay")
	metadata := res.GetObject()["metadata"].(map[string]any)
	assert.Equal(t, map[string]any{"config": redactedValue}, metadata["labels"])
	assert.Equal(t, map[string]any{"config": redactedValue, "open": "open"}, metadata["annotations"])
	podAnnotations, _ := workloadinterface.InspectMap(res.GetObject(), "spec", "template", "metadata", "annotations")
	assert.Equal(t, map[string]any{"config": redactedValue}, podAnnotations)

	assert.Equal(t, map[string]any{
		"name":            "value-of-the-config",
		"image":           redactedValue,
		"args":            []any{"--config", redactedValue, "--open"},
		"ports":           []any{map[string]any{"containerPort": nil}},
		"resources":       map[string]any{"limits": map[string]any{"memory": nil}},
		"securityContext": map[string]any{"privileged": nil},
		"env":             []any{map[string]any{"name": "value-of-the-config", "value": redactedValue}},
	}, terraformDeploymentContainer(t, res))

	// Printers read the containers as Kubernetes types.
	containers, err := workloadinterface.NewWorkloadObj(res.GetObject()).GetContainers()
	require.NoError(t, err)
	require.Len(t, containers, 1)
	assert.Equal(t, "value-of-the-config", containers[0].Name)

	before := objectAsJSON(t, res.GetObject())
	RedactTerraformValues(session)
	assert.Equal(t, before, objectAsJSON(t, res.GetObject()), "masking twice must change nothing")
}

// A sensitive value can be the whole metadata, also of an object that a
// sensitive Template parameter writes.
func TestRedactTerraformValues_WholeMetadata(t *testing.T) {
	for name, manifest := range map[string]string{
		"metadata": `{
    apiVersion = "v1"
    kind       = "ConfigMap"
    metadata   = var.hidden
  }`,
		"Template": `{
    apiVersion = "v1"
    kind       = "Template"
    parameters = [{ name = "META", value = jsonencode(var.hidden) }]
    objects    = [{ apiVersion = "v1", kind = "ConfigMap", metadata = "$${{META}}" }]
  }`,
	} {
		t.Run(name, func(t *testing.T) {
			session, res := loadTerraformSession(t, `
variable "hidden" {
  sensitive = true
  default   = { name = "web", namespace = "shop", annotations = { config = "plain-text" } }
}
resource "kubernetes_manifest" "web" {
  manifest = `+manifest+`
}
`)
			id := res.GetID()
			RedactTerraformValues(session)
			assert.Equal(t, id, res.GetID())
			assert.Equal(t, "web", res.GetName())
			assert.Equal(t, "shop", res.GetNamespace())
			assert.NotContains(t, fmt.Sprint(res.GetObject()), "plain-text")
		})
	}
}

// A rule can copy a resource into the finding of another object.
func TestRedactTerraformValues_RelatedObject(t *testing.T) {
	session, res := loadTerraformSession(t, terraformSensitiveDeployment)
	vector := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"apiVersion": "v1", "kind": "User", "name": "jane", "namespace": "",
		"relatedObjects": []any{objectAsJSON(t, res.GetObject())},
	})
	session.SetResource(vector)
	RedactTerraformValues(session)

	related := vector.GetObject()["relatedObjects"].([]any)[0].(map[string]any)
	assert.Equal(t, map[string]any{"config": redactedValue, "open": "open"}, related["metadata"].(map[string]any)["annotations"])
}

func TestRedactTerraformValues_NothingSensitive(t *testing.T) {
	RedactTerraformValues(nil)

	session, res := loadTerraformSession(t, strings.ReplaceAll(terraformSensitiveDeployment, "sensitive = true", "sensitive = false"))
	before := objectAsJSON(t, res.GetObject())
	RedactTerraformValues(session)
	assert.Equal(t, before, objectAsJSON(t, res.GetObject()))
	assert.IsType(t, []corev1.Container{}, mustInspect(t, res, "spec", "template", "spec", "containers"), "an unchanged resource must not be converted")
}

func mustInspect(t *testing.T, res workloadinterface.IMetadata, path ...string) any {
	t.Helper()
	value, ok := workloadinterface.InspectMap(res.GetObject(), path...)
	require.True(t, ok)
	return value
}
