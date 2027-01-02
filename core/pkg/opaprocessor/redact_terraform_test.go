package opaprocessor

import (
	"context"
	"encoding/json"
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
	session, resources := loadTerraformResources(t, mainTF)
	require.Len(t, resources, 1)
	for _, res := range resources {
		return session, res
	}
	return nil, nil
}

// loadTerraformResources is loadTerraformSession for several resources, by name.
func loadTerraformResources(t *testing.T, mainTF string) (*cautils.OPASessionObj, map[string]workloadinterface.IMetadata) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(mainTF), 0o600))
	workloads, _, locations, err := cautils.LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil)
	require.NoError(t, err)

	session := cautils.NewOPASessionObjMock()
	session.TerraformSourceLocations = map[string]cautils.SourceLocation{}
	resources := map[string]workloadinterface.IMetadata{}
	for _, list := range workloads {
		for _, res := range list {
			session.TerraformSourceLocations[res.GetID()] = locations[res.(*localworkload.LocalWorkload).GetPath()]
			(&OPAProcessor{OPASessionObj: session}).cleanProcessedResource(res.GetID(), res)
			session.SetResource(res)
			resources[res.GetName()] = res
		}
	}
	return session, resources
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

// What a masked resource looks like depends on the place of the sensitive fields, not
// on their values, and least of all on whether they are null.
func TestRedactTerraformValues_NullOrNot(t *testing.T) {
	typed := func(podSpec, container string) string {
		return `
resource "kubernetes_pod_v1" "web" {
  metadata { name = "web" }
  spec {
    ` + podSpec + `
    container {
      name = "c"
      ` + container + `
    }
  }
}`
	}
	manifest := func(apiVersion, kind, fields string) string {
		if !strings.Contains(fields, "metadata = {") {
			fields = `metadata = { name = "web" }, ` + fields
		}
		return `
resource "kubernetes_manifest" "web" {
  manifest = { apiVersion = "` + apiVersion + `", kind = "` + kind + `", ` + fields + ` }
}`
	}
	path := func(path ...any) []any { return path }
	container := func(field ...any) []any { return append(path("spec", "containers", 0), field...) }
	tests := []struct {
		name, variable, resource string
		values                   []string
		path                     []any
		want                     any
	}{
		{"argument with text", `type = string`, typed("", `image = var.x`), []string{`"nginx"`, `null`}, container("image"), redactedValue},
		{"argument with a number", `type = number`, typed("", `security_context { run_as_user = var.x }`), []string{`0`, `1000`, `null`}, container("securityContext", "runAsUser"), nil},
		{"argument with a number as text", `type = string`, typed("", `security_context { run_as_user = var.x }`), []string{`"1000"`, `""`, `null`}, container("securityContext", "runAsUser"), nil},
		{"argument with a boolean", `type = bool`, typed("", `stdin = var.x`), []string{`true`, `false`, `null`}, container("stdin"), nil},
		{"init container of a manifest", `type = bool`, manifest("v1", "Pod", `spec = { containers = [{ name = "c" }], initContainers = [{ name = "i", stdin = var.x }] }`), []string{`true`, `false`, `null`}, path("spec", "initContainers", 0, "stdin"), nil},
		{"ephemeral container of a manifest", `type = bool`, manifest("v1", "Pod", `spec = { containers = [{ name = "c" }], ephemeralContainers = [{ name = "e", stdin = var.x }] }`), []string{`true`, `false`, `null`}, path("spec", "ephemeralContainers", 0, "stdin"), nil},
		{"text from merge", `type = map(string)`, "resource \"kubectl_manifest\" \"web\" {\n yaml_body = merge({ doc = \"{apiVersion: v1, kind: Service, metadata: {name: web}, spec: {clusterIP: a}}\" }, var.x).doc\n}", []string{`{ a = "a" }`, `null`}, path("spec", "clusterIP"), redactedValue},
		{"argument with a default of the provider", `type = bool`, typed(`automount_service_account_token = var.x`, ""), []string{`true`, `false`, `null`}, path("spec", "automountServiceAccountToken"), nil},
		{"quantity", `type = string`, typed("", `resources { limits = { memory = var.x } }`), []string{`"1Gi"`, `null`}, container("resources", "limits", "memory"), nil},
		{"quantity of a volume", `type = string`, typed("volume {\n name = \"v\"\n empty_dir { size_limit = var.x }\n}", ""), []string{`"1Gi"`, `null`}, path("spec", "volumes", 0, "emptyDir", "sizeLimit"), nil},
		{"list", `type = string`, typed("", `args = ["--config", var.x]`), []string{`"value"`, `null`}, container("args", 1), redactedValue},
		{"number or text", ``, "resource \"kubernetes_service_v1\" \"web\" {\n metadata { name = \"web\" }\n spec {\n port {\n port = 80\n target_port = var.x\n }\n }\n}", []string{`"http"`, `8080`, `null`}, path("spec", "ports", 0, "targetPort"), redactedValue},
		{"container of a manifest", ``, manifest("v1", "Pod", `spec = { containers = [{ name = "c", ports = [{ containerPort = var.x }] }] }`), []string{`8443`, `null`}, container("ports", 0, "containerPort"), nil},
		{"time", `type = string`, manifest("coordination.k8s.io/v1", "Lease", `spec = { renewTime = var.x }`), []string{`"2026-01-01T00:00:00.000000Z"`, `null`}, path("spec", "renewTime"), nil},
		{"bytes", `type = string`, manifest("admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration", `webhooks = [{ clientConfig = { caBundle = var.x } }]`), []string{`"dmFsdWU="`, `null`}, path("webhooks", 0, "clientConfig", "caBundle"), redactedValue},
		{"text with the value", `type = string`, "resource \"kubectl_manifest\" \"web\" {\n yaml_body = \"apiVersion: v1\\nkind: Service\\nmetadata: {name: web}\\nspec: {clusterIP: ${var.x}}\"\n}", []string{`"value"`, `"null"`}, path("spec", "clusterIP"), redactedValue},
		{"custom resource", `type = string`, manifest("example.com/v1", "Widget", `spec = { a = var.x }`), []string{`"value"`, `null`}, path("spec", "a"), redactedValue},
		{"number of a custom resource", `type = number`, manifest("example.com/v1", "Widget", `spec = { a = var.x }`), []string{`3`, `null`}, path("spec", "a"), nil},
		{"metadata of a custom resource", ``, manifest("example.com/v1", "Widget", `metadata = { name = "web", annotations = { a = var.x } }`), []string{`"value"`, `3`, `null`}, path("metadata", "annotations", "a"), redactedValue},
		{"kind of an old version", `type = number`, "resource \"kubernetes_horizontal_pod_autoscaler_v2beta2\" \"web\" {\n metadata { name = \"web\" }\n spec { max_replicas = var.x }\n}", []string{`3`, `null`}, path("spec", "maxReplicas"), nil},
		{"field of a custom resource with the name of a number elsewhere", `type = string`, manifest("example.com/v1", "Widget", `spec = { replicas = var.x }`), []string{`"auto"`, `null`}, path("spec", "replicas"), redactedValue},
		{"quantity of a custom resource", ``, manifest("example.com/v1", "Widget", `spec = { resources = { memory = var.x } }`), []string{`"1Gi"`, `null`}, path("spec", "resources", "memory"), nil},
		{"container of a custom resource", ``, manifest("example.com/v1", "Widget", `spec = { template = { spec = { containers = [{ name = "c", securityContext = { runAsUser = var.x } }] } } }`), []string{`1000`, `null`}, path("spec", "template", "spec", "containers", 0, "securityContext", "runAsUser"), nil},
		{"text in a container of a custom resource", ``, manifest("example.com/v1", "Widget", `spec = { template = { spec = { containers = [{ name = "c", image = var.x }] } } }`), []string{`"nginx"`, `null`}, path("spec", "template", "spec", "containers", 0, "image"), redactedValue},
		{"custom resource that is called Namespace", `type = string`, manifest("example.com/v1", "Namespace", `spec = { strategy = var.x }`), []string{`"value"`, `null`}, path("spec", "strategy"), redactedValue},
		{"container of an unknown CronJob", ``, manifest("batch/v2alpha1", "CronJob", `spec = { jobTemplate = { spec = { template = { spec = { containers = [{ name = "c", securityContext = { runAsUser = var.x } }] } } } } }`), []string{`1000`, `null`}, path("spec", "jobTemplate", "spec", "template", "spec", "containers", 0, "securityContext", "runAsUser"), nil},
		{"text in a container of an unknown CronJob", ``, manifest("batch/v2alpha1", "CronJob", `spec = { jobTemplate = { spec = { template = { spec = { containers = [{ name = "c", image = var.x }] } } } } }`), []string{`"nginx"`, `null`}, path("spec", "jobTemplate", "spec", "template", "spec", "containers", 0, "image"), redactedValue},
		{"container of an unknown Pod", ``, manifest("example.com/v1", "Pod", `spec = { containers = [{ name = "c", securityContext = { runAsUser = var.x } }] }`), []string{`1000`, `null`}, container("securityContext", "runAsUser"), nil},
		{"text in a container of an unknown Pod", ``, manifest("example.com/v1", "Pod", `spec = { containers = [{ name = "c", image = var.x }] }`), []string{`"nginx"`, `null`}, container("image"), redactedValue},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var first map[string]any
			for i, value := range tt.values {
				session, res := loadTerraformSession(t, "variable \"x\" {\n"+tt.variable+"\nsensitive = true\ndefault = "+value+"\n}\n"+tt.resource)
				RedactTerraformValues(session)
				object := objectAsJSON(t, res.GetObject())
				delete(object, "sourcePath")

				var got any = object
				for _, step := range tt.path {
					if i, ok := step.(int); ok {
						require.Greater(t, len(got.([]any)), i)
						got = got.([]any)[i]
						continue
					}
					require.Contains(t, got, step, "with %s", value)
					got = got.(map[string]any)[step.(string)]
				}
				assert.Equal(t, tt.want, got, "with %s", value)
				if i == 0 {
					first = object
				}
				assert.Equal(t, first, object, "with %s and with %s", value, tt.values[0])
				if _, hasPodSpec := workloadinterface.InspectMap(object, workloadinterface.PodSpec(res.GetKind())...); hasPodSpec {
					_, err := workloadinterface.NewWorkloadObj(object).GetPodSpec()
					assert.NoError(t, err, "printers must be able to read the pod spec")
				}
			}
		})
	}
}

// With --show-secrets, evidence says that a field isn't set, so none may be made up.
func TestRedactTerraformValues_NullWithShowSecrets(t *testing.T) {
	for _, value := range []string{`"value"`, `null`} {
		t.Run(value, func(t *testing.T) {
			session, res := loadTerraformSession(t, `
variable "x" {
  type      = string
  sensitive = true
  default   = `+value+`
}
resource "kubernetes_pod_v1" "web" {
  metadata {
    name        = "web"
    annotations = { a = var.x }
  }
  spec {
    container {
      name              = "c"
      image_pull_policy = var.x
    }
  }
}
`)
			before := objectAsJSON(t, res.GetObject())
			session.ShowSecrets = true
			RedactTerraformValues(session)
			if value == "null" {
				assert.Equal(t, before, objectAsJSON(t, res.GetObject()))
				return
			}
			assert.Equal(t, map[string]any{"a": redactedValue}, res.GetObject()["metadata"].(map[string]any)["annotations"])
			container := mustInspect(t, res, "spec", "containers").([]any)[0].(map[string]any)
			assert.Equal(t, redactedValue, container["imagePullPolicy"])
		})
	}
}

// The keys of a map are not masked, so there is nothing to show for one that is null.
// It must not become text, or the metadata can't be decoded.
func TestRedactTerraformValues_NullMap(t *testing.T) {
	for name, resource := range map[string]string{
		"argument": `
resource "kubernetes_pod_v1" "web" {
  metadata {
    name        = "web"
    annotations = var.x
  }
  spec {
    container { name = "c" }
  }
}`,
		"custom resource": `
resource "kubernetes_manifest" "web" {
  manifest = { apiVersion = "example.com/v1", kind = "Widget", metadata = { name = "web", labels = var.x, creationTimestamp = var.x }, spec = { tolerations = var.x } }
}`,
		"pod template of a custom resource": `
resource "kubernetes_manifest" "web" {
  manifest = { apiVersion = "example.com/v1", kind = "Widget", metadata = { name = "web" }, spec = { template = { metadata = { labels = var.x } } } }
}`,
	} {
		t.Run(name, func(t *testing.T) {
			session, res := loadTerraformSession(t, "variable \"x\" {\n  sensitive = true\n  default = null\n}"+resource)
			before := objectAsJSON(t, res.GetObject())
			RedactTerraformValues(session)
			assert.Equal(t, before, objectAsJSON(t, res.GetObject()))
		})
	}
}

// The items of a List share their sensitive fields. A field that is null in one item
// must not change the others, so it isn't hidden.
func TestRedactTerraformValues_NullInAList(t *testing.T) {
	session, resources := loadTerraformResources(t, `
variable "x" {
  sensitive = true
  default   = null
}
resource "kubernetes_manifest" "list" {
  manifest = {
    apiVersion = "v1"
    kind       = "List"
    items = [
      { apiVersion = "v1", kind = "Pod", metadata = { name = "one", annotations = { a = var.x }, labels = var.x, finalizers = var.x }, spec = { containers = [{ name = "c", image = var.x }] } },
      { apiVersion = "v1", kind = "Pod", metadata = { name = "merged", annotations = merge(var.x, { a = "a", b = "b" }) }, spec = { containers = [{ name = "c" }] } },
      { apiVersion = "v1", kind = "Pod", metadata = { name = "two", annotations = { a = "a", b = "b" }, labels = { c = "c" }, finalizers = ["f"] }, spec = { containers = [{ name = "c" }] } },
    ]
  }
}
`)
	before := map[string]any{}
	for name, res := range resources {
		before[name] = objectAsJSON(t, res.GetObject())
	}
	require.Len(t, before, 3)
	RedactTerraformValues(session)
	for name, res := range resources {
		assert.Equal(t, before[name], objectAsJSON(t, res.GetObject()), name)
	}
}

// Nor must its type decide how the same field of another item is masked.
func TestRedactTerraformValues_TypesInAList(t *testing.T) {
	for _, other := range []string{`"value"`, `3`, `null`} {
		t.Run(other, func(t *testing.T) {
			session, resources := loadTerraformResources(t, `
variable "x" {
  type      = string
  sensitive = true
  default   = "value"
}
variable "other" {
  sensitive = true
  default   = `+other+`
}
resource "kubernetes_manifest" "list" {
  manifest = {
    apiVersion = "v1"
    kind       = "List"
    items = [
      { apiVersion = "example.com/v1", kind = "Widget", metadata = { name = "one" }, spec = { a = var.x, b = upper(var.x), c = null } },
      { apiVersion = "example.com/v1", kind = "Widget", metadata = { name = "two" }, spec = { a = var.other, b = var.other, c = var.other } },
    ]
  }
}
`)
			RedactTerraformValues(session)
			assert.Equal(t, map[string]any{"a": redactedValue, "b": redactedValue, "c": nil}, resources["one"].GetObject()["spec"])
		})
	}
}

// A finding on an aggregated ClusterRole has copies of the rules of others, also of ones in
// which nothing is sensitive but a null.
func TestRedactTerraformValues_CopiedRuleNextToANull(t *testing.T) {
	session, res := loadTerraformSession(t, `
variable "x" {
  sensitive = true
  default   = null
}
resource "kubernetes_manifest" "role" {
  manifest = {
    apiVersion = "rbac.authorization.k8s.io/v1"
    kind       = "ClusterRole"
    metadata   = { name = "role" }
    rules      = [merge({ apiGroups = [""], resources = ["secrets"], verbs = ["*"] }, var.x)]
  }
}
`)
	rules := objectAsJSON(t, res.GetObject())["rules"]
	vector := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"apiVersion": "v1", "kind": "User", "name": "jane", "namespace": "",
		"relatedObjects": []any{map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": map[string]any{"name": "aggregated"}, "aggregationRule": map[string]any{}, "rules": rules}},
	})
	session.SetResource(vector)
	want := objectAsJSON(t, vector.GetObject())
	RedactTerraformValues(session)
	assert.Equal(t, want, objectAsJSON(t, vector.GetObject()))
}

// What looks like an object of Kubernetes can be text in a custom resource.
func TestRedactTerraformValues_TextInThePlaceOfAnObject(t *testing.T) {
	for value, want := range map[string]any{`"value"`: redactedValue, `null`: nil} {
		session, res := loadTerraformSession(t, `
variable "x" {
  type      = string
  sensitive = true
  default   = `+value+`
}
resource "kubernetes_manifest" "web" {
  manifest = { apiVersion = "example.com/v1", kind = "Widget", metadata = { name = "web" }, spec = { template = var.x } }
}
`)
		RedactTerraformValues(session)
		assert.Equal(t, map[string]any{"template": want}, res.GetObject()["spec"])
	}
}

// What the report of a container doesn't show, or shows for null and {} alike, must not
// change because a null is hidden.
func TestRedactTerraformValues_NullInAContainer(t *testing.T) {
	for _, field := range []string{"resources = var.x", "env = [var.x]", "volumeMounts = [var.x]", "unknown = var.x", "securityContext = var.x"} {
		var first map[string]any
		for _, value := range []string{"null", "{}"} {
			session, res := loadTerraformSession(t, `
variable "x" {
  sensitive = true
  default   = `+value+`
}
resource "kubernetes_manifest" "web" {
  manifest = { apiVersion = "v1", kind = "Pod", metadata = { name = "web" }, status = var.x, spec = { containers = [{ name = "c", image = "nginx", `+field+` }] } }
}
`)
			before := objectAsJSON(t, res.GetObject())
			RedactTerraformValues(session)
			object := objectAsJSON(t, res.GetObject())
			assert.Equal(t, before, object, "%s with %s", field, value)
			delete(object, "sourcePath")
			if field == "securityContext = var.x" {
				continue // {} isn't left out there
			}
			if first == nil {
				first = object
			}
			assert.Equal(t, first, object, field)
		}
	}
}

// A null can be read in any field, and text can't.
func TestRedactTerraformValues_UnknownFieldOfABuiltInKind(t *testing.T) {
	for value, want := range map[string]any{`"true"`: redactedValue, `null`: nil} {
		session, res := loadTerraformSession(t, `
variable "x" {
  type      = string
  sensitive = true
  default   = `+value+`
}
resource "kubernetes_manifest" "web" {
  manifest = { apiVersion = "v1", kind = "Pod", metadata = { name = "web" }, spec = { hostnetwork = var.x, containers = [{ name = "c" }] } }
}
`)
		RedactTerraformValues(session)
		assert.Equal(t, want, res.GetObject()["spec"].(map[string]any)["hostnetwork"])
	}

	session, res := loadTerraformSession(t, `
variable "x" {
  sensitive = true
  default   = null
}
resource "kubernetes_manifest" "web" {
  manifest = { apiVersion = "v1", kind = "Service", metadata = { name = "web" }, spec = merge({ unknown = "open", clusterIP = "a" }, var.x) }
}
`)
	RedactTerraformValues(session)
	assert.Equal(t, map[string]any{"unknown": "open", "clusterIP": redactedValue}, res.GetObject()["spec"])
}

// A namespace takes the place of metadata that isn't an object.
func TestRedactTerraformValues_ReplacedMetadata(t *testing.T) {
	session, resources := loadTerraformResources(t, `
variable "x" {
  sensitive = true
  default   = "{apiVersion: v1, kind: ConfigMap, metadata: [a]}"
}
resource "kubectl_manifest" "web" {
  yaml_body          = var.x
  override_namespace = "other"
}
`)
	require.Len(t, resources, 1)
	RedactTerraformValues(session)
	for _, res := range resources {
		assert.Equal(t, map[string]any{"namespace": "other"}, res.GetObject()["metadata"])
	}
}

// Nor does the report show a field of a container that Kubernetes doesn't know, also not in
// the pod template of a custom resource.
func TestRedactTerraformValues_UnknownFieldOfAContainer(t *testing.T) {
	for _, value := range []string{`"value"`, `null`} {
		session, res := loadTerraformSession(t, `
variable "x" {
  type      = string
  sensitive = true
  default   = `+value+`
}
resource "kubernetes_manifest" "web" {
  manifest = { apiVersion = "example.com/v1", kind = "Widget", metadata = { name = "web" }, spec = { template = { spec = { containers = [{ name = "c", unknown = var.x }] } } } }
}
`)
		before := objectAsJSON(t, res.GetObject())
		container := mustInspect(t, res, "spec", "template", "spec", "containers").([]corev1.Container)
		assert.Equal(t, []corev1.Container{{Name: "c"}}, container)
		RedactTerraformValues(session)
		assert.Equal(t, before, objectAsJSON(t, res.GetObject()), value)
	}
}

// With --show-secrets, a null isn't hidden, and so isn't what is next to it.
func TestRedactTerraformValues_ShowSecrets(t *testing.T) {
	session, res := loadTerraformSession(t, `
variable "x" {
  sensitive = true
  default   = null
}
variable "value" {
  sensitive = true
  default   = "value"
}
resource "kubernetes_pod_v1" "web" {
  metadata {
    name        = "web"
    annotations = { a = var.x, b = var.value }
    labels      = merge({ team = "payments" }, var.x)
  }
  spec {
    dns_policy = var.x
    node_name  = var.x
    container {
      name  = "c"
      image = var.x
    }
  }
}
`)
	session.ShowSecrets = true
	before := objectAsJSON(t, res.GetObject())
	RedactTerraformValues(session)
	annotations := before["metadata"].(map[string]any)["annotations"].(map[string]any)
	annotations["b"] = redactedValue
	assert.Equal(t, before, objectAsJSON(t, res.GetObject()))
}

// The report never has this annotation, so it must not get it back.
func TestRedactTerraformValues_LastAppliedConfiguration(t *testing.T) {
	session, res := loadTerraformSession(t, `
variable "x" {
  sensitive = true
  default   = "{apiVersion: v1, kind: Service, metadata: {name: web, annotations: {kubectl.kubernetes.io/last-applied-configuration: '{}', a: b}}}"
}
resource "kubectl_manifest" "web" {
  yaml_body = var.x
}
`)
	RedactTerraformValues(session)
	assert.Equal(t, map[string]any{"a": redactedValue}, objectAsJSON(t, res.GetObject())["metadata"].(map[string]any)["annotations"])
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
