package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type terraformScanReport struct {
	raw            string
	SummaryDetails struct {
		Controls map[string]struct {
			Score float32 `json:"score"`
		} `json:"controls"`
	} `json:"summaryDetails"`
	Results []struct {
		Controls []struct {
			Status struct {
				Status    string `json:"status"`
				SubStatus string `json:"subStatus"`
			} `json:"status"`
		} `json:"controls"`
	} `json:"results"`
	Resources []struct {
		Object struct {
			Metadata struct {
				Name        string            `json:"name"`
				Labels      map[string]string `json:"labels"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Spec struct {
				Containers []struct {
					Env []struct {
						Name string `json:"name"`
					} `json:"env"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"object"`
	} `json:"resources"`
}

// scanTerraform scans main.tf with one control, which fails for a privileged
// container, and returns the JSON report. exceptions is the content of the
// exceptions file.
func scanTerraform(t *testing.T, mainTF, exceptions string, hide bool) terraformScanReport {
	t.Helper()
	rule := reporthandling.PolicyRule{
		RuleLanguage: reporthandling.RegoLanguage,
		Match: []reporthandling.RuleMatchObjects{{
			APIGroups: []string{"", "apps"}, APIVersions: []string{"v1"}, Resources: []string{"Pod", "Deployment"},
		}},
		Rule: `package armo_builtins
import rego.v1

deny contains msg if {
	workload := input[_]
	walk(workload.spec, [path, value])
	path[count(path) - 1] == "privileged"
	value == true
	msg := {"alertObject": {"k8sApiObjects": [workload]}}
}
`,
	}
	rule.Name = "privileged-containers"
	return scanTerraformWithRule(t, mainTF, exceptions, rule, func(scanInfo *cautils.ScanInfo) { scanInfo.Hide = hide })
}

// scanTerraformWithRule is scanTerraform with another rule in the control.
func scanTerraformWithRule(t *testing.T, mainTF, exceptions string, rule reporthandling.PolicyRule, configure func(*cautils.ScanInfo)) terraformScanReport {
	t.Helper()
	dir := t.TempDir()
	writeFile := func(name, contents string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
		return path
	}
	writeFile("input/main.tf", mainTF)

	control := reporthandling.Control{ControlID: "C-0057", BaseScore: 7, Rules: []reporthandling.PolicyRule{rule}}
	control.Name = "Privileged container"
	framework := reporthandling.Framework{Controls: []reporthandling.Control{control}}
	framework.Name = "terraform-sensitive"
	policyJSON, err := json.Marshal(framework)
	require.NoError(t, err)

	scanInfo := &cautils.ScanInfo{
		InputPatterns:   []string{filepath.Join(dir, "input")},
		UseFrom:         []string{writeFile("terraform-sensitive.json", string(policyJSON))},
		ControlsInputs:  writeFile("controls-inputs.json", `{"probe":["value"]}`),
		UseExceptions:   writeFile("exceptions.json", exceptions),
		AttackTracks:    writeFile("attack-tracks.json", "[]"),
		ScanType:        cautils.ScanTypeFramework,
		FrameworkScan:   true,
		NoClusterAccess: true,
		Local:           true,
		Format:          printer.JsonFormat,
		Output:          filepath.Join(t.TempDir(), "report.json"),
	}
	scanInfo.Submit.SetBool(false)
	configure(scanInfo)
	policies := cautils.BuildPolicyIdentifiers([]string{framework.Name}, apisv1.KindFramework)
	results, err := NewKubescape(t.Context()).ScanContext(t.Context(), scanInfo, policies)
	require.NoError(t, err)
	require.NoError(t, results.HandleResults(t.Context(), scanInfo))

	raw, err := os.ReadFile(scanInfo.Output)
	require.NoError(t, err)
	report := terraformScanReport{raw: string(raw)}
	require.NoError(t, json.Unmarshal(raw, &report))
	return report
}

const terraformSensitiveVariables = `
variable "config" {
  default   = "value-of-the-config"
  sensitive = true
}
variable "shown" {
  default   = "value-shown"
  sensitive = true
}
locals {
  derived = "config: ${var.config}"
}
`

// Controls see the value of a sensitive variable, and the report doesn't have it.
func TestScanContext_TerraformSensitiveVariableIsMasked(t *testing.T) {
	pod := func(name, annotation string) string {
		return `
resource "kubernetes_pod_v1" "` + name + `" {
  metadata {
    name        = "` + name + `"
    annotations = { config = ` + annotation + ` }
  }
  spec {
    container {
      name  = "c"
      image = "nginx:1.27"
      security_context { privileged = true }
    }
  }
}
`
	}
	report := scanTerraform(t, terraformSensitiveVariables+
		pod("direct", "var.config")+
		pod("derived", "local.derived")+
		pod("shown", "nonsensitive(var.shown)"), "[]", false)

	assert.Zero(t, strings.Count(report.raw, "value-of-the-config"), "value-of-the-config must not be in the report")
	annotations := map[string]string{}
	for _, resource := range report.Resources {
		annotations[resource.Object.Metadata.Name] = resource.Object.Metadata.Annotations["config"]
	}
	assert.Equal(t, map[string]string{"direct": "XXXXXX", "derived": "XXXXXX", "shown": "value-shown"}, annotations)
	require.Len(t, report.Results, 3)
	for _, result := range report.Results {
		require.Len(t, result.Controls, 1)
		assert.Equal(t, "failed", result.Controls[0].Status.Status)
	}
}

// What a sensitive key selects would tell the key to a reader who knows the choices.
func TestScanContext_TerraformSensitiveKeyIsMasked(t *testing.T) {
	for _, tt := range []struct{ tier, plan string }{{"0", "plan-free"}, {"1", "plan-gold"}} {
		t.Run(tt.tier, func(t *testing.T) {
			report := scanTerraform(t, terraformSensitiveVariables+`
variable "tier" {
  default   = `+tt.tier+`
  sensitive = true
}
locals {
  names = { "0" = "plan-free", "1" = "plan-gold" }
  plan  = local.names[tostring(var.tier)]
}
resource "kubernetes_pod_v1" "web" {
  metadata {
    name        = "web"
    annotations = { plan = local.plan, config = var.config, team = "payments" }
    labels      = try({ plan = local.plan, config = var.config, team = "payments" }, {})
  }
  spec {
    container {
      name  = "c"
      image = "nginx:1.27"
    }
  }
}
`, "[]", false)

			assert.Zero(t, strings.Count(report.raw, tt.plan), "%s must not be in the report", tt.plan)
			require.Len(t, report.Resources, 1)
			want := map[string]string{"plan": "XXXXXX", "config": "XXXXXX", "team": "payments"}
			assert.Equal(t, want, report.Resources[0].Object.Metadata.Annotations)
			assert.Equal(t, want, report.Resources[0].Object.Metadata.Labels)
		})
	}
}

// The report of a scan must not tell whether a sensitive value is null: it is the
// same as the one for a value.
func TestScanContext_TerraformSensitiveNullIsMasked(t *testing.T) {
	const masked = "XXXXXX"
	tests := []struct {
		name, variables, resource string
		values                    []string // of var.x, the last one is null
		want                      map[string]any
	}{
		{"field", `type = string`, `annotations = { a = var.x, team = "payments" }`, []string{`"value"`, `null`},
			map[string]any{"annotations": map[string]any{"a": masked, "team": "payments"}}},
		{"field of a variable without a type", ``, `annotations = { a = var.x, team = "payments" }`, []string{`"value"`, `8080`, `true`, `null`},
			map[string]any{"annotations": map[string]any{"a": masked, "team": "payments"}}},
		{"merge", `type = map(string)`, `labels = merge({ team = "payments" }, var.x)`, []string{`{ team = "value" }`, `{}`, `null`},
			map[string]any{"labels": map[string]any{"team": masked}}},
		{"merge with the sensitive map first", `type = map(string)`, `labels = merge(var.x, { team = "payments" })`, []string{`{ team = "value" }`, `{}`, `null`},
			map[string]any{"labels": map[string]any{"team": masked}}},
		{"merge of a sensitive part", `type = string`, `labels = merge({ team = "payments" }, { a = var.x })`, []string{`"value"`, `null`},
			map[string]any{"labels": map[string]any{"a": masked, "team": "payments"}}},
		// Other expressions are masked as before, or a null would differ from what it was the same as.
		{"or with a side that only fails for text", ``, `annotations = { a = tostring(element(["a", lookup(merge({ b = "b" }, true ? null : var.x), "b", null)], 1) == "b" || true), team = "payments" }`,
			[]string{`"value"`, `{ b = "value" }`, `null`}, map[string]any{"annotations": map[string]any{"a": "true", "team": "payments"}}},
		{"number from a function", ``, `annotations = { a = one([var.x]), team = "payments" }`, []string{`8080`, `true`, `null`},
			map[string]any{"annotations": map[string]any{"a": nil, "team": "payments"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, value := range tt.values {
				report := scanTerraform(t, `
variable "x" {
  `+tt.variables+`
  sensitive = true
  default   = `+value+`
}
resource "kubernetes_pod_v1" "typed" {
  metadata {
    name = "typed"
    `+tt.resource+`
  }
  spec {
    container {
      name  = "c"
      image = "nginx:1.27"
    }
  }
}
resource "kubernetes_manifest" "manifest" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "manifest", `+tt.resource+` }
    spec       = { containers = [{ name = "c", image = "nginx:1.27" }] }
  }
}
`, "[]", false)
				var raw struct {
					Resources []struct {
						Object struct {
							Metadata map[string]any `json:"metadata"`
						} `json:"object"`
					} `json:"resources"`
				}
				require.NoError(t, json.Unmarshal([]byte(report.raw), &raw))
				require.Len(t, raw.Resources, 2)
				for _, resource := range raw.Resources {
					metadata := resource.Object.Metadata
					name := metadata["name"]
					delete(metadata, "name")
					delete(metadata, "namespace")
					assert.Equal(t, tt.want, metadata, "%s with %s", name, value)
				}
			}
		})
	}
}

// Exceptions match on labels and scores count replicas after the controls ran.
// Both must still see the values.
func TestScanContext_TerraformSensitiveVariableKeepsResults(t *testing.T) {
	const exceptions = `[{
  "name": "by-label",
  "policyType": "postureExceptionPolicy",
  "actions": ["disable"],
  "resources": [{"designatorType": "Attributes", "attributes": {"team": "value-of-the-config"}}],
  "posturePolicies": [{"controlID": "C-0057"}]
}]`
	deployment := `
variable "replicas" {
  default   = 5
  sensitive = SENSITIVE
}
variable "team" {
  default   = "value-of-the-config"
  sensitive = SENSITIVE
}
variable "enabled" {
  default   = true
  sensitive = SENSITIVE
}
resource "kubernetes_deployment_v1" "web" {
  metadata {
    name   = "web"
    labels = { team = var.team }
  }
  spec {
    replicas = var.replicas
    template {
      spec {
        container {
          name  = "c"
          image = "nginx:1.27"
          security_context { privileged = var.enabled }
        }
      }
    }
  }
}
`
	tests := []struct{ name, exceptions, wantStatus string }{
		{"no exception", "[]", "failed"},
		{"exception for a label", exceptions, "passed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := scanTerraform(t, strings.ReplaceAll(deployment, "SENSITIVE", "false"), tt.exceptions, false)
			got := scanTerraform(t, strings.ReplaceAll(deployment, "SENSITIVE", "true"), tt.exceptions, false)

			require.Len(t, want.Results, 1)
			require.Len(t, want.Results[0].Controls, 1)
			assert.Equal(t, tt.wantStatus, want.Results[0].Controls[0].Status.Status)
			assert.Equal(t, want.Results, got.Results)
			assert.Equal(t, want.SummaryDetails, got.SummaryDetails)
			assert.Equal(t, "XXXXXX", got.Resources[0].Object.Metadata.Labels["team"])
		})
	}
}

// --hide replaces the names of environment variables that come from a Secret,
// which it finds by the name of their container.
func TestScanContext_TerraformSensitiveContainerNameWithHide(t *testing.T) {
	report := scanTerraform(t, terraformSensitiveVariables+`
resource "kubernetes_pod_v1" "web" {
  metadata {
    name        = "web"
    annotations = { config = var.config }
  }
  spec {
    container {
      name  = var.shown
      image = "nginx:1.27"
      security_context { privileged = true }
      env {
        name = "FROM_REFERENCE"
        value_from {
          secret_key_ref {
            name = "web"
            key  = "key"
          }
        }
      }
    }
  }
}
`, "[]", true)

	assert.Zero(t, strings.Count(report.raw, "FROM_REFERENCE"), "FROM_REFERENCE must not be in the report")
	assert.Zero(t, strings.Count(report.raw, "value-of-the-config"), "value-of-the-config must not be in the report")
	assert.Zero(t, strings.Count(report.raw, "value-shown"), "value-shown must not be in the report")
	require.Len(t, report.Resources, 1)
	require.Len(t, report.Resources[0].Object.Spec.Containers, 1)
	assert.Len(t, report.Resources[0].Object.Spec.Containers[0].Env, 1)
}

// The finding of a subject has a copy of the rules that its role collects from
// other ClusterRoles. A sensitive value in them must be masked, also if a filter
// leaves the role that declares it out of the report.
func TestScanContext_TerraformSensitiveValueInAnAggregatedClusterRole(t *testing.T) {
	const mainTF = `
variable "secret_name" {
  default   = "value-of-the-name"
  sensitive = true
}
resource "kubernetes_cluster_role_v1" "ops" {
  metadata { name = "platform-ops" }
  aggregation_rule {
    cluster_role_selectors { match_labels = { "example.com/ops" = "true" } }
  }
}
resource "kubernetes_cluster_role_v1" "contributor" {
  metadata {
    name   = "platform-ops-contributor"
    labels = { "example.com/ops" = "true" }
  }
  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = [var.secret_name]
    verbs          = ["get"]
  }
}
resource "kubernetes_cluster_role_binding_v1" "ops" {
  metadata { name = "platform-ops" }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "platform-ops"
  }
  subject {
    kind      = "Group"
    name      = "developers"
    api_group = "rbac.authorization.k8s.io"
  }
}
`
	rule := reporthandling.PolicyRule{
		RuleLanguage: reporthandling.RegoLanguage,
		Match: []reporthandling.RuleMatchObjects{{
			APIGroups: []string{"rbac.authorization.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"ClusterRole", "ClusterRoleBinding"},
		}},
		Rule: `package armo_builtins
import rego.v1

deny contains msg if {
	subject := input[_]
	role := subject.relatedObjects[_]
	role.kind == "ClusterRole"
	"secrets" in role.rules[_].resources
	msg := {"alertObject": {"k8sApiObjects": [], "externalObjects": subject}}
}
`,
	}
	rule.Name = "secret-readers"
	rule.Attributes = map[string]any{"resourcesAggregator": "subject-role-rolebinding"}

	for _, kinds := range []string{"", "ClusterRoleBinding"} {
		t.Run("include-kinds="+kinds, func(t *testing.T) {
			report := scanTerraformWithRule(t, mainTF, "[]", rule, func(scanInfo *cautils.ScanInfo) { scanInfo.IncludeKinds = kinds })

			assert.Zero(t, strings.Count(report.raw, "value-of-the-name"), "value-of-the-name must not be in the report")
			assert.Contains(t, report.raw, "XXXXXX", "the finding still has the collected rule")
			assert.Contains(t, report.raw, `"status":"failed"`)
		})
	}
}
