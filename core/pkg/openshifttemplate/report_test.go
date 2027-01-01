package openshifttemplate_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/kubescape/kubescape/v4/core/pkg/openshifttemplate"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Sensitive values are masked in the report when their fields are below one key
// with a parameter, also when its name fits into the object but would not fit
// once for each of them. They are not values of env, which are always masked.
func TestReport_SensitiveFieldsBelowOneParameterizedKey(t *testing.T) {
	t.Cleanup(openshifttemplate.SetMaxSubstitutedBytes(3 * len("settings")))

	var variables, settings strings.Builder
	var values []string
	for i := range 8 {
		values = append(values, fmt.Sprintf("value-of-variable-%d", i))
		fmt.Fprintf(&variables, "variable \"v%d\" {\n  default   = %q\n  sensitive = true\n}\n", i, values[i])
		fmt.Fprintf(&settings, "field%d = var.v%d\n", i, i)
	}
	report := scanTerraform(t, variables.String()+`
resource "kubernetes_manifest" "shop" {
  manifest = {
    apiVersion = "template.openshift.io/v1"
    kind       = "Template"
    metadata   = { name = "shop" }
    parameters = [{ name = "FIELD", value = "settings" }]
    objects = [{
      apiVersion = "v1"
      kind       = "Pod"
      metadata   = { name = "web" }
      spec = {
        containers  = [{ name = "web", image = "nginx", securityContext = { privileged = true } }]
        "$${FIELD}" = {
          `+settings.String()+`
        }
      }
    }]
  }
}
`)
	assert.Contains(t, report, `"status":"failed"`, "the object is scanned")
	assert.Contains(t, report, `"settings":{"field0":`)
	for _, value := range values {
		assert.NotContains(t, report, value)
	}
}

// A parameter that is written as a number or a date has the same text in the name
// of a field and in the path that masks it.
func TestReport_SensitiveFieldsNamedByANumberOrDate(t *testing.T) {
	report := scanTerraform(t, `
variable "shown" {
  default   = "value-shown"
  sensitive = true
}

resource "kubectl_manifest" "shop" {
  yaml_body = <<-EOT
    apiVersion: template.openshift.io/v1
    kind: Template
    metadata: {name: shop}
    parameters: [{name: BIG, value: 1e21}, {name: SMALL, value: 1e-7}, {name: DAY, value: 2027-01-01}]
    objects:
    - apiVersion: v1
      kind: Pod
      metadata: {name: web}
      spec: {containers: [{name: web, image: nginx, securityContext: {privileged: true}}]}
      "big-$${BIG}": "${var.shown}"
      "small-$${SMALL}": "${var.shown}"
      "day-$${DAY}": "${var.shown}"
  EOT
}
`)
	assert.Contains(t, report, `"status":"failed"`, "the object is scanned")
	for _, field := range []string{`"big-`, `"small-`, `"day-`} {
		assert.Contains(t, report, field)
	}
	assert.NotContains(t, report, "value-shown")
}

// scanTerraform scans main.tf with a control that fails for a privileged
// container, and returns the JSON report.
func scanTerraform(t *testing.T, mainTF string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, contents string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
		return path
	}
	write("input/main.tf", mainTF)

	rule := reporthandling.PolicyRule{
		RuleLanguage: reporthandling.RegoLanguage,
		Match:        []reporthandling.RuleMatchObjects{{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}}},
		Rule: `package armo_builtins
import rego.v1

deny contains msg if {
	pod := input[_]
	pod.spec.containers[_].securityContext.privileged
	msg := {"alertObject": {"k8sApiObjects": [pod]}}
}
`,
	}
	rule.Name = "privileged-containers"
	control := reporthandling.Control{ControlID: "C-0057", BaseScore: 7, Rules: []reporthandling.PolicyRule{rule}}
	control.Name = "Privileged container"
	framework := reporthandling.Framework{Controls: []reporthandling.Control{control}}
	framework.Name = "template"
	policy, err := json.Marshal(framework)
	require.NoError(t, err)

	scanInfo := &cautils.ScanInfo{
		InputPatterns:   []string{filepath.Join(dir, "input")},
		UseFrom:         []string{write("template.json", string(policy))},
		ControlsInputs:  write("controls-inputs.json", `{"probe":["value"]}`),
		UseExceptions:   write("exceptions.json", "[]"),
		AttackTracks:    write("attack-tracks.json", "[]"),
		ScanType:        cautils.ScanTypeFramework,
		FrameworkScan:   true,
		NoClusterAccess: true,
		Local:           true,
		Format:          printer.JsonFormat,
		Output:          filepath.Join(dir, "report.json"),
	}
	scanInfo.Submit.SetBool(false)
	policies := cautils.BuildPolicyIdentifiers([]string{framework.Name}, apisv1.KindFramework)
	results, err := core.NewKubescape(t.Context()).ScanContext(t.Context(), scanInfo, policies)
	require.NoError(t, err)
	require.NoError(t, results.HandleResults(t.Context(), scanInfo))
	report, err := os.ReadFile(scanInfo.Output)
	require.NoError(t, err)
	return string(report)
}
