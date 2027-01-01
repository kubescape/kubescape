package mcpserver

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The MCP server runs the controls itself instead of through core.Scan, so it
// has to mask the values of sensitive Terraform variables itself as well.
func TestIaCScanControlsReport_TerraformSensitiveVariableIsMasked(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.json")
	require.NoError(t, os.WriteFile(policy, []byte(`{
  "name": "Privileged container",
  "controlID": "C-0057",
  "baseScore": 7,
  "rules": [{
    "name": "privileged-containers",
    "ruleLanguage": "Rego",
    "match": [{"apiGroups": [""], "apiVersions": ["v1"], "resources": ["Pod"]}],
    "rule": "package armo_builtins\nimport rego.v1\n\ndeny contains msg if {\n\tpod := input[_]\n\tpod.spec.containers[_].securityContext.privileged\n\tmsg := {\"alertObject\": {\"k8sApiObjects\": [pod]}}\n}\n"
  }]
}`), 0o600))
	module := filepath.Join(dir, "module")
	require.NoError(t, os.Mkdir(module, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(module, "main.tf"), []byte(`
variable "config" {
  default   = "value-of-the-config"
  sensitive = true
}
resource "kubernetes_pod_v1" "web" {
  metadata {
    name        = "web"
    annotations = { config = var.config }
  }
  spec {
    container {
      name  = "c"
      image = "nginx:1.27"
      security_context { privileged = true }
    }
  }
}
`), 0o600))

	server := &KubescapeMcpserver{policyGetter: getter.NewLoadPolicy([]string{policy})}
	outcome, err := server.runIaCScanControlsReport(t.Context(), module, []string{"C-0057"})
	require.NoError(t, err)
	report := string(outcome.ReportJSON)
	assert.Equal(t, 1, strings.Count(report, `"config":"XXXXXX"`))
	assert.Zero(t, strings.Count(report, "value-of-the-config"), "value-of-the-config must not be in the report")
}
