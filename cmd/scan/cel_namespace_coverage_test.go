package scan_test

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/cmd/scan"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/kubescape/opa-utils/reporthandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCELNamespaceCoverageGate(t *testing.T) {
	// A manifest-only test must never use a contributor's kubeconfig.
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "no-kubeconfig"))
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	t.Setenv("KUBERNETES_MASTER", "http://127.0.0.1:1")
	t.Setenv("KS_CLOUD_API_URL", "https://api.example.invalid")
	t.Setenv("KS_CLOUD_REPORT_URL", "https://report.example.invalid")
	for _, name := range []string{
		"OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "OTEL_EXPORTER_OTLP_PROTOCOL",
	} {
		t.Setenv(name, "")
	}
	previousConnector := getter.GetKSCloudAPIConnector()
	getter.SetKSCloudAPIConnector(nil)
	t.Cleanup(func() { getter.SetKSCloudAPIConnector(previousConnector) })

	dir := t.TempDir()
	rule := reporthandling.PolicyRule{
		RuleLanguage: reporthandling.CELLanguage,
		Match: []reporthandling.RuleMatchObjects{{
			APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"ConfigMap"},
		}},
		Rule: `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: fixture-naming
spec:
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["configmaps"]
  variables:
    - name: expectedNamespace
      expression: "namespaceObject == null || namespaceObject.metadata.name == 'team'"
  validations:
    - expression: "variables.expectedNamespace"
    - expression: "object.metadata.name.startsWith('ok-')"
`,
	}
	rule.Name = "fixture-naming"
	control := reporthandling.Control{ControlID: "C-TEST", BaseScore: 5, Rules: []reporthandling.PolicyRule{rule}}
	control.Name = "Fixture naming"
	policy, err := json.Marshal(control)
	require.NoError(t, err)
	writeManifestSource(t, filepath.Join(dir, "control.json"), string(policy))
	writeManifestSource(t, filepath.Join(dir, "inputs.json"), `{"probe":["value"]}`)
	writeManifestSource(t, filepath.Join(dir, "exceptions.json"), `[]`)

	for _, complete := range []bool{false, true} {
		name := "unknown-destination"
		if complete {
			name = "known-destination"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeManifestSource(t, filepath.Join(root, "namespace.yaml"), "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: team\n")
			known := ""
			if complete {
				known = "  namespace: team\n"
			}
			writeManifestSource(t, filepath.Join(root, "bad-name.yaml"), "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: needs-review\n"+known)
			writeManifestSource(t, filepath.Join(root, "ok-name.yaml"), "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ok-fixture\n"+known)

			outputPath := filepath.Join(dir, "report.json")
			command := scan.GetScanCommand(core.NewKubescape(context.Background()))
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)
			command.SetArgs([]string{
				"control", "C-TEST", root, "--use-from", filepath.Join(dir, "control.json"),
				"--controls-config", filepath.Join(dir, "inputs.json"), "--exceptions", filepath.Join(dir, "exceptions.json"),
				"--submit=false", "--keep-local", "--account", "11111111-2222-3333-4444-555555555555", "--access-key", "local-test",
				"--fail-coverage-below", "100", "--format", "json", "--output", outputPath,
			})
			scanErr := command.Execute()
			data, err := os.ReadFile(outputPath)
			require.NoError(t, err, "the report should still be written")
			var report struct {
				reporthandlingv2.PostureReport
				ScanCoverage *struct {
					CoverageScore            float32
					EvaluatedControls        int
					MissingNamespaceControls []string
				}
			}
			require.NoError(t, json.Unmarshal(data, &report))
			statuses := manifestSourceStatuses(t, report.PostureReport)
			t.Logf("gate=%v; known result=%s; context-dependent result=%s", scanErr, statuses["bad-name.yaml"], statuses["ok-name.yaml"])
			assert.Equal(t, "failed", statuses["bad-name.yaml"], "the independent result must survive")
			if complete {
				assert.NoError(t, scanErr)
				assert.Equal(t, "passed", statuses["ok-name.yaml"])
				return
			}
			assert.Equal(t, "skipped", statuses["ok-name.yaml"], "the unresolved result must not be called passing")
			assert.ErrorContains(t, scanErr, "scan coverage is below permitted threshold")
			if assert.NotNil(t, report.ScanCoverage) {
				t.Logf("coverage=%.0f%%; fully evaluated=%d; missing namespace=%v",
					report.ScanCoverage.CoverageScore, report.ScanCoverage.EvaluatedControls, report.ScanCoverage.MissingNamespaceControls)
				assert.Zero(t, report.ScanCoverage.CoverageScore)
				assert.Zero(t, report.ScanCoverage.EvaluatedControls)
				assert.Equal(t, []string{"C-TEST"}, report.ScanCoverage.MissingNamespaceControls)
			}
		})
	}
}
